package validate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/hw"
	"github.com/sleek-inc/lxc-ui-distro/internal/sshkey"
)

func keyLine(typ string) string {
	var b []byte
	for _, p := range []string{typ, "pk"} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return typ + " " + base64.StdEncoding.EncodeToString(b)
}

func keygen(t *testing.T) sshkey.Checker {
	p := filepath.Join(t.TempDir(), "ssh-keygen")
	if err := os.WriteFile(p, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return sshkey.Checker{Keygen: p}
}

func goodEnv(t *testing.T) Env {
	return Env{
		Keys:       keygen(t),
		HW:         hw.Info{UEFI: true, SetupMode: true, TPM2: true},
		Cloudflare: func(context.Context, string, string) []error { return nil },
		Tunnel:     func(context.Context) error { return nil },
		Mirrors:    func(context.Context) (int, error) { return 128, nil },
		Disk:       func(string, bool) (string, error) { return "/dev/nvme0n1, 1 TB, the only eligible disk", nil },
		Packages:   func(context.Context) error { return nil },
	}
}

func doc(body string) string {
	return "#cloud-config\nlxcui:\n" + body
}

var goodBody = `  console:
    hostname: lxc.example.com
    admin_email: ops@example.com
    cloudflare_token: abcdefghijklmnopqrstuvwxyz0123456789ABCD
  hostname: lab01
  admin:
    user: ops
    ssh_authorized_keys:
      - "` + keyLine(sshkey.Type) + ` ops@laptop"
      - "` + keyLine(sshkey.Type) + ` ops@desk"
  tailscale:
    auth_key: tskey-auth-kAbCdE1CNTRL-0123456789abcdef
  luks_passphrase: correct horse battery
`

func run(t *testing.T, body string, env Env) *Report {
	t.Helper()
	set := answers.Merge(answers.Parse(answers.Source{Name: "CIDATA", File: "user-data"}, []byte(doc(body))))
	set.Resolve(nil, answers.ResolveOptions{})
	return Validate(context.Background(), set, env)
}

func TestValidConfigPasses(t *testing.T) {
	r := run(t, goodBody, goodEnv(t))
	var out bytes.Buffer
	r.Print(&out)
	if !r.OK() {
		t.Fatalf("problems:\n%s", out.String())
	}
	if r.Unlock != "tpm2" || r.SecureBoot != hw.SBEnroll {
		t.Errorf("plan: %+v", r)
	}
	for _, want := range []string{"ssh key 2", "UDP 7844 open", "128 mirrors", "PASS"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "abcdefghijklmnop") || strings.Contains(out.String(), "tskey-auth-k") {
		t.Error("secret in report")
	}
}

// One classical key among PQ keys rejects the whole config; a valid key
// never rescues an invalid one.
func TestOneClassicalKeyRejectsAll(t *testing.T) {
	body := strings.Replace(goodBody, `ops@desk"`, `ops@desk"
      - "`+keyLine("ssh-ed25519")+` old@laptop"`, 1)
	r := run(t, body, goodEnv(t))
	if r.OK() {
		t.Fatal("classical key accepted")
	}
	if len(r.Problems) != 1 || r.Problems[0].Line != 13 || !strings.Contains(r.Problems[0].Msg, "classical") {
		t.Errorf("problems: %+v", r.Problems)
	}
	for _, l := range r.Lines {
		if l.Name == "token" || l.Name == "mirrors" {
			t.Error("network checks ran after an offline failure")
		}
	}
}

func TestEveryProblemReportedAtOnce(t *testing.T) {
	body := `  console:
    hostname: LXC.example.com
    admin_email: ops@example
    cloudflare_token: short
  hostname: lab_01
  admin:
    user: root
    ssh_authorized_keys:
      - "` + keyLine("ssh-rsa") + `"
  tailscale:
    auth_key: not-a-key
  disk: /dev/sda
  luks_passphrase: short
  network:
    mode: static
    address: 10.0.0.0/24
    gateway: 192.168.1.1
  timezone: Mars/Base
  updates:
    window: "sometime"
    reboot: always
`
	r := run(t, body, goodEnv(t))
	fields := map[string]bool{}
	for _, p := range r.Problems {
		fields[p.Field] = true
	}
	for _, f := range []string{"console.hostname", "console.admin_email", "console.cloudflare_token", "hostname",
		"admin.user", "admin.ssh_authorized_keys", "tailscale.auth_key", "disk", "luks_passphrase",
		"network.address", "network.mode", "timezone", "updates.window", "updates.reboot"} {
		if !fields[f] {
			t.Errorf("%s not reported; got %v", f, r.Problems)
		}
	}
}

func TestHardwarePaths(t *testing.T) {
	env := goodEnv(t)
	env.HW = hw.Info{UEFI: true}
	r := run(t, goodBody, env)
	if !r.OK() || r.Unlock != "passphrase" || r.SecureBoot != hw.SBOff {
		t.Fatalf("no TPM, SB off must pass with passphrase unlock: %+v", r)
	}
	hasWarn := false
	for _, l := range r.Lines {
		hasWarn = hasWarn || l.Status == Warn && l.Name == "secure boot"
	}
	if !hasWarn {
		t.Error("Secure Boot off must warn")
	}
	env.HW = hw.Info{UEFI: true, SecureBoot: true}
	if run(t, goodBody, env).OK() {
		t.Error("Secure Boot on with vendor keys must stop")
	}
	env.HW = hw.Info{}
	if run(t, goodBody, env).OK() {
		t.Error("BIOS must stop")
	}
}

func TestProbeFailuresStop(t *testing.T) {
	cases := map[string]func(*Env){
		"udp":     func(e *Env) { e.Tunnel = func(context.Context) error { return errors.New("timeout") } },
		"mirrors": func(e *Env) { e.Mirrors = func(context.Context) (int, error) { return 0, nil } },
		"token": func(e *Env) {
			e.Cloudflare = func(context.Context, string, string) []error { return []error{errors.New("refused")} }
		},
		"packages": func(e *Env) { e.Packages = func(context.Context) error { return errors.New("tailscale 1.104") } },
		"disk":     func(e *Env) { e.Disk = func(string, bool) (string, error) { return "", errors.New("2 disks qualify") } },
		"unwired":  func(e *Env) { e.Tunnel = nil },
	}
	for name, mod := range cases {
		t.Run(name, func(t *testing.T) {
			env := goodEnv(t)
			mod(&env)
			if run(t, goodBody, env).OK() {
				t.Fatal("passed")
			}
		})
	}
}

func TestDHCPWithStaticFields(t *testing.T) {
	r := run(t, goodBody+"  network:\n    mode: dhcp\n    gateway: 10.0.0.1\n", goodEnv(t))
	if r.OK() {
		t.Fatal("gateway with dhcp accepted")
	}
}

func TestStaticOK(t *testing.T) {
	r := run(t, goodBody+"  network:\n    mode: static\n    address: 10.0.0.2/24\n    gateway: 10.0.0.1\n    dns: [1.1.1.1, 2606:4700:4700::1111]\n", goodEnv(t))
	if !r.OK() {
		t.Fatalf("problems: %+v", r.Problems)
	}
}

func TestPasswordKeyRefused(t *testing.T) {
	body := strings.Replace(goodBody, "    user: ops\n", "    user: ops\n    password: hunter2\n", 1)
	r := run(t, body, goodEnv(t))
	if r.OK() || !strings.Contains(r.Problems[0].Msg, "passwords are not accepted") {
		t.Fatalf("problems: %+v", r.Problems)
	}
}

func TestFieldReservedNames(t *testing.T) {
	f, _ := answers.Lookup("admin.user")
	for _, n := range []string{"root", "lxcui", "cloudflared", "systemd-network", "incus-admin"} {
		if Field(&answers.Value{Field: f, Text: n}) == nil {
			t.Errorf("%s accepted", n)
		}
	}
	if err := Field(&answers.Value{Field: f, Text: "ops"}); err != nil {
		t.Error(err)
	}
}

func TestAdminEmailNeedsAProjectName(t *testing.T) {
	f, _ := answers.Lookup("console.admin_email")
	for _, bad := range []string{"._@example.com", "+-%@example.com"} {
		if Field(&answers.Value{Field: f, Text: bad}) == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	for _, good := range []string{"ops@example.com", "First.Last+lab@example.com", "_9@example.com"} {
		if err := Field(&answers.Value{Field: f, Text: good}); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
}
