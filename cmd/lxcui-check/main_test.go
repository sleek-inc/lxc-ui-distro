package main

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

const token = "abcdefghijklmnopqrstuvwxyz0123456789ABCD"
const tsKey = "tskey-auth-kAbCdE1CNTRL-0123456789abcdef"
const pass = "correct horse battery"

func good() string {
	return `#cloud-config
lxcui:
  console:
    hostname: lxc.example.com
    admin_email: ops@example.com
    cloudflare_token: ` + token + `
  hostname: lab01
  admin:
    user: ops
    ssh_authorized_keys:
      - "` + keyLine(sshkey.Type) + ` ops@laptop"
  tailscale:
    auth_key: ` + tsKey + `
  luks_passphrase: ` + pass + `
`
}

// check writes body to a user-data file and runs lxcui-check on it with a
// stand-in ssh-keygen that accepts every key.
func check(t *testing.T, body string, flags ...string) (int, string) {
	t.Helper()
	dir := t.TempDir()
	kg := filepath.Join(dir, "ssh-keygen")
	if err := os.WriteFile(kg, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(dir, "user-data")
	if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	args := append(append([]string{"-ssh-keygen", kg}, flags...), f)
	code := run(args, &out, &errb)
	all := out.String() + errb.String()
	for _, secret := range []string{token, tsKey, pass} {
		if strings.Contains(all, secret) {
			t.Fatalf("a secret was printed:\n%s", all)
		}
	}
	return code, all
}

func TestGoodFilePasses(t *testing.T) {
	code, out := check(t, good())
	if code != 0 || !strings.Contains(out, "PASS") || !strings.Contains(out, "ssh key 1") {
		t.Fatalf("code %d:\n%s", code, out)
	}
	if !strings.Contains(out, "add -cloudflare") || !strings.Contains(out, "checked by the installer on the machine") {
		t.Errorf("missing notes:\n%s", out)
	}
}

func TestEveryProblemAtOnce(t *testing.T) {
	body := strings.Replace(good(), "lxc.example.com", "LXC_EXAMPLE", 1)
	body = strings.Replace(body, "user: ops", "user: root", 1)
	body = strings.Replace(body, "  hostname: lab01\n", "  hostname: lab01\n  shell: bash\n", 1)
	body = strings.Replace(body, keyLine(sshkey.Type), keyLine("ssh-ed25519"), 1)
	code, out := check(t, body)
	if code != 1 {
		t.Fatalf("code %d:\n%s", code, out)
	}
	for _, want := range []string{"shell: unknown key", "not a lowercase DNS name", "root is reserved", "classical", "STOP"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
}

func TestMissingFieldStops(t *testing.T) {
	body := strings.Replace(good(), "  tailscale:\n    auth_key: "+tsKey+"\n", "", 1)
	code, out := check(t, body)
	if code != 1 || !strings.Contains(out, "tailscale.auth_key: missing") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestPromptedSecretWarns(t *testing.T) {
	body := strings.Replace(good(), "luks_passphrase: "+pass, "luks_passphrase: prompt", 1)
	code, out := check(t, body)
	if code != 0 || !strings.Contains(out, "luks_passphrase is \"prompt\"") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestNoAnswersBlock(t *testing.T) {
	code, out := check(t, "#cloud-config\nusers: []\n")
	if code != 1 || !strings.Contains(out, "no lxcui: block") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestCloudflare(t *testing.T) {
	old := checkCloudflare
	defer func() { checkCloudflare = old }()
	var gotHost string
	checkCloudflare = func(_ context.Context, tok, host string) []error {
		gotHost = host
		if tok != token {
			t.Errorf("token %q", tok)
		}
		return []error{errors.New("lxc.example.com already has a DNS record")}
	}
	code, out := check(t, good(), "-cloudflare")
	if code != 1 || gotHost != "lxc.example.com" || !strings.Contains(out, "already has a DNS record") {
		t.Fatalf("code %d host %q:\n%s", code, gotHost, out)
	}
	checkCloudflare = func(context.Context, string, string) []error { return nil }
	if code, out := check(t, good(), "-cloudflare"); code != 0 || !strings.Contains(out, "ok  token") {
		t.Fatalf("code %d:\n%s", code, out)
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run(nil, &out, &errb); code != 2 {
		t.Fatalf("code %d", code)
	}
	if code := run([]string{"/nonexistent/user-data"}, &out, &errb); code != 2 {
		t.Fatalf("missing file: code %d", code)
	}
}
