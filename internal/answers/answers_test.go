package answers

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const full = `#cloud-config
lxcui:
  console:
    hostname: lxc.example.com
    admin_email: ops@example.com
    cloudflare_token: "cfut_abc"
  disk: auto
  luks_passphrase: prompt
  network: { mode: dhcp }
  admin:
    user: ops
    ssh_authorized_keys:
      - "ssh-mldsa44-ed25519 AAAA ops@laptop"
      - "ssh-mldsa44-ed25519 BBBB ops@desk"
  tailscale:
    auth_key: "tskey-auth-xyz"
  hostname: lab01
  timezone: Europe/Berlin
  updates:
    arch: on
    tailscale: on
    cloudflared: off
    window: "Sun 03:00"
    reboot: tpm-only
`

var ci = Source{Name: "cloud-init", File: "/ci"}
var fat = Source{Name: "CIDATA", File: "/fat/user-data"}

func TestParseFull(t *testing.T) {
	d := Parse(ci, []byte(full))
	if len(d.Problems) != 0 {
		t.Fatalf("problems: %v", d.Problems)
	}
	s := Merge(d)
	if !s.Unattended {
		t.Fatal("a file with answers must make the install unattended")
	}
	a := s.Answers()
	if len(s.Problems) != 0 {
		t.Fatalf("problems: %v", s.Problems)
	}
	if a.ConsoleHostname != "lxc.example.com" || a.AdminEmail != "ops@example.com" || a.Hostname != "lab01" || a.AdminUser != "ops" {
		t.Errorf("scalars: %+v", a)
	}
	if a.CloudflareToken.Reveal() != "cfut_abc" || a.TailscaleAuthKey.Reveal() != "tskey-auth-xyz" {
		t.Error("secrets not read")
	}
	if len(a.SSHKeys) != 2 || a.SSHKeys[1].At != 14 || a.SSHKeys[1].Source != ci {
		t.Errorf("keys: %+v", a.SSHKeys)
	}
	if !a.Updates.Arch || !a.Updates.Tailscale || a.Updates.Cloudflared || a.Updates.LXCUI || a.Updates.Reboot != "tpm-only" {
		t.Errorf("updates: %+v", a.Updates)
	}
	if a.Network.Mode != "dhcp" {
		t.Errorf("network: %+v", a.Network)
	}
}

func TestSecretsNeverPrint(t *testing.T) {
	a := Merge(Parse(ci, []byte(full))).Answers()
	out := fmt.Sprintf("%v %+v %#v %s", a, a, a, a.CloudflareToken)
	j, _ := json.Marshal(a)
	out += string(j)
	for _, leak := range []string{"cfut_abc", "tskey-auth-xyz"} {
		if strings.Contains(out, leak) {
			t.Fatalf("secret %q printed: %s", leak, out)
		}
	}
}

func TestUnknownKeysAreErrors(t *testing.T) {
	d := Parse(ci, []byte("#cloud-config\nlxcui:\n  console:\n    hostnam: x\n  colour: blue\n"))
	if len(d.Problems) != 2 {
		t.Fatalf("want 2 problems, got %v", d.Problems)
	}
	if d.Problems[0].Line != 4 || d.Problems[0].Field != "console.hostnam" || !strings.Contains(d.Problems[0].Msg, "hostname") {
		t.Errorf("first: %+v", d.Problems[0])
	}
	if d.Problems[1].Line != 5 {
		t.Errorf("second: %+v", d.Problems[1])
	}
}

func TestShapeErrors(t *testing.T) {
	cases := map[string]string{
		"list for scalar":   "#cloud-config\nlxcui:\n  hostname: [a, b]\n",
		"scalar for list":   "#cloud-config\nlxcui:\n  admin:\n    ssh_authorized_keys: ssh-mldsa44-ed25519 AAAA\n",
		"scalar for branch": "#cloud-config\nlxcui:\n  console: lxc.example.com\n",
		"null":              "#cloud-config\nlxcui:\n  hostname:\n",
		"duplicate":         "#cloud-config\nlxcui:\n  hostname: a\n  hostname: b\n",
		"alias":             "#cloud-config\nx: &k a\nlxcui:\n  hostname: *k\n",
		"no header":         "lxcui:\n  hostname: a\n",
		"bad yaml":          "#cloud-config\nlxcui: [\n",
		"block not map":     "#cloud-config\nlxcui: 3\n",
	}
	for name, doc := range cases {
		t.Run(name, func(t *testing.T) {
			d := Parse(ci, []byte(doc))
			if len(d.Problems) == 0 {
				t.Fatalf("no problem for %q", doc)
			}
		})
	}
}

func TestNotAnAnswersFile(t *testing.T) {
	for _, doc := range []string{
		"#cloud-config\nusers:\n  - name: provider\n",
		"#!/bin/sh\necho hi\n",
		"",
	} {
		d := Parse(ci, []byte(doc))
		if len(d.Problems) != 0 || !d.Empty() {
			t.Errorf("%q: %+v", doc, d)
		}
	}
	if Merge(Parse(ci, []byte("#cloud-config\nusers: []\n"))).Unattended {
		t.Error("user-data with no lxcui block must not make the install unattended")
	}
}

func TestMergeFirstSourceWins(t *testing.T) {
	a := Parse(ci, []byte("#cloud-config\nlxcui:\n  hostname: from-ci\n"))
	b := Parse(fat, []byte("#cloud-config\nlxcui:\n  hostname: from-fat\n  admin:\n    user: ops\n"))
	s := Merge(a, b)
	if v := s.Values["hostname"]; v.Text != "from-ci" || v.Source != ci {
		t.Errorf("hostname: %+v", v)
	}
	if v := s.Values["admin.user"]; v.Text != "ops" || v.Source != fat || v.Line != 5 {
		t.Errorf("admin.user: %+v", v)
	}
}

func TestGroupsComeFromOneSource(t *testing.T) {
	a := Parse(ci, []byte("#cloud-config\nlxcui:\n  network:\n    mode: dhcp\n"))
	b := Parse(fat, []byte("#cloud-config\nlxcui:\n  network:\n    mode: static\n    address: 10.0.0.2/24\n    gateway: 10.0.0.1\n"))
	s := Merge(a, b)
	if s.Get("network.mode") != "dhcp" || s.Get("network.address") != "" || s.Get("network.gateway") != "" {
		t.Errorf("network mixed sources: %v %v %v", s.Get("network.mode"), s.Get("network.address"), s.Get("network.gateway"))
	}
}

func TestDefaults(t *testing.T) {
	s := Merge(Parse(ci, []byte(full)))
	if v := s.Values["luks_passphrase"]; v.Text != PromptValue {
		t.Errorf("luks: %+v", v)
	}
	s = Merge(Parse(ci, []byte("#cloud-config\nlxcui:\n  hostname: a\n")))
	for path, want := range map[string]string{"disk": "auto", "luks_passphrase": PromptValue, "network.mode": "dhcp", "timezone": "UTC", "updates.arch": "off", "updates.reboot": "never"} {
		if got := s.Get(path); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
	if _, ok := s.Values["unlock.tpm_pin"]; ok {
		t.Error("tpm pin must be absent by default")
	}
}

type fakePrompter struct {
	answers map[string][]string // path -> successive answers
	asked   []string
	told    []string
}

func (f *fakePrompter) Ask(fl Field, def string) (string, []string, error) {
	f.asked = append(f.asked, fl.Path)
	q := f.answers[fl.Path]
	if len(q) == 0 {
		return "", nil, errors.New("no more input")
	}
	f.answers[fl.Path] = q[1:]
	if fl.Kind == List {
		return "", strings.Split(q[0], "\n"), nil
	}
	return q[0], nil, nil
}

func (f *fakePrompter) Tell(m string) { f.told = append(f.told, m) }

func TestUnattendedNeverPromptsForMissing(t *testing.T) {
	s := Merge(Parse(ci, []byte("#cloud-config\nlxcui:\n  hostname: lab01\n  luks_passphrase: prompt\n")))
	p := &fakePrompter{answers: map[string][]string{"luks_passphrase": {"pw"}}}
	s.Resolve(p, ResolveOptions{})
	if strings.Join(p.asked, ",") != "luks_passphrase" {
		t.Errorf("asked %v; unattended must only ask secrets written as prompt", p.asked)
	}
	missing := map[string]bool{}
	for _, pr := range s.Problems {
		missing[pr.Field] = true
	}
	for _, f := range []string{"console.hostname", "console.admin_email", "console.cloudflare_token", "admin.user", "admin.ssh_authorized_keys", "tailscale.auth_key"} {
		if !missing[f] {
			t.Errorf("missing %s not reported", f)
		}
	}
	if missing["hostname"] {
		t.Error("hostname was given")
	}
}

func TestInteractiveAsksAndReasks(t *testing.T) {
	s := Merge()
	if s.Unattended {
		t.Fatal("no sources must be interactive")
	}
	p := &fakePrompter{answers: map[string][]string{
		"console.hostname":          {"BAD", "lxc.example.com"},
		"console.admin_email":       {"ops@example.com"},
		"console.cloudflare_token":  {"cfut"},
		"hostname":                  {"lab01"},
		"admin.user":                {"ops"},
		"admin.ssh_authorized_keys": {"k1\nk2"},
		"tailscale.auth_key":        {"tskey-auth-1"},
		"luks_passphrase":           {"pw"},
		"network.mode":              {"static"},
		"network.address":           {"10.0.0.2/24"},
		"network.gateway":           {"10.0.0.1"},
		"network.dns":               {"1.1.1.1"},
	}}
	check := func(v *Value) error {
		if v.Field.Path == "console.hostname" && v.Text == "BAD" {
			return errors.New("not lowercase")
		}
		return nil
	}
	s.Resolve(p, ResolveOptions{Check: check})
	if len(s.Problems) != 0 {
		t.Fatalf("problems: %v", s.Problems)
	}
	if s.Get("console.hostname") != "lxc.example.com" || len(p.told) != 1 {
		t.Errorf("re-ask failed: %q told=%v", s.Get("console.hostname"), p.told)
	}
	a := s.Answers()
	if len(a.SSHKeys) != 2 || a.Network.Address != "10.0.0.2/24" || a.Network.DNS[0] != "1.1.1.1" {
		t.Errorf("answers: %+v", a)
	}
	for _, q := range p.asked {
		if q == "unlock.tpm_pin" || q == "disk" {
			t.Errorf("asked %s without a reason", q)
		}
	}
}

func TestInteractiveDHCPSkipsStatic(t *testing.T) {
	s := Merge()
	p := &fakePrompter{answers: map[string][]string{"network.mode": {""}}}
	s.Resolve(p, ResolveOptions{TPM: true})
	if s.Get("network.mode") != "dhcp" {
		t.Errorf("empty answer must take the default, got %q", s.Get("network.mode"))
	}
	asked := strings.Join(p.asked, ",")
	if strings.Contains(asked, "network.address") {
		t.Errorf("asked static fields for dhcp: %s", asked)
	}
	if !strings.Contains(asked, "unlock.tpm_pin") {
		t.Errorf("TPM present but no PIN offered: %s", asked)
	}
}

func TestNoConsole(t *testing.T) {
	s := Merge(Parse(ci, []byte(full)))
	s.Resolve(nil, ResolveOptions{})
	if len(s.Problems) != 1 || s.Problems[0].Field != "luks_passphrase" || s.Problems[0].Line != 8 {
		t.Errorf("problems: %+v", s.Problems)
	}
}

func TestBadBool(t *testing.T) {
	s := Merge(Parse(ci, []byte("#cloud-config\nlxcui:\n  updates:\n    arch: sometimes\n")))
	s.Answers()
	if len(s.Problems) != 1 || s.Problems[0].Line != 4 {
		t.Errorf("problems: %+v", s.Problems)
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	if docs := Load(filepath.Join(dir, "nope"), filepath.Join(dir, "nodir")); len(docs) != 0 {
		t.Fatalf("missing files must give no docs: %v", docs)
	}
	if err := os.WriteFile(filepath.Join(dir, "user-data"), []byte(full), 0o600); err != nil {
		t.Fatal(err)
	}
	docs := Load("", dir)
	if len(docs) != 1 || docs[0].Source.Name != "CIDATA" || docs[0].Empty() {
		t.Fatalf("docs: %+v", docs)
	}
	s := Merge(docs...)
	if !strings.Contains(s.Describe(), "unattended, answers from CIDATA") {
		t.Errorf("describe: %s", s.Describe())
	}
}

func TestProblemText(t *testing.T) {
	p := Problem{Field: "admin.user", Line: 11, Msg: "root is reserved"}
	if p.Error() != "line 11: admin.user: root is reserved" {
		t.Error(p.Error())
	}
}
