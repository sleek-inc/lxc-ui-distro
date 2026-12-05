package sshkey

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func blob(parts ...string) string {
	var b []byte
	for _, p := range parts {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return base64.StdEncoding.EncodeToString(b)
}

func fakeKeygen(t *testing.T, code int) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ssh-keygen")
	script := "#!/bin/sh\n"
	if code != 0 {
		script += "echo \"$3 is not a public key file.\" >&2\n"
	}
	script += "exit " + string(rune('0'+code)) + "\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParse(t *testing.T) {
	pq := Type + " " + blob(Type, "pk") + " ops@laptop"
	k, err := Parse(pq)
	if err != nil || k.Type != Type || k.Comment != "ops@laptop" || k.Options != "" {
		t.Fatalf("%+v %v", k, err)
	}
	k, err = Parse(`from="10.0.0.0/8,192.168.1.1",cert-authority ` + Type + " " + blob(Type, "pk"))
	if err != nil || k.Options != `from="10.0.0.0/8,192.168.1.1",cert-authority` {
		t.Fatalf("options: %+v %v", k, err)
	}
	k, err = Parse(`command="echo a b" ` + Type + " " + blob(Type, "pk") + " c d")
	if err != nil || k.Comment != "c d" {
		t.Fatalf("quoted space: %+v %v", k, err)
	}
}

func TestParseRejects(t *testing.T) {
	for name, line := range map[string]string{
		"empty":         "",
		"comment":       "# hi",
		"no key":        Type,
		"bad base64":    Type + " !!!",
		"truncated":     Type + " " + base64.StdEncoding.EncodeToString([]byte{0, 0, 0, 50, 'a'}),
		"type only":     Type + " " + blob(Type),
		"prefix lies":   Type + " " + blob("ssh-ed25519", "pk"),
		"open quote":    `from="x ` + Type + " " + blob(Type, "pk"),
		"two lines":     Type + " " + blob(Type, "pk") + "\nssh-rsa AAAA",
		"options alone": `no-pty`,
	} {
		if _, err := Parse(line); err == nil {
			t.Errorf("%s: accepted %q", name, line)
		}
	}
}

func TestCheck(t *testing.T) {
	ok := Checker{Keygen: fakeKeygen(t, 0)}
	if err := ok.Check(Type + " " + blob(Type, "pk") + " me"); err != nil {
		t.Fatalf("PQ key refused: %v", err)
	}
	for _, c := range []struct{ line, want string }{
		{"ssh-ed25519 " + blob("ssh-ed25519", "pk"), "classical"},
		{"ssh-rsa " + blob("ssh-rsa", "e", "n"), "classical"},
		{"cert-authority ecdsa-sha2-nistp256 " + blob("ecdsa-sha2-nistp256", "c", "q"), "classical"},
		{"ssh-mldsa44-ed25519@openssh.com " + blob("ssh-mldsa44-ed25519@openssh.com", "pk"), "experimental"},
		// The text claims PQ, the blob is Ed25519.
		{Type + " " + blob("ssh-ed25519", "pk"), "inside is ssh-ed25519"},
	} {
		err := ok.Check(c.line)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: got %v, want %q", c.line, err, c.want)
		}
	}
	bad := Checker{Keygen: fakeKeygen(t, 1)}
	err := bad.Check(Type + " " + blob(Type, "garbage"))
	if err == nil || !strings.Contains(err.Error(), "ssh-keygen cannot read") || strings.Contains(err.Error(), "/tmp") {
		t.Errorf("keygen failure: %v", err)
	}
}
