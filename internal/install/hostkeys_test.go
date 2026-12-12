package install

import (
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func pubLine(typ string) string {
	var b []byte
	for _, p := range []string{typ, "pk"} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return typ + " " + base64.StdEncoding.EncodeToString(b) + " lab01"
}

func TestCopyHostKeys(t *testing.T) {
	target, cidata := t.TempDir(), t.TempDir()
	write := func(p, s string) {
		t.Helper()
		full := filepath.Join(target, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("/etc/ssh/ssh_host_mldsa44_ed25519_key.pub", pubLine("ssh-mldsa44-ed25519")+"\n")
	write("/etc/ssh/ssh_host_mldsa44_ed25519_key", "PRIVATE")
	if err := CopyHostKeys(target, cidata); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(cidata, "ssh-host-key.pub"))
	if err != nil || strings.TrimSpace(string(got)) != pubLine("ssh-mldsa44-ed25519") {
		t.Fatalf("%q %v", got, err)
	}
	if _, err := os.Stat(filepath.Join(cidata, "ssh-host-key-early-boot.pub")); !os.IsNotExist(err) {
		t.Fatalf("early-boot key written without a source: %v", err)
	}
	entries, _ := os.ReadDir(cidata)
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(cidata, e.Name()))
		if strings.Contains(string(b), "PRIVATE") {
			t.Fatal("a private key reached CIDATA")
		}
	}

	// A classical key is refused, not copied.
	write("/etc/lxcui/initrd/ssh_host_mldsa44_ed25519_key.pub", pubLine("ssh-ed25519"))
	if err := CopyHostKeys(target, cidata); err == nil {
		t.Fatal("classical key accepted")
	}
	if _, err := os.Stat(filepath.Join(cidata, "ssh-host-key-early-boot.pub")); !os.IsNotExist(err) {
		t.Fatal("classical key copied")
	}
}
