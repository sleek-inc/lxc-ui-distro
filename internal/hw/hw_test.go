package hw

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func machine(t *testing.T, uefi bool, sb, setup byte, tpm string) string {
	root := t.TempDir()
	if uefi {
		write(t, root, "sys/firmware/efi/efivars/SecureBoot-"+globalVar, []byte{6, 0, 0, 0, sb})
		write(t, root, "sys/firmware/efi/efivars/SetupMode-"+globalVar, []byte{6, 0, 0, 0, setup})
	}
	if tpm != "" {
		write(t, root, "sys/class/tpm/tpm0/tpm_version_major", []byte(tpm+"\n"))
	}
	return root
}

func TestDetectAndPlan(t *testing.T) {
	cases := []struct {
		name      string
		uefi      bool
		sb, setup byte
		tpm       string
		want      SecureBootPlan
		wantTPM   bool
	}{
		{"bios", false, 0, 0, "", SBUnavailable, false},
		{"setup mode", true, 0, 1, "2", SBEnroll, true},
		{"off", true, 0, 0, "", SBOff, false},
		{"locked", true, 1, 0, "2", SBLocked, true},
		{"tpm 1.2", true, 0, 0, "1", SBOff, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			i := Detect(machine(t, c.uefi, c.sb, c.setup, c.tpm))
			if i.Plan() != c.want || i.TPM2 != c.wantTPM {
				t.Errorf("%+v plan %v", i, i.Plan())
			}
		})
	}
}
