package boot

import (
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/hw"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
	"github.com/sleek-inc/lxc-ui-distro/internal/sshkey"
)

func key(typ string) string {
	var b []byte
	for _, p := range []string{typ, "pk"} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return typ + " " + base64.StdEncoding.EncodeToString(b)
}

func paths(fs []File) map[string]File {
	m := map[string]File{}
	for _, f := range fs {
		m[f.Path] = f
	}
	return m
}

func TestTPMFiles(t *testing.T) {
	c := Config{Unlock: UnlockTPM2, SecureBoot: hw.SBEnroll, LUKS: "/dev/nvme0n1p2"}
	fs, err := c.Files()
	if err != nil {
		t.Fatal(err)
	}
	m := paths(fs)
	if _, ok := m["/etc/kernel/uki.conf"]; !ok {
		t.Error("TPM needs the PCR signing config")
	}
	if _, ok := m["/etc/initcpio/install/lxcui-sshd"]; ok {
		t.Error("TPM machines need no initramfs sshd")
	}
	if strings.Contains(m["/etc/mkinitcpio.conf.d/lxcui.conf"].Content, "lxcui-sshd") {
		t.Error("hook listed")
	}
	if !strings.Contains(m["/etc/kernel/cmdline"].Content, "apparmor") || !strings.Contains(m["/etc/kernel/cmdline"].Content, "rootflags=subvol=@ ") {
		t.Error("cmdline")
	}
	cmds := strings.Join(lines(c.ChrootCmds("amd64")), "\n")
	for _, want := range []string{"ukify genkey", "sbctl enroll-keys --tpm-eventlog", "systemd-bootx64.efi", "BOOTX64.EFI", "mkinitcpio -P"} {
		if !strings.Contains(cmds, want) {
			t.Errorf("missing %q:\n%s", want, cmds)
		}
	}
	en := c.EnrollCmds("pass phrase", "")
	if len(en) != 2 || !strings.Contains(en[0].String(), "--tpm2-pcrs= ") || strings.Contains(en[0].String(), "pass phrase") {
		t.Errorf("enroll: %v", lines(en))
	}
	if en[0].Env[0] != "PASSWORD=pass phrase" {
		t.Error("passphrase must travel in PASSWORD")
	}
}

func TestPassphraseFiles(t *testing.T) {
	c := Config{Unlock: UnlockPassphrase, SecureBoot: hw.SBOff, LUKS: "/dev/sda2",
		Network:   answers.Network{Mode: "static", Address: "10.0.0.2/24", Gateway: "10.0.0.1", DNS: []string{"1.1.1.1"}},
		AdminKeys: []string{`from="10.0.0.0/8" ` + key(sshkey.Type) + " ops@laptop"}}
	fs, err := c.Files()
	if err != nil {
		t.Fatal(err)
	}
	m := paths(fs)
	ak := m["/etc/lxcui/initrd/authorized_keys"]
	if ak.Mode != 0o600 || !strings.Contains(ak.Content, `restrict,pty,command="/usr/bin/systemd-tty-ask-password-agent --query" ssh-mldsa44-ed25519 `) || strings.Contains(ak.Content, "from=") {
		t.Errorf("authorized_keys: %+v", ak)
	}
	nw := m["/etc/lxcui/initrd/10-lxcui.network"].Content
	if !strings.Contains(nw, "Address=10.0.0.2/24") || !strings.Contains(nw, "Gateway=10.0.0.1") || !strings.Contains(nw, "LLMNR=no") {
		t.Errorf("network:\n%s", nw)
	}
	if !strings.Contains(m["/etc/mkinitcpio.conf.d/lxcui.conf"].Content, "block lxcui-sshd sd-encrypt") {
		t.Error("hook missing")
	}
	cmds := strings.Join(lines(c.ChrootCmds("amd64")), "\n")
	if strings.Contains(cmds, "sbctl") || strings.Contains(cmds, "ukify") || !strings.Contains(cmds, "ssh-keygen -q -t mldsa44-ed25519") {
		t.Errorf("cmds:\n%s", cmds)
	}
	if en := c.EnrollCmds("x", ""); len(en) != 1 || !strings.Contains(en[0].String(), "--recovery-key") {
		t.Errorf("no TPM: only a recovery key, got %v", lines(en))
	}
	if _, err := InitrdAuthorizedKeys([]string{key("ssh-ed25519")}); err == nil {
		t.Error("classical key accepted into the initramfs")
	}
}

func TestSecureBootWithoutTPMKeepsMicrosoft(t *testing.T) {
	c := Config{Unlock: UnlockPassphrase, SecureBoot: hw.SBEnroll, AdminKeys: []string{key(sshkey.Type)}, Network: answers.Network{Mode: "dhcp"}}
	if !strings.Contains(strings.Join(lines(c.ChrootCmds("amd64")), "\n"), "enroll-keys --microsoft") {
		t.Error("without a TPM event log, Microsoft keys keep option ROMs working")
	}
}

func TestPIN(t *testing.T) {
	c := Config{Unlock: UnlockTPM2, TPMPIN: true, LUKS: "/dev/vda2"}
	en := c.EnrollCmds("p", "1234")
	if !strings.Contains(en[0].String(), "--tpm2-with-pin=yes") || en[0].Env[1] != "NEWPIN=1234" || strings.Contains(en[0].String(), "1234") {
		t.Errorf("%v %v", en[0], en[0].Env)
	}
}

func lines(cs []run.Cmd) []string {
	out := make([]string, len(cs))
	for i, c := range cs {
		out[i] = c.String()
	}
	return out
}
