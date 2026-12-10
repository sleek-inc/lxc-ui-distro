package install

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/boot"
	"github.com/sleek-inc/lxc-ui-distro/internal/hw"
	"github.com/sleek-inc/lxc-ui-distro/internal/kernel"
	"github.com/sleek-inc/lxc-ui-distro/internal/release"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
)

func key() string {
	var b []byte
	for _, p := range []string{"ssh-mldsa44-ed25519", "pk"} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return "ssh-mldsa44-ed25519 " + base64.StdEncoding.EncodeToString(b) + " ops@laptop"
}

func installer(t *testing.T, unlock string, updates answers.Updates) (*Installer, *run.Recorder) {
	target := t.TempDir()
	self := filepath.Join(t.TempDir(), "lxcui-install")
	if err := os.WriteFile(self, []byte("binary"), 0o755); err != nil {
		t.Fatal(err)
	}
	rec := &run.Recorder{Outputs: map[string]string{
		"blkid -s UUID -o value /dev/mapper/root":                                      "ROOT-UUID\n",
		"blkid -s UUID -o value /dev/nvme0n1p1":                                        "ESP-UUID\n",
		"blkid -s UUID -o value /dev/nvme0n1p2":                                        "LUKS-UUID\n",
		"arch-chroot " + target + " systemd-cryptenroll --recovery-key /dev/nvme0n1p2": "abcd-efgh\n",
	}}
	kit := map[string][]byte{"kit/skills/lxc-ui/SKILL.md": []byte("skill")}
	for _, u := range lxcuiUnits {
		kit["deploy/"+u] = []byte("[Unit]\n")
	}
	if updates.Window == "" {
		updates.Window, updates.Reboot = "Sun 03:00", "never"
	}
	in := &Installer{
		R: rec, Target: target, Arch: "amd64", Disk: "/dev/nvme0n1", Unlock: unlock, SB: hw.SBEnroll,
		A: &answers.Answers{
			ConsoleHostname: "lxc.example.com", AdminEmail: "ops@example.com",
			CloudflareToken: answers.NewSecret("cfut_SECRET"), Hostname: "lab01", AdminUser: "ops",
			SSHKeys:          []answers.SSHKey{{Line: key()}},
			TailscaleAuthKey: answers.NewSecret("tskey-auth-SECRET"), LUKSPassphrase: answers.NewSecret("disk passphrase"),
			Network: answers.Network{Mode: "dhcp"}, Timezone: "UTC", Updates: updates,
		},
		Rel: &release.Release{Tag: "v0.3.0", Raw: []byte("sums\n"), Files: map[string][]byte{
			"lxc-ui_linux_amd64": []byte("app"), "lxc-uictl_linux_amd64": []byte("ctl"),
		}},
		Kit:    kit,
		Kernel: &kernel.Build{Tag: "v20261206.0512.0", File: "linux-lxcui-7.3.7.arch1-1-x86_64.pkg.tar.zst", Version: "7.3.7.arch1-1", Data: []byte("pkg")},
		Self:   self,
	}
	return in, rec
}

func TestInstallTPM(t *testing.T) {
	in, rec := installer(t, boot.UnlockTPM2, answers.Updates{})
	if err := in.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rec.Lines(), "\n")
	for _, secret := range []string{"cfut_SECRET", "tskey-auth-SECRET", "disk passphrase"} {
		if strings.Contains(all, secret) {
			t.Fatalf("secret %q on a command line", secret)
		}
	}
	for _, want := range []string{
		"pacstrap -K " + in.Target + " base linux-firmware",
		"pacman -U --noconfirm --needed /var/cache/pacman/pkg/linux-lxcui-7.3.7.arch1-1-x86_64.pkg.tar.zst",
		"useradd --create-home --groups wheel --shell /bin/bash ops",
		"passwd --lock ops", "passwd --lock root",
		"useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin lxcui",
		"systemctl mask sshdgenkeys.service",
		"systemd-creds encrypt --with-key=host --name=cf-token - /etc/credstore.encrypted/cf-token",
		"sbctl enroll-keys --tpm-eventlog",
		"systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs= --tpm2-public-key=/etc/systemd/tpm2-pcr-public-key.pem /dev/nvme0n1p2",
		"systemd-cryptenroll --password /dev/nvme0n1p2",
		"systemd-creds encrypt --with-key=host --name=luks-firstboot - /etc/credstore.encrypted/luks-firstboot",
		"systemctl enable systemd-networkd.service",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(all, "lxcui-update.timer") {
		t.Error("update timer enabled with every switch off")
	}
	if in.RecoveryKey != "abcd-efgh" {
		t.Errorf("recovery key %q", in.RecoveryKey)
	}
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(in.Target, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if !strings.Contains(read("/etc/fstab"), "UUID=ROOT-UUID") || !strings.Contains(read("/etc/crypttab.initramfs"), "tpm2-device=auto") {
		t.Error("fstab or crypttab")
	}
	if read("/usr/local/sbin/lxc-uictl") != "ctl" || read("/usr/local/share/lxc-ui/release") != "v0.3.0\n" || read("/etc/systemd/system/lxc-ui.socket") != "[Unit]\n" {
		t.Error("LXC UI files")
	}
	if read("/var/cache/pacman/pkg/linux-lxcui-7.3.7.arch1-1-x86_64.pkg.tar.zst") != "pkg" || read(kernel.TagFile) != "v20261206.0512.0\n" {
		t.Error("kernel package or tag")
	}
	if strings.Contains(all, " linux ") || strings.HasSuffix(all, " linux") {
		t.Error("Arch's stock linux installed")
	}
	if !strings.Contains(read("/etc/mkinitcpio.d/linux-lxcui.preset"), "/boot/vmlinuz-linux-lxcui") {
		t.Error("preset")
	}
	if !strings.Contains(read("/etc/subuid"), "root:1000000:1000000000") {
		t.Error("subuid")
	}
	if !strings.Contains(read("/home/ops/.ssh/authorized_keys"), "ssh-mldsa44-ed25519") {
		t.Error("authorized_keys")
	}
	var fb FirstBoot
	if err := json.Unmarshal([]byte(read("/etc/lxcui/firstboot.json")), &fb); err != nil || fb.AdminUser != "ops" || fb.LUKS != "/dev/nvme0n1p2" || fb.Unlock != "tpm2" {
		t.Errorf("firstboot: %+v %v", fb, err)
	}
	if strings.Contains(read("/etc/lxcui/firstboot.json"), "SECRET") {
		t.Error("secret in firstboot.json")
	}
	if l, err := os.Readlink(filepath.Join(in.Target, "/usr/local/bin/lxcui-firstboot")); err != nil || l != "lxcui-install" {
		t.Errorf("symlink %q %v", l, err)
	}
	// Commands that pass secrets carry them in stdin or env only.
	for _, c := range rec.Cmds {
		if strings.Contains(c.String(), "cryptenroll --password") {
			if len(c.Env) != 2 || !strings.HasPrefix(c.Env[1], "NEWPASSWORD=") || len(c.Env[1]) != len("NEWPASSWORD=")+64 {
				t.Errorf("one-time key env: %d entries", len(c.Env))
			}
		}
		if strings.Contains(c.String(), "systemd-creds") && len(c.Stdin) == 0 {
			t.Error("credential without input")
		}
	}
}

func TestInstallPassphraseWithUpdates(t *testing.T) {
	in, rec := installer(t, boot.UnlockPassphrase, answers.Updates{Arch: true, Window: "daily 04:30", Reboot: "never"})
	if err := in.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rec.Lines(), "\n")
	if !strings.Contains(all, "lxcui-update.timer") || strings.Contains(all, "--tpm2-device") || strings.Contains(all, "luks-firstboot") {
		t.Errorf("commands:\n%s", all)
	}
	b, _ := os.ReadFile(filepath.Join(in.Target, "/etc/systemd/system/lxcui-update.timer"))
	if !strings.Contains(string(b), "OnCalendar=*-*-* 04:30:00") {
		t.Errorf("timer:\n%s", b)
	}
	if _, err := os.Stat(filepath.Join(in.Target, "/etc/initcpio/install/lxcui-sshd")); err != nil {
		t.Error("initramfs sshd hook missing")
	}
}

func TestOnCalendar(t *testing.T) {
	if OnCalendar("Sun 03:00") != "Sun *-*-* 03:00:00" {
		t.Error(OnCalendar("Sun 03:00"))
	}
}

func TestBlankSecrets(t *testing.T) {
	p := filepath.Join(t.TempDir(), "user-data")
	in := `#cloud-config
lxcui:
  console:
    hostname: lxc.example.com
    cloudflare_token: "cfut_SECRET"
  luks_passphrase: hunter2hunter2
  tailscale:
    auth_key: tskey-auth-SECRET
  unlock:
    tpm_pin: "1234"
  hostname: lab01
`
	if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := BlankSecrets(p); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(p)
	out := string(b)
	if !strings.HasPrefix(out, "#cloud-config\n") {
		t.Errorf("header lost:\n%s", out)
	}
	for _, gone := range []string{"SECRET", "hunter2", "1234"} {
		if strings.Contains(out, gone) {
			t.Errorf("%s still there:\n%s", gone, out)
		}
	}
	d := answers.Parse(answers.Source{Name: "CIDATA"}, b)
	if len(d.Problems) != 0 || !d.Has("console.hostname") || !d.Has("hostname") {
		t.Errorf("blanked file no longer parses: %+v\n%s", d.Problems, out)
	}
}

// The answers are overwritten in place (same file, same clusters on FAT),
// never replaced by a new file, which would leave the old clusters with the
// secrets in the stick's free space.
func TestBlankSecretsOverwritesInPlace(t *testing.T) {
	for name, in := range map[string]string{
		"shorter": "#cloud-config\nlxcui:\n  console:\n    cloudflare_token: \"cfut_" + strings.Repeat("S", 200) + "\"\n  hostname: lab01\n",
		// Short secrets: the rewritten file, with its added comment, is longer.
		"longer": "#cloud-config\nlxcui:\n  luks_passphrase: x\n",
	} {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "user-data")
			if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
				t.Fatal(err)
			}
			before, _ := os.Stat(p)
			if err := BlankSecrets(p); err != nil {
				t.Fatal(err)
			}
			after, _ := os.Stat(p)
			if !os.SameFile(before, after) {
				t.Fatal("the file was replaced, not overwritten")
			}
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), "SSSS") || strings.Contains(string(b), "luks_passphrase") || strings.HasSuffix(string(b), "\n\n") {
				t.Errorf("content:\n%q", b)
			}
		})
	}
}

func TestInstallFixAfterKernel(t *testing.T) {
	in, rec := installer(t, boot.UnlockTPM2, answers.Updates{})
	in.Fixes = []Package{{File: "cowsql-1.15.9-1.1-x86_64.pkg.tar.zst", Data: []byte("fixed"), Why: "sqlite 3.55.0-1 with cowsql 1.15.9-1"}}
	if err := in.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rec.Lines(), "\n")
	k := strings.Index(all, "linux-lxcui-7.3.7.arch1-1-x86_64.pkg.tar.zst")
	f := strings.Index(all, "pacman -U --noconfirm --needed /var/cache/pacman/pkg/cowsql-1.15.9-1.1-x86_64.pkg.tar.zst")
	p := strings.Index(all, "pacstrap -K")
	if f < 0 || f < k || f < p {
		t.Fatalf("fix not installed after pacstrap and the kernel:\n%s", all)
	}
	b, err := os.ReadFile(filepath.Join(in.Target, "/var/cache/pacman/pkg/cowsql-1.15.9-1.1-x86_64.pkg.tar.zst"))
	if err != nil || string(b) != "fixed" {
		t.Fatalf("package file %q %v", b, err)
	}
}
