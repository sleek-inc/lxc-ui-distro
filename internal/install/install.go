// Package install turns validated answers into an installed system: the
// disk, the packages, the configuration, LXC UI's files, the boot chain, and
// the sealed tokens first boot will use.
package install

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/boot"
	"github.com/sleek-inc/lxc-ui-distro/internal/disk"
	"github.com/sleek-inc/lxc-ui-distro/internal/hw"
	"github.com/sleek-inc/lxc-ui-distro/internal/kernel"
	"github.com/sleek-inc/lxc-ui-distro/internal/release"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
	"github.com/sleek-inc/lxc-ui-distro/internal/sysconf"
)

// Packages are installed with pacstrap from the post-quantum mirrors, so
// every install gets the current release of each, with no new ISO needed.
// The kernel is not among them: it is linux-lxcui, CI's ML-DSA module-signing
// build, downloaded and verified before the disk is touched (Kernel).
var Packages = []string{
	"base", "linux-firmware", "intel-ucode", "amd-ucode", "mkinitcpio",
	"btrfs-progs", "cryptsetup", "dosfstools", "tpm2-tss", "systemd-ukify", "sbctl",
	"openssh", "sudo", "apparmor", "nftables", "zram-generator", "snapper",
	"incus", "tailscale", "cloudflared",
}

// Installer holds one install.
type Installer struct {
	R      run.Runner
	Target string // mount point of the new root, such as /mnt
	Arch   string // amd64 or arm64
	A      *answers.Answers
	Disk   string // the chosen disk, /dev/…
	Unlock string // boot.UnlockTPM2 or boot.UnlockPassphrase
	SB     hw.SecureBootPlan
	Rel    *release.Release
	Kit    map[string][]byte
	// Kernel is the verified linux-lxcui package.
	Kernel *kernel.Build
	// Fixes are verified replacement packages from the distro release, for
	// known breakages in what pacstrap just installed (pkgcheck.Broken).
	Fixes []Package
	// Keyring is the newest root-signed keyring, kept in the new system
	// where lxc-uictl and lxcui-keyring read it; nil without a root.
	Keyring *release.Keyring
	// Self is this binary, copied into the new system.
	Self string
	// MirrorCandidates is the full pacman-mirrorlist, copied so the weekly
	// re-probe has candidates.
	MirrorCandidates string
	Log              io.Writer
	// RecoveryKey is set once the recovery key exists, to show the user.
	RecoveryKey string
}

func (in *Installer) logf(format string, a ...any) {
	if in.Log != nil {
		fmt.Fprintf(in.Log, format+"\n", a...)
	}
}

func (in *Installer) run(ctx context.Context, cmds ...run.Cmd) error {
	for _, c := range cmds {
		if _, err := in.R.Run(ctx, c); err != nil {
			return err
		}
	}
	return nil
}

func (in *Installer) chroot(ctx context.Context, cmds ...run.Cmd) error {
	for _, c := range cmds {
		if _, err := in.R.Run(ctx, run.Chroot(in.Target, c)); err != nil {
			return err
		}
	}
	return nil
}

func cmd(name string, args ...string) run.Cmd { return run.Cmd{Name: name, Args: args} }

// path is a path inside the target.
func (in *Installer) path(p string) string { return filepath.Join(in.Target, p) }

func (in *Installer) write(p string, mode os.FileMode, data []byte) error {
	full := in.path(p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(full, data, mode); err != nil {
		return err
	}
	return os.Chmod(full, mode)
}

// Steps runs the whole install. Each step is logged; the first error stops.
func (in *Installer) Steps() []Step {
	return []Step{
		{"disk", "erase, partition and encrypt " + in.Disk, in.stepDisk},
		{"packages", "pacstrap from the post-quantum mirrors, then the ML-DSA kernel " + in.kernelVersion(), in.stepPackages},
		{"configure", "policy, network, accounts, snapper, zram", in.stepConfigure},
		{"lxc-ui", "LXC UI " + in.relTag() + " files, users and units", in.stepLXCUI},
		{"tokens", "seal the Cloudflare token and Tailscale key for first boot", in.stepTokens},
		{"boot", "UKI, systemd-boot, Secure Boot and disk unlock", in.stepBoot},
		{"services", "enable services and first boot", in.stepServices},
	}
}

// Package is a verified package file to install with pacman -U.
type Package struct {
	File string
	Data []byte
	Why  string
}

// Step is one stage of the install.
type Step struct {
	Name, What string
	Run        func(context.Context) error
}

func (in *Installer) kernelVersion() string {
	if in.Kernel == nil {
		return ""
	}
	return in.Kernel.Version
}

func (in *Installer) relTag() string {
	if in.Rel == nil {
		return ""
	}
	return in.Rel.Tag
}

// Run executes every step.
func (in *Installer) Run(ctx context.Context) error {
	for _, s := range in.Steps() {
		start := time.Now()
		in.logf("\n[%s] %s", s.Name, s.What)
		if err := s.Run(ctx); err != nil {
			return fmt.Errorf("%s: %w", s.Name, err)
		}
		in.logf("  ok  %s (%s)", s.Name, time.Since(start).Round(time.Second))
	}
	return nil
}

func (in *Installer) layout() disk.Layout { return disk.NewLayout(in.Disk) }

func (in *Installer) stepDisk(ctx context.Context) error {
	return in.run(ctx, in.layout().Commands(in.Arch, in.Target, []byte(in.A.LUKSPassphrase.Reveal()))...)
}

func (in *Installer) stepPackages(ctx context.Context) error {
	// -K: a fresh pacman keyring in the target, populated from the
	// archlinux-keyring package the ISO carries.
	args := append([]string{"-K", in.Target}, Packages...)
	if err := in.run(ctx, cmd("pacstrap", args...)); err != nil {
		return err
	}
	if err := in.installKernel(ctx); err != nil {
		return err
	}
	for _, f := range in.Fixes {
		if len(f.Data) == 0 {
			return fmt.Errorf("fix %s: empty", f.File)
		}
		pkg := "/var/cache/pacman/pkg/" + f.File
		if err := in.write(pkg, 0o644, f.Data); err != nil {
			return err
		}
		if err := in.chroot(ctx, cmd("pacman", "-U", "--noconfirm", "--needed", pkg)); err != nil {
			return fmt.Errorf("fix %s: %w", f.File, err)
		}
		in.logf("  fix        %s installed: %s", f.File, f.Why)
	}
	if in.MirrorCandidates != "" {
		b, err := os.ReadFile(in.MirrorCandidates)
		if err != nil {
			return err
		}
		if err := in.write("/usr/share/lxcui/mirrorlist.candidates", 0o644, b); err != nil {
			return err
		}
	}
	return nil
}

// installKernel installs the verified linux-lxcui package. Its ML-DSA-87 +
// Ed25519 signed manifest was checked when it was downloaded; the package
// itself carries no OpenPGP signature, which pacman's default
// LocalFileSigLevel (Optional) accepts for a local file.
func (in *Installer) installKernel(ctx context.Context) error {
	k := in.Kernel
	if k == nil || len(k.Data) == 0 {
		return fmt.Errorf("no verified kernel")
	}
	pkg := "/var/cache/pacman/pkg/" + k.File
	if err := in.write(pkg, 0o644, k.Data); err != nil {
		return err
	}
	if err := in.chroot(ctx, cmd("pacman", "-U", "--noconfirm", "--needed", pkg)); err != nil {
		return err
	}
	return in.write(kernel.TagFile, 0o644, []byte(k.Tag+"\n"))
}

func (in *Installer) uuid(ctx context.Context, dev string) (string, error) {
	out, err := in.R.Run(ctx, cmd("blkid", "-s", "UUID", "-o", "value", dev))
	if err != nil {
		return "", err
	}
	u := strings.TrimSpace(string(out))
	if u == "" {
		return "", fmt.Errorf("%s has no UUID", dev)
	}
	return u, nil
}

func (in *Installer) stepConfigure(ctx context.Context) error {
	l := in.layout()
	rootU, err := in.uuid(ctx, l.Root)
	if err != nil {
		return err
	}
	espU, err := in.uuid(ctx, l.ESP)
	if err != nil {
		return err
	}
	luksU, err := in.uuid(ctx, l.LUKS)
	if err != nil {
		return err
	}
	nw, err := boot.NetworkFile(in.A.Network)
	if err != nil {
		return err
	}
	a := in.A
	files := []struct {
		p    string
		mode os.FileMode
		data string
	}{
		{"/etc/fstab", 0o644, disk.Fstab(rootU, espU)},
		{"/etc/crypttab.initramfs", 0o600, disk.Crypttab(luksU, in.Unlock == boot.UnlockTPM2)},
		{"/etc/hostname", 0o644, a.Hostname + "\n"},
		{"/etc/hosts", 0o644, fmt.Sprintf("127.0.0.1 localhost\n::1 localhost\n127.0.1.1 %s\n", a.Hostname)},
		{"/etc/locale.conf", 0o644, "LANG=C.UTF-8\n"},
		{"/etc/vconsole.conf", 0o644, "KEYMAP=us\n"},
		{"/etc/systemd/network/10-lxcui.network", 0o644, nw},
		{"/etc/systemd/zram-generator.conf", 0o644, "# written by lxcui-install: swap in RAM, nothing on disk\n[zram0]\n"},
		{"/etc/snapper/configs/root", 0o640, snapperConfig},
		{"/etc/conf.d/snapper", 0o644, "SNAPPER_CONFIGS=\"root\"\n"},
	}
	for _, f := range files {
		if err := in.write(f.p, f.mode, []byte(f.data)); err != nil {
			return err
		}
	}
	if err := sysconf.Write(in.Target); err != nil {
		return err
	}
	for _, link := range [][2]string{
		{"/usr/share/zoneinfo/" + a.Timezone, "/etc/localtime"},
		{"/run/systemd/resolve/stub-resolv.conf", "/etc/resolv.conf"},
	} {
		_ = os.Remove(in.path(link[1]))
		if err := os.Symlink(link[0], in.path(link[1])); err != nil {
			return err
		}
	}
	// Accounts: the admin in wheel with no password, root locked.
	u := a.AdminUser
	if err := in.chroot(ctx,
		cmd("useradd", "--create-home", "--groups", "wheel", "--shell", "/bin/bash", u),
		cmd("passwd", "--lock", u),
		cmd("passwd", "--lock", "root"),
		cmd("install", "-d", "-m", "0700", "-o", u, "-g", u, "/home/"+u+"/.ssh"),
	); err != nil {
		return err
	}
	var keys strings.Builder
	for _, k := range a.SSHKeys {
		keys.WriteString(strings.TrimSpace(k.Line) + "\n")
	}
	if err := in.write("/home/"+u+"/.ssh/authorized_keys", 0o600, []byte(keys.String())); err != nil {
		return err
	}
	// The only host key is the ML-DSA composite. sshdgenkeys would add
	// RSA, ECDSA and Ed25519 keys, so it is masked.
	return in.chroot(ctx,
		cmd("chown", u+":"+u, "/home/"+u+"/.ssh/authorized_keys"),
		cmd("ssh-keygen", "-q", "-t", "mldsa44-ed25519", "-N", "", "-C", a.Hostname, "-f", "/etc/ssh/ssh_host_mldsa44_ed25519_key"),
		cmd("systemctl", "mask", "sshdgenkeys.service"),
		// Arch's online keyring refresh fetches from
		// openpgpkey.archlinux.org, which offers no ML-KEM; the policy
		// would fail it every week. Keys arrive with archlinux-keyring
		// updates from the mirrors instead.
		cmd("systemctl", "mask", "archlinux-keyring-wkd-sync.timer"),
	)
}

// snapperConfig keeps numbered pre/post pairs from updates; no timeline.
const snapperConfig = `# /etc/snapper/configs/root, written by lxcui-install
SUBVOLUME="/"
FSTYPE="btrfs"
QGROUP=""
SPACE_LIMIT="0.5"
FREE_LIMIT="0.2"
ALLOW_USERS=""
ALLOW_GROUPS="wheel"
SYNC_ACL="no"
BACKGROUND_COMPARISON="yes"
NUMBER_CLEANUP="yes"
NUMBER_MIN_AGE="1800"
NUMBER_LIMIT="10"
NUMBER_LIMIT_IMPORTANT="5"
TIMELINE_CREATE="no"
TIMELINE_CLEANUP="yes"
EMPTY_PRE_POST_CLEANUP="yes"
EMPTY_PRE_POST_MIN_AGE="1800"
`

// LXC UI's units and paths, as its own installer lays them out. Binaries and
// units are installed byte for byte from the verified release, because
// lxc-uictl verify compares them with SHA256SUMS.
var lxcuiUnits = []string{"lxc-ui.socket", "lxc-ui.service", "cloudflared-lxc-ui.service", "lxc-ui-firewall.service"}

func (in *Installer) stepLXCUI(ctx context.Context) error {
	if in.Rel == nil || in.Kit == nil {
		return fmt.Errorf("no verified LXC UI release")
	}
	arch := in.Arch
	share := "/usr/local/share/lxc-ui"
	writes := []struct {
		p    string
		mode os.FileMode
		data []byte
	}{
		{"/usr/local/bin/lxc-ui", 0o755, in.Rel.Files["lxc-ui_linux_"+arch]},
		{"/usr/local/sbin/lxc-uictl", 0o755, in.Rel.Files["lxc-uictl_linux_"+arch]},
		{share + "/SHA256SUMS", 0o644, in.Rel.Raw},
		{share + "/release", 0o644, []byte(in.Rel.Tag + "\n")},
	}
	if k := in.Keyring; k != nil {
		writes = append(writes, struct {
			p    string
			mode os.FileMode
			data []byte
		}{release.KeptDir + "/" + release.KeyringSLHSigName, 0o644, k.SLHSig}, struct {
			p    string
			mode os.FileMode
			data []byte
		}{release.KeptDir + "/" + release.KeyringEdSigName, 0o644, k.EdSig}, struct {
			p    string
			mode os.FileMode
			data []byte
		}{release.KeptDir + "/" + release.KeyringName, 0o644, k.Raw})
	}
	for name, data := range in.Kit {
		writes = append(writes, struct {
			p    string
			mode os.FileMode
			data []byte
		}{share + "/" + name, 0o644, data})
	}
	for _, u := range lxcuiUnits {
		data, ok := in.Kit["deploy/"+u]
		if !ok {
			return fmt.Errorf("release lacks deploy/%s", u)
		}
		writes = append(writes, struct {
			p    string
			mode os.FileMode
			data []byte
		}{"/etc/systemd/system/" + u, 0o644, data})
	}
	for _, w := range writes {
		if len(w.data) == 0 {
			return fmt.Errorf("release file for %s is empty", w.p)
		}
		if err := in.write(w.p, w.mode, w.data); err != nil {
			return err
		}
	}
	// Service accounts: system, no home, no shell, only their own group.
	// /usr/sbin/nologin is what LXC UI's verify expects.
	sys := func(name string) run.Cmd {
		return cmd("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", name)
	}
	if err := in.chroot(ctx,
		sys("lxcui"), sys("cloudflared"),
		cmd("install", "-d", "-m", "0750", "-o", "root", "-g", "lxcui", "/etc/lxc-ui"),
		cmd("install", "-d", "-m", "0750", "-o", "root", "-g", "lxcui", "/var/lib/lxc-ui"),
		cmd("install", "-d", "-m", "0750", "-o", "root", "-g", "lxcui", "/var/lib/lxc-ui/tenants"),
		cmd("install", "-d", "-m", "0700", "-o", "root", "-g", "root", "/var/log/lxc-uictl"),
		cmd("install", "-d", "-m", "0750", "-o", "root", "-g", "cloudflared", "/etc/cloudflared"),
	); err != nil {
		return err
	}
	// Root's subordinate ids for isolated container id maps.
	for _, f := range []string{"/etc/subuid", "/etc/subgid"} {
		b, _ := os.ReadFile(in.path(f))
		if !bytes.Contains(b, []byte("\nroot:")) && !bytes.HasPrefix(b, []byte("root:")) {
			b = append(b, []byte("root:1000000:1000000000\n")...)
			if err := in.write(f, 0o644, b); err != nil {
				return err
			}
		}
	}
	return nil
}

// FirstBoot is what first boot needs, written as /etc/lxcui/firstboot.json.
// It holds no secret: those are sealed credentials.
type FirstBoot struct {
	ConsoleHostname string   `json:"console_hostname"`
	AdminEmail      string   `json:"admin_email"`
	AdminUser       string   `json:"admin_user"`
	Hostname        string   `json:"hostname"`
	SSHPorts        []int    `json:"ssh_ports"`
	Unlock          string   `json:"unlock"`
	TPMPIN          bool     `json:"tpm_pin"`
	LUKS            string   `json:"luks"`
	SecureBoot      string   `json:"secure_boot"`
	Release         string   `json:"release"`
	Updates         []string `json:"updates"`
}

// Credentials are sealed with the host key, which lives inside the LUKS
// root, and readable only by the first-boot unit.
const credDir = "/etc/credstore.encrypted"

func (in *Installer) stepTokens(ctx context.Context) error {
	for name, val := range map[string]string{
		"cf-token":   in.A.CloudflareToken.Reveal(),
		"ts-authkey": in.A.TailscaleAuthKey.Reveal(),
	} {
		c := run.Cmd{Name: "systemd-creds", Args: []string{"encrypt", "--with-key=host", "--name=" + name, "-", credDir + "/" + name}, Stdin: []byte(val)}
		if err := in.chroot(ctx, cmd("install", "-d", "-m", "0700", credDir), c); err != nil {
			return err
		}
	}
	fb := FirstBoot{
		ConsoleHostname: in.A.ConsoleHostname,
		AdminEmail:      in.A.AdminEmail,
		AdminUser:       in.A.AdminUser,
		Hostname:        in.A.Hostname,
		SSHPorts:        []int{22},
		Unlock:          in.Unlock,
		TPMPIN:          in.A.TPMPIN.Set(),
		LUKS:            in.layout().LUKS,
		SecureBoot:      sbName(in.SB),
		Release:         in.relTag(),
		Updates:         in.A.Updates.Enabled(),
	}
	b, err := json.MarshalIndent(fb, "", "  ")
	if err != nil {
		return err
	}
	return in.write("/etc/lxcui/firstboot.json", 0o600, append(b, '\n'))
}

func sbName(p hw.SecureBootPlan) string {
	switch p {
	case hw.SBEnroll:
		return "enrolled"
	case hw.SBOff:
		return "off"
	}
	return "unknown"
}

func (in *Installer) stepBoot(ctx context.Context) error {
	var keys []string
	for _, k := range in.A.SSHKeys {
		keys = append(keys, k.Line)
	}
	bc := boot.Config{
		Unlock: in.Unlock, SecureBoot: in.SB, LUKS: in.layout().LUKS,
		Network: in.A.Network, AdminKeys: keys, TPMPIN: in.A.TPMPIN.Set(),
	}
	fs, err := bc.Files()
	if err != nil {
		return err
	}
	for _, f := range fs {
		if err := in.write(f.Path, os.FileMode(f.Mode), []byte(f.Content)); err != nil {
			return err
		}
	}
	if err := in.chroot(ctx, bc.ChrootCmds(in.Arch)...); err != nil {
		return err
	}
	for _, c := range bc.EnrollCmds(in.A.LUKSPassphrase.Reveal(), in.A.TPMPIN.Reveal()) {
		out, err := in.R.Run(ctx, run.Chroot(in.Target, c))
		if err != nil {
			return err
		}
		if strings.Contains(strings.Join(c.Args, " "), "--recovery-key") {
			in.RecoveryKey = strings.TrimSpace(string(out))
		}
	}
	if in.Unlock == boot.UnlockTPM2 && !in.A.TPMPIN.Set() {
		return in.firstBootKey(ctx)
	}
	return nil
}

// FirstBootKeyCred is the credential holding the temporary unlock key that
// first boot uses to rebind the TPM slot to PCR 7, then removes.
const FirstBootKeyCred = "luks-firstboot"

// firstBootKey adds a random one-time key to the LUKS volume and seals it
// for first boot. First boot needs it to add PCR 7 to the TPM binding: the
// TPM slot itself unlocks only in the initrd, because the signed PCR 11
// policy covers the initrd phase, and the running system's PCR 11 has
// moved on by then.
func (in *Installer) firstBootKey(ctx context.Context) error {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return err
	}
	key := hex.EncodeToString(raw)
	return in.chroot(ctx,
		run.Cmd{Name: "systemd-cryptenroll", Args: []string{"--password", in.layout().LUKS},
			Env: []string{"PASSWORD=" + in.A.LUKSPassphrase.Reveal(), "NEWPASSWORD=" + key}},
		run.Cmd{Name: "systemd-creds", Args: []string{"encrypt", "--with-key=host", "--name=" + FirstBootKeyCred, "-", credDir + "/" + FirstBootKeyCred},
			Stdin: []byte(key)},
	)
}

// Services enabled in the new system. lxc-ui's own units are enabled by
// first boot, in the order its installer uses.
var Services = []string{
	"systemd-networkd.service", "systemd-resolved.service", "systemd-timesyncd.service",
	"sshd.service", "tailscaled.service", "apparmor.service", "fstrim.timer",
	"snapper-cleanup.timer", "lxcui-mirrors.timer", "lxcui-keyring.timer", "lxcui-firstboot.service",
}

func (in *Installer) stepServices(ctx context.Context) error {
	self, err := os.ReadFile(in.Self)
	if err != nil {
		return fmt.Errorf("copying lxcui-install: %w", err)
	}
	if err := in.write("/usr/local/bin/lxcui-install", 0o755, self); err != nil {
		return err
	}
	for _, name := range []string{"lxcui-firstboot", "lxcui-update", "lxcui-mirrors", "lxcui-pqc", "lxcui-keyring"} {
		p := in.path("/usr/local/bin/" + name)
		_ = os.Remove(p)
		if err := os.Symlink("lxcui-install", p); err != nil {
			return err
		}
	}
	for _, u := range Units() {
		if err := in.write("/etc/systemd/system/"+u.Name, 0o644, []byte(u.Content)); err != nil {
			return err
		}
	}
	services := Services
	if u := in.A.Updates; u.Any() {
		t := UpdateTimer(u.Window)
		if err := in.write("/etc/systemd/system/"+t.Name, 0o644, []byte(t.Content)); err != nil {
			return err
		}
		cfg, err := json.MarshalIndent(UpdatesConfig{Switches: u.Enabled(), Window: u.Window, Reboot: u.Reboot}, "", "  ")
		if err != nil {
			return err
		}
		if err := in.write("/etc/lxcui/updates.json", 0o644, append(cfg, '\n')); err != nil {
			return err
		}
		services = append(append([]string(nil), services...), t.Name)
	}
	args := append([]string{"enable"}, services...)
	return in.chroot(ctx, cmd("systemctl", args...))
}

// UpdatesConfig is /etc/lxcui/updates.json, read by lxcui-update.
type UpdatesConfig struct {
	Switches []string `json:"switches"`
	Window   string   `json:"window"`
	Reboot   string   `json:"reboot"`
}
