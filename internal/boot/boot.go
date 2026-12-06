// Package boot sets up the installed system's boot chain: a unified kernel
// image with a signed PCR 11 policy, systemd-boot, Secure Boot with the
// owner's own keys when the firmware is in setup mode, and disk unlock by
// TPM2 or, without a TPM, by passphrase at the console or over post-quantum
// SSH in the initramfs.
package boot

import (
	"embed"
	"fmt"
	"net/netip"
	"strings"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/hw"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
	"github.com/sleek-inc/lxc-ui-distro/internal/sshkey"
)

//go:embed files/*
var files embed.FS

func file(name string) string {
	b, err := files.ReadFile("files/" + name)
	if err != nil {
		panic(err)
	}
	return string(b)
}

// Cmdline is the kernel command line. AppArmor is switched on here because
// Arch leaves it off by default, and LXC UI needs it for container
// confinement. Lockdown in integrity mode refuses unsigned modules.
const Cmdline = "root=/dev/mapper/root rootflags=subvol=@ rw lsm=landlock,lockdown,yama,integrity,apparmor,bpf lockdown=integrity quiet"

// Unlock methods.
const (
	UnlockTPM2       = "tpm2"
	UnlockPassphrase = "passphrase"
)

// Config is what the boot step needs.
type Config struct {
	Unlock     string
	SecureBoot hw.SecureBootPlan
	LUKS       string // the LUKS partition
	Network    answers.Network
	AdminKeys  []string
	TPMPIN     bool
}

// File is one file to write under the target root.
type File struct {
	Path    string
	Mode    uint32
	Content string
}

// Files returns every boot file for the target.
func (c Config) Files() ([]File, error) {
	hookSSH, sshNote := "", ""
	if c.Unlock == UnlockPassphrase {
		hookSSH, sshNote = "lxcui-sshd ", ", or over SSH in early boot"
	}
	mk := strings.NewReplacer("@HOOKSSH@", hookSSH, "@SSHHOOK@", sshNote).Replace(file("mkinitcpio-lxcui.conf"))
	fs := []File{
		{"/etc/kernel/cmdline", 0o644, Cmdline + "\n"},
		{"/etc/mkinitcpio.conf.d/lxcui.conf", 0o644, mk},
		{"/etc/mkinitcpio.d/linux-lxcui.preset", 0o644, file("linux-lxcui.preset")},
		{"/etc/pacman.d/hooks/lxcui-uki-previous.hook", 0o644, file("lxcui-uki-previous.hook")},
		{"/efi/loader/loader.conf", 0o644, "# written by lxcui-install\ndefault arch-linux.efi\ntimeout 3\neditor no\n"},
	}
	if c.Unlock == UnlockTPM2 {
		fs = append(fs, File{"/etc/kernel/uki.conf", 0o644, file("uki.conf")})
	}
	if c.Unlock == UnlockPassphrase {
		keys, err := InitrdAuthorizedKeys(c.AdminKeys)
		if err != nil {
			return nil, err
		}
		nw, err := NetworkFile(c.Network)
		if err != nil {
			return nil, err
		}
		fs = append(fs,
			File{"/etc/initcpio/install/lxcui-sshd", 0o644, file("initcpio-install-lxcui-sshd")},
			File{"/etc/systemd/system/lxcui-initrd-sshd.service", 0o644, file("lxcui-initrd-sshd.service")},
			File{"/etc/lxcui/initrd/sshd_config", 0o644, file("initrd-sshd_config")},
			File{"/etc/lxcui/initrd/authorized_keys", 0o600, keys},
			File{"/etc/lxcui/initrd/10-lxcui.network", 0o644, nw},
		)
	}
	return fs, nil
}

// InitrdAuthorizedKeys restricts each admin key to the password prompt.
func InitrdAuthorizedKeys(keys []string) (string, error) {
	var b strings.Builder
	b.WriteString("# written by lxcui-install: the admin's keys, for disk unlock only\n")
	for _, l := range keys {
		k, err := sshkey.Parse(l)
		if err != nil {
			return "", err
		}
		if k.Type != sshkey.Type {
			return "", fmt.Errorf("refusing a %s key in the initramfs", k.Type)
		}
		fields := strings.Fields(l)
		// Drop any options from the answers; the initramfs sets its own.
		for i, f := range fields {
			if f == k.Type {
				fields = fields[i:]
				break
			}
		}
		// restrict turns everything off, including the pty; the password
		// agent asks on a terminal, so pty is turned back on.
		fmt.Fprintf(&b, "restrict,pty,command=\"/usr/bin/systemd-tty-ask-password-agent --query\" %s\n", strings.Join(fields, " "))
	}
	return b.String(), nil
}

// NetworkFile is the systemd-networkd file for the installed system and its
// initramfs.
func NetworkFile(n answers.Network) (string, error) {
	var b strings.Builder
	b.WriteString("# written by lxcui-install\n[Match]\n")
	if n.Interface != "" {
		fmt.Fprintf(&b, "Name=%s\n", n.Interface)
	} else {
		b.WriteString("Type=ether\nKind=!*\n")
	}
	b.WriteString("\n[Link]\nRequiredForOnline=routable\n\n[Network]\n")
	switch n.Mode {
	case "static":
		p, err := netip.ParsePrefix(n.Address)
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "Address=%s\nGateway=%s\n", p, n.Gateway)
		for _, d := range n.DNS {
			fmt.Fprintf(&b, "DNS=%s\n", d)
		}
	default:
		b.WriteString("DHCP=yes\n")
	}
	b.WriteString("LLMNR=no\nMulticastDNS=no\n")
	return b.String(), nil
}

// ChrootCmds are the commands run inside the target, in order, after the
// files are written and packages installed. luksKey is the passphrase,
// passed to systemd-cryptenroll in its environment, never on a command line.
// The TPM is bound to the signed PCR 11 policy only here; first boot adds
// PCR 7 once the Secure Boot keys this step enrolls are in effect, since
// PCR 7 changes when they are.
func (c Config) ChrootCmds(arch string) []run.Cmd {
	efiArch := "x64"
	if arch == "arm64" {
		efiArch = "aa64"
	}
	var cmds []run.Cmd
	add := func(name string, args ...string) { cmds = append(cmds, run.Cmd{Name: name, Args: args}) }
	if c.Unlock == UnlockPassphrase {
		add("ssh-keygen", "-q", "-t", "mldsa44-ed25519", "-N", "", "-C", "lxcui-initrd", "-f", "/etc/lxcui/initrd/ssh_host_mldsa44_ed25519_key")
	}
	if c.Unlock == UnlockTPM2 {
		add("ukify", "genkey", "--config=/etc/kernel/uki.conf")
	}
	add("bootctl", "install", "--esp-path=/efi")
	switch c.SecureBoot {
	case hw.SBEnroll:
		add("sbctl", "create-keys")
		// Option ROMs (graphics cards, NICs) are usually signed by
		// Microsoft. With a TPM, their exact hashes come from the TPM
		// event log, so no Microsoft-signed bootloader is trusted.
		// Without one, Microsoft's keys are kept so the machine does not
		// lose its graphics or network firmware.
		if c.Unlock == UnlockTPM2 {
			// arch-chroot mounts no securityfs, where the event log is.
			add("sh", "-c", "mountpoint -q /sys/kernel/security || mount -t securityfs securityfs /sys/kernel/security; exec sbctl enroll-keys --tpm-eventlog")
		} else {
			add("sbctl", "enroll-keys", "--microsoft")
		}
		add("sbctl", "sign", "--save", "/efi/EFI/systemd/systemd-boot"+efiArch+".efi")
		add("sbctl", "sign", "--save", "/efi/EFI/BOOT/BOOT"+strings.ToUpper(efiArch)+".EFI")
	}
	// Builds the UKI; sbctl's mkinitcpio post hook signs it when Secure
	// Boot keys exist.
	add("mkinitcpio", "-P")
	return cmds
}

// EnrollCmds bind the LUKS volume to the TPM (signed PCR 11 policy only) and
// add a recovery key. They run inside the target with the passphrase in
// $PASSWORD and, with a PIN, the PIN in $NEWPIN.
func (c Config) EnrollCmds(passphrase, pin string) []run.Cmd {
	env := []string{"PASSWORD=" + passphrase}
	var cmds []run.Cmd
	if c.Unlock == UnlockTPM2 {
		args := []string{"--tpm2-device=auto", "--tpm2-pcrs=", "--tpm2-public-key=/etc/systemd/tpm2-pcr-public-key.pem"}
		e := env
		if c.TPMPIN {
			args = append(args, "--tpm2-with-pin=yes")
			e = append(append([]string(nil), env...), "NEWPIN="+pin)
		}
		cmds = append(cmds, run.Cmd{Name: "systemd-cryptenroll", Args: append(args, c.LUKS), Env: e})
	}
	cmds = append(cmds, run.Cmd{Name: "systemd-cryptenroll", Args: []string{"--recovery-key", c.LUKS}, Env: env})
	return cmds
}
