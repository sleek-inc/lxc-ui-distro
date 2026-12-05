package disk

import (
	"fmt"
	"strings"

	"github.com/sleek-inc/lxc-ui-distro/internal/run"
)

// Partition type GUIDs (Discoverable Partitions Specification).
const (
	espType       = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B"
	rootTypeAMD64 = "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709"
	rootTypeARM64 = "B921B045-1DF0-41C3-AF44-4C6F280D3FAE"
)

// MapperName is the opened LUKS root.
const MapperName = "root"

// Subvolume is one btrfs subvolume and where it is mounted.
type Subvolume struct {
	Name  string
	Mount string
	// Rollback is false for subvolumes kept as they are when / is rolled
	// back: logs, the package cache and the Incus pool.
	Rollback bool
}

// Subvolumes is the fixed layout inside the LUKS root.
var Subvolumes = []Subvolume{
	{"@", "/", true},
	{"@snapshots", "/.snapshots", false},
	{"@log", "/var/log", false},
	{"@pkg", "/var/cache/pacman/pkg", false},
	{"@incus", "/var/lib/incus", false},
}

// MountOptions for every btrfs subvolume.
const MountOptions = "noatime,compress=zstd:1"

// Layout is a laid-out disk.
type Layout struct {
	Disk string // /dev/nvme0n1
	ESP  string // /dev/nvme0n1p1
	LUKS string // /dev/nvme0n1p2
	Root string // /dev/mapper/root
}

// PartPath is the kernel's name for partition n of disk: a "p" separates
// the number when the disk's name ends in a digit (nvme0n1p1, mmcblk0p1).
func PartPath(disk string, n int) string {
	if last := disk[len(disk)-1]; last >= '0' && last <= '9' {
		return fmt.Sprintf("%sp%d", disk, n)
	}
	return fmt.Sprintf("%s%d", disk, n)
}

// NewLayout names the partitions of disk.
func NewLayout(disk string) Layout {
	return Layout{Disk: disk, ESP: PartPath(disk, 1), LUKS: PartPath(disk, 2), Root: "/dev/mapper/" + MapperName}
}

// SfdiskScript is the partition table: GPT, a 1 GiB ESP, the rest root.
func SfdiskScript(arch string) string {
	root := rootTypeAMD64
	if arch == "arm64" {
		root = rootTypeARM64
	}
	return "label: gpt\n" +
		"size=1GiB, type=" + espType + ", name=\"ESP\"\n" +
		"type=" + root + ", name=\"root\"\n"
}

// Commands returns every command that erases the disk and builds the layout,
// mounted at target. The passphrase goes to cryptsetup on standard input,
// never on a command line.
func (l Layout) Commands(arch, target string, passphrase []byte) []run.Cmd {
	key := append([]byte(nil), passphrase...)
	cmds := []run.Cmd{
		{Name: "wipefs", Args: []string{"--all", "--force", l.Disk}},
		{Name: "sfdisk", Args: []string{"--wipe", "always", "--wipe-partitions", "always", l.Disk}, Stdin: []byte(SfdiskScript(arch))},
		{Name: "udevadm", Args: []string{"settle"}},
		{Name: "mkfs.fat", Args: []string{"-F", "32", "-n", "ESP", l.ESP}},
		{Name: "cryptsetup", Args: []string{"luksFormat", "--batch-mode", "--type", "luks2",
			"--cipher", "aes-xts-plain64", "--key-size", "512", "--hash", "sha512",
			"--pbkdf", "argon2id", "--label", "lxcui-root", "--key-file", "-", l.LUKS}, Stdin: key},
		{Name: "cryptsetup", Args: []string{"open", "--key-file", "-", l.LUKS, MapperName}, Stdin: key},
		{Name: "mkfs.btrfs", Args: []string{"--force", "--label", "lxcui", l.Root}},
		{Name: "mount", Args: []string{l.Root, target}},
	}
	for _, s := range Subvolumes {
		cmds = append(cmds, run.Cmd{Name: "btrfs", Args: []string{"subvolume", "create", target + "/" + s.Name}})
	}
	cmds = append(cmds, run.Cmd{Name: "umount", Args: []string{target}})
	for _, s := range Subvolumes {
		dir := strings.TrimSuffix(target+s.Mount, "/")
		if s.Mount != "/" {
			cmds = append(cmds, run.Cmd{Name: "mkdir", Args: []string{"-p", dir}})
		}
		cmds = append(cmds, run.Cmd{Name: "mount", Args: []string{"-o", MountOptions + ",subvol=" + s.Name, l.Root, dirOr(dir, target)}})
	}
	cmds = append(cmds,
		run.Cmd{Name: "mkdir", Args: []string{"-p", target + "/efi"}},
		run.Cmd{Name: "mount", Args: []string{"-o", "umask=0077", l.ESP, target + "/efi"}},
	)
	return cmds
}

func dirOr(dir, target string) string {
	if dir == "" {
		return target
	}
	return dir
}

// Fstab returns /etc/fstab for the layout, by UUID.
func Fstab(rootUUID, espUUID string) string {
	var b strings.Builder
	b.WriteString("# /etc/fstab, written by lxcui-install\n")
	for _, s := range Subvolumes {
		fmt.Fprintf(&b, "UUID=%s  %-22s btrfs  %s,subvol=%s  0 0\n", rootUUID, s.Mount, MountOptions, s.Name)
	}
	fmt.Fprintf(&b, "UUID=%s  %-22s vfat   umask=0077  0 2\n", espUUID, "/efi")
	return b.String()
}

// Crypttab returns /etc/crypttab.initramfs for the LUKS root. With a TPM the
// systemd initramfs tries the TPM first; without one it asks for the
// passphrase, at the console or over early-boot SSH.
func Crypttab(luksUUID string, tpm bool) string {
	opts := "luks,discard"
	if tpm {
		opts += ",tpm2-device=auto"
	}
	return fmt.Sprintf("# /etc/crypttab.initramfs, written by lxcui-install\n%s  UUID=%s  none  %s\n", MapperName, luksUUID, opts)
}
