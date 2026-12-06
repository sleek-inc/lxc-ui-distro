package disk

import (
	"errors"
	"strings"
	"testing"
)

const gib = int64(1) << 30

func str(s string) *string { return &s }

func dev(name string, size int64, mod func(*Device)) Device {
	d := Device{Name: name, Path: "/dev/" + name, Type: "disk", Size: size, Tran: "nvme", Mountpoints: []*string{nil}}
	if mod != nil {
		mod(&d)
	}
	return d
}

func TestRules(t *testing.T) {
	devs := []Device{
		dev("loop0", 1*gib, func(d *Device) { d.Type = "loop" }),
		dev("zram0", 8*gib, nil),
		dev("sr0", 1*gib, func(d *Device) { d.Type = "rom" }),
		dev("mmcblk0boot0", 4<<20, nil),
		dev("sdb", 32*gib, func(d *Device) {
			d.Tran, d.RM = "usb", true
			d.Children = []Device{{Name: "sdb1", Type: "part", Label: "LXCUI_202612", Mountpoints: []*string{str("/run/archiso/bootmnt")}}}
		}),
		dev("sdc", 2*gib, func(d *Device) {
			d.Tran = "usb"
			d.Children = []Device{{Name: "sdc3", Type: "part", Label: "CIDATA", FSType: "vfat"}}
		}),
		dev("sdd", 500*gib, func(d *Device) { d.Tran, d.RO = "sata", true }),
		dev("sde", 500*gib, func(d *Device) {
			d.Tran = "sata"
			d.Children = []Device{{Name: "sde1", Type: "part", Mountpoints: []*string{str("[SWAP]")}}}
		}),
		dev("sdf", 500*gib, func(d *Device) {
			d.Tran = "sata"
			d.Children = []Device{{Name: "sdf1", Type: "part", Children: []Device{{Name: "vg-lv", Type: "lvm"}}}}
		}),
		dev("sdg", 31_999_000_000, func(d *Device) { d.Tran = "sata" }),
		dev("nvme0n1", 1000*gib, nil),
		dev("sdh", 256*gib, func(d *Device) { d.Tran = "usb" }),
		dev("mmcblk1", 128*gib, func(d *Device) { d.Tran = "mmc" }),
	}
	cs := Evaluate(devs, Facts{ISOLabel: "LXCUI_202612", SDCard: func(n string) bool { return n == "mmcblk1" }})
	want := map[string]string{
		"loop0": "not a whole disk", "zram0": "not a whole disk", "sr0": "not a whole disk", "mmcblk0boot0": "not a whole disk",
		"sdb": "installer", "sdc": "installer", "sdd": "read-only", "sde": "swap", "sdf": "lvm", "sdg": "smaller",
		"nvme0n1": "", "sdh": "USB", "mmcblk1": "SD card",
	}
	for _, c := range cs {
		w := want[c.Name]
		if w == "" {
			if !c.Eligible || c.External {
				t.Errorf("%s: want eligible internal, got %+v", c.Name, c)
			}
			continue
		}
		if !strings.Contains(c.Why, w) {
			t.Errorf("%s: why %q, want %q", c.Name, c.Why, w)
		}
	}
	p, err := Choose(cs, "auto", false, nil)
	if err != nil || p.Disk.Name != "nvme0n1" {
		t.Fatalf("auto: %+v %v", p, err)
	}
	// One internal disk is used even interactively; USB disks are never
	// picked on their own.
	p, err = Choose(cs, "auto", true, nil)
	if err != nil || p.Disk == nil || p.Disk.Name != "nvme0n1" {
		t.Fatalf("interactive auto: %+v %v", p, err)
	}
}

func resolver(m map[string]string) ResolveByID {
	return func(id string) (string, error) {
		if d, ok := m[id]; ok {
			return d, nil
		}
		return "", errors.New("no such file")
	}
}

func TestChoose(t *testing.T) {
	two := Evaluate([]Device{dev("nvme0n1", 1000*gib, nil), dev("nvme1n1", 1000*gib, nil), dev("sda", 100*gib, func(d *Device) { d.Tran = "usb" })}, Facts{})
	if _, err := Choose(two, "auto", false, nil); err == nil || !strings.Contains(err.Error(), "2 disks qualify") {
		t.Fatalf("unattended two disks: %v", err)
	}
	p, err := Choose(two, "auto", true, nil)
	if err != nil || p.Disk != nil || len(p.Choices) != 3 {
		t.Fatalf("interactive two disks must ask, with the USB disk listed: %+v %v", p, err)
	}
	r := resolver(map[string]string{
		"/dev/disk/by-id/nvme-B": "/dev/nvme1n1",
		"/dev/disk/by-id/usb-X":  "/dev/sda",
	})
	if p, err := Choose(two, "/dev/disk/by-id/nvme-B", false, r); err != nil || p.Disk.Name != "nvme1n1" {
		t.Fatalf("by-id: %+v %v", p, err)
	}
	if p, err := Choose(two, "/dev/disk/by-id/usb-X", false, r); err != nil || p.Disk.Name != "sda" {
		t.Fatalf("named USB disk must be allowed: %+v %v", p, err)
	}
	if _, err := Choose(two, "/dev/disk/by-id/gone", false, r); err == nil {
		t.Fatal("missing by-id accepted")
	}
	usbOnly := Evaluate([]Device{dev("sda", 100*gib, func(d *Device) { d.Tran = "usb" })}, Facts{})
	if _, err := Choose(usbOnly, "auto", false, nil); err == nil || !strings.Contains(err.Error(), "external") {
		t.Fatalf("usb only unattended: %v", err)
	}
	none := Evaluate([]Device{dev("sda", 10*gib, nil)}, Facts{})
	if _, err := Choose(none, "auto", false, nil); err == nil || !strings.Contains(err.Error(), "smaller") {
		t.Fatalf("none: %v", err)
	}
}

func TestParse(t *testing.T) {
	js := `{"blockdevices":[{"name":"vda","path":"/dev/vda","type":"disk","size":107374182400,"ro":false,"rm":false,"hotplug":false,"tran":null,"model":null,"serial":"abc","fstype":null,"label":null,"mountpoints":[null],"children":[{"name":"vda1","path":"/dev/vda1","type":"part","size":1,"ro":false,"rm":false,"hotplug":false,"tran":null,"model":null,"serial":null,"fstype":"ext4","label":null,"mountpoints":["/mnt"]}]}]}`
	ds, err := Parse([]byte(js))
	if err != nil || len(ds) != 1 || ds[0].Size != 100*gib || len(ds[0].Children) != 1 {
		t.Fatalf("%+v %v", ds, err)
	}
	cs := Evaluate(ds, Facts{})
	if cs[0].Eligible || !strings.Contains(cs[0].Why, "/mnt") {
		t.Errorf("%+v", cs[0])
	}
}

func TestLayout(t *testing.T) {
	if PartPath("/dev/nvme0n1", 2) != "/dev/nvme0n1p2" || PartPath("/dev/sda", 1) != "/dev/sda1" || PartPath("/dev/vda", 2) != "/dev/vda2" {
		t.Fatal("part paths")
	}
	l := NewLayout("/dev/nvme0n1")
	cmds := l.Commands("amd64", "/mnt", []byte("correct horse battery"))
	var text []string
	for _, c := range cmds {
		s := c.String()
		if strings.Contains(s, "correct horse") {
			t.Fatalf("passphrase on a command line: %s", s)
		}
		text = append(text, s)
	}
	all := strings.Join(text, "\n")
	for _, want := range []string{
		"wipefs --all --force /dev/nvme0n1",
		"cryptsetup luksFormat --batch-mode --type luks2 --cipher aes-xts-plain64 --key-size 512 --hash sha512 --pbkdf argon2id",
		"btrfs subvolume create /mnt/@incus",
		"mount -o noatime,compress=zstd:1,subvol=@ /dev/mapper/root /mnt\n",
		"mount -o noatime,compress=zstd:1,subvol=@incus /dev/mapper/root /mnt/var/lib/incus",
		"mount -o umask=0077 /dev/nvme0n1p1 /mnt/efi",
	} {
		if !strings.Contains(all+"\n", want) {
			t.Errorf("missing %q in:\n%s", want, all)
		}
	}
	if !strings.Contains(string(cmds[1].Stdin), "size=1GiB, type="+espType) || !strings.Contains(string(cmds[1].Stdin), rootTypeAMD64) {
		t.Errorf("sfdisk script: %s", cmds[1].Stdin)
	}
	fst := Fstab("R", "E")
	if strings.Count(fst, "UUID=R") != 5 || !strings.Contains(fst, "subvol=@incus") || !strings.Contains(fst, "UUID=E  /efi") {
		t.Errorf("fstab:\n%s", fst)
	}
	if !strings.Contains(Crypttab("L", true), "tpm2-device=auto") || strings.Contains(Crypttab("L", false), "tpm2") {
		t.Error("crypttab")
	}
}

func TestMinSizeAcceptsA32GBDrive(t *testing.T) {
	// 32,017,047,552 bytes: a drive sold as 32 GB, 29.8 GiB.
	cs := Evaluate([]Device{dev("mmcblk0", 32_017_047_552, nil), dev("sda", 31_999_000_000, func(d *Device) { d.Tran = "sata" })}, Facts{})
	if !cs[0].Eligible || cs[1].Eligible || !strings.Contains(cs[1].Why, "32 GB minimum") {
		t.Fatalf("%+v", cs)
	}
}
