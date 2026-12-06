// Package disk picks the install disk and lays it out.
//
// No partitioning questions are asked. Every disk is checked against six
// rules. When exactly one internal disk passes, it is used whole. Two or more
// get one question in interactive mode, and stop an unattended install unless
// the answers name the disk by a stable /dev/disk/by-id name.
package disk

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// MinSize is the smallest disk accepted: 32 GB as drives are sold (decimal),
// so a "32 GB" eMMC or SSD qualifies. A fresh install uses about 2.8 GiB of
// it (measured in a VM on 2026-12-06, package cache included); the rest is
// for containers, snapshots and updates. The kernel is built in CI, not on
// the machine, so no build space is needed.
const MinSize = 32_000_000_000

// Device is one lsblk entry.
type Device struct {
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	Type        string    `json:"type"`
	Size        int64     `json:"size"`
	RO          bool      `json:"ro"`
	RM          bool      `json:"rm"`
	Hotplug     bool      `json:"hotplug"`
	Tran        string    `json:"tran"`
	Model       string    `json:"model"`
	Serial      string    `json:"serial"`
	FSType      string    `json:"fstype"`
	Label       string    `json:"label"`
	Mountpoints []*string `json:"mountpoints"`
	Children    []Device  `json:"children"`
}

// LsblkArgs are the arguments Parse expects lsblk to have been run with.
var LsblkArgs = []string{"-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,RO,RM,HOTPLUG,TRAN,MODEL,SERIAL,FSTYPE,LABEL,MOUNTPOINTS"}

// Parse reads `lsblk` JSON output.
func Parse(lsblkJSON []byte) ([]Device, error) {
	var v struct {
		Devices []Device `json:"blockdevices"`
	}
	if err := json.Unmarshal(lsblkJSON, &v); err != nil {
		return nil, fmt.Errorf("lsblk output: %w", err)
	}
	return v.Devices, nil
}

func (d Device) mounted() []string {
	var out []string
	for _, m := range d.Mountpoints {
		if m != nil && *m != "" {
			out = append(out, *m)
		}
	}
	return out
}

// walk visits d and all its descendants.
func (d Device) walk(f func(Device)) {
	f(d)
	for _, c := range d.Children {
		c.walk(f)
	}
}

// Facts are what Evaluate needs beyond lsblk.
type Facts struct {
	// ISOLabel is the live ISO's filesystem label; a disk holding it is
	// the installer.
	ISOLabel string
	// SDCard reports whether an mmc device is an SD card rather than
	// internal eMMC. Nil treats every mmc disk as internal.
	SDCard func(name string) bool
}

// Candidate is a disk and the verdict on it.
type Candidate struct {
	Device
	Eligible bool
	External bool
	// Why says why the disk was skipped, or what makes it external.
	Why string
}

// Describe names the disk for a person: path, size, model and serial.
func (c Candidate) Describe() string {
	parts := []string{c.Path, humanSize(c.Size)}
	if c.Model != "" {
		parts = append(parts, strings.TrimSpace(c.Model))
	}
	if c.Serial != "" {
		parts = append(parts, "serial "+c.Serial)
	}
	return strings.Join(parts, ", ")
}

// Evaluate applies the six rules to every whole disk.
func Evaluate(devs []Device, f Facts) []Candidate {
	var out []Candidate
	for _, d := range devs {
		c := Candidate{Device: d}
		switch {
		// 1. Whole disks only.
		case d.Type != "disk" || strings.HasPrefix(d.Name, "zram") || strings.HasPrefix(d.Name, "loop") ||
			isMMCSpecial(d.Name):
			c.Why = "not a whole disk"
		// 2. Not the installer.
		case holdsInstaller(d, f.ISOLabel):
			c.Why = "holds the installer or the CIDATA answers"
		// 3. Writable and idle.
		case d.RO:
			c.Why = "read-only"
		case inUse(d) != "":
			c.Why = inUse(d)
		// 4. At least 32 GB.
		case d.Size < MinSize:
			c.Why = fmt.Sprintf("%s is smaller than the 32 GB minimum", humanSize(d.Size))
		default:
			c.Eligible = true
			// 5. Internal.
			switch {
			case d.Tran == "usb":
				c.External, c.Why = true, "USB disk"
			case d.RM || d.Hotplug && d.Tran != "nvme" && d.Tran != "sata":
				c.External, c.Why = true, "removable disk"
			case d.Tran == "mmc" && f.SDCard != nil && f.SDCard(d.Name):
				c.External, c.Why = true, "SD card"
			}
		}
		out = append(out, c)
	}
	return out
}

func isMMCSpecial(name string) bool {
	return strings.HasPrefix(name, "mmcblk") && (strings.Contains(name, "boot") || strings.Contains(name, "rpmb"))
}

func holdsInstaller(d Device, isoLabel string) bool {
	found := false
	d.walk(func(x Device) {
		if strings.EqualFold(x.Label, "CIDATA") || isoLabel != "" && x.Label == isoLabel {
			found = true
		}
		for _, m := range x.mounted() {
			if strings.HasPrefix(m, "/run/archiso") || strings.HasPrefix(m, "/run/lxcui/cidata") {
				found = true
			}
		}
	})
	return found
}

func inUse(d Device) string {
	why := ""
	d.walk(func(x Device) {
		if why != "" {
			return
		}
		for _, m := range x.mounted() {
			if m == "[SWAP]" {
				why = "has active swap"
			} else {
				why = "has a mounted filesystem (" + m + ")"
			}
			return
		}
		if x.Type == "lvm" || strings.HasPrefix(x.Type, "raid") || x.Type == "crypt" || x.Type == "md" {
			why = "is an active " + x.Type + " member"
		}
	})
	return why
}

// Plan is the outcome of Choose.
type Plan struct {
	// Disk is the chosen disk; nil when the interactive installer must ask.
	Disk *Candidate
	// Choices are the disks to offer when Disk is nil.
	Choices []Candidate
}

// ResolveByID maps a /dev/disk/by-id name to its kernel device path.
type ResolveByID func(byID string) (string, error)

// Realpath resolves symlinks on the live system.
func Realpath(p string) (string, error) { return filepath.EvalSymlinks(p) }

// Choose applies the answer ("auto" or a by-id name) to the candidates.
func Choose(cands []Candidate, answer string, interactive bool, resolve ResolveByID) (*Plan, error) {
	if answer != "auto" && answer != "" {
		dev, err := resolve(answer)
		if err != nil {
			return nil, fmt.Errorf("%s does not exist on this machine", answer)
		}
		for i, c := range cands {
			if c.Path == dev {
				if !c.Eligible {
					return nil, fmt.Errorf("%s (%s) %s", answer, c.Path, c.Why)
				}
				return &Plan{Disk: &cands[i]}, nil
			}
		}
		return nil, fmt.Errorf("%s (%s) is not a whole disk", answer, dev)
	}
	var internal, external []Candidate
	for _, c := range cands {
		switch {
		case c.Eligible && !c.External:
			internal = append(internal, c)
		case c.Eligible:
			external = append(external, c)
		}
	}
	switch {
	case len(internal) == 1:
		return &Plan{Disk: &internal[0]}, nil
	case interactive && len(internal)+len(external) > 0:
		return &Plan{Choices: append(internal, external...)}, nil
	case len(internal) > 1:
		return nil, fmt.Errorf("auto, but %d disks qualify (%s); name one by /dev/disk/by-id", len(internal), paths(internal))
	case len(external) > 0:
		return nil, fmt.Errorf("auto, but the only disks that qualify are external (%s); an unattended install uses one only when it is named by /dev/disk/by-id", paths(external))
	default:
		return nil, fmt.Errorf("no disk qualifies: %s", skipped(cands))
	}
}

func paths(cs []Candidate) string {
	var p []string
	for _, c := range cs {
		p = append(p, c.Path)
	}
	return strings.Join(p, ", ")
}

func skipped(cs []Candidate) string {
	if len(cs) == 0 {
		return "no disks found"
	}
	var p []string
	for _, c := range cs {
		if c.Type == "disk" {
			p = append(p, c.Path+" "+c.Why)
		}
	}
	if len(p) == 0 {
		return "no disks found"
	}
	sort.Strings(p)
	return strings.Join(p, "; ")
}

// ByIDNames lists the /dev/disk/by-id names that point at dev, for showing
// the user what to write in the answers file.
func ByIDNames(dir, dev string) []string {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		if r, err := filepath.EvalSymlinks(p); err == nil && r == dev && !strings.Contains(e.Name(), "-part") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// SDCardFromSysfs reads /sys/block/<name>/device/type, which is "SD" for an
// SD card and "MMC" for eMMC.
func SDCardFromSysfs(root string) func(string) bool {
	return func(name string) bool {
		b, err := os.ReadFile(filepath.Join(root, "sys/block", name, "device/type"))
		return err == nil && strings.TrimSpace(string(b)) == "SD"
	}
}

func humanSize(n int64) string {
	const (
		gib = 1 << 30
		tib = 1 << 40
	)
	switch {
	case n >= tib:
		return fmt.Sprintf("%.1f TiB", float64(n)/tib)
	default:
		return fmt.Sprintf("%.0f GiB", float64(n)/gib)
	}
}
