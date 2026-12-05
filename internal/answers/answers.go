package answers

import (
	"os"
	"path/filepath"
	"strings"
)

// Secret holds a value that must never be printed or logged. Its String,
// GoString and MarshalText methods all return a placeholder, so passing one
// to fmt or encoding/json by mistake leaks nothing.
type Secret struct{ v string }

// NewSecret wraps a value.
func NewSecret(v string) Secret { return Secret{v: v} }

// Reveal returns the value. Call it only where the value is handed on.
func (s Secret) Reveal() string { return s.v }

// Set reports whether there is a value.
func (s Secret) Set() bool { return s.v != "" }

func (s Secret) String() string {
	if s.v == "" {
		return "(none)"
	}
	return "(secret)"
}

// GoString keeps %#v from printing the value.
func (s Secret) GoString() string { return s.String() }

// MarshalText keeps encoders from printing the value.
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// SSHKey is one authorized key line.
type SSHKey struct {
	Line   string
	Source Source
	At     int
}

// Network is the installed system's network.
type Network struct {
	Mode      string // dhcp or static
	Interface string // empty: the first wired interface with a carrier
	Address   string // CIDR, static only
	Gateway   string
	DNS       []string
}

// Updates are the opt-in auto-update switches. All are off by default.
type Updates struct {
	Arch, Tailscale, Cloudflared, LXCUI, Distro bool
	Window                                      string
	Reboot                                      string // never or tpm-only
}

// Any reports whether any switch is on.
func (u Updates) Any() bool {
	return u.Arch || u.Tailscale || u.Cloudflared || u.LXCUI || u.Distro
}

// Enabled names the switches that are on.
func (u Updates) Enabled() []string {
	var out []string
	for _, s := range []struct {
		on   bool
		name string
	}{{u.Arch, "arch"}, {u.Tailscale, "tailscale"}, {u.Cloudflared, "cloudflared"}, {u.LXCUI, "lxc_ui"}, {u.Distro, "distro"}} {
		if s.on {
			out = append(out, s.name)
		}
	}
	return out
}

// Answers is the typed result. Build it with Set.Answers after Resolve
// and validation.
type Answers struct {
	ConsoleHostname  string
	AdminEmail       string
	CloudflareToken  Secret
	Hostname         string
	AdminUser        string
	SSHKeys          []SSHKey
	TailscaleAuthKey Secret
	Disk             string
	LUKSPassphrase   Secret
	TPMPIN           Secret
	Network          Network
	Timezone         string
	Updates          Updates
}

// Answers converts the set. Values that do not convert (a bad boolean) are
// reported as problems on the set.
func (s *Set) Answers() *Answers {
	a := &Answers{
		ConsoleHostname:  s.Get("console.hostname"),
		AdminEmail:       s.Get("console.admin_email"),
		CloudflareToken:  NewSecret(s.Get("console.cloudflare_token")),
		Hostname:         s.Get("hostname"),
		AdminUser:        s.Get("admin.user"),
		TailscaleAuthKey: NewSecret(s.Get("tailscale.auth_key")),
		Disk:             s.Get("disk"),
		LUKSPassphrase:   NewSecret(s.Get("luks_passphrase")),
		TPMPIN:           NewSecret(s.Get("unlock.tpm_pin")),
		Timezone:         s.Get("timezone"),
		Network: Network{
			Mode:      s.Get("network.mode"),
			Interface: s.Get("network.interface"),
			Address:   s.Get("network.address"),
			Gateway:   s.Get("network.gateway"),
		},
		Updates: Updates{
			Window: s.Get("updates.window"),
			Reboot: s.Get("updates.reboot"),
		},
	}
	if v := s.Values["admin.ssh_authorized_keys"]; v != nil {
		for i, l := range v.List {
			a.SSHKeys = append(a.SSHKeys, SSHKey{Line: l, Source: v.Source, At: v.ListLines[i]})
		}
	}
	if v := s.Values["network.dns"]; v != nil {
		a.Network.DNS = v.List
	}
	for path, dst := range map[string]*bool{
		"updates.arch":        &a.Updates.Arch,
		"updates.tailscale":   &a.Updates.Tailscale,
		"updates.cloudflared": &a.Updates.Cloudflared,
		"updates.lxc_ui":      &a.Updates.LXCUI,
		"updates.distro":      &a.Updates.Distro,
	} {
		b, err := ParseBool(s.Get(path))
		if err != nil {
			s.Problems = append(s.Problems, s.Problem(path, "%v", err))
			continue
		}
		*dst = b
	}
	return a
}

// Locations of the answer sources on the live system.
const (
	// CloudInitConfig is the cloud-config cloud-init assembled from the
	// instance's user-data, whatever its datasource: provider metadata
	// or a NoCloud seed. The live ISO runs cloud-init with every module
	// switched off, so this file is all it does.
	CloudInitConfig = "/var/lib/cloud/instance/cloud-config.txt"
	// CIDATAMount is where the live ISO mounts the stick's CIDATA
	// partition, or any other filesystem labelled CIDATA or cidata.
	CIDATAMount = "/run/lxcui/cidata"
)

// Load reads every source that exists. A missing file is not an error; an
// unreadable one is a problem, because silently skipping it would install
// with answers the user did not write.
func Load(cloudInit, cidataDir string) []*Doc {
	var docs []*Doc
	read := func(name, path string) {
		data, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			return
		}
		src := Source{Name: name, File: path}
		if err != nil {
			docs = append(docs, &Doc{Source: src, Problems: []Problem{{Source: src, Msg: "cannot read: " + err.Error()}}})
			return
		}
		docs = append(docs, Parse(src, data))
	}
	if cloudInit != "" {
		read("cloud-init", cloudInit)
	}
	if cidataDir != "" {
		read("CIDATA", filepath.Join(cidataDir, "user-data"))
	}
	return docs
}

// Describe gives a one-line summary of where answers came from, without
// any secret.
func (s *Set) Describe() string {
	seen := map[string]bool{}
	var names []string
	for _, f := range Fields {
		if v := s.Values[f.Path]; v != nil && !v.Default && !seen[v.Source.String()] {
			seen[v.Source.String()] = true
			names = append(names, v.Source.String())
		}
	}
	mode := "interactive"
	if s.Unattended {
		mode = "unattended"
	}
	if len(names) == 0 {
		return mode + ", no answers file"
	}
	return mode + ", answers from " + strings.Join(names, ", ")
}
