// Package validate checks every answer before any disk is touched, and fails
// closed: one bad value rejects the whole config.
package validate

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
	_ "time/tzdata" // timezones are checked against Go's own copy

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
)

var (
	// dnsName is a lowercase DNS name with at least two labels.
	dnsName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)
	// label is one RFC 1123 label, lowercase.
	label = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// email matches LXC UI's own installer check.
	email    = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)
	userName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,31}$`)
	// cfToken: Cloudflare API tokens are URL-safe text without spaces.
	cfToken = regexp.MustCompile(`^[A-Za-z0-9_-]{30,256}$`)
	// tsAuthKey: a Tailscale auth key, tskey-auth-<id>-<secret>.
	tsAuthKey = regexp.MustCompile(`^tskey-auth-[A-Za-z0-9]+(-[A-Za-z0-9]+)+$`)
	byID      = regexp.MustCompile(`^/dev/disk/by-id/[A-Za-z0-9._:+@-]+$`)
	ifName    = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,15}$`)
	window    = regexp.MustCompile(`^(Mon|Tue|Wed|Thu|Fri|Sat|Sun|daily) ([01][0-9]|2[0-3]):[0-5][0-9]$`)
)

// reservedUsers are accounts and groups the installed system creates or
// that would give the admin a misleading name. Names starting with
// "systemd-" are reserved too.
var reservedUsers = map[string]bool{
	"root": true, "lxcui": true, "cloudflared": true, "nobody": true,
	"bin": true, "daemon": true, "mail": true, "ftp": true, "http": true, "dbus": true,
	"uuidd": true, "tss": true, "polkitd": true, "alpm": true, "git": true, "avahi": true,
	"incus": true, "incus-admin": true, "tailscale": true, "sshd": true, "snapper": true,
	"wheel": true, "adm": true, "sys": true, "log": true, "utmp": true, "kmem": true, "tty": true,
	"disk": true, "lp": true, "audio": true, "video": true, "input": true, "kvm": true,
	"render": true, "sgx": true, "storage": true, "optical": true, "users": true, "rfkill": true,
	"network": true, "power": true, "uucp": true, "locate": true, "games": true,
}

// MinPassphrase is the shortest LUKS passphrase accepted in an answers file
// or at the prompt.
const MinPassphrase = 12

// Field checks one value on its own, offline. It is the check the
// interactive installer runs on every typed answer, and the first pass of
// Validate. List fields other than SSH keys are checked entry by entry here;
// SSH keys need ssh-keygen and are checked in Validate.
func Field(v *answers.Value) error {
	t := v.Text
	switch v.Field.Path {
	case "console.hostname":
		if !dnsName.MatchString(t) || len(t) > 253 {
			return fmt.Errorf("%q is not a lowercase DNS name like lxc.example.com", t)
		}
	case "console.admin_email":
		if !email.MatchString(t) || len(t) > 254 {
			return fmt.Errorf("%q is not an email address", t)
		}
		// First boot makes this email the console's first tenant, whose
		// project LXC UI names after the letters and digits of the local part.
		if local, _, _ := strings.Cut(t, "@"); !strings.ContainsAny(strings.ToLower(local), "abcdefghijklmnopqrstuvwxyz0123456789") {
			return fmt.Errorf("%q has no letter or digit before the @, so LXC UI cannot name a project after it", t)
		}
	case "console.cloudflare_token":
		if !cfToken.MatchString(t) {
			return fmt.Errorf("does not look like a Cloudflare API token")
		}
	case "hostname":
		if !label.MatchString(t) {
			return fmt.Errorf("%q is not one lowercase name of up to 63 letters, digits and dashes, like lab01", t)
		}
	case "admin.user":
		if !userName.MatchString(t) {
			return fmt.Errorf("%q is not a user name: lowercase letter first, then up to 31 letters, digits, _ or -", t)
		}
		if reservedUsers[t] || strings.HasPrefix(t, "systemd-") {
			return fmt.Errorf("user name %s is reserved", t)
		}
	case "admin.ssh_authorized_keys":
		if len(v.List) == 0 {
			return fmt.Errorf("at least one key is needed")
		}
	case "tailscale.auth_key":
		if !tsAuthKey.MatchString(t) {
			return fmt.Errorf("not a Tailscale auth key (tskey-auth-…)")
		}
	case "disk":
		if t != "auto" && !byID.MatchString(t) {
			return fmt.Errorf("%q: use auto, or a stable /dev/disk/by-id/… name; /dev/sdX names change between boots and machines", t)
		}
	case "luks_passphrase":
		if t != answers.PromptValue && len(t) < MinPassphrase {
			return fmt.Errorf("shorter than %d characters", MinPassphrase)
		}
	case "unlock.tpm_pin":
		if t != answers.PromptValue && t != "" && len(t) < 4 {
			return fmt.Errorf("shorter than 4 characters")
		}
	case "network.mode":
		if t != "dhcp" && t != "static" {
			return fmt.Errorf("%q: use dhcp or static", t)
		}
	case "network.interface":
		if !ifName.MatchString(t) {
			return fmt.Errorf("%q is not an interface name", t)
		}
	case "network.address":
		p, err := netip.ParsePrefix(t)
		// The network's own address (host bits all zero) is refused,
		// except in /31 and /32 (or /127, /128) where it is a host.
		isNetwork := p.Addr() == p.Masked().Addr() && p.Bits() < p.Addr().BitLen()-1
		if err != nil || isNetwork {
			return fmt.Errorf("%q is not a host address with a prefix, like 192.168.1.20/24", t)
		}
	case "network.gateway":
		if _, err := netip.ParseAddr(t); err != nil {
			return fmt.Errorf("%q is not an IP address", t)
		}
	case "network.dns":
		for _, s := range v.List {
			if _, err := netip.ParseAddr(s); err != nil {
				return fmt.Errorf("%q is not an IP address", s)
			}
		}
	case "timezone":
		if t == "" || t == "Local" {
			return fmt.Errorf("no timezone")
		}
		if _, err := time.LoadLocation(t); err != nil {
			return fmt.Errorf("%q is not a timezone, like Europe/Berlin or UTC", t)
		}
	case "updates.window":
		if !window.MatchString(t) {
			return fmt.Errorf("%q: use a day and a 24-hour time, like \"Sun 03:00\", or \"daily 03:00\"", t)
		}
	case "updates.reboot":
		if t != "never" && t != "tpm-only" {
			return fmt.Errorf("%q: use never or tpm-only", t)
		}
	case "updates.arch", "updates.tailscale", "updates.cloudflared", "updates.lxc_ui", "updates.distro":
		if _, err := answers.ParseBool(t); err != nil {
			return err
		}
	}
	return nil
}
