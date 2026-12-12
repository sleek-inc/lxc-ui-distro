package validate

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/hw"
	"github.com/sleek-inc/lxc-ui-distro/internal/sshkey"
)

// Status of one report line.
type Status string

const (
	OK   Status = "ok"
	Fail Status = "FAIL"
	Warn Status = "WARN"
	Note Status = "note"
)

// Line is one line of the report.
type Line struct {
	Status Status
	Name   string
	Detail string
}

// Report is the outcome of Validate.
type Report struct {
	Lines    []Line
	Problems []answers.Problem
	// Unlock is "tpm2" or "passphrase", chosen from the hardware.
	Unlock string
	// SecureBoot is the Secure Boot path.
	SecureBoot hw.SecureBootPlan
}

// OK reports whether the install may go ahead.
func (r *Report) OK() bool { return len(r.Problems) == 0 }

func (r *Report) ok(name, format string, a ...any) {
	r.Lines = append(r.Lines, Line{OK, name, fmt.Sprintf(format, a...)})
}

func (r *Report) warn(name, format string, a ...any) {
	r.Lines = append(r.Lines, Line{Warn, name, fmt.Sprintf(format, a...)})
}

func (r *Report) note(name, format string, a ...any) {
	r.Lines = append(r.Lines, Line{Note, name, fmt.Sprintf(format, a...)})
}

func (r *Report) fail(name string, p answers.Problem) {
	r.Problems = append(r.Problems, p)
	d := p.Msg
	if p.Field != "" {
		d = p.Field + ": " + d
	}
	if p.Line > 0 {
		d = fmt.Sprintf("line %d: %s", p.Line, d)
	}
	r.Lines = append(r.Lines, Line{Fail, name, d})
}

// Env is what Validate may look at beyond the answers. Each probe is
// optional: a nil probe is reported as not run, and a validation with any
// probe missing never passes, so a half-wired installer cannot skip a check.
type Env struct {
	Keys sshkey.Checker
	HW   hw.Info
	// Cloudflare checks the token against the console hostname.
	Cloudflare func(ctx context.Context, token, hostname string) []error
	// Tunnel checks that UDP 7844 reaches Cloudflare's tunnel edge.
	Tunnel func(ctx context.Context) error
	// Mirrors probes the Arch mirrors and returns how many passed a
	// hybrid handshake and are synced.
	Mirrors func(ctx context.Context) (int, error)
	// Disk applies the disk rules to the disk answer and returns the
	// chosen disk, described for the log.
	Disk func(answer string, interactive bool) (string, error)
	// Packages checks package versions on the mirrors (Tailscale 1.106+,
	// OpenSSH 10.6p2+).
	Packages func(ctx context.Context) error
}

// Validate checks every answer and the machine. All problems are collected;
// none stops the others from being checked.
func Validate(ctx context.Context, set *answers.Set, env Env) *Report {
	r := Answers(set, env.Keys)

	checkHardware(set, env.HW, r)

	if env.Disk == nil {
		r.fail("disk", answers.Problem{Field: "disk", Msg: "disk rules not run"})
	} else if d, err := env.Disk(set.Get("disk"), !set.Unattended); err != nil {
		r.fail("disk", set.Problem("disk", "%v", err))
	} else {
		r.ok("disk", "%s", d)
	}

	// Network checks only when the offline ones passed: a probe with a
	// malformed hostname or token tells the user nothing new.
	if !r.OK() {
		r.note("network", "skipped until the problems above are fixed")
		return r
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	online(ctx, set, env, r)
	return r
}

// Answers runs the checks that need only the answers and ssh-keygen: the
// schema, every field's format, the network fields and the SSH keys. It
// touches neither the machine nor the network, so lxcui-check runs exactly
// these on a laptop before the stick is ever booted.
func Answers(set *answers.Set, keys sshkey.Checker) *Report {
	r := &Report{}
	for _, p := range set.Problems {
		r.fail("schema", p)
	}
	if len(set.Problems) == 0 {
		r.ok("schema", "cloud-config, required fields, no unknown keys")
	}

	// Formats, one field at a time.
	for _, f := range answers.Fields {
		v := set.Values[f.Path]
		if v == nil || v.Default && v.Text == "" {
			continue
		}
		if f.Kind == answers.SecretKind && v.Text == answers.PromptValue {
			continue
		}
		if err := Field(v); err != nil {
			r.fail(nameOf(f.Path), set.Problem(f.Path, "%v", err))
		}
	}
	checkNetwork(set, r)
	if r.OK() {
		r.ok("formats", "hostname %s, email %s, machine %s, admin %s",
			set.Get("console.hostname"), set.Get("console.admin_email"), set.Get("hostname"), set.Get("admin.user"))
	}

	// SSH keys: every one, with the bundled ssh-keygen.
	if v := set.Values["admin.ssh_authorized_keys"]; v != nil {
		for i, line := range v.List {
			at := 0
			if i < len(v.ListLines) {
				at = v.ListLines[i]
			}
			name := fmt.Sprintf("ssh key %d", i+1)
			if err := keys.Check(line); err != nil {
				r.fail(name, answers.Problem{Field: "admin.ssh_authorized_keys", Source: v.Source, Line: at, Msg: err.Error()})
				continue
			}
			r.Lines = append(r.Lines, Line{OK, name, "parsed type " + sshkey.Type})
		}
	}
	return r
}

func online(ctx context.Context, set *answers.Set, env Env, r *Report) {
	if env.Mirrors == nil {
		r.fail("mirrors", answers.Problem{Msg: "mirror probe not run"})
	} else if n, err := env.Mirrors(ctx); err != nil || n == 0 {
		msg := "no Arch mirror completed an X25519MLKEM768 handshake and is synced; the install needs one"
		if err != nil {
			msg += ": " + err.Error()
		}
		r.fail("mirrors", answers.Problem{Msg: msg})
	} else {
		r.ok("mirrors", "%d mirrors passed the hybrid TLS probe and are synced", n)
	}

	if env.Packages == nil {
		r.fail("packages", answers.Problem{Msg: "package version check not run"})
	} else if err := env.Packages(ctx); err != nil {
		r.fail("packages", answers.Problem{Msg: err.Error()})
	} else {
		r.ok("packages", "tailscale 1.106+, openssh 10.6p2+ and incus 7.0+ on the mirrors")
	}

	if env.Tunnel == nil {
		r.fail("network", answers.Problem{Msg: "UDP 7844 check not run"})
	} else if err := env.Tunnel(ctx); err != nil {
		r.fail("network", answers.Problem{Msg: "UDP 7844 to Cloudflare is blocked; the tunnel is post-quantum only over QUIC and never falls back to HTTP/2: " + err.Error()})
	} else {
		r.ok("network", "UDP 7844 open (post-quantum tunnel over QUIC)")
	}

	tok := set.Values["console.cloudflare_token"]
	switch {
	case env.Cloudflare == nil:
		r.fail("token", answers.Problem{Field: "console.cloudflare_token", Msg: "token check not run"})
	case tok == nil || tok.Text == "" || tok.Text == answers.PromptValue:
		r.fail("token", set.Problem("console.cloudflare_token", "no token to check"))
	default:
		errs := env.Cloudflare(ctx, tok.Text, set.Get("console.hostname"))
		for _, err := range errs {
			r.fail("token", set.Problem("console.cloudflare_token", "%v", err))
		}
		if len(errs) == 0 {
			r.ok("token", "zone, DNS, tunnels, Access apps and Zero Trust org readable; %s has no record", set.Get("console.hostname"))
		}
	}
}

func checkNetwork(set *answers.Set, r *Report) {
	mode := set.Get("network.mode")
	static := []string{"network.address", "network.gateway", "network.dns"}
	switch mode {
	case "static":
		for _, f := range static {
			if v := set.Values[f]; v == nil || v.Text == "" && len(v.List) == 0 {
				r.fail("network", set.Problem("network.mode", "static needs %s", f))
			}
		}
		addr, err1 := netip.ParsePrefix(set.Get("network.address"))
		gw, err2 := netip.ParseAddr(set.Get("network.gateway"))
		if err1 == nil && err2 == nil && !addr.Masked().Contains(gw) {
			r.fail("network", set.Problem("network.gateway", "%s is not inside %s", gw, addr.Masked()))
		}
	case "dhcp":
		for _, f := range static {
			if v := set.Values[f]; v != nil && (v.Text != "" || len(v.List) > 0) {
				r.fail("network", set.Problem(f, "only used with mode: static"))
			}
		}
	}
}

func checkHardware(set *answers.Set, h hw.Info, r *Report) {
	r.SecureBoot = h.Plan()
	switch r.SecureBoot {
	case hw.SBUnavailable:
		r.fail("hardware", answers.Problem{Msg: "the machine booted without UEFI; the installed system boots a signed UKI through UEFI, so switch the firmware to UEFI mode"})
	case hw.SBLocked:
		r.fail("hardware", answers.Problem{Msg: "Secure Boot is on with the vendor's keys. Put the firmware in Setup Mode so the installer can enroll this machine's own keys, or turn Secure Boot off"})
	case hw.SBEnroll:
		r.ok("secure boot", "setup mode: this machine's own keys will be enrolled")
	case hw.SBOff:
		r.warn("secure boot", "off: the system installs, but its boot chain is not verified by the firmware")
	}
	if h.TPM2 {
		r.Unlock = "tpm2"
		r.ok("unlock", "TPM 2.0 found: the disk unlocks with the TPM%s", pinNote(set))
	} else {
		r.Unlock = "passphrase"
		if v := set.Values["unlock.tpm_pin"]; v != nil && v.Text != "" {
			r.warn("unlock", "no TPM, so unlock.tpm_pin is not used")
		}
		r.note("unlock", "no TPM: the disk passphrase is typed at the console or over post-quantum SSH in early boot, which needs a network at boot")
	}
}

func pinNote(set *answers.Set) string {
	if v := set.Values["unlock.tpm_pin"]; v != nil && v.Text != "" {
		return " and a PIN"
	}
	return ""
}

func nameOf(path string) string {
	switch path {
	case "console.hostname":
		return "hostname"
	case "console.admin_email":
		return "email"
	case "console.cloudflare_token":
		return "token"
	case "admin.user", "hostname":
		return "admin"
	case "tailscale.auth_key":
		return "tailscale"
	}
	head, _, _ := strings.Cut(path, ".")
	return head
}

// Print writes the report the way the console shows it.
func (r *Report) Print(w io.Writer) {
	for _, l := range r.Lines {
		fmt.Fprintf(w, "%4s  %-12s %s\n", l.Status, l.Name, l.Detail)
	}
	if r.OK() {
		fmt.Fprintln(w, "PASS  all checks passed")
		return
	}
	fmt.Fprintf(w, "STOP  %d problem%s. Whole config rejected; nothing written.\n", len(r.Problems), plural(len(r.Problems)))
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
