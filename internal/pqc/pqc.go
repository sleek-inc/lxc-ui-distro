// Package pqc checks that the installed system still enforces the
// post-quantum policy. It runs at the end of first boot and after every
// update; a failure fails first boot and rolls an update back.
package pqc

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/sleek-inc/lxc-ui-distro/internal/run"
	"github.com/sleek-inc/lxc-ui-distro/internal/sysconf"
)

// Result is one check.
type Result struct {
	Name string
	Err  error
}

// Check runs every check against the system at root ("/").
func Check(ctx context.Context, r run.Runner, root string) []Result {
	var out []Result
	add := func(name string, err error) { out = append(out, Result{name, err}) }

	if d := sysconf.Drift(root); len(d) > 0 {
		add("policy files", fmt.Errorf("changed or missing: %s", strings.Join(d, ", ")))
	} else {
		add("policy files", nil)
	}

	t, err := r.Run(ctx, run.Cmd{Name: "sshd", Args: []string{"-T"}, Quiet: true})
	if err != nil {
		add("sshd", err)
	} else if d := sysconf.CheckSSHD(t); len(d) > 0 {
		add("sshd", fmt.Errorf("%s", strings.Join(d, "; ")))
	} else {
		add("sshd", nil)
	}

	// No classical host key may sit beside the composite one, even unused.
	keys, _ := filepath.Glob(filepath.Join(root, "etc/ssh/ssh_host_*_key"))
	var extra []string
	for _, k := range keys {
		if filepath.Base(k) != "ssh_host_mldsa44_ed25519_key" {
			extra = append(extra, filepath.Base(k))
		}
	}
	if len(extra) > 0 {
		add("host keys", fmt.Errorf("classical host keys present: %s", strings.Join(extra, ", ")))
	} else {
		add("host keys", nil)
	}

	add("tunnel", tunnelConfig(filepath.Join(root, "etc/cloudflared/config.yml")))

	// LXC UI reaches Incus only over hybrid ML-KEM TLS. Go switches ML-KEM
	// off with GODEBUG=tlsmlkem=0; no unit the system runs may set it.
	env, err := r.Run(ctx, run.Cmd{Name: "systemctl", Args: []string{"show", "--property=Environment", "incus.service", "lxc-ui.service", "cloudflared-lxc-ui.service", "tailscaled.service"}, Quiet: true})
	switch {
	case err != nil:
		add("go tls", err)
	case strings.Contains(string(env), "tlsmlkem=0"):
		add("go tls", fmt.Errorf("a service sets GODEBUG=tlsmlkem=0, which turns off ML-KEM in Go programs"))
	default:
		add("go tls", nil)
	}
	return out
}

// tunnelConfig requires the cloudflared config lxc-uictl wrote to pin QUIC
// and post-quantum key agreement.
func tunnelConfig(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var quic, pq bool
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "protocol: quic":
			quic = true
		case l == "post-quantum: true":
			pq = true
		}
	}
	switch {
	case !quic && !pq:
		return fmt.Errorf("%s pins neither protocol: quic nor post-quantum: true; LXC UI v0.3.0 or newer writes both", path)
	case !quic:
		return fmt.Errorf("%s lacks protocol: quic, so the tunnel may fall back to HTTP/2 without post-quantum key agreement", path)
	case !pq:
		return fmt.Errorf("%s lacks post-quantum: true", path)
	}
	return nil
}

// Failed returns the failed checks.
func Failed(rs []Result) []Result {
	var out []Result
	for _, r := range rs {
		if r.Err != nil {
			out = append(out, r)
		}
	}
	return out
}
