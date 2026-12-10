// Package firstboot finishes the install on the installed system: the steps
// that need a running system, the network and the Cloudflare token. It
// follows LXC UI's own installer for phases 3, 5, 6 and 7, with the admin
// named instead of SUDO_USER, then checks the post-quantum policy and deletes
// the sealed tokens. Every step looks at the machine first, so a failed first
// boot can simply run again at the next boot.
package firstboot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/install"
	"github.com/sleek-inc/lxc-ui-distro/internal/netcheck"
	"github.com/sleek-inc/lxc-ui-distro/internal/pqc"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
)

// Paths on the installed system.
const (
	ConfigFile = "/etc/lxcui/firstboot.json"
	DoneFile   = "/var/lib/lxcui/firstboot.done"
	pcr7Done   = "/var/lib/lxcui/tpm-pcr7"
	share      = "/usr/local/share/lxc-ui"
)

// Preseed is LXC UI's fixed Incus preseed with one change: the default pool
// uses the btrfs driver, so it lives in the @incus subvolume with instant
// clones and snapshots. LXC UI's verify does not check the driver. source
// is required: without it Incus makes a 30 GiB loop file and formats that
// as btrfs, inside the btrfs it already sits on.
const Preseed = `config:
  core.https_address: 127.0.0.1:8443
storage_pools:
- name: default
  driver: btrfs
  config:
    source: /var/lib/incus/storage-pools/default
networks:
- name: incusbr0
  type: bridge
  config:
    ipv4.address: 10.86.0.1/24
    ipv4.nat: "true"
    ipv6.address: none
profiles:
- name: default
  devices:
    root:
      type: disk
      path: /
      pool: default
    eth0:
      type: nic
      name: eth0
      network: incusbr0
`

// FirstBoot holds one run.
type FirstBoot struct {
	R    run.Runner
	Root string // "/" on the installed system
	// Creds is $CREDENTIALS_DIRECTORY.
	Creds string
	Log   io.Writer
	// Tunnel checks UDP 7844; nil uses the real probe.
	Tunnel func(context.Context) error
	cfg    install.FirstBoot
}

func (f *FirstBoot) logf(format string, a ...any) {
	if f.Log != nil {
		fmt.Fprintf(f.Log, format+"\n", a...)
	}
}

func (f *FirstBoot) path(p string) string { return filepath.Join(f.Root, p) }

func (f *FirstBoot) sh(ctx context.Context, name string, args ...string) ([]byte, error) {
	return f.R.Run(ctx, run.Cmd{Name: name, Args: args})
}

func (f *FirstBoot) do(ctx context.Context, cmds ...[]string) error {
	for _, c := range cmds {
		if _, err := f.sh(ctx, c[0], c[1:]...); err != nil {
			return err
		}
	}
	return nil
}

func (f *FirstBoot) uictl(ctx context.Context, args ...string) error {
	_, err := f.sh(ctx, "/usr/local/sbin/lxc-uictl", args...)
	return err
}

// Run executes first boot.
func (f *FirstBoot) Run(ctx context.Context) error {
	b, err := os.ReadFile(f.path(ConfigFile))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(b, &f.cfg); err != nil {
		return fmt.Errorf("%s: %w", ConfigFile, err)
	}
	steps := []struct {
		name string
		run  func(context.Context) error
	}{
		{"tpm", f.stepTPM},
		{"engine", f.stepEngine},
		{"app", f.stepApp},
		{"firewall", f.stepFirewall},
		{"edge", f.stepEdge},
		{"tailscale", f.stepTailscale},
		{"kit", f.stepKit},
		{"tenant", f.stepTenant},
		{"verify", f.stepVerify},
		{"cleanup", f.stepCleanup},
	}
	for _, s := range steps {
		f.logf("[first boot] %s", s.name)
		if err := s.run(ctx); err != nil {
			return fmt.Errorf("first boot, %s: %w", s.name, err)
		}
	}
	f.logf("\nConsole live at https://%s", f.cfg.ConsoleHostname)
	f.logf("  1. Revoke the Cloudflare API token now; it has been deleted from this machine.")
	f.logf("  2. In the Tailscale admin console, make sure key expiry is disabled for %s,", f.cfg.Hostname)
	f.logf("     or SSH over the tailnet stops when the node key expires.")
	f.logf("  3. Log in as %s over SSH with your ssh-mldsa44-ed25519 key.", f.cfg.AdminUser)
	f.logf("  4. %s is the console's first tenant. Add others with /lxc-tenant-add in Claude Code,", f.cfg.AdminEmail)
	f.logf("     then allow each new email in the Access policy in Cloudflare Zero Trust.")
	return nil
}

// stepTPM adds PCR 7 (the Secure Boot state, now with the owner's keys in
// effect) to the TPM binding. The existing TPM slot cannot unlock here: its
// signed PCR 11 policy covers the initrd phase only. The install sealed a
// one-time key for this (install.FirstBootKeyCred); once the new TPM slot
// is in, that key's slot and credential are removed. With a PIN the PIN
// would be needed again, so the binding stays on the signed PCR 11 policy
// plus the PIN, and there is no one-time key.
func (f *FirstBoot) stepTPM(ctx context.Context) error {
	if f.cfg.Unlock != "tpm2" || f.cfg.TPMPIN {
		return nil
	}
	key := filepath.Join(f.Creds, install.FirstBootKeyCred)
	_, keyErr := os.Stat(key)
	if _, err := os.Stat(f.path(pcr7Done)); err != nil {
		if keyErr != nil {
			f.logf("  warn  no one-time unlock key, so PCR 7 is not added; the disk still unlocks with the signed PCR 11 policy")
			return nil
		}
		if err := f.do(ctx, []string{"systemd-cryptenroll", "--unlock-key-file=" + key, "--wipe-slot=tpm2",
			"--tpm2-device=auto", "--tpm2-pcrs=7", "--tpm2-public-key=/etc/systemd/tpm2-pcr-public-key.pem", f.cfg.LUKS}); err != nil {
			return err
		}
		if err := writeFile(f.path(pcr7Done), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644); err != nil {
			return err
		}
	}
	if keyErr != nil {
		return nil
	}
	if err := f.do(ctx, []string{"cryptsetup", "luksRemoveKey", "--batch-mode", f.cfg.LUKS, key}); err != nil {
		return err
	}
	if err := os.Remove(f.path("/etc/credstore.encrypted/" + install.FirstBootKeyCred)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (f *FirstBoot) stepEngine(ctx context.Context) error {
	if err := f.do(ctx,
		[]string{"systemctl", "enable", "--now", "incus.socket"},
		[]string{"incus", "admin", "waitready", "--timeout", "120"},
	); err != nil {
		return err
	}
	pools, err := f.sh(ctx, "incus", "storage", "list", "--format", "csv")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(pools)) == "" {
		if _, err := f.R.Run(ctx, run.Cmd{Name: "incus", Args: []string{"admin", "init", "--preseed"}, Stdin: []byte(Preseed)}); err != nil {
			return err
		}
	} else if _, err := f.sh(ctx, "incus", "storage", "show", "default"); err != nil {
		return errors.New("Incus has no storage pool named default, which tenant projects use")
	}
	addr, err := f.sh(ctx, "incus", "config", "get", "core.https_address")
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(addr)) != "127.0.0.1:8443" {
		return f.do(ctx, []string{"incus", "config", "set", "core.https_address", "127.0.0.1:8443"})
	}
	return nil
}

func (f *FirstBoot) stepApp(ctx context.Context) error {
	if err := f.uictl(ctx, "setup", "pin"); err != nil {
		return err
	}
	return f.uictl(ctx, "setup", "map")
}

func (f *FirstBoot) sshPorts() string {
	var p []string
	for _, n := range f.cfg.SSHPorts {
		p = append(p, strconv.Itoa(n))
	}
	if len(p) == 0 {
		p = []string{"22"}
	}
	return strings.Join(p, ", ")
}

func (f *FirstBoot) stepFirewall(ctx context.Context) error {
	tmpl, err := os.ReadFile(f.path(share + "/deploy/firewall.nft.in"))
	if err != nil {
		return err
	}
	rules := strings.ReplaceAll(string(tmpl), "@SSH_PORTS@", f.sshPorts())
	tmp := f.path("/etc/lxc-ui/firewall.nft.new")
	if err := writeFile(tmp, []byte(rules), 0o644); err != nil {
		return err
	}
	if err := f.do(ctx, []string{"nft", "-c", "-f", "/etc/lxc-ui/firewall.nft.new"}); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, f.path("/etc/lxc-ui/firewall.nft")); err != nil {
		return err
	}
	return f.do(ctx,
		[]string{"systemctl", "enable", "lxc-ui-firewall.service"},
		[]string{"systemctl", "restart", "lxc-ui-firewall.service"},
		[]string{"systemctl", "restart", "systemd-resolved.service"},
	)
}

func (f *FirstBoot) edgeConfigured() bool {
	b, err := os.ReadFile(f.path("/etc/lxc-ui/config.json"))
	if err != nil || len(b) == 0 {
		return false
	}
	if fi, err := os.Stat(f.path("/etc/cloudflared/config.yml")); err != nil || fi.Size() == 0 {
		return false
	}
	return strings.Contains(string(b), `"hostname": "`+f.cfg.ConsoleHostname+`"`)
}

func (f *FirstBoot) stepEdge(ctx context.Context) error {
	if !f.edgeConfigured() {
		probe := f.Tunnel
		if probe == nil {
			probe = func(ctx context.Context) error {
				return netcheck.QUICReachable(ctx, netcheck.TunnelEdges, netcheck.TunnelPort, 3*time.Second)
			}
		}
		if err := probe(ctx); err != nil {
			return fmt.Errorf("UDP 7844 to Cloudflare is blocked; the tunnel is post-quantum only over QUIC: %w", err)
		}
		tok, err := os.ReadFile(filepath.Join(f.Creds, "cf-token"))
		if err != nil {
			return fmt.Errorf("the sealed Cloudflare token is gone: %w", err)
		}
		// The token travels in this one command's environment, never on
		// its command line.
		c := run.Cmd{Name: "/usr/local/sbin/lxc-uictl",
			Args: []string{"edge", "apply", "--hostname", f.cfg.ConsoleHostname, "--email", f.cfg.AdminEmail},
			Env:  []string{"CLOUDFLARE_API_TOKEN=" + strings.TrimSpace(string(tok))}}
		if _, err := f.R.Run(ctx, c); err != nil {
			return err
		}
	}
	return f.do(ctx,
		[]string{"chown", "root:lxcui", "/etc/lxc-ui/config.json"},
		[]string{"chmod", "0640", "/etc/lxc-ui/config.json"},
		[]string{"systemctl", "enable", "--now", "lxc-ui.socket"},
		[]string{"systemctl", "enable", "cloudflared-lxc-ui.service"},
		[]string{"systemctl", "restart", "cloudflared-lxc-ui.service"},
		[]string{"systemctl", "try-restart", "lxc-ui.service"},
	)
}

func (f *FirstBoot) stepTailscale(ctx context.Context) error {
	st, _ := f.sh(ctx, "tailscale", "status", "--json")
	var s struct{ BackendState string }
	_ = json.Unmarshal(st, &s)
	if s.BackendState != "Running" {
		key := filepath.Join(f.Creds, "ts-authkey")
		if _, err := os.Stat(key); err != nil {
			return fmt.Errorf("the sealed Tailscale auth key is gone: %w", err)
		}
		// Tailscale SSH stays off (decided): every login goes through
		// the post-quantum sshd.
		if err := f.do(ctx, []string{"tailscale", "up", "--auth-key=file:" + key, "--ssh=false", "--hostname=" + f.cfg.Hostname}); err != nil {
			return err
		}
	}
	return f.do(ctx,
		[]string{"tailscale", "set", "--ssh=false", "--webclient=false"},
		[]string{"tailscale", "serve", "reset"},
		[]string{"tailscale", "funnel", "reset"},
	)
}

func (f *FirstBoot) stepKit(ctx context.Context) error {
	u := f.cfg.AdminUser
	home := "/home/" + u
	if err := f.do(ctx, []string{"install", "-d", "-m", "0755", "-o", u, "-g", u, home + "/.claude"}); err != nil {
		return err
	}
	ports := strings.ReplaceAll(f.sshPorts(), " ", "")
	if err := f.uictl(ctx, "setup", "host", "--ssh-ports", ports, "--admin", u, "--kit-dir", home+"/.claude"); err != nil {
		return err
	}
	return f.uictl(ctx, "setup", "kit")
}

// stepTenant makes the first admin's email the console's first tenant, so the
// console answers it at first login instead of 403. edge apply already put
// that email in the Access policy. tenant add is idempotent: when the email
// already maps to its project, a second run changes nothing.
func (f *FirstBoot) stepTenant(ctx context.Context) error {
	return f.uictl(ctx, "tenant", "add", f.cfg.AdminEmail)
}

func (f *FirstBoot) stepVerify(ctx context.Context) error {
	if err := f.uictl(ctx, "verify"); err != nil {
		return fmt.Errorf("LXC UI's security checks failed: %w", err)
	}
	failed := pqc.Failed(pqc.Check(ctx, f.R, f.Root))
	if len(failed) > 0 {
		var msgs []string
		for _, r := range failed {
			msgs = append(msgs, r.Name+": "+r.Err.Error())
		}
		return fmt.Errorf("post-quantum checks failed: %s", strings.Join(msgs, "; "))
	}
	return nil
}

func (f *FirstBoot) stepCleanup(ctx context.Context) error {
	for _, n := range []string{"cf-token", "ts-authkey"} {
		if err := os.Remove(f.path("/etc/credstore.encrypted/" + n)); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	b, err := os.ReadFile(f.path(ConfigFile))
	if err != nil {
		return err
	}
	if err := writeFile(f.path(DoneFile), b, 0o600); err != nil {
		return err
	}
	if err := os.Remove(f.path(ConfigFile)); err != nil {
		return err
	}
	return f.do(ctx, []string{"systemctl", "disable", "lxcui-firstboot.service"})
}

func writeFile(p string, b []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, mode)
}
