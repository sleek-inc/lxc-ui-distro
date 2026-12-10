package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/hw"
	"github.com/sleek-inc/lxc-ui-distro/internal/install"
	"github.com/sleek-inc/lxc-ui-distro/internal/kernel"
	"github.com/sleek-inc/lxc-ui-distro/internal/mirrors"
	"github.com/sleek-inc/lxc-ui-distro/internal/pkgcheck"
	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
	"github.com/sleek-inc/lxc-ui-distro/internal/release"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
	"github.com/sleek-inc/lxc-ui-distro/internal/tools"
	"github.com/sleek-inc/lxc-ui-distro/internal/update"
	"github.com/sleek-inc/lxc-ui-distro/internal/validate"
)

const updateUsage = `usage: lxcui-update <command>
  status              show the switches, the window and any pause
  check               list waiting updates; changes nothing
  run                 snapshot, update what is on, verify, roll back on failure
  set KEY=VALUE ...   arch|tailscale|cloudflared|lxc_ui|distro=on|off, window="Sun 03:00", reboot=never|tpm-only
  resume              clear a pause after fixing what failed`

func runUpdate(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, updateUsage)
		return 2
	}
	ctx := context.Background()
	u := &update.Updater{R: run.Exec{Log: stdout}, Root: "/", Log: stdout, TPM: hw.Detect("/").TPM2}
	switch args[0] {
	case "run":
		// The keyring first: lxc-uictl upgrade, run below, reads the kept one.
		trustedKeys(ctx, stdout)
		u.Mirrors = func(ctx context.Context) error {
			sel, _, err := probeMirrors(ctx, candidatesFile, 10)
			if err != nil {
				return err
			}
			var b strings.Builder
			if err := mirrors.Render(&b, sel, time.Now()); err != nil {
				return err
			}
			return writeAtomic(mirrorlistFile, []byte(b.String()), 0o644)
		}
		u.Kernel = func(ctx context.Context) (bool, error) { return updateKernel(ctx, stdout) }
		u.Tools = func(ctx context.Context) error { return updateTools(ctx, stdout) }
		u.Hazards = packageHazards
		u.Fix = func(ctx context.Context, h pkgcheck.Hazard) error { return installFix(ctx, h, stdout) }
		if err := u.Run(ctx); err != nil {
			fmt.Fprintf(stderr, "lxcui-update: %v\n", err)
			return 1
		}
	case "status":
		cfg, err := readUpdates()
		if err != nil {
			fmt.Fprintln(stdout, "every switch is off")
			return 0
		}
		for _, s := range update.Switches {
			state := "off"
			if slices.Contains(cfg.Switches, s) {
				state = "on"
			}
			fmt.Fprintf(stdout, "  %-12s %s\n", s, state)
		}
		fmt.Fprintf(stdout, "  %-12s %s\n  %-12s %s\n", "window", cfg.Window, "reboot", cfg.Reboot)
		if why := u.Paused(); why != "" {
			fmt.Fprintf(stdout, "  PAUSED       %s\n", why)
		}
	case "check":
		return updateCheck(ctx, stdout, stderr)
	case "resume":
		if err := u.Resume(); err != nil {
			fmt.Fprintf(stderr, "lxcui-update: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "updates resumed")
	case "set":
		return updateSet(args[1:], stdout, stderr)
	default:
		fmt.Fprintln(stderr, updateUsage)
		return 2
	}
	return 0
}

func readUpdates() (install.UpdatesConfig, error) {
	var c install.UpdatesConfig
	b, err := os.ReadFile(update.ConfigFile)
	if err != nil {
		return c, err
	}
	return c, json.Unmarshal(b, &c)
}

// updateSet changes switches, checking each value with the same rules as the
// answers file, and turns the timer on or off to match.
func updateSet(args []string, stdout, stderr io.Writer) int {
	cfg, err := readUpdates()
	if err != nil {
		cfg = install.UpdatesConfig{Window: "Sun 03:00", Reboot: "never"}
	}
	for _, kv := range args {
		k, v, ok := strings.Cut(kv, "=")
		f, known := answers.Lookup("updates." + k)
		if !ok || !known {
			fmt.Fprintf(stderr, "lxcui-update: %q is not KEY=VALUE with a known key\n", kv)
			return 2
		}
		if err := validate.Field(&answers.Value{Field: f, Text: v}); err != nil {
			fmt.Fprintf(stderr, "lxcui-update: %s: %v\n", k, err)
			return 2
		}
		switch k {
		case "window":
			cfg.Window = v
		case "reboot":
			cfg.Reboot = v
		default:
			on, _ := answers.ParseBool(v)
			cfg.Switches = slices.DeleteFunc(cfg.Switches, func(s string) bool { return s == k })
			if on {
				cfg.Switches = append(cfg.Switches, k)
			}
		}
	}
	slices.SortFunc(cfg.Switches, func(a, b string) int { return slices.Index(update.Switches, a) - slices.Index(update.Switches, b) })
	b, _ := json.MarshalIndent(cfg, "", "  ")
	if err := writeAtomic(update.ConfigFile, append(b, '\n'), 0o644); err != nil {
		fmt.Fprintf(stderr, "lxcui-update: %v\n", err)
		return 1
	}
	t := install.UpdateTimer(cfg.Window)
	if err := writeAtomic(filepath.Join("/etc/systemd/system", t.Name), []byte(t.Content), 0o644); err != nil {
		fmt.Fprintf(stderr, "lxcui-update: %v\n", err)
		return 1
	}
	ex := run.Exec{Log: stdout}
	ctx := context.Background()
	_, _ = ex.Run(ctx, run.Cmd{Name: "systemctl", Args: []string{"daemon-reload"}})
	verb := "disable"
	if len(cfg.Switches) > 0 {
		verb = "enable"
	}
	if _, err := ex.Run(ctx, run.Cmd{Name: "systemctl", Args: []string{verb, "--now", t.Name}}); err != nil {
		fmt.Fprintf(stderr, "lxcui-update: %v\n", err)
		return 1
	}
	return 0
}

// updateCheck lists waiting package updates from a private copy of the sync
// databases, so the system's own databases do not move.
func updateCheck(ctx context.Context, stdout, stderr io.Writer) int {
	tmp, err := update.PacmanDBDir("/var/tmp", "lxcui-check-")
	if err != nil {
		fmt.Fprintf(stderr, "lxcui-update: %v\n", err)
		return 1
	}
	defer os.RemoveAll(tmp)
	if err := os.Symlink("/var/lib/pacman/local", filepath.Join(tmp, "local")); err != nil {
		fmt.Fprintf(stderr, "lxcui-update: %v\n", err)
		return 1
	}
	ex := run.Exec{}
	if _, err := ex.Run(ctx, run.Cmd{Name: "pacman", Args: []string{"-Sy", "--dbpath", tmp, "--logfile", "/dev/null"}}); err != nil {
		fmt.Fprintf(stderr, "lxcui-update: %v\n", err)
		return 1
	}
	if hz, err := pkgcheck.Hazards(ctx, pkgcheck.Exec, "--dbpath", tmp); err != nil {
		fmt.Fprintf(stdout, "  arch       package check: %v\n", err)
	} else {
		for _, h := range hz {
			if h.Fix == "" {
				fmt.Fprintf(stdout, "  arch       held back: %s; run waits for fixed packages\n", h.Text)
			} else {
				fmt.Fprintf(stdout, "  arch       %s: run installs the distro's %s\n", h.Text, h.Fix)
			}
		}
	}
	out, _ := ex.Run(ctx, run.Cmd{Name: "pacman", Args: []string{"-Qu", "--dbpath", tmp}})
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) == 0 {
		fmt.Fprintln(stdout, "  arch       up to date")
	} else {
		fmt.Fprintf(stdout, "  arch       %d package updates waiting:\n%s\n", strings.Count(strings.TrimSpace(string(out)), "\n")+1, indent(string(out)))
	}
	installed := installedKernelTag()
	if kc, err := kernel.NewClient(trustedKeys(ctx, stdout)); err != nil {
		fmt.Fprintf(stdout, "  kernel     %v\n", err)
	} else if latest, err := kc.Latest(ctx); err != nil {
		fmt.Fprintf(stdout, "  kernel     %v\n", err)
	} else if installed == "" || kernel.Newer(latest, installed) {
		fmt.Fprintf(stdout, "  kernel     build %s waiting (installed: %s)\n", latest, orNone(installed))
	} else {
		fmt.Fprintf(stdout, "  kernel     build %s, up to date\n", installed)
	}
	if tc, err := tools.NewClient(trustedKeys(ctx, stdout)); err != nil {
		fmt.Fprintf(stdout, "  distro     %v\n", err)
	} else if latest, err := tc.Latest(ctx); errors.Is(err, release.ErrNotFound) {
		fmt.Fprintf(stdout, "  distro     tools %s; no distro release is published yet\n", version)
	} else if err != nil {
		fmt.Fprintf(stdout, "  distro     %v\n", err)
	} else if v, _ := tools.ParseTag(latest); toolsNewer(v) {
		fmt.Fprintf(stdout, "  distro     tools %s waiting (installed: %s)\n", latest, version)
	} else {
		fmt.Fprintf(stdout, "  distro     tools %s, up to date\n", version)
	}
	if b, err := os.ReadFile("/usr/local/share/lxc-ui/release"); err == nil {
		fmt.Fprintf(stdout, "  lxc-ui     %s installed\n", strings.TrimSpace(string(b)))
	}
	fmt.Fprintln(stdout, "  nothing installed; run lxcui-update run to apply what is switched on")
	return 0
}

// packageHazards refreshes a private copy of the sync databases, so the
// system's own stay where the installed packages are, and reports known-bad
// combinations the mirrors offer.
func packageHazards(ctx context.Context) ([]pkgcheck.Hazard, error) {
	tmp, err := update.PacmanDBDir("/var/tmp", "lxcui-hazard-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	if err := os.Symlink("/var/lib/pacman/local", filepath.Join(tmp, "local")); err != nil {
		return nil, err
	}
	if _, err := (run.Exec{}).Run(ctx, run.Cmd{Name: "pacman", Args: []string{"-Sy", "--dbpath", tmp, "--logfile", "/dev/null"}}); err != nil {
		return nil, err
	}
	return pkgcheck.Hazards(ctx, pkgcheck.Exec, "--dbpath", tmp)
}

// installFix downloads the fixed package from the newest distro release,
// verified against its signed SHA256SUMS, and installs it. --needed skips
// it when that build is already installed.
func installFix(ctx context.Context, h pkgcheck.Hazard, stdout io.Writer) error {
	tc, err := tools.NewClient(trustedKeys(ctx, stdout))
	if err != nil {
		return err
	}
	tag, err := tc.Latest(ctx)
	if err != nil {
		return err
	}
	data, err := tc.Package(ctx, tag, h.Fix)
	if err != nil {
		return err
	}
	pkg := filepath.Join("/var/cache/pacman/pkg", h.Fix)
	if err := writeAtomic(pkg, data, 0o644); err != nil {
		return err
	}
	_, err = (run.Exec{Log: stdout}).Run(ctx, run.Cmd{Name: "pacman", Args: []string{"-U", "--noconfirm", "--needed", pkg}})
	return err
}

func orNone(s string) string {
	if s == "" {
		return "none recorded"
	}
	return s
}

func installedKernelTag() string {
	b, err := os.ReadFile(kernel.TagFile)
	if err != nil {
		return ""
	}
	tag := strings.TrimSpace(string(b))
	if kernel.ParseTag(tag) != nil {
		return ""
	}
	return tag
}

// updateKernel installs the newest linux-lxcui build when it is newer than
// the installed one. The download is verified (ML-DSA-87 + Ed25519 signed
// manifest, release line, package digest) before pacman sees it, and an
// older build than the installed one is refused.
func updateKernel(ctx context.Context, stdout io.Writer) (bool, error) {
	kc, err := kernel.NewClient(trustedKeys(ctx, stdout))
	if err != nil {
		return false, err
	}
	latest, err := kc.Latest(ctx)
	if err != nil {
		return false, err
	}
	installed := installedKernelTag()
	if installed != "" && !kernel.Newer(latest, installed) {
		fmt.Fprintf(stdout, "  kernel     build %s, up to date\n", installed)
		return false, nil
	}
	b, err := kc.Fetch(ctx, latest, installed)
	if err != nil {
		return false, err
	}
	pkg := filepath.Join("/var/cache/pacman/pkg", b.File)
	if err := writeAtomic(pkg, b.Data, 0o644); err != nil {
		return false, err
	}
	if _, err := (run.Exec{Log: stdout}).Run(ctx, run.Cmd{Name: "pacman", Args: []string{"-U", "--noconfirm", "--needed", pkg}}); err != nil {
		return false, err
	}
	if err := writeAtomic(kernel.TagFile, []byte(b.Tag+"\n"), 0o644); err != nil {
		return false, err
	}
	fmt.Fprintf(stdout, "  kernel     %s (build %s) installed, verified\n", b.Version, b.Tag)
	return true, nil
}

// toolsBin is where the installer put itself; every lxcui-* command is a
// link to it.
const toolsBin = "/usr/local/bin/lxcui-install"

// toolsNewer reports whether release v is newer than this binary. A build
// from before the first release (a date or "dev") is older than any.
func toolsNewer(v tools.Version) bool {
	inst, ok := tools.Installed(version)
	return !ok || inst.Less(v)
}

// updateTools replaces this binary with the newest signed release when it
// is newer. The download is verified (ML-DSA-87 + Ed25519 signed manifest,
// release line, digest) and an older release is refused; the new binary
// must run and report the release's version before it takes the place of
// the old one, with one rename.
func updateTools(ctx context.Context, stdout io.Writer) error {
	tc, err := tools.NewClient(trustedKeys(ctx, stdout))
	if err != nil {
		return err
	}
	latest, err := tc.Latest(ctx)
	if errors.Is(err, release.ErrNotFound) {
		fmt.Fprintf(stdout, "  distro     tools %s; no distro release is published yet, nothing to do\n", version)
		return nil
	}
	if err != nil {
		return err
	}
	v, err := tools.ParseTag(latest)
	if err != nil {
		return err
	}
	if !toolsNewer(v) {
		fmt.Fprintf(stdout, "  distro     tools %s, up to date\n", version)
		return nil
	}
	inst, ok := tools.Installed(version)
	b, err := tc.Fetch(ctx, latest, inst, ok)
	if err != nil {
		return err
	}
	next := filepath.Join(filepath.Dir(toolsBin), ".lxcui-install.next")
	if err := writeAtomic(next, b.Data, 0o755); err != nil {
		return err
	}
	out, err := (run.Exec{}).Run(ctx, run.Cmd{Name: next, Args: []string{"version"}})
	if err != nil || strings.TrimSpace(string(out)) != b.Tag {
		_ = os.Remove(next)
		return fmt.Errorf("the new binary reports version %q, want %s: %v", strings.TrimSpace(string(out)), b.Tag, err)
	}
	if err := os.Rename(next, toolsBin); err != nil {
		_ = os.Remove(next)
		return err
	}
	fmt.Fprintf(stdout, "  distro     tools %s -> %s installed, verified\n", version, b.Tag)
	return nil
}

func indent(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		b.WriteString("             " + l + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// trustedKeys returns the keys of the newest keyring, keeping it where
// lxc-uictl reads it, or nil (the keys built in) when that fails.
func trustedKeys(ctx context.Context, w io.Writer) release.KeySet {
	keys, _, err := (&release.Truster{HTTP: pqtls.Client(time.Minute), Kept: release.KeptDir, Warn: w}).Trust(ctx)
	if err != nil {
		fmt.Fprintf(w, "warning: keyring: %v; using the keys built into lxcui-install\n", err)
		return nil
	}
	return keys
}

// runKeyring refreshes the kept keyring: lxcui-keyring.timer runs it daily,
// whatever the update switches say, so a revoked release key stops being
// trusted, by this tool and by lxc-uictl, even with updates off.
func runKeyring(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "usage: lxcui-keyring")
		return 2
	}
	_, ring, err := (&release.Truster{HTTP: pqtls.Client(time.Minute), Kept: release.KeptDir, Warn: stderr}).Trust(context.Background())
	if err != nil {
		fmt.Fprintf(stderr, "lxcui-keyring: %v\n", err)
		return 1
	}
	if ring == nil {
		fmt.Fprintln(stdout, "this build has no root key; the release key built in is trusted")
		return 0
	}
	fmt.Fprintf(stdout, "keyring serial %d kept in %s, trusting:\n", ring.Serial, release.KeptDir)
	for _, k := range ring.Keys {
		fmt.Fprintf(stdout, "  %s\n", k.Fingerprint())
	}
	return 0
}
