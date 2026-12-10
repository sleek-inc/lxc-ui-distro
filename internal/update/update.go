// Package update is the opt-in updater: one weekly run that snapshots the
// system, updates what is switched on, checks everything, and rolls the whole
// run back and pauses itself if any check fails.
//
// Every switch is off unless the answers or `lxcui-update set` turn it on.
// The Incus pool, logs and the package cache are separate btrfs subvolumes,
// so a rollback restores the system without touching containers.
package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/sleek-inc/lxc-ui-distro/internal/install"
	"github.com/sleek-inc/lxc-ui-distro/internal/pkgcheck"
	"github.com/sleek-inc/lxc-ui-distro/internal/pqc"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
)

// Paths on the installed system.
const (
	ConfigFile  = "/etc/lxcui/updates.json"
	PausedFile  = "/var/lib/lxcui/updates-paused"
	UKI         = "/efi/EFI/Linux/arch-linux.efi"
	UKIPrevious = "/efi/EFI/Linux/arch-linux-previous.efi"
	lxcuiRel    = "/usr/local/share/lxc-ui/release"
)

// Switches are the update switches, in the order they run.
var Switches = []string{"arch", "tailscale", "cloudflared", "lxc_ui", "distro"}

// singlePackages are the switches that can update one package on their own
// when the Arch switch is off. Both are Go binaries that depend on glibc
// only, so installing a newer one without the rest of the system is safe.
var singlePackages = map[string]string{"tailscale": "tailscale", "cloudflared": "cloudflared"}

// Updater holds one run.
type Updater struct {
	R    run.Runner
	Root string
	Log  io.Writer
	// Mirrors re-probes the mirrors and rewrites the mirrorlist.
	Mirrors func(context.Context) error
	// Kernel installs a newer linux-lxcui build if CI published one, and
	// reports whether it did. The kernel is not in Arch's repositories,
	// so pacman -Syu leaves it alone; it moves with the Arch switch.
	Kernel func(context.Context) (bool, error)
	// Tools installs a newer signed release of the distro's own tools, if
	// one is published. The verify and PQC checks that end every run then
	// use the new binary.
	Tools func(context.Context) error
	// Hazards reports known-bad package combinations the mirrors offer
	// (pkgcheck.Broken). One with a fix is repaired right after pacman -Syu
	// by Fix; while one without a fix remains, the Arch and kernel updates
	// wait instead of installing a system that would fail its checks.
	Hazards func(context.Context) ([]pkgcheck.Hazard, error)
	// Fix installs the distro's verified fixed package for a hazard.
	Fix func(context.Context, pkgcheck.Hazard) error
	// TPM reports whether the TPM can unlock the disk, which is what
	// allows an unattended reboot.
	TPM bool
	cfg install.UpdatesConfig
}

func (u *Updater) logf(format string, a ...any) {
	if u.Log != nil {
		fmt.Fprintf(u.Log, format+"\n", a...)
	}
}

func (u *Updater) path(p string) string { return filepath.Join(u.Root, p) }

func (u *Updater) sh(ctx context.Context, name string, args ...string) ([]byte, error) {
	return u.R.Run(ctx, run.Cmd{Name: name, Args: args})
}

// Load reads the configuration.
func (u *Updater) Load() error {
	b, err := os.ReadFile(u.path(ConfigFile))
	if err != nil {
		return err
	}
	return json.Unmarshal(b, &u.cfg)
}

func (u *Updater) on(s string) bool { return slices.Contains(u.cfg.Switches, s) }

// Paused returns why updates are paused, or "".
func (u *Updater) Paused() string {
	b, err := os.ReadFile(u.path(PausedFile))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// ErrPaused stops a run while a previous failure is unresolved.
var ErrPaused = errors.New("updates are paused")

// Run performs one update run.
func (u *Updater) Run(ctx context.Context) error {
	if err := u.Load(); err != nil {
		return err
	}
	if why := u.Paused(); why != "" {
		return fmt.Errorf("%w: %s. Fix it, then run: lxcui-update resume", ErrPaused, why)
	}
	if len(u.cfg.Switches) == 0 {
		u.logf("nothing is switched on")
		return nil
	}
	pre, err := u.snapshot(ctx, "pre", 0)
	if err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	u.logf("  snapshot   pre #%d of /; /var/lib/incus, logs and the package cache are their own subvolumes", pre)
	ukiBefore := digest(u.path(UKI))

	kernel, applyErr := u.apply(ctx)
	if applyErr == nil {
		applyErr = u.check(ctx)
	}
	post, perr := u.snapshot(ctx, "post", pre)
	if perr != nil && applyErr == nil {
		applyErr = fmt.Errorf("snapshot: %w", perr)
	}
	if applyErr != nil {
		u.logf("  FAIL       %v", applyErr)
		if err := u.rollback(ctx, pre, post, ukiBefore); err != nil {
			return fmt.Errorf("%v; rollback also failed: %w", applyErr, err)
		}
		_ = writeFile(u.path(PausedFile), []byte(time.Now().UTC().Format(time.RFC3339)+" "+applyErr.Error()+"\n"))
		return fmt.Errorf("update rolled back and paused: %w", applyErr)
	}
	u.logf("  ok         every check passed")
	if kernel {
		switch {
		case u.cfg.Reboot == "tpm-only" && u.TPM:
			u.logf("  reboot     new kernel; the TPM unlocks the disk, so rebooting now")
			_, err := u.sh(ctx, "systemctl", "reboot")
			return err
		default:
			u.logf("  note       a new kernel is installed; it runs after the next reboot")
		}
	}
	return nil
}

func (u *Updater) apply(ctx context.Context) (kernel bool, err error) {
	if u.Mirrors != nil {
		if err := u.Mirrors(ctx); err != nil {
			return false, fmt.Errorf("mirror probe: %w", err)
		}
	}
	var held, fixes []pkgcheck.Hazard
	if u.on("arch") && u.Hazards != nil {
		hz, err := u.Hazards(ctx)
		if err != nil {
			return false, fmt.Errorf("package check: %w", err)
		}
		for _, h := range hz {
			if h.Fix == "" {
				held = append(held, h)
				u.logf("  arch       held back: %s; waiting for fixed packages", h.Text)
			} else {
				fixes = append(fixes, h)
			}
		}
	}
	if u.on("arch") && len(held) == 0 {
		args := []string{"-Syu", "--noconfirm"}
		var held []string
		for sw, pkg := range singlePackages {
			if !u.on(sw) {
				held = append(held, pkg)
			}
		}
		slices.Sort(held)
		if len(held) > 0 {
			args = append(args, "--ignore", strings.Join(held, ","))
			u.logf("  arch       holding back %s (switched off)", strings.Join(held, ", "))
		}
		before, err := u.sh(ctx, "pacman", "-Q")
		if err != nil {
			return false, err
		}
		if _, err := u.sh(ctx, "pacman", args...); err != nil {
			return false, err
		}
		for _, h := range fixes {
			if u.Fix == nil {
				return false, errors.New("package fix not wired")
			}
			u.logf("  arch       %s: installing the distro's %s", h.Text, h.Fix)
			if err := u.Fix(ctx, h); err != nil {
				return false, fmt.Errorf("fix %s: %w", h.Fix, err)
			}
		}
		if u.Kernel == nil {
			return false, errors.New("kernel update not wired")
		}
		if kernel, err = u.Kernel(ctx); err != nil {
			return false, fmt.Errorf("kernel: %w", err)
		}
		// A running incusd keeps the libraries it started with (sqlite,
		// cowsql, raft), so verify would pass on the old ones. Restart it
		// when packages changed, so verify proves the new ones load, and
		// an Incus that crashed on a broken pair comes back once fixed.
		after, err := u.sh(ctx, "pacman", "-Q")
		if err != nil {
			return kernel, err
		}
		if !bytes.Equal(after, before) {
			if _, err := u.sh(ctx, "systemctl", "restart", "incus.service"); err != nil {
				return kernel, fmt.Errorf("incus restart after package update: %w", err)
			}
			u.logf("  arch       packages changed; incus restarted")
		}
	} else if !u.on("arch") {
		for _, sw := range []string{"tailscale", "cloudflared"} {
			if u.on(sw) {
				if err := u.single(ctx, singlePackages[sw]); err != nil {
					return false, err
				}
			}
		}
	}
	if u.on("distro") {
		if u.Tools == nil {
			return kernel, errors.New("distro tools update not wired")
		}
		if err := u.Tools(ctx); err != nil {
			return kernel, fmt.Errorf("distro tools: %w", err)
		}
	}
	if u.on("lxc_ui") {
		if err := u.lxcui(ctx); err != nil {
			return kernel, err
		}
	}
	return kernel, nil
}

// single updates one package without moving the rest of the system: a
// private copy of the sync databases finds the newest version, and the
// package is installed only if it depends on nothing but glibc.
func (u *Updater) single(ctx context.Context, pkg string) error {
	tmp, err := PacmanDBDir(u.path("/var/tmp"), "lxcui-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.Symlink("/var/lib/pacman/local", filepath.Join(tmp, "local")); err != nil {
		return err
	}
	if _, err := u.sh(ctx, "pacman", "-Sy", "--dbpath", tmp, "--logfile", "/dev/null"); err != nil {
		return err
	}
	out, err := u.sh(ctx, "pacman", "-Sp", "--dbpath", tmp, "--nodeps", "--nodeps", pkg)
	if err != nil {
		return err
	}
	url := strings.TrimSpace(lastLine(out))
	if !strings.HasPrefix(url, "https://") {
		return fmt.Errorf("%s: no download URL from pacman", pkg)
	}
	info, err := u.sh(ctx, "pacman", "-Si", "--dbpath", tmp, pkg)
	if err != nil {
		return err
	}
	deps := field(info, "Depends On")
	if deps != "glibc" {
		return fmt.Errorf("%s depends on %q, not glibc alone; turn on the Arch switch to update it", pkg, deps)
	}
	if _, err := u.sh(ctx, "pacman", "-Sw", "--dbpath", tmp, "--nodeps", "--nodeps", "--noconfirm", pkg); err != nil {
		return err
	}
	file := filepath.Join("/var/cache/pacman/pkg", filepath.Base(url))
	_, err = u.sh(ctx, "pacman", "-U", "--noconfirm", "--needed", file)
	return err
}

// PacmanDBDir makes a private pacman database directory. pacman 7
// downloads as its unprivileged DownloadUser (alpm), which must be able to
// reach the directory's sync/ folder, so it is 0755, not MkdirTemp's 0700.
func PacmanDBDir(parent, prefix string) (string, error) {
	tmp, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return "", err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	return tmp, nil
}

var tagRE = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

// lxcui runs LXC UI's own upgrade, which verifies, restarts, runs verify and
// rolls itself back. It needs v0.3.0 or newer, the first release whose
// upgrades are signed and served from a post-quantum host.
func (u *Updater) lxcui(ctx context.Context) error {
	b, err := os.ReadFile(u.path(lxcuiRel))
	if err != nil {
		return err
	}
	tag := strings.TrimSpace(string(b))
	m := tagRE.FindStringSubmatch(tag)
	if m == nil {
		return fmt.Errorf("LXC UI release %q is not a tag", tag)
	}
	major, _ := strconv.Atoi(m[1])
	minor, _ := strconv.Atoi(m[2])
	if major == 0 && minor < 3 {
		u.logf("  lxc-ui     skipped: %s predates signed releases on a post-quantum host", tag)
		return nil
	}
	if out, err := u.sh(ctx, "/usr/local/sbin/lxc-uictl", "upgrade"); err != nil {
		return uictlFailed("upgrade", out, err)
	}
	return nil
}

var tallyRE = regexp.MustCompile(`\d+ passed, \d+ failed`)

// uictlFailed names what failed in an lxc-uictl run. lxc-uictl reports its
// checks on standard output and exits 1, so the error alone says only
// "exit status 1"; the reason recorded with a pause must name the checks.
func uictlFailed(cmd string, out []byte, err error) error {
	var fails []string
	tally := ""
	for _, l := range strings.Split(string(out), "\n") {
		t := strings.TrimSpace(l)
		if rest, ok := strings.CutPrefix(t, "FAIL"); ok && (rest == "" || rest[0] == ' ' || rest[0] == '\t') {
			if rest = strings.TrimSpace(rest); rest != "" {
				fails = append(fails, clip(rest, 200))
			}
		}
		if m := tallyRE.FindString(t); m != "" {
			tally = m
		}
	}
	hint := "run lxc-uictl " + cmd + " for details"
	if len(fails) == 0 {
		return fmt.Errorf("lxc-uictl %s failed (%v); %s", cmd, err, hint)
	}
	more := ""
	if len(fails) > 3 {
		more = fmt.Sprintf("; and %d more", len(fails)-3)
		fails = fails[:3]
	}
	if tally != "" {
		tally += "; "
	}
	return fmt.Errorf("lxc-uictl %s: %sFAIL %s%s; %s", cmd, tally, strings.Join(fails, "; FAIL "), more, hint)
}

// clip keeps one line of at most n bytes, cut at a rune boundary.
func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func (u *Updater) check(ctx context.Context) error {
	if out, err := u.sh(ctx, "/usr/local/sbin/lxc-uictl", "verify"); err != nil {
		return uictlFailed("verify", out, err)
	}
	if f := pqc.Failed(pqc.Check(ctx, u.R, u.Root)); len(f) > 0 {
		var m []string
		for _, r := range f {
			m = append(m, r.Name+": "+r.Err.Error())
		}
		return fmt.Errorf("post-quantum checks: %s", strings.Join(m, "; "))
	}
	pacnew, _ := filepath.Glob(u.path("/etc/*.pacnew"))
	more, _ := filepath.Glob(u.path("/etc/*/*.pacnew"))
	for _, p := range append(pacnew, more...) {
		u.logf("  config     %s reported, not merged", strings.TrimPrefix(p, u.Root))
	}
	return nil
}

func (u *Updater) snapshot(ctx context.Context, typ string, pre int) (int, error) {
	args := []string{"-c", "root", "create", "--type", typ, "--cleanup-algorithm", "number", "--print-number", "--description", "lxcui-update"}
	if typ == "post" {
		args = append(args, "--pre-number", strconv.Itoa(pre))
	}
	out, err := u.sh(ctx, "snapper", args...)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0, fmt.Errorf("snapper printed %q", out)
	}
	return n, nil
}

// rollback undoes every file change between the snapshots, puts back the
// previous UKI if the run replaced it (the ESP is outside the snapshots),
// and restarts the services.
func (u *Updater) rollback(ctx context.Context, pre, post int, ukiBefore string) error {
	if post == 0 {
		return errors.New("no post snapshot to roll back from")
	}
	if _, err := u.sh(ctx, "snapper", "-c", "root", "undochange", fmt.Sprintf("%d..%d", pre, post)); err != nil {
		return err
	}
	if ukiBefore != "" && digest(u.path(UKI)) != ukiBefore && digest(u.path(UKIPrevious)) == ukiBefore {
		b, err := os.ReadFile(u.path(UKIPrevious))
		if err != nil {
			return err
		}
		if err := writeFile(u.path(UKI), b); err != nil {
			return err
		}
	}
	if _, err := u.sh(ctx, "systemctl", "daemon-reload"); err != nil {
		return err
	}
	for _, s := range []string{"sshd.service", "tailscaled.service", "incus.service", "cloudflared-lxc-ui.service", "lxc-ui.service"} {
		_, _ = u.sh(ctx, "systemctl", "try-restart", s)
	}
	u.logf("  rollback   snapper undochange %d..%d, services restarted", pre, post)
	return nil
}

// Resume clears a pause.
func (u *Updater) Resume() error {
	err := os.Remove(u.path(PausedFile))
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

func digest(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return fmt.Sprintf("%x", h)
}

func writeFile(p string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o644)
}

func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	return lines[len(lines)-1]
}

func field(out []byte, name string) string {
	for _, l := range strings.Split(string(out), "\n") {
		k, v, ok := strings.Cut(l, ":")
		if ok && strings.TrimSpace(k) == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
