package update

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/sleek-inc/lxc-ui-distro/internal/install"
	"github.com/sleek-inc/lxc-ui-distro/internal/pkgcheck"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
	"github.com/sleek-inc/lxc-ui-distro/internal/sysconf"
)

const sshdT = `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
HostKeyAlgorithms ssh-mldsa44-ed25519
PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519
CASignatureAlgorithms ssh-mldsa44-ed25519
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
AuthenticationMethods publickey
HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key
`

func system(t *testing.T, switches []string, reboot string) string {
	root := t.TempDir()
	w := func(p, s string) {
		full := filepath.Join(root, p)
		_ = os.MkdirAll(filepath.Dir(full), 0o755)
		if err := os.WriteFile(full, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b, _ := json.Marshal(install.UpdatesConfig{Switches: switches, Window: "Sun 03:00", Reboot: reboot})
	w(ConfigFile, string(b))
	w("/etc/ssh/ssh_host_mldsa44_ed25519_key", "k")
	w("/etc/cloudflared/config.yml", "protocol: quic\npost-quantum: true\n")
	w(lxcuiRel, "v0.3.0\n")
	w(UKI, "uki-old")
	if err := sysconf.Write(root); err != nil {
		t.Fatal(err)
	}
	return root
}

func recorder() *run.Recorder {
	return &run.Recorder{Outputs: map[string]string{
		"sshd -T": sshdT,
		"snapper -c root create --type pre --cleanup-algorithm number --print-number --description lxcui-update":                  "41\n",
		"snapper -c root create --type post --cleanup-algorithm number --print-number --description lxcui-update --pre-number 41": "42\n",
	}, Errors: map[string]error{}}
}

func TestRunArchHoldsSwitchedOffPackages(t *testing.T) {
	root := system(t, []string{"arch", "tailscale", "lxc_ui"}, "never")
	rec := recorder()
	u := &Updater{R: rec, Root: root, Kernel: noKernel}
	if err := u.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rec.Lines(), "\n")
	for _, want := range []string{"pacman -Syu --noconfirm --ignore cloudflared", "/usr/local/sbin/lxc-uictl upgrade", "/usr/local/sbin/lxc-uictl verify"} {
		if !strings.Contains(all, want) {
			t.Errorf("missing %q in\n%s", want, all)
		}
	}
	if strings.Contains(all, "undochange") || strings.Contains(all, "reboot") {
		t.Error("rolled back or rebooted on success")
	}
	if strings.Contains(all, "systemctl restart incus.service") {
		t.Error("restarted incus although no package changed")
	}
}

func TestFailureRollsBackAndPauses(t *testing.T) {
	root := system(t, []string{"arch"}, "never")
	rec := recorder()
	rec.Errors["/usr/local/sbin/lxc-uictl verify"] = errors.New("/usr/local/sbin/lxc-uictl verify: exit status 1")
	rec.Outputs["/usr/local/sbin/lxc-uictl verify"] = verifyOut
	u := &Updater{R: rec, Root: root, Kernel: func(context.Context) (bool, error) { return true, nil }}
	err := u.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("got %v", err)
	}
	want := "lxc-uictl verify: 18 passed, 1 failed; FAIL edge listeners: tcp 0.0.0.0:5355 held by systemd-resolved; run lxc-uictl verify for details"
	if why := u.Paused(); !strings.HasSuffix(why, " "+want) || strings.Contains(why, "\n") {
		t.Fatalf("pause reason %q, want it to end with %q", why, want)
	}
	if !strings.Contains(strings.Join(rec.Lines(), "\n"), "snapper -c root undochange 41..42") {
		t.Error("no undochange")
	}
	if u.Paused() == "" {
		t.Fatal("not paused")
	}
	if err := u.Run(context.Background()); !errors.Is(err, ErrPaused) {
		t.Fatalf("second run while paused: %v", err)
	}
	if err := u.Resume(); err != nil || u.Paused() != "" {
		t.Fatal("resume")
	}
}

func TestRollbackRestoresUKI(t *testing.T) {
	root := system(t, []string{"arch"}, "never")
	rec := recorder()
	rec.Errors["/usr/local/sbin/lxc-uictl verify"] = errors.New("fail")
	u := &Updater{R: rec, Root: root, Kernel: noKernel}
	before := digest(filepath.Join(root, UKI))
	// Simulate the pacman hook and mkinitcpio during the run.
	u.Mirrors = func(context.Context) error {
		_ = os.WriteFile(filepath.Join(root, UKIPrevious), []byte("uki-old"), 0o644)
		return os.WriteFile(filepath.Join(root, UKI), []byte("uki-new"), 0o644)
	}
	_ = u.Run(context.Background())
	if digest(filepath.Join(root, UKI)) != before {
		t.Error("UKI not restored after rollback")
	}
}

func TestTailscaleAloneUsesSinglePackagePath(t *testing.T) {
	root := system(t, []string{"tailscale"}, "never")
	_ = os.MkdirAll(filepath.Join(root, "/var/tmp"), 0o755)
	rec := &run.Recorder{Outputs: map[string]string{}, Errors: map[string]error{}}
	for k, v := range recorder().Outputs {
		rec.Outputs[k] = v
	}
	u := &Updater{R: rec, Root: root, Kernel: noKernel}
	// Outputs for commands with a temp dir in them are matched by prefix
	// below, so wrap the recorder.
	w := &prefixRunner{rec: rec, prefix: map[string]string{
		"pacman -Sp ": "https://mirror.example/extra/os/x86_64/tailscale-1.106.5-1-x86_64.pkg.tar.zst\n",
		"pacman -Si ": "Name : tailscale\nDepends On : glibc\n",
	}}
	u.R = w
	if err := u.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rec.Lines(), "\n")
	if strings.Contains(all, "-Syu") || !strings.Contains(all, "pacman -U --noconfirm --needed /var/cache/pacman/pkg/tailscale-1.106.5-1-x86_64.pkg.tar.zst") {
		t.Errorf("commands:\n%s", all)
	}
}

type prefixRunner struct {
	rec    *run.Recorder
	prefix map[string]string
}

func (p *prefixRunner) Run(ctx context.Context, c run.Cmd) ([]byte, error) {
	out, err := p.rec.Run(ctx, c)
	for k, v := range p.prefix {
		if strings.HasPrefix(c.String(), k) {
			return []byte(v), err
		}
	}
	return out, err
}

func TestKernelRebootOnlyWithTPM(t *testing.T) {
	for _, tc := range []struct {
		tpm    bool
		reboot string
		want   bool
	}{{true, "tpm-only", true}, {false, "tpm-only", false}, {true, "never", false}} {
		root := system(t, []string{"arch"}, tc.reboot)
		rec := recorder()
		u := &Updater{R: rec, Root: root, TPM: tc.tpm, Kernel: func(context.Context) (bool, error) { return true, nil }}
		if err := u.Run(context.Background()); err != nil {
			t.Fatal(err)
		}
		got := strings.Contains(strings.Join(rec.Lines(), "\n"), "systemctl reboot")
		if got != tc.want {
			t.Errorf("tpm=%v reboot=%s: rebooted=%v", tc.tpm, tc.reboot, got)
		}
	}
}

type countRunner struct {
	rec *run.Recorder
	f   func(run.Cmd) string
}

func (c *countRunner) Run(ctx context.Context, cmd run.Cmd) ([]byte, error) {
	out, err := c.rec.Run(ctx, cmd)
	if s := c.f(cmd); s != "" {
		return []byte(s), err
	}
	return out, err
}

func TestOldLXCUISkipped(t *testing.T) {
	root := system(t, []string{"lxc_ui"}, "never")
	_ = os.WriteFile(filepath.Join(root, lxcuiRel), []byte("v0.2.3\n"), 0o644)
	rec := recorder()
	if err := (&Updater{R: rec, Root: root, Kernel: noKernel}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(rec.Lines(), "\n"), "upgrade") {
		t.Error("upgraded an unsigned-era release")
	}
}

func noKernel(context.Context) (bool, error) { return false, nil }

func TestKernelFailureRollsBack(t *testing.T) {
	root := system(t, []string{"arch"}, "never")
	rec := recorder()
	u := &Updater{R: rec, Root: root, Kernel: func(context.Context) (bool, error) {
		return false, errors.New("SHA256SUMS: ML-DSA-87 signature invalid")
	}}
	err := u.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "kernel: SHA256SUMS") || u.Paused() == "" {
		t.Fatalf("got %v, paused %q", err, u.Paused())
	}
}

func TestDistroToolsBeforeLXCUI(t *testing.T) {
	root := system(t, []string{"distro", "lxc_ui"}, "never")
	rec := recorder()
	var order []string
	u := &Updater{R: rec, Root: root, Kernel: noKernel, Tools: func(context.Context) error {
		order = append(order, "tools")
		if strings.Contains(strings.Join(rec.Lines(), "\n"), "lxc-uictl upgrade") {
			t.Error("LXC UI upgraded before the distro tools")
		}
		return nil
	}}
	if err := u.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(order) != 1 || !strings.Contains(strings.Join(rec.Lines(), "\n"), "lxc-uictl upgrade") {
		t.Fatalf("tools ran %d times; commands: %v", len(order), rec.Lines())
	}
}

func TestDistroToolsFailureRollsBack(t *testing.T) {
	root := system(t, []string{"distro"}, "never")
	rec := recorder()
	u := &Updater{R: rec, Root: root, Kernel: noKernel, Tools: func(context.Context) error {
		return errors.New("SHA256SUMS: Ed25519 signature invalid")
	}}
	err := u.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "distro tools: SHA256SUMS") || u.Paused() == "" {
		t.Fatalf("got %v, paused %q", err, u.Paused())
	}
	if !strings.Contains(strings.Join(rec.Lines(), "\n"), "undochange") {
		t.Errorf("no rollback: %v", rec.Lines())
	}
}

func TestDistroToolsNotWired(t *testing.T) {
	root := system(t, []string{"distro"}, "never")
	if err := (&Updater{R: recorder(), Root: root, Kernel: noKernel}).Run(context.Background()); err == nil {
		t.Fatal("ran with the distro switch on and nothing to update it")
	}
}

// pacman 7 downloads as DownloadUser alpm, which must reach sync/ in the
// private database directory.
func TestPacmanDBDirIsReachable(t *testing.T) {
	dir, err := PacmanDBDir(t.TempDir(), "lxcui-test-")
	if err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v, want 0755", fi.Mode().Perm())
	}
}

// verifyOut is what lxc-uictl verify prints, on standard output, when one
// check fails.
const verifyOut = `host
  ok    kernel
  ok    apparmor
edge
  FAIL  edge listeners: tcp 0.0.0.0:5355 held by systemd-resolved
  ok    tunnel

host          2/2
edge          1/2
18 passed, 1 failed
`

func TestUictlFailedNamesTheChecks(t *testing.T) {
	exit := errors.New("/usr/local/sbin/lxc-uictl verify: exit status 1")
	long := strings.Repeat("é", 150)
	many := "  FAIL  a: 1\n  FAIL  b: 2\n  FAIL  c: 3\n  FAIL  d: " + long + "\n  FAIL  e: 5\n15 passed, 5 failed\n"
	upgrade := "fetch         v0.4.1\nFAIL          verification failed after the upgrade (18 passed, 1 failed; newly failing: kit files)\nrollback      v0.4.0 restored\n"
	for _, c := range []struct {
		name, cmd, out, want string
	}{
		{"one", "verify", verifyOut, "lxc-uictl verify: 18 passed, 1 failed; FAIL edge listeners: tcp 0.0.0.0:5355 held by systemd-resolved; run lxc-uictl verify for details"},
		{"many", "verify", many, "lxc-uictl verify: 15 passed, 5 failed; FAIL a: 1; FAIL b: 2; FAIL c: 3; and 2 more; run lxc-uictl verify for details"},
		{"no output", "verify", "", "lxc-uictl verify failed (/usr/local/sbin/lxc-uictl verify: exit status 1); run lxc-uictl verify for details"},
		{"FAILED is not FAIL", "verify", "FAILED to connect\n", "lxc-uictl verify failed (/usr/local/sbin/lxc-uictl verify: exit status 1); run lxc-uictl verify for details"},
		{"upgrade", "upgrade", upgrade, "lxc-uictl upgrade: 18 passed, 1 failed; FAIL verification failed after the upgrade (18 passed, 1 failed; newly failing: kit files); run lxc-uictl upgrade for details"},
	} {
		got := uictlFailed(c.cmd, []byte(c.out), exit).Error()
		if got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
	got := uictlFailed("verify", []byte("  FAIL  d: "+long+"\n"), exit).Error()
	if !utf8.ValidString(got) || strings.Contains(got, long) || !strings.Contains(got, "…") {
		t.Errorf("long detail not clipped cleanly: %q", got)
	}
}

func TestLXCUIUpgradeFailureNamesTheCheck(t *testing.T) {
	root := system(t, []string{"lxc_ui"}, "never")
	rec := recorder()
	rec.Errors["/usr/local/sbin/lxc-uictl upgrade"] = errors.New("/usr/local/sbin/lxc-uictl upgrade: exit status 1")
	rec.Outputs["/usr/local/sbin/lxc-uictl upgrade"] = "FAIL          verification failed after the upgrade (18 passed, 1 failed; newly failing: kit files)\n"
	u := &Updater{R: rec, Root: root, Kernel: noKernel}
	if err := u.Run(context.Background()); err == nil {
		t.Fatal("upgrade failure not reported")
	}
	if why := u.Paused(); !strings.Contains(why, "newly failing: kit files") {
		t.Fatalf("pause reason %q does not name the check", why)
	}
}

func TestKnownBreakageHoldsArch(t *testing.T) {
	root := system(t, []string{"arch", "lxc_ui"}, "never")
	rec := recorder()
	kernelRan := false
	u := &Updater{R: rec, Root: root,
		Kernel: func(context.Context) (bool, error) { kernelRan = true; return false, nil },
		Hazards: func(context.Context) ([]pkgcheck.Hazard, error) {
			return []pkgcheck.Hazard{{Text: "sqlite 3.55.0-1 with cowsql 1.15.9-1: Incus cannot start"}}, nil
		},
	}
	var log strings.Builder
	u.Log = &log
	if err := u.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	all := strings.Join(rec.Lines(), "\n")
	if strings.Contains(all, "pacman -Syu") || kernelRan {
		t.Error("Arch or kernel updated despite a known breakage")
	}
	if !strings.Contains(all, "lxc-uictl upgrade") {
		t.Error("other switches should still run")
	}
	if !strings.Contains(log.String(), "held back: sqlite 3.55.0-1") || u.Paused() != "" {
		t.Errorf("log %q, paused %q", log.String(), u.Paused())
	}
}

func TestHazardCheckFailureRollsBack(t *testing.T) {
	root := system(t, []string{"arch"}, "never")
	u := &Updater{R: recorder(), Root: root, Kernel: noKernel,
		Hazards: func(context.Context) ([]pkgcheck.Hazard, error) { return nil, errors.New("pacman -Sy: no mirror") }}
	if err := u.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "package check") || u.Paused() == "" {
		t.Fatalf("got %v, paused %q", err, u.Paused())
	}
}

func TestKnownBreakageWithFix(t *testing.T) {
	root := system(t, []string{"arch"}, "never")
	rec := recorder()
	var order []string
	u := &Updater{R: rec, Root: root,
		Kernel: func(context.Context) (bool, error) { order = append(order, "kernel"); return false, nil },
		Hazards: func(context.Context) ([]pkgcheck.Hazard, error) {
			return []pkgcheck.Hazard{{Text: "sqlite 3.55.0-1 with cowsql 1.15.9-1: Incus cannot start", Fix: pkgcheck.FixCowsql}}, nil
		},
		Fix: func(_ context.Context, h pkgcheck.Hazard) error {
			if !strings.Contains(strings.Join(rec.Lines(), "\n"), "pacman -Syu") {
				t.Error("fix before pacman -Syu")
			}
			order = append(order, "fix "+h.Fix)
			rec.Outputs["pacman -Q"] = "cowsql 1.15.9-1.1\nsqlite 3.55.0-1\n"
			return nil
		},
	}
	rec.Outputs["pacman -Q"] = "cowsql 1.15.9-1\nsqlite 3.54.1-1\n"
	if err := u.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "fix "+pkgcheck.FixCowsql+",kernel" {
		t.Fatalf("order %v", order)
	}
	// Incus restarts on the new libraries before verify checks it.
	all := strings.Join(rec.Lines(), "\n")
	restart, verify := strings.Index(all, "systemctl restart incus.service"), strings.Index(all, "lxc-uictl verify")
	if restart < 0 || verify < restart {
		t.Fatalf("want incus restarted before verify:\n%s", all)
	}
	// An Incus that will not start on them fails the run, which rolls back.
	root = system(t, []string{"arch"}, "never")
	rec3 := recorder()
	rec3.Errors["systemctl restart incus.service"] = errors.New("exit status 1")
	u3 := &Updater{R: rec3, Root: root, Kernel: noKernel, Hazards: u.Hazards,
		Fix: func(context.Context, pkgcheck.Hazard) error { rec3.Outputs["pacman -Q"] = "changed\n"; return nil }}
	if err := u3.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "incus restart") || u3.Paused() == "" {
		t.Fatalf("got %v, paused %q", err, u3.Paused())
	}
	// A failed fix fails the run, which rolls back.
	root = system(t, []string{"arch"}, "never")
	u2 := &Updater{R: recorder(), Root: root, Kernel: noKernel, Hazards: u.Hazards,
		Fix: func(context.Context, pkgcheck.Hazard) error { return errors.New("SHA256SUMS lists no cowsql") }}
	if err := u2.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "fix cowsql") || u2.Paused() == "" {
		t.Fatalf("got %v, paused %q", err, u2.Paused())
	}
}
