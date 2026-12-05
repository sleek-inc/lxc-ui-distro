package main

import (
	"context"
	"encoding/json"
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
	"github.com/sleek-inc/lxc-ui-distro/internal/mirrors"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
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
	tmp, err := os.MkdirTemp("/var/tmp", "lxcui-check-")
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
	out, _ := ex.Run(ctx, run.Cmd{Name: "pacman", Args: []string{"-Qu", "--dbpath", tmp}})
	lines := strings.Fields(strings.TrimSpace(string(out)))
	if len(lines) == 0 {
		fmt.Fprintln(stdout, "  arch       up to date")
	} else {
		fmt.Fprintf(stdout, "  arch       %d package updates waiting:\n%s\n", strings.Count(strings.TrimSpace(string(out)), "\n")+1, indent(string(out)))
	}
	if b, err := os.ReadFile("/usr/local/share/lxc-ui/release"); err == nil {
		fmt.Fprintf(stdout, "  lxc-ui     %s installed\n", strings.TrimSpace(string(b)))
	}
	fmt.Fprintln(stdout, "  nothing installed; run lxcui-update run to apply what is switched on")
	return 0
}

func indent(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		b.WriteString("             " + l + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}
