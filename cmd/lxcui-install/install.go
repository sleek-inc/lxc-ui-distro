package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/sleek-inc/lxc-ui-distro/internal/tools"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/boot"
	"github.com/sleek-inc/lxc-ui-distro/internal/cloudflare"
	"github.com/sleek-inc/lxc-ui-distro/internal/console"
	"github.com/sleek-inc/lxc-ui-distro/internal/disk"
	"github.com/sleek-inc/lxc-ui-distro/internal/hw"
	"github.com/sleek-inc/lxc-ui-distro/internal/install"
	"github.com/sleek-inc/lxc-ui-distro/internal/kernel"
	"github.com/sleek-inc/lxc-ui-distro/internal/mirrors"
	"github.com/sleek-inc/lxc-ui-distro/internal/netcheck"
	"github.com/sleek-inc/lxc-ui-distro/internal/pkgcheck"
	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
	"github.com/sleek-inc/lxc-ui-distro/internal/release"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
	"github.com/sleek-inc/lxc-ui-distro/internal/sshkey"
	"github.com/sleek-inc/lxc-ui-distro/internal/validate"
)

// isoLabel is the live ISO's filesystem label, set at build time.
var isoLabel = "LXCUI"

// checkCloudflare checks the token against the console hostname. Only a
// vmtest build (vmtest.go) replaces it.
var checkCloudflare = func(ctx context.Context, token, host string) []error {
	_, errs := cloudflare.New(token).Check(ctx, host)
	return errs
}

type session struct {
	set      *answers.Set
	hw       hw.Info
	cands    []disk.Candidate
	plan     *disk.Plan
	report   *validate.Report
	con      *console.Console
	selected []mirrors.Mirror
}

func goArch() string { return runtime.GOARCH }

// prepare reads the answers, asks for what is missing, probes the machine and
// validates everything. Nothing is written to any disk.
func prepare(ctx context.Context, ci, cidata, tty string, stdout io.Writer) (*session, error) {
	s := &session{hw: hw.Detect("/")}
	s.set = answers.Merge(answers.Load(ci, cidata)...)
	var p answers.Prompter
	if tty != "" {
		if c, err := console.Open(tty); err == nil {
			s.con = c
			p = c
		}
	}
	s.set.Resolve(p, answers.ResolveOptions{TPM: s.hw.TPM2, Check: validate.Field})
	fmt.Fprintf(stdout, "lxcui-validate %s\n  source: %s\n", version, s.set.Describe())
	if err := liveNetwork(ctx, s.set); err != nil {
		fmt.Fprintf(stdout, "  note  could not apply the answers' network to the live system: %v\n", err)
	}

	out, err := (run.Exec{}).Run(ctx, run.Cmd{Name: "lsblk", Args: disk.LsblkArgs, Quiet: true})
	if err != nil {
		return nil, err
	}
	devs, err := disk.Parse(out)
	if err != nil {
		return nil, err
	}
	s.cands = disk.Evaluate(devs, disk.Facts{ISOLabel: isoLabel, SDCard: disk.SDCardFromSysfs("/")})

	env := validate.Env{
		Keys: sshkey.Checker{},
		HW:   s.hw,
		Disk: func(answer string, interactive bool) (string, error) {
			pl, err := disk.Choose(s.cands, answer, interactive, disk.Realpath)
			if err != nil {
				return "", err
			}
			s.plan = pl
			if pl.Disk == nil {
				return fmt.Sprintf("%d disks qualify; you will be asked which one", len(pl.Choices)), nil
			}
			return pl.Disk.Describe(), nil
		},
		Mirrors: func(ctx context.Context) (int, error) {
			sel, n, err := probeMirrors(ctx, liveCandidates(), 10)
			if err != nil {
				return 0, err
			}
			s.selected = sel
			var buf strings.Builder
			if err := mirrors.Render(&buf, sel, time.Now()); err != nil {
				return 0, err
			}
			// The live system's pacman and pacstrap use this list.
			return n, writeAtomic(mirrorlistFile, []byte(buf.String()), 0o644)
		},
		Packages: func(ctx context.Context) error {
			return pkgcheck.Check(ctx, pkgcheck.Exec, "/etc/pacman.conf")
		},
		Tunnel: func(ctx context.Context) error {
			return netcheck.QUICReachable(ctx, netcheck.TunnelEdges, netcheck.TunnelPort, 3*time.Second)
		},
		Cloudflare: checkCloudflare,
	}
	s.report = validate.Validate(ctx, s.set, env)
	s.report.Print(stdout)
	return s, nil
}

// liveCandidates is the mirror list the ISO carries: the pacman-mirrorlist
// package's own file, saved before the probe replaces mirrorlist.
func liveCandidates() string {
	if _, err := os.Stat(candidatesFile); err == nil {
		return candidatesFile
	}
	return mirrorlistFile + ".candidates"
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ci := fs.String("cloud-init", answers.CloudInitConfig, "cloud-config assembled by cloud-init")
	cidata := fs.String("cidata", answers.CIDATAMount, "mounted CIDATA filesystem")
	tty := fs.String("tty", "", "terminal for missing answers; empty never asks")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	s, err := prepare(context.Background(), *ci, *cidata, *tty, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "validate: %v\n", err)
		return 1
	}
	if !s.report.OK() {
		return 1
	}
	return 0
}

func runInstall(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("install", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ci := fs.String("cloud-init", answers.CloudInitConfig, "cloud-config assembled by cloud-init")
	cidata := fs.String("cidata", answers.CIDATAMount, "mounted CIDATA filesystem")
	tty := fs.String("tty", "/dev/tty", "terminal for questions and the erase confirmation")
	target := fs.String("target", "/mnt", "where the new system is mounted while it is built")
	lxcuiTag := fs.String("lxc-ui", "latest", "LXC UI release to install: latest, or a tag such as v0.3.0 (never older than v0.3.0)")
	copyTo := fs.String("copy-to", "", "also write all output here, such as the serial console; skipped if it cannot be opened")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// The local console alone: the recovery key is shown here and nowhere
	// else, since a cloud provider may keep the serial console's log.
	console := stdout
	if *copyTo != "" {
		if f, err := os.OpenFile(*copyTo, os.O_WRONLY, 0); err == nil {
			defer f.Close()
			stdout, stderr = io.MultiWriter(stdout, f), io.MultiWriter(stderr, f)
		}
	}
	// Everything shown is also kept, for the installed system's
	// /var/log/lxcui-install.log. No secret is ever printed.
	var logBuf bytes.Buffer
	stdout, stderr = io.MultiWriter(stdout, &logBuf), io.MultiWriter(stderr, &logBuf)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	s, err := prepare(ctx, *ci, *cidata, *tty, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	if !s.report.OK() {
		if s.set.Unattended {
			fmt.Fprintln(stdout, "  Unattended: no prompt. Fix the answers file and boot again.")
		}
		return 1
	}
	chosen, err := s.pickDisk(stdout)
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}

	// Which release keys to trust: the newest keyring the offline root has
	// signed, from this binary or the release site.
	keys, ring, err := (&release.Truster{HTTP: pqtls.Client(time.Minute), Warn: stderr}).Trust(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	if ring != nil {
		fmt.Fprintf(stdout, "  ok    keyring      serial %d: SLH-DSA-SHA2-256s and Ed25519 signatures of the offline root verified\n", ring.Serial)
	}
	rc, err := release.NewClient(keys)
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	tag := *lxcuiTag
	if tag == "latest" {
		if tag, err = rc.Latest(ctx); err != nil {
			fmt.Fprintf(stderr, "install: LXC UI release: %v\n", err)
			return 1
		}
	}
	rel, err := rc.Fetch(ctx, tag, goArch())
	if err != nil {
		fmt.Fprintf(stderr, "install: LXC UI %s: %v\n", tag, err)
		return 1
	}
	kit, err := rel.Kit()
	if err != nil {
		fmt.Fprintf(stderr, "install: LXC UI %s: %v\n", tag, err)
		return 1
	}
	fmt.Fprintf(stdout, "  ok    lxc-ui       %s: ML-DSA-87 and Ed25519 signatures, release line and every file verified\n", tag)

	kc, err := kernel.NewClient(keys)
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	ktag, err := kc.Latest(ctx)
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	kb, err := kc.Fetch(ctx, ktag, "")
	if err != nil {
		fmt.Fprintf(stderr, "install: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "  ok    kernel       %s (build %s): ML-DSA-87 and Ed25519 signatures, release line and package verified\n", kb.Version, kb.Tag)

	fixes, err := fetchFixes(ctx, keys, stdout)
	if err != nil {
		fmt.Fprintf(stderr, "install: %v; nothing was written\n", err)
		return 1
	}

	if err := s.confirm(ctx, chosen, stdout); err != nil {
		fmt.Fprintf(stderr, "install: %v; nothing was written\n", err)
		return 1
	}

	a := s.set.Answers()
	self, _ := os.Executable()
	in := &install.Installer{
		R:                run.Exec{Log: stdout},
		Target:           *target,
		Arch:             goArch(),
		A:                a,
		Disk:             chosen.Path,
		Unlock:           s.report.Unlock,
		SB:               s.report.SecureBoot,
		Rel:              rel,
		Kit:              kit,
		Kernel:           kb,
		Fixes:            fixes,
		Keyring:          ring,
		Self:             self,
		MirrorCandidates: liveCandidates(),
		Log:              stdout,
	}
	if err := in.Run(ctx); err != nil {
		fmt.Fprintf(stderr, "\ninstall failed: %v\n", err)
		return 1
	}
	if in.RecoveryKey != "" {
		fmt.Fprintf(stdout, "\nThe disk recovery key is shown on the local console (tty1) only, not on the serial console or in the install log.\n")
	}
	// The log is written before the recovery key is shown, so it never
	// holds the key.
	if err := writeInstallLog(*target, logBuf.Bytes()); err != nil {
		fmt.Fprintf(stderr, "warning: install log: %v\n", err)
	}
	if in.RecoveryKey != "" {
		fmt.Fprintf(console, "\nDisk recovery key, shown once. Write it down; it unlocks the disk if the %s fails:\n\n    %s\n\n",
			unlockName(s.report.Unlock), in.RecoveryKey)
	}
	// cloud-init's NoCloud source reads the same CIDATA file, so the
	// answers may be credited to cloud-init; blank the file whenever it
	// exists.
	cidataFile := filepath.Join(*cidata, "user-data")
	if _, err := os.Stat(cidataFile); err == nil {
		keysErr, err := blankCIDATA(ctx, cidataFile, *target)
		if err != nil {
			fmt.Fprintf(stderr, "warning: could not remove the secrets from %s: %v. Delete that file now.\n", cidataFile, err)
		} else {
			fmt.Fprintf(stdout, "  ok    secrets removed from %s\n", cidataFile)
		}
		if keysErr != nil {
			fmt.Fprintf(stderr, "warning: could not copy the SSH host keys to CIDATA: %v\n", keysErr)
		} else if err == nil {
			fmt.Fprintln(stdout, "  ok    SSH host public keys copied to CIDATA, to pin before the first SSH connection")
		}
	} else if s.set.Unattended {
		fmt.Fprintln(stdout, "  note  the answers came from cloud-init metadata, which this machine cannot wipe:")
		fmt.Fprintln(stdout, "        revoke the Cloudflare token after first boot and change the disk passphrase.")
	}
	ex := run.Exec{Log: stdout}
	_, _ = ex.Run(ctx, run.Cmd{Name: "umount", Args: []string{"-R", *target}})
	_, _ = ex.Run(ctx, run.Cmd{Name: "cryptsetup", Args: []string{"close", disk.MapperName}})
	fmt.Fprintln(stdout, "\nInstalled. Remove the install medium; first boot finishes the setup.")
	fmt.Fprintf(stdout, "Docs: %s (the official LXC UI website)\n", website)
	if s.set.Unattended {
		_, _ = ex.Run(ctx, run.Cmd{Name: "systemctl", Args: []string{"reboot"}})
	}
	return 0
}

// InstallLog is where the installed system keeps the installer's output.
const InstallLog = "/var/log/lxcui-install.log"

func writeInstallLog(target string, b []byte) error {
	p := filepath.Join(target, InstallLog)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	return os.WriteFile(p, b, 0o600)
}

func unlockName(u string) string {
	if u == boot.UnlockTPM2 {
		return "TPM"
	}
	return "passphrase"
}

// pickDisk returns the chosen disk, asking when the plan has a choice.
func (s *session) pickDisk(stdout io.Writer) (*disk.Candidate, error) {
	if s.plan == nil {
		return nil, errors.New("no disk plan")
	}
	if s.plan.Disk != nil {
		return s.plan.Disk, nil
	}
	if s.con == nil {
		return nil, errors.New("several disks qualify and there is no console to ask on")
	}
	fmt.Fprintln(stdout, "\nMore than one disk can take the system:")
	for i, c := range s.plan.Choices {
		warn := ""
		if c.External {
			warn = "  (" + c.Why + ": unplugging it stops the system)"
		}
		fmt.Fprintf(stdout, "  %d) %s%s\n", i+1, c.Describe(), warn)
	}
	for {
		f := answers.Field{Path: "disk", Prompt: "Disk number"}
		text, _, err := s.con.Ask(f, "")
		if err != nil {
			return nil, err
		}
		n, err := strconv.Atoi(strings.TrimSpace(text))
		if err == nil && n >= 1 && n <= len(s.plan.Choices) {
			return &s.plan.Choices[n-1], nil
		}
		s.con.Tell("type one of the numbers above")
	}
}

// confirm asks for "erase" interactively; unattended, it shows the disk for
// 10 seconds and any key stops the install.
func (s *session) confirm(ctx context.Context, c *disk.Candidate, stdout io.Writer) error {
	fmt.Fprintf(stdout, "\nThe install erases %s.\n", c.Describe())
	for _, id := range disk.ByIDNames("/dev/disk/by-id", c.Path) {
		fmt.Fprintf(stdout, "  also known as %s\n", id)
	}
	if !s.set.Unattended {
		if s.con == nil {
			return errors.New("no console to confirm on")
		}
		text, _, err := s.con.Ask(answers.Field{Path: "confirm", Prompt: "Type erase to continue"}, "")
		if err != nil {
			return err
		}
		if strings.TrimSpace(text) != "erase" {
			return errors.New("not confirmed")
		}
		return nil
	}
	fmt.Fprintln(stdout, "Unattended: starting in 10 seconds. Press Enter to stop.")
	if tty, err := os.Open("/dev/tty"); err == nil {
		defer tty.Close()
		pressed := make(chan struct{}, 1)
		go func() {
			if _, err := bufio.NewReader(tty).ReadByte(); err == nil {
				pressed <- struct{}{}
			}
		}()
		select {
		case <-pressed:
			return errors.New("stopped at the console")
		case <-time.After(10 * time.Second):
		case <-ctx.Done():
			return ctx.Err()
		}
	} else {
		time.Sleep(10 * time.Second)
	}
	return nil
}

// blankCIDATA remounts the CIDATA filesystem writable, removes the
// secrets from its user-data and copies the new system's public SSH host
// keys beside it. The second error is the host keys'.
func blankCIDATA(ctx context.Context, path, target string) (keysErr, err error) {
	ex := run.Exec{}
	if _, err := ex.Run(ctx, run.Cmd{Name: "mount", Args: []string{"-o", "remount,rw", answers.CIDATAMount}}); err != nil {
		return err, err
	}
	defer ex.Run(ctx, run.Cmd{Name: "mount", Args: []string{"-o", "remount,ro", answers.CIDATAMount}}) //nolint:errcheck
	err = install.BlankSecrets(path)
	keysErr = install.CopyHostKeys(target, filepath.Dir(path))
	if _, serr := ex.Run(ctx, run.Cmd{Name: "sync"}); err == nil {
		err = serr
	}
	return keysErr, err
}

// liveNetwork gives the live system the answers' static network, so the
// probes can reach the internet on a network without DHCP. DHCP is the live
// system's default already.
func liveNetwork(ctx context.Context, set *answers.Set) error {
	if set.Get("network.mode") != "static" {
		return nil
	}
	n := set.Answers().Network
	if validate.Field(&answers.Value{Field: answers.Field{Path: "network.address"}, Text: n.Address}) != nil {
		return nil // reported by Validate
	}
	conf, err := boot.NetworkFile(n)
	if err != nil {
		return err
	}
	if err := writeAtomic("/run/systemd/network/10-lxcui.network", []byte(conf), 0o644); err != nil {
		return err
	}
	ex := run.Exec{}
	if _, err := ex.Run(ctx, run.Cmd{Name: "networkctl", Args: []string{"reload"}}); err != nil {
		return err
	}
	_, err = ex.Run(ctx, run.Cmd{Name: "/usr/lib/systemd/systemd-networkd-wait-online", Args: []string{"--timeout=30"}})
	return err
}

// fetchFixes downloads, before the disk is touched, the distro's fixed
// packages for known breakages the mirrors offer now (Validate refreshed the
// live system's databases). They come from this installer's own release, or
// the latest one for a build that is not a release.
func fetchFixes(ctx context.Context, keys release.KeySet, stdout io.Writer) ([]install.Package, error) {
	hz, err := pkgcheck.Hazards(ctx, pkgcheck.Exec, "--config", "/etc/pacman.conf")
	if err != nil {
		return nil, err
	}
	var out []install.Package
	for _, h := range hz {
		if h.Fix == "" {
			return nil, fmt.Errorf("%s, and the distro has no fix for it", h.Text)
		}
		tc, err := tools.NewClient(keys)
		if err != nil {
			return nil, err
		}
		tag := version
		if _, err := tools.ParseTag(tag); err != nil {
			if tag, err = tc.Latest(ctx); err != nil {
				return nil, err
			}
		}
		data, err := tc.Package(ctx, tag, h.Fix)
		if err != nil {
			return nil, err
		}
		fmt.Fprintf(stdout, "  ok    fix          %s from %s: signatures and package verified (%s)\n", h.Fix, tag, h.Text)
		out = append(out, install.Package{File: h.Fix, Data: data, Why: h.Text})
	}
	return out, nil
}
