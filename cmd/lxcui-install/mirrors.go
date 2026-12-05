package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/mirrors"
)

// Paths of the mirror files.
const (
	// candidatesFile holds every mirror from the pacman-mirrorlist
	// package. The package's own file, /etc/pacman.d/mirrorlist, is
	// replaced by the probe's output, so a newer package arrives as
	// mirrorlist.pacnew and is moved here.
	candidatesFile = "/usr/share/lxcui/mirrorlist.candidates"
	pacnewFile     = "/etc/pacman.d/mirrorlist.pacnew"
	mirrorlistFile = "/etc/pacman.d/mirrorlist"
)

func runMirrors(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mirrors", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cands := fs.String("candidates", candidatesFile, "every mirror, in pacman-mirrorlist format")
	pacnew := fs.String("pacnew", pacnewFile, "a newer package mirrorlist to adopt as candidates")
	out := fs.String("out", mirrorlistFile, "mirrorlist to write; - for standard output")
	n := fs.Int("n", 10, "mirrors to list, not counting the fallback")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if err := adoptPacnew(*pacnew, *cands); err != nil {
		fmt.Fprintf(stderr, "mirrors: %v\n", err)
		return 1
	}
	got, total, err := probeMirrors(context.Background(), *cands, *n)
	if err != nil {
		fmt.Fprintf(stderr, "mirrors: %v\n", err)
		return 1
	}
	var buf bytes.Buffer
	if err := mirrors.Render(&buf, got, time.Now()); err != nil {
		fmt.Fprintf(stderr, "mirrors: %v\n", err)
		return 1
	}
	if *out == "-" {
		_, _ = stdout.Write(buf.Bytes())
	} else if err := writeAtomic(*out, buf.Bytes(), 0o644); err != nil {
		fmt.Fprintf(stderr, "mirrors: %v\n", err)
		return 1
	}
	fmt.Fprintf(stderr, "mirrors: %d of %d candidates passed the hybrid TLS probe and are synced; listed %d\n", total, countCandidates(*cands), len(got))
	return 0
}

// probeMirrors returns the selected mirrors and how many passed in all.
func probeMirrors(ctx context.Context, cands string, n int) ([]mirrors.Mirror, int, error) {
	f, err := os.Open(cands)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	ms, err := mirrors.Candidates(f)
	if err != nil {
		return nil, 0, err
	}
	probed := mirrors.NewProber().Probe(ctx, mirrors.WithFallback(ms))
	all := mirrors.Select(probed, len(probed))
	if len(all) == 0 {
		return nil, 0, errors.New("no mirror completed a hybrid post-quantum handshake and is synced; nothing written")
	}
	return mirrors.Select(probed, n), len(all), nil
}

func countCandidates(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	ms, _ := mirrors.Candidates(f)
	return len(mirrors.WithFallback(ms))
}

func adoptPacnew(pacnew, cands string) error {
	b, err := os.ReadFile(pacnew)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := writeAtomic(cands, b, 0o644); err != nil {
		return err
	}
	return os.Remove(pacnew)
}

// writeAtomic replaces path with data, so a reader never sees half a file.
func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
