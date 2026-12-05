package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/sleek-inc/lxc-ui-distro/internal/firstboot"
	"github.com/sleek-inc/lxc-ui-distro/internal/pqc"
	"github.com/sleek-inc/lxc-ui-distro/internal/run"
)

func runFirstboot(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("firstboot", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	creds := os.Getenv("CREDENTIALS_DIRECTORY")
	if creds == "" {
		fmt.Fprintln(stderr, "firstboot: no CREDENTIALS_DIRECTORY; run it through lxcui-firstboot.service")
		return 1
	}
	f := &firstboot.FirstBoot{R: run.Exec{Log: stdout}, Root: "/", Creds: creds, Log: stdout}
	if err := f.Run(context.Background()); err != nil {
		fmt.Fprintf(stderr, "\n%v\nFirst boot runs again at the next boot. Logs: journalctl -u lxcui-firstboot\n", err)
		return 1
	}
	return 0
}

func runPQC(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if len(fs.Args()) > 0 && fs.Arg(0) != "check" {
		fmt.Fprintln(stderr, "usage: lxcui-pqc [check]")
		return 2
	}
	rs := pqc.Check(context.Background(), run.Exec{}, "/")
	for _, r := range rs {
		if r.Err != nil {
			fmt.Fprintf(stdout, "FAIL  %-13s %v\n", r.Name, r.Err)
		} else {
			fmt.Fprintf(stdout, "  ok  %s\n", r.Name)
		}
	}
	if len(pqc.Failed(rs)) > 0 {
		return 1
	}
	return 0
}
