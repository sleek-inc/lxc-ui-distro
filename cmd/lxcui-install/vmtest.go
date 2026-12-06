//go:build vmtest

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// A vmtest build exists only to test the install path in a VM with dummy
// secrets: it accepts any well-formed Cloudflare token without asking
// Cloudflare. It refuses to run outside a VM, and its version says vmtest.
// Release ISOs are never built with this tag.
func init() {
	version += "-vmtest"
	out, err := exec.Command("systemd-detect-virt", "--vm").Output()
	if err != nil || strings.TrimSpace(string(out)) == "none" {
		fmt.Fprintln(os.Stderr, "lxcui-install: this vmtest build runs only in a virtual machine")
		os.Exit(1)
	}
	checkCloudflare = func(context.Context, string, string) []error {
		fmt.Fprintln(os.Stderr, "  VMTEST: the Cloudflare token was not checked")
		return nil
	}
}
