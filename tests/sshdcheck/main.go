// Command sshdcheck reads `sshd -T` output on standard input and fails if it
// does not match the distro's SSH policy.
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/sleek-inc/lxc-ui-distro/internal/sysconf"
)

func main() {
	b, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	diffs := sysconf.CheckSSHD(b)
	for _, d := range diffs {
		fmt.Fprintln(os.Stderr, "FAIL", d)
	}
	if len(diffs) > 0 {
		os.Exit(1)
	}
}
