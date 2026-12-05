// Package pkgcheck checks that the Arch repositories carry versions of the
// packages the distro's security rules depend on.
package pkgcheck

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
)

// Minimums are the oldest acceptable versions. Tailscale 1.106 is the first
// with the ML-KEM-768 hybrid WireGuard handshake; OpenSSH 10.6p2 enables
// ssh-mldsa44-ed25519 and supports it for CA keys; LXC UI v0.3.0 talks to
// the Incus API only over hybrid ML-KEM TLS, which Incus 6.0 builds (Go
// 1.22/1.23 with tlsmlkem=0) cannot negotiate, so Incus must be 7.0 or newer.
var Minimums = map[string]string{
	"tailscale": "1.106",
	"openssh":   "10.6p2",
	"incus":     "7.0",
}

// Run runs a command and returns its standard output.
type Run func(ctx context.Context, name string, args ...string) ([]byte, error)

// Exec runs real commands.
func Exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	var out, errb bytes.Buffer
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/usr/sbin"}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

// Check refreshes the sync databases from the configured mirrors and
// compares each package's repository version with its minimum, using
// pacman's own vercmp. config is the pacman.conf to use.
func Check(ctx context.Context, run Run, config string) error {
	if _, err := run(ctx, "pacman", "--config", config, "-Sy", "--noconfirm"); err != nil {
		return fmt.Errorf("refreshing package databases: %w", err)
	}
	var problems []string
	for _, name := range []string{"openssh", "tailscale", "incus"} {
		out, err := run(ctx, "pacman", "--config", config, "-Si", name)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s is not in the repositories: %v", name, err))
			continue
		}
		v := field(out, "Version")
		if v == "" {
			problems = append(problems, name+": no version in pacman -Si output")
			continue
		}
		cmp, err := vercmp(ctx, run, v, Minimums[name])
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		if cmp < 0 {
			problems = append(problems, fmt.Sprintf("%s %s is older than %s", name, v, Minimums[name]))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%s", strings.Join(problems, "; "))
	}
	return nil
}

// field reads "Name : value" from pacman -Si output.
func field(out []byte, name string) string {
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok && strings.TrimSpace(k) == name {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// vercmp compares full package versions (epoch:version-rel) with the
// minimum, which has no release, so 1.106.4-1 >= 1.106.
func vercmp(ctx context.Context, run Run, have, min string) (int, error) {
	ver := have
	if i := strings.LastIndexByte(ver, '-'); i > 0 {
		ver = ver[:i]
	}
	out, err := run(ctx, "vercmp", ver, min)
	if err != nil {
		return 0, err
	}
	n, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil {
		return 0, fmt.Errorf("vercmp: %q", out)
	}
	return n, nil
}
