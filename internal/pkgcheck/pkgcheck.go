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

// Breakage is a pair of repository versions known to break the system: Pkg
// at From or newer together with With at Upto or older.
type Breakage struct {
	Pkg, From  string
	With, Upto string
	Why        string
	// Fix, when set, is a package file in the distro's signed release that
	// replaces With with a fixed build. Its version sits between Upto and
	// Arch's next release, so pacman moves to Arch's own fix by itself.
	Fix string
}

// Hazard is one known breakage that the repositories' versions match.
type Hazard struct {
	Text string
	// Fix is the replacement package file, or "" when there is none and
	// the install or update must wait.
	Fix string
}

// Broken lists the known breakages. With a Fix, the installer and the
// updater install the fixed package; without one, Validate stops an install
// and the updater holds Arch updates back. Either way no machine is left
// with an Incus that cannot start.
var Broken = []Breakage{
	// Arch moved sqlite to 3.55.0 on 2026-12-09; with cowsql 1.15.9 incusd
	// aborts at start in vfsWalWrite (Assertion 'frame != NULL'). Seen on
	// a fresh install; sqlite 3.54.1 with the same cowsql starts fine.
	// Upto names the release, so Arch's 1.15.9-2 with the upstream fix
	// (cowsql PR, page written before its frame header) lifts the hold.
	{Pkg: "sqlite", From: "3.55.0", With: "cowsql", Upto: "1.15.9-1",
		Why: "Incus cannot start: incusd aborts in cowsql (vfsWalWrite assertion)",
		// Arch's cowsql with cowsql/cowsql#50, built and signed by the
		// distro release (packaging/cowsql).
		Fix: FixCowsql},
}

// FixCowsql is the distro's fixed cowsql package.
const FixCowsql = "cowsql-1.15.9-1.1-x86_64.pkg.tar.zst"

// Hazards returns the known breakages the repositories' versions match.
// db selects the databases, such as "--config", conf or "--dbpath", dir;
// they must already be refreshed.
func Hazards(ctx context.Context, run Run, db ...string) ([]Hazard, error) {
	var found []Hazard
	for _, b := range Broken {
		pv, err := repoVersion(ctx, run, db, b.Pkg)
		if err != nil {
			return nil, err
		}
		wv, err := repoVersion(ctx, run, db, b.With)
		if err != nil {
			return nil, err
		}
		if pv == "" || wv == "" {
			continue
		}
		c1, err := vercmp(ctx, run, pv, b.From)
		if err != nil {
			return nil, err
		}
		c2, err := vercmp(ctx, run, wv, b.Upto)
		if err != nil {
			return nil, err
		}
		if c1 >= 0 && c2 <= 0 {
			found = append(found, Hazard{Text: fmt.Sprintf("%s %s with %s %s: %s", b.Pkg, pv, b.With, wv, b.Why), Fix: b.Fix})
		}
	}
	return found, nil
}

// repoVersion is the version the repositories offer, or "" if none does.
func repoVersion(ctx context.Context, run Run, db []string, name string) (string, error) {
	out, err := run(ctx, "pacman", append(append([]string(nil), db...), "-Si", name)...)
	if err != nil {
		return "", nil
	}
	return field(out, "Version"), nil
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
	hz, err := Hazards(ctx, run, "--config", config)
	if err != nil {
		problems = append(problems, err.Error())
	}
	for _, h := range hz {
		if h.Fix == "" {
			problems = append(problems, h.Text+"; installing now would fail at first boot, so wait until Arch ships a fix")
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
// A bound that has a release itself, such as 1.15.9-1, is compared with
// the full version, so a rebuild with a fix (1.15.9-2) counts as newer.
func vercmp(ctx context.Context, run Run, have, min string) (int, error) {
	ver := have
	if i := strings.LastIndexByte(ver, '-'); i > 0 && !strings.Contains(min, "-") {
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
