// Command lxcui-check checks an install answers file on any computer, before
// it goes on the stick or the stick is booted.
//
// It runs the installer's own answer checks (internal/validate.Answers): the
// schema, every field's format, the network fields and every SSH key, parsed
// with the local ssh-keygen. With -cloudflare it also asks Cloudflare, over
// hybrid post-quantum TLS, whether the token can set up the console
// hostname. It never looks at the machine to be installed (disks, TPM,
// Secure Boot, mirrors, UDP 7844): the installer checks those when it boots.
//
// Releases publish it for Linux, macOS and Windows, signed in the release's
// SHA256SUMS. It prints no secret, ever.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/cloudflare"
	"github.com/sleek-inc/lxc-ui-distro/internal/sshkey"
	"github.com/sleek-inc/lxc-ui-distro/internal/validate"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

// checkCloudflare checks the token against the console hostname; tests
// replace it.
var checkCloudflare = func(ctx context.Context, token, host string) []error {
	_, errs := cloudflare.New(token).Check(ctx, host)
	return errs
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `Usage: lxcui-check [-cloudflare] [-ssh-keygen PATH] FILE

Checks an LXC UI OS answers file (the user-data that goes on the stick's
CIDATA partition) with the installer's own checks. Prints no secret.

  -cloudflare        also check the Cloudflare token against the console
                     hostname (needs the internet; hybrid post-quantum TLS)
  -ssh-keygen PATH   ssh-keygen from OpenSSH 10.6 or newer (default: the
                     first one on PATH)
  -version           print the version

Exit status: 0 the file passes, 1 it does not, 2 usage.
`

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lxcui-check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, usage) }
	cf := fs.Bool("cloudflare", false, "")
	keygen := fs.String("ssh-keygen", "", "")
	showVersion := fs.Bool("version", false, "")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintln(stdout, version)
		return 0
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	path := fs.Arg(0)
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintf(stderr, "lxcui-check: %v\n", err)
		return 2
	}

	set := answers.Merge(answers.Parse(answers.Source{Name: "CIDATA", File: filepath.Base(path)}, data))
	if !set.Unattended && len(set.Problems) == 0 {
		fmt.Fprintln(stdout, "FAIL  schema       no lxcui: block: with this file the installer asks every answer at the console")
		fmt.Fprintln(stdout, "STOP  1 problem.")
		return 1
	}
	// Secrets written as "prompt" are asked at the console when the stick
	// boots; everything else must be in the file.
	var asked []string
	set.Resolve(consolePrompt{asked: &asked}, answers.ResolveOptions{})

	kg := *keygen
	if kg == "" {
		kg = findKeygen()
	}
	r := validate.Answers(set, sshkey.Checker{Keygen: kg})
	for _, l := range r.Lines {
		fmt.Fprintf(stdout, "%4s  %-12s %s\n", l.Status, l.Name, l.Detail)
	}
	for _, p := range asked {
		fmt.Fprintf(stdout, "%4s  %-12s %s is \"prompt\": the install stops at the console until it is typed there\n", validate.Warn, "console", p)
	}

	problems := len(r.Problems)
	if *cf {
		problems += checkToken(set, stdout)
	} else {
		fmt.Fprintf(stdout, "%4s  %-12s not checked; add -cloudflare to ask Cloudflare\n", validate.Note, "token")
	}
	fmt.Fprintf(stdout, "%4s  %-12s disks, TPM, Secure Boot, mirrors and UDP 7844 are checked by the installer on the machine\n", validate.Note, "machine")
	if problems > 0 {
		fmt.Fprintf(stdout, "STOP  %d problem%s. The installer would reject this file.\n", problems, plural(problems))
		return 1
	}
	fmt.Fprintln(stdout, "PASS  the answers pass the installer's checks")
	return 0
}

func checkToken(set *answers.Set, stdout io.Writer) int {
	tok := set.Values["console.cloudflare_token"]
	if tok == nil || tok.Text == "" || tok.Text == answers.PromptValue {
		fmt.Fprintf(stdout, "%4s  %-12s no token in the file to check\n", validate.Note, "token")
		return 0
	}
	if validate.Field(tok) != nil {
		return 0 // already reported
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	errs := checkCloudflare(ctx, tok.Text, set.Get("console.hostname"))
	for _, err := range errs {
		fmt.Fprintf(stdout, "%4s  %-12s %v\n", validate.Fail, "token", err)
	}
	if len(errs) == 0 {
		fmt.Fprintf(stdout, "%4s  %-12s zone, DNS, tunnels, Access apps and Zero Trust org readable; %s has no record\n",
			validate.OK, "token", set.Get("console.hostname"))
	}
	return len(errs)
}

// consolePrompt stands in for the installer's console: it records which
// secrets would be asked there and keeps them as "prompt". Anything else it
// is asked for is already a problem (an unattended install never asks).
type consolePrompt struct{ asked *[]string }

func (c consolePrompt) Ask(f answers.Field, _ string) (string, []string, error) {
	if f.Kind != answers.SecretKind {
		return "", nil, fmt.Errorf("not in the file")
	}
	*c.asked = append(*c.asked, f.Path)
	return answers.PromptValue, nil, nil
}

func (consolePrompt) Tell(string) {}

// findKeygen prefers an ssh-keygen that is new enough over the first one
// on PATH: macOS ships OpenSSH 9.9 in /usr/bin and Windows an older one in
// System32, while Homebrew's and Git for Windows' are 10.6 or newer.
func findKeygen() string {
	name := "ssh-keygen"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	var cands []string
	switch runtime.GOOS {
	case "darwin":
		cands = []string{"/opt/homebrew/bin/" + name, "/usr/local/bin/" + name}
	case "windows":
		for _, env := range []string{"ProgramFiles", "ProgramW6432", "LOCALAPPDATA"} {
			if d := os.Getenv(env); d != "" {
				cands = append(cands, filepath.Join(d, "Git", "usr", "bin", name), filepath.Join(d, "Programs", "Git", "usr", "bin", name))
			}
		}
	}
	for _, c := range cands {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return name
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
