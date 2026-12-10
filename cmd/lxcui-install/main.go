// Command lxcui-install installs the LXC UI OS.
//
// One binary does every step. It is also installed under other names, and
// the name it is started as picks the step, so lxcui-validate is the same as
// lxcui-install validate.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
	"github.com/sleek-inc/lxc-ui-distro/internal/console"
)

// version is set at build time with -ldflags "-X main.version=…".
var version = "dev"

// website is the official LXC UI website's LXC UI OS section.
const website = "https://lxc-ui.sleek-inc.app/os/"

type command struct {
	name    string
	summary string
	run     func(args []string, stdout, stderr io.Writer) int
}

var commands = []command{
	{"answers", "read the answers from every source and report where each came from", runAnswers},
	{"validate", "check every answer and the machine; writes nothing", runValidate},
	{"install", "validate, then erase the chosen disk and install", runInstall},
	{"firstboot", "finish the install on the installed system (run by lxcui-firstboot.service)", runFirstboot},
	{"pqc", "check that the post-quantum policy is still in force", runPQC},
	{"update", "opt-in updates: status, check, run, set, resume", runUpdate},
	{"mirrors", "probe the Arch mirrors and write a mirrorlist of hybrid post-quantum ones", runMirrors},
	{"keyring", "fetch and check the newest root-signed keyring and keep it", runKeyring},
	{"version", "print the version", func([]string, io.Writer, io.Writer) int { fmt.Println(version); return 0 }},
}

func main() {
	os.Exit(dispatch(os.Args, os.Stdout, os.Stderr))
}

func dispatch(argv []string, stdout, stderr io.Writer) int {
	name := filepath.Base(argv[0])
	args := argv[1:]
	if sub, ok := strings.CutPrefix(name, "lxcui-"); ok && !strings.HasPrefix(sub, "install") {
		// Started as lxcui-<step>. lxcui-install itself, and names that
		// begin with it such as the release asset lxcui-install_linux_amd64,
		// take the command as their first argument.
		return runNamed(sub, args, stdout, stderr)
	}
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage(stdout)
		return 0
	}
	return runNamed(args[0], args[1:], stdout, stderr)
}

func runNamed(name string, args []string, stdout, stderr io.Writer) int {
	for _, c := range commands {
		if c.name == name {
			return c.run(args, stdout, stderr)
		}
	}
	fmt.Fprintf(stderr, "lxcui-install: unknown command %q\n", name)
	usage(stderr)
	return 2
}

func usage(w io.Writer) {
	fmt.Fprintf(w, "lxcui-install %s\n\nUsage: lxcui-install <command> [flags]\n\n", version)
	for _, c := range commands {
		fmt.Fprintf(w, "  %-10s %s\n", c.name, c.summary)
	}
	fmt.Fprintf(w, "\nThe official LXC UI website, with the LXC UI OS docs: %s\n", website)
}

func runAnswers(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("answers", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ci := fs.String("cloud-init", answers.CloudInitConfig, "cloud-config assembled by cloud-init")
	cidata := fs.String("cidata", answers.CIDATAMount, "mounted CIDATA filesystem")
	tty := fs.String("tty", "", "terminal to ask missing answers on; empty never asks")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	set := answers.Merge(answers.Load(*ci, *cidata)...)
	var p answers.Prompter
	if *tty != "" {
		c, err := console.Open(*tty)
		if err != nil {
			fmt.Fprintf(stderr, "cannot open %s: %v\n", *tty, err)
			return 1
		}
		p = c
	}
	set.Resolve(p, answers.ResolveOptions{})
	set.Answers()
	fmt.Fprintln(stdout, set.Describe())
	for _, f := range answers.Fields {
		v := set.Values[f.Path]
		if v == nil {
			continue
		}
		shown := v.Text
		switch {
		case f.Kind == answers.SecretKind && v.Text == answers.PromptValue:
			shown = "(asked at the console)"
		case f.Kind == answers.SecretKind:
			shown = answers.NewSecret(v.Text).String()
		case f.Kind == answers.List:
			shown = fmt.Sprintf("%d entries", len(v.List))
		}
		fmt.Fprintf(stdout, "  %-26s %-32s %s\n", f.Path, shown, v.Source)
	}
	return reportProblems(stderr, set.Problems)
}

func reportProblems(w io.Writer, problems []answers.Problem) int {
	if len(problems) == 0 {
		return 0
	}
	fmt.Fprintln(w)
	for _, p := range problems {
		src := p.Source.String()
		if src != "" {
			src = " (" + src + ")"
		}
		fmt.Fprintf(w, "FAIL %s%s\n", p.Error(), src)
	}
	fmt.Fprintf(w, "STOP %d problem%s. Whole config rejected; nothing written.\n", len(problems), plural(len(problems)))
	return 1
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}
