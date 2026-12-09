// Package run executes the stock tools the installer drives, in a way tests
// can record and replay.
package run

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"strings"
)

// Cmd is one command. Stdin carries secrets such as a passphrase, so it is
// never printed.
type Cmd struct {
	Name  string
	Args  []string
	Stdin []byte
	// Env adds variables, such as PASSWORD for systemd-cryptenroll. Like
	// Stdin it carries secrets and is never printed.
	Env []string
	// Quiet commands are not echoed to the log.
	Quiet bool
}

// String shows the command without its input.
func (c Cmd) String() string {
	return strings.TrimSpace(c.Name + " " + strings.Join(c.Args, " "))
}

// Runner runs commands.
type Runner interface {
	Run(ctx context.Context, c Cmd) ([]byte, error)
}

// Exec runs real commands and echoes each to Log.
type Exec struct {
	Log io.Writer
	Env []string
}

// Run runs c and returns its standard output. Standard error is included in
// the error.
func (e Exec) Run(ctx context.Context, c Cmd) ([]byte, error) {
	if e.Log != nil && !c.Quiet {
		fmt.Fprintf(e.Log, "  + %s\n", c)
	}
	cmd := exec.CommandContext(ctx, c.Name, c.Args...)
	base := e.Env
	if base == nil {
		base = []string{"LC_ALL=C", "PATH=/usr/local/sbin:/usr/local/bin:/usr/bin"}
	}
	cmd.Env = append(append([]string(nil), base...), c.Env...)
	if c.Stdin != nil {
		cmd.Stdin = bytes.NewReader(c.Stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if msg := strings.TrimSpace(errb.String()); msg != "" {
			return out.Bytes(), fmt.Errorf("%s: %v: %s", c, err, msg)
		}
		return out.Bytes(), fmt.Errorf("%s: %v", c, err)
	}
	return out.Bytes(), nil
}

// Chroot wraps c to run inside root with arch-chroot.
func Chroot(root string, c Cmd) Cmd {
	c.Args = append([]string{root, c.Name}, c.Args...)
	c.Name = "arch-chroot"
	return c
}

// Recorder records commands instead of running them, and answers with
// canned output keyed by the command's text. A command with an error also
// returns its output, as Exec does.
type Recorder struct {
	Cmds    []Cmd
	Outputs map[string]string
	Errors  map[string]error
}

// Run records c.
func (r *Recorder) Run(_ context.Context, c Cmd) ([]byte, error) {
	r.Cmds = append(r.Cmds, c)
	if err := r.Errors[c.String()]; err != nil {
		return []byte(r.Outputs[c.String()]), err
	}
	return []byte(r.Outputs[c.String()]), nil
}

// Lines returns the recorded commands as text.
func (r *Recorder) Lines() []string {
	out := make([]string, len(r.Cmds))
	for i, c := range r.Cmds {
		out[i] = c.String()
	}
	return out
}
