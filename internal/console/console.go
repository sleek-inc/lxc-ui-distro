// Package console asks the install questions on a terminal.
package console

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"github.com/sleek-inc/lxc-ui-distro/internal/answers"
)

// Console is an answers.Prompter on a terminal.
type Console struct {
	in  *bufio.Reader
	out io.Writer
	// fd is the terminal's file descriptor, for switching echo off; -1
	// when input is not a terminal (tests, a pipe).
	fd int
}

// Open opens the controlling terminal. The installer may be started by a
// systemd unit on tty1 or the serial console, so it reads the terminal it was
// given rather than assuming standard input.
func Open(path string) (*Console, error) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	return &Console{in: bufio.NewReader(f), out: f, fd: int(f.Fd())}, nil
}

// New wraps a reader and writer that are not a terminal.
func New(in io.Reader, out io.Writer) *Console {
	return &Console{in: bufio.NewReader(in), out: out, fd: -1}
}

// ErrEOF means the terminal closed while a question was open.
var ErrEOF = errors.New("input ended")

// Tell prints a message.
func (c *Console) Tell(msg string) { fmt.Fprintf(c.out, "  %s\n", msg) }

// Ask asks one question.
func (c *Console) Ask(f answers.Field, def string) (string, []string, error) {
	fmt.Fprintln(c.out)
	if f.Help != "" {
		fmt.Fprintf(c.out, "  %s\n", f.Help)
	}
	q := f.Prompt
	if q == "" {
		q = f.Path
	}
	if def != "" {
		q += " [" + def + "]"
	}
	if f.Kind == answers.List {
		fmt.Fprintf(c.out, "%s:\n", q)
		var list []string
		for {
			fmt.Fprint(c.out, "  > ")
			line, err := c.line(false)
			if err != nil {
				return "", nil, err
			}
			if line == "" {
				return "", list, nil
			}
			list = append(list, line)
		}
	}
	fmt.Fprintf(c.out, "%s: ", q)
	secret := f.Kind == answers.SecretKind
	text, err := c.line(secret)
	if err != nil {
		return "", nil, err
	}
	if secret && text != "" && f.Path == "luks_passphrase" {
		fmt.Fprint(c.out, "Type it again: ")
		again, err := c.line(true)
		if err != nil {
			return "", nil, err
		}
		if again != text {
			return c.Ask(f, def)
		}
	}
	return text, nil, nil
}

func (c *Console) line(hidden bool) (string, error) {
	if hidden && c.fd >= 0 {
		if restore, err := noEcho(c.fd); err == nil {
			// ECHONL still echoes the newline, so the next line
			// starts below the question.
			defer restore()
		}
	}
	s, err := c.in.ReadString('\n')
	if err != nil && (s == "" || !errors.Is(err, io.EOF)) {
		if errors.Is(err, io.EOF) {
			return "", ErrEOF
		}
		return "", err
	}
	return strings.TrimRight(s, "\r\n"), nil
}

// noEcho switches terminal echo off and returns a function that restores it.
func noEcho(fd int) (func(), error) {
	var old syscall.Termios
	if err := ioctl(fd, syscall.TCGETS, &old); err != nil {
		return nil, err
	}
	t := old
	t.Lflag &^= syscall.ECHO
	t.Lflag |= syscall.ICANON | syscall.ECHONL
	if err := ioctl(fd, syscall.TCSETS, &t); err != nil {
		return nil, err
	}
	return func() { _ = ioctl(fd, syscall.TCSETS, &old) }, nil
}

func ioctl(fd int, req uintptr, t *syscall.Termios) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(t))); e != 0 {
		return e
	}
	return nil
}
