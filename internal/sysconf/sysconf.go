// Package sysconf holds the system configuration the distro writes: the
// post-quantum policy for OpenSSL and OpenSSH, systemd-resolved settings that
// LXC UI's verify requires, and the admin's sudo rule.
package sysconf

import (
	"bufio"
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

//go:embed files/*
var files embed.FS

// File is one file the installer writes.
type File struct {
	Path string
	Mode fs.FileMode
	// Policy files are re-checked after every update.
	Policy bool
	src    string
}

// Files lists every managed file, by its path on the installed system.
var Files = []File{
	{Path: "/etc/ssl/openssl.cnf", Mode: 0o644, Policy: true, src: "openssl.cnf"},
	{Path: "/etc/ssh/sshd_config.d/10-pqc.conf", Mode: 0o644, Policy: true, src: "sshd-10-pqc.conf"},
	{Path: "/etc/ssh/ssh_config.d/10-pqc.conf", Mode: 0o644, Policy: true, src: "ssh-10-pqc.conf"},
	{Path: "/etc/systemd/resolved.conf.d/lxc-ui.conf", Mode: 0o644, Policy: true, src: "resolved-lxc-ui.conf"},
	{Path: "/etc/sudoers.d/10-admin", Mode: 0o440, src: "sudoers-10-admin"},
	// Names the official website at every login. Arch's filesystem package
	// keeps a changed /etc/motd across updates.
	{Path: "/etc/motd", Mode: 0o644, src: "motd"},
}

// Content returns a managed file's text.
func (f File) Content() []byte {
	b, err := files.ReadFile("files/" + f.src)
	if err != nil {
		panic(err) // embedded at build time; a miss is a build bug
	}
	return b
}

// Write writes every managed file under root ("/" or a chroot target).
func Write(root string) error {
	for _, f := range Files {
		p := filepath.Join(root, f.Path)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(p, f.Content(), f.Mode); err != nil {
			return err
		}
		if err := os.Chmod(p, f.Mode); err != nil {
			return err
		}
	}
	return nil
}

// Drift returns the managed policy files under root whose content differs
// from the policy, or that are missing.
func Drift(root string) []string {
	var out []string
	for _, f := range Files {
		if !f.Policy {
			continue
		}
		b, err := os.ReadFile(filepath.Join(root, f.Path))
		if err != nil || !bytes.Equal(b, f.Content()) {
			out = append(out, f.Path)
		}
	}
	return out
}

// SSHDWant are the effective sshd settings the policy requires, keyed in
// lowercase. `sshd -T` printed lowercase keys before OpenSSH 10.6 and prints
// them in their config spelling (KexAlgorithms) from 10.6, so keys are
// compared without case.
var SSHDWant = map[string]string{
	"kexalgorithms":                "mlkem768x25519-sha256,sntrup761x25519-sha512",
	"hostkeyalgorithms":            "ssh-mldsa44-ed25519",
	"pubkeyacceptedalgorithms":     "ssh-mldsa44-ed25519",
	"casignaturealgorithms":        "ssh-mldsa44-ed25519",
	"permitrootlogin":              "no",
	"passwordauthentication":       "no",
	"kbdinteractiveauthentication": "no",
}

// CheckSSHD compares `sshd -T` output with SSHDWant, and requires the only
// host key to be the ML-DSA composite. It returns every difference.
func CheckSSHD(sshdT []byte) []string {
	got := map[string]string{}
	var hostKeys []string
	sc := bufio.NewScanner(bytes.NewReader(sshdT))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), " ")
		k = strings.ToLower(k)
		if k == "hostkey" {
			hostKeys = append(hostKeys, v)
			continue
		}
		got[k] = v
	}
	var diffs []string
	for k, want := range SSHDWant {
		if got[k] != want {
			diffs = append(diffs, fmt.Sprintf("sshd %s is %q, want %q", k, got[k], want))
		}
	}
	if len(hostKeys) != 1 || hostKeys[0] != "/etc/ssh/ssh_host_mldsa44_ed25519_key" {
		diffs = append(diffs, fmt.Sprintf("sshd host keys are %v, want only /etc/ssh/ssh_host_mldsa44_ed25519_key", hostKeys))
	}
	return diffs
}
