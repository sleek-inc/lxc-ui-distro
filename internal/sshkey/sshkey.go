// Package sshkey checks that SSH public keys are post-quantum.
//
// The only accepted type is ssh-mldsa44-ed25519, OpenSSH's composite of
// ML-DSA-44 and Ed25519 (enabled by default since OpenSSH 10.6). A key is
// judged by the type name inside its decoded blob, never by the text in
// front of it, and must then also parse with the bundled ssh-keygen.
package sshkey

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Type is the one accepted key type.
const Type = "ssh-mldsa44-ed25519"

// Key is one parsed authorized_keys line.
type Key struct {
	Options string
	Type    string // the type inside the blob
	Blob    []byte
	Comment string
}

// knownTypes are the names a key line may start with, used only to tell an
// options field from a key type. Anything not here is read as options.
var knownTypes = map[string]bool{
	Type: true, "ssh-rsa": true, "ssh-dss": true, "ssh-ed25519": true, "ssh-ed448": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
	"ssh-mldsa44-ed25519@openssh.com": true,
}

// Parse reads an authorized_keys line: [options] type base64 [comment].
func Parse(line string) (*Key, error) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return nil, errors.New("empty line")
	}
	if strings.ContainsAny(line, "\n\r") {
		return nil, errors.New("one key per entry")
	}
	k := &Key{}
	rest := line
	first, _, _ := strings.Cut(rest, " ")
	if !knownTypes[first] && !looksLikeType(first) {
		opts, after, err := splitOptions(rest)
		if err != nil {
			return nil, err
		}
		k.Options, rest = opts, strings.TrimLeft(after, " \t")
	}
	fields := strings.Fields(rest)
	if len(fields) < 2 {
		return nil, errors.New("not a public key line: want type, key and optional comment")
	}
	textType, b64 := fields[0], fields[1]
	k.Comment = strings.Join(fields[2:], " ")
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, fmt.Errorf("key data is not base64: %v", err)
	}
	k.Blob = blob
	inner, rem, err := readString(blob)
	if err != nil {
		return nil, fmt.Errorf("key data is truncated: %v", err)
	}
	if len(rem) == 0 {
		return nil, errors.New("key data has a type but no key")
	}
	k.Type = string(inner)
	if k.Type != textType {
		return nil, fmt.Errorf("the line says %s but the key inside is %s", textType, k.Type)
	}
	return k, nil
}

func looksLikeType(s string) bool {
	return strings.HasPrefix(s, "ssh-") || strings.HasPrefix(s, "ecdsa-") || strings.HasPrefix(s, "sk-")
}

// splitOptions cuts the options field off the front of a line. Options are
// comma-separated and may hold double-quoted strings with spaces.
func splitOptions(s string) (opts, rest string, err error) {
	inQuote := false
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && inQuote && i+1 < len(s):
			i++
		case c == '"':
			inQuote = !inQuote
		case (c == ' ' || c == '\t') && !inQuote:
			return s[:i], s[i:], nil
		}
	}
	if inQuote {
		return "", "", errors.New("unterminated quote in key options")
	}
	return "", "", errors.New("options but no key")
}

func readString(b []byte) ([]byte, []byte, error) {
	if len(b) < 4 {
		return nil, nil, errors.New("short length")
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, errors.New("length past end")
	}
	return b[4 : 4+n], b[4+n:], nil
}

// Checker validates keys. Keygen is the ssh-keygen binary; empty uses
// the one on PATH.
type Checker struct {
	Keygen string
}

// Check accepts a line only if its blob type is ssh-mldsa44-ed25519 and
// ssh-keygen can read it.
func (c Checker) Check(line string) error {
	k, err := Parse(line)
	if err != nil {
		return err
	}
	if k.Type != Type {
		switch {
		case strings.HasSuffix(k.Type, "@openssh.com") && strings.HasPrefix(k.Type, "ssh-mldsa"):
			return fmt.Errorf("type %s is the experimental pre-10.6 key; regenerate it with OpenSSH 10.6 or newer (ssh-keygen -t mldsa44-ed25519)", k.Type)
		default:
			return fmt.Errorf("type %s is classical; only %s keys are accepted", k.Type, Type)
		}
	}
	return c.keygen(k)
}

func (c Checker) keygen(k *Key) error {
	bin := c.Keygen
	if bin == "" {
		bin = "ssh-keygen"
	}
	dir, err := os.MkdirTemp("", "lxcui-key-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	f := filepath.Join(dir, "key.pub")
	// Options are left out: ssh-keygen -l reads a bare public key.
	data := k.Type + " " + base64.StdEncoding.EncodeToString(k.Blob) + "\n"
	if err := os.WriteFile(f, []byte(data), 0o600); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, bin, "-l", "-f", f)
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.Env = []string{"LC_ALL=C"}
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		msg = strings.ReplaceAll(msg, f, "key")
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("ssh-keygen cannot read the key: %s", msg)
	}
	return nil
}
