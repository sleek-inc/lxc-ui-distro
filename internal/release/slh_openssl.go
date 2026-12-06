package release

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

// DefaultOpenSSL is the openssl command checked for SLH-DSA.
const DefaultOpenSSL = "/usr/bin/openssl"

// slhSPKIPrefix turns a raw 64-byte SLH-DSA-SHA2-256s public key into the
// DER SubjectPublicKeyInfo OpenSSL reads (RFC 9909: OID
// 2.16.840.1.101.3.4.3.24, no parameters, the raw key in a BIT STRING).
var slhSPKIPrefix = []byte{
	0x30, 0x50, // SEQUENCE, 80 bytes
	0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x18, // AlgorithmIdentifier
	0x03, 0x41, 0x00, // BIT STRING, 65 bytes, no unused bits
}

// SLHSPKI is the DER SubjectPublicKeyInfo of a raw SLH-DSA-SHA2-256s
// public key.
func SLHSPKI(pub []byte) []byte { return append(bytes.Clone(slhSPKIPrefix), pub...) }

// OpenSSL checks SLH-DSA signatures with the system's openssl command,
// which can from OpenSSL 3.5 on. Path defaults to DefaultOpenSSL.
type OpenSSL struct{ Path string }

// VerifySLH writes the key, message and signature to a private temporary
// directory and asks openssl to check them. It returns ErrNoSLH if there is
// no openssl, or it cannot read an SLH-DSA key.
func (o OpenSSL) VerifySLH(pub, msg, sig, sigContext []byte) error {
	path := o.Path
	if path == "" {
		path = DefaultOpenSSL
	}
	if _, err := os.Stat(path); err != nil {
		return ErrNoSLH
	}
	if len(pub) != SLHPublicKeySize {
		return fmt.Errorf("SLH-DSA public key is %d bytes, want %d", len(pub), SLHPublicKeySize)
	}
	for _, c := range sigContext {
		if c <= ' ' || c > '~' {
			return errors.New("the SLH-DSA context string must be printable ASCII without spaces")
		}
	}
	dir, err := os.MkdirTemp("", "lxcui-slh-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	files := map[string][]byte{"pub.der": SLHSPKI(pub), "msg": msg, "sig": sig}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			return err
		}
	}
	run := func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, args...)
		cmd.Dir = dir
		// No configuration file: nothing on the machine changes which
		// provider answers.
		cmd.Env = []string{"PATH=/usr/bin:/bin", "OPENSSL_CONF=/dev/null"}
		return cmd.Run()
	}
	if err := run("pkey", "-pubin", "-inform", "DER", "-in", "pub.der", "-noout"); err != nil {
		return ErrNoSLH
	}
	if err := run("pkeyutl", "-verify", "-pubin", "-keyform", "DER", "-inkey", "pub.der", "-rawin", "-in", "msg",
		"-sigfile", "sig", "-pkeyopt", "context-string:"+string(sigContext)); err != nil {
		return errors.New("the SLH-DSA signature does not verify")
	}
	return nil
}
