package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

// KeyringBase is where LXC UI's release site serves the current keyring.
const KeyringBase = DefaultBase + "/keyring"

// KeptDir is where the installed system keeps the newest keyring it has
// verified: LXC UI's own path, which lxc-uictl reads.
const KeptDir = "/var/lib/lxc-ui/keyring"

func (k *Keys) raw() (mldsaRaw, edRaw []byte) { return k.MLDSA.Bytes(), bytes.Clone(k.Ed25519) }

// Fingerprint names a key pair: the first 16 bytes of SHA-256 over both raw
// public keys, ML-DSA first, in hex.
func (k *Keys) Fingerprint() string {
	m, e := k.raw()
	sum := sha256.Sum256(append(m, e...))
	return hex.EncodeToString(sum[:16])
}

// KeySet is the release key pairs trusted at once. A manifest needs both of
// its signatures from one pair in the set.
type KeySet []*Keys

// VerifyManifest checks sums against every pair until one verifies both
// signatures.
func (ks KeySet) VerifyManifest(sums, sigMLDSA, sigEd25519 []byte) error {
	if len(ks) == 0 {
		return errors.New("SHA256SUMS: no release key is trusted")
	}
	var first error
	for _, k := range ks {
		err := k.VerifyManifest(sums, sigMLDSA, sigEd25519)
		if err == nil {
			return nil
		}
		if first == nil {
			first = err
		}
	}
	if len(ks) == 1 {
		return first
	}
	return errors.New("SHA256SUMS is not signed by any trusted release key")
}

// EmbeddedRoots returns the root keys built into this binary, or none if
// the build has no root.
func EmbeddedRoots() ([]RootKey, error) {
	s, err1 := keyFS.ReadFile("keys/" + RootSLHPubName)
	e, err2 := keyFS.ReadFile("keys/" + RootEdPubName)
	if err1 != nil && err2 != nil {
		return nil, nil
	}
	if err1 != nil || err2 != nil {
		return nil, errors.New("only half of the root key is built in")
	}
	r, err := ParseRootKey(s, e)
	if err != nil {
		return nil, err
	}
	return []RootKey{r}, nil
}

// EmbeddedKeyring returns the keyring built into this binary, or nil if
// the build has no root. It is part of the signed binary, so only its
// Ed25519 signature is checked, to catch mixed-up files; the tests check
// its SLH-DSA signature.
func EmbeddedKeyring() (*Keyring, error) {
	roots, err := EmbeddedRoots()
	if err != nil || roots == nil {
		return nil, err
	}
	raw, err1 := keyFS.ReadFile("keys/" + KeyringName)
	s, err2 := keyFS.ReadFile("keys/" + KeyringSLHSigName)
	e, err3 := keyFS.ReadFile("keys/" + KeyringEdSigName)
	if err1 != nil || err2 != nil || err3 != nil {
		return nil, errors.New("the root key is built in but its signed keyring is not")
	}
	if len(s) != SLHSignatureSize || !ed25519.Verify(roots[0].Ed25519, raw, e) {
		return nil, ErrKeyringUnsigned
	}
	serial, keys, err := ParseKeyring(raw)
	if err != nil {
		return nil, err
	}
	return &Keyring{Serial: serial, Keys: keys, Raw: raw, SLHSig: s, EdSig: e}, nil
}

// BuiltIn is the trust built into this binary: the built-in keyring's keys
// with a root, else the first release key pair.
func BuiltIn() (KeySet, error) {
	ring, err := EmbeddedKeyring()
	if err != nil {
		return nil, err
	}
	if ring != nil {
		return ring.Keys, nil
	}
	k, err := EmbeddedKeys()
	if err != nil {
		return nil, err
	}
	return KeySet{k}, nil
}

// Truster finds the newest keyring.
type Truster struct {
	HTTP *http.Client
	// Base is where the keyring is served; KeyringBase by default.
	Base string
	// Kept is the directory holding the newest keyring verified so far;
	// empty on the live ISO, which keeps nothing.
	Kept string
	// SLH checks SLH-DSA; the system's openssl by default.
	SLH SLHVerifier
	// Roots and BuiltIn default to what is built into the binary.
	Roots   []RootKey
	BuiltIn *Keyring
	// Warn gets one line for each source that could not be used.
	Warn io.Writer
}

func (t *Truster) warnf(format string, a ...any) {
	if t.Warn != nil {
		fmt.Fprintf(t.Warn, "warning: "+format+"\n", a...)
	}
}

// Trust returns the keys of the newest keyring among the built-in one, the
// kept one and the one on the release site, all checked under the root, and
// that keyring. It keeps the winner in Kept. Without a root built in, it
// returns BuiltIn and no keyring.
func (t *Truster) Trust(ctx context.Context) (KeySet, *Keyring, error) {
	roots, builtIn := t.Roots, t.BuiltIn
	if roots == nil {
		var err error
		if roots, err = EmbeddedRoots(); err != nil {
			return nil, nil, err
		}
		if builtIn, err = EmbeddedKeyring(); err != nil {
			return nil, nil, err
		}
	}
	if roots == nil {
		ks, err := BuiltIn()
		return ks, nil, err
	}
	slh := t.SLH
	if slh == nil {
		slh = OpenSSL{}
	}
	var kept *Keyring
	var keptSerial uint64 // of the kept file, verified or not
	noSLH := false
	if t.Kept != "" {
		var err error
		kept, err = readKeyring(slh, roots, t.Kept)
		switch {
		case errors.Is(err, ErrNoSLH):
			noSLH = true
			t.warnf("%v, so only the keyring built into this binary is used", err)
		case err != nil:
			t.warnf("the keyring kept in %s is unusable and is ignored: %v", t.Kept, err)
		}
		if err != nil {
			kept = nil
			keptSerial = unverifiedSerial(t.Kept)
		} else if kept != nil {
			keptSerial = kept.Serial
		}
	}
	var fetched *Keyring
	if !noSLH {
		var err error
		if fetched, err = t.fetch(ctx, slh, roots); err != nil {
			t.warnf("could not get the keyring from the release site (%v); using the newest one this machine has", err)
		}
	}
	best, err := Newest(builtIn, kept, fetched)
	if err != nil {
		return nil, nil, fmt.Errorf("keyring: %w", err)
	}
	// Keep the winner only when it is newer than whatever is kept, even a
	// kept file that cannot be checked here: a lower serial must never
	// replace a higher one. A damaged kept file is repaired from a verified
	// keyring of the same serial.
	if t.Kept != "" && !noSLH && (best.Serial > keptSerial || (kept == nil && best.Serial == keptSerial)) {
		if err := KeepKeyring(t.Kept, best); err != nil {
			return nil, nil, fmt.Errorf("keeping keyring %d: %w", best.Serial, err)
		}
	}
	return best.Keys, best, nil
}

func (t *Truster) fetch(ctx context.Context, slh SLHVerifier, roots []RootKey) (*Keyring, error) {
	base := t.Base
	if base == "" {
		base = KeyringBase
	}
	c := &Client{Base: base, HTTP: t.HTTP, MaxSize: MaxKeyring}
	var b [3][]byte
	for i, name := range []string{KeyringName, KeyringSLHSigName, KeyringEdSigName} {
		var err error
		if b[i], err = c.get(ctx, name); err != nil {
			return nil, err
		}
	}
	return VerifyKeyring(slh, roots, b[0], b[1], b[2])
}

// unverifiedSerial is the serial a kept keyring claims, 0 if none can be
// read. It only ever stops a lower serial from replacing the file.
func unverifiedSerial(dir string) uint64 {
	raw, err := os.ReadFile(filepath.Join(dir, KeyringName))
	if err != nil {
		return 0
	}
	serial, _, err := ParseKeyring(raw)
	if err != nil {
		return 0
	}
	return serial
}

func readKeyring(slh SLHVerifier, roots []RootKey, dir string) (*Keyring, error) {
	raw, err := os.ReadFile(filepath.Join(dir, KeyringName))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s, err1 := os.ReadFile(filepath.Join(dir, KeyringSLHSigName))
	e, err2 := os.ReadFile(filepath.Join(dir, KeyringEdSigName))
	if err := errors.Join(err1, err2); err != nil {
		return nil, err
	}
	return VerifyKeyring(slh, roots, raw, s, e)
}

// KeepKeyring writes a keyring and its signatures into dir, each file
// atomically, signatures first.
func KeepKeyring(dir string, k *Keyring) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
	}{{KeyringSLHSigName, k.SLHSig}, {KeyringEdSigName, k.EdSig}, {KeyringName, k.Raw}} {
		tmp, err := os.CreateTemp(dir, "."+f.name+".*")
		if err != nil {
			return err
		}
		_, werr := tmp.Write(f.data)
		cerr := tmp.Close()
		if err := errors.Join(werr, cerr, os.Chmod(tmp.Name(), 0o644)); err != nil {
			os.Remove(tmp.Name())
			return err
		}
		if err := os.Rename(tmp.Name(), filepath.Join(dir, f.name)); err != nil {
			os.Remove(tmp.Name())
			return err
		}
	}
	return nil
}
