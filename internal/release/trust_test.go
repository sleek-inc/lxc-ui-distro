package release

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeSLH stands in for SLH-DSA in tests about keyring logic: a SHA-256
// over key, context and message, repeated to a real signature's size. The
// real path is TestOpenSSLRoundTrip.
type fakeSLH struct{ noSLH bool }

func fakeSLHSig(pub, msg, ctx []byte) []byte {
	h := sha256.New()
	for _, b := range [][]byte{pub, {0}, ctx, {0}, msg} {
		h.Write(b)
	}
	return bytes.Repeat(h.Sum(nil), SLHSignatureSize/32+1)[:SLHSignatureSize]
}

func (f fakeSLH) VerifySLH(pub, msg, sig, ctx []byte) error {
	if f.noSLH {
		return ErrNoSLH
	}
	if !bytes.Equal(sig, fakeSLHSig(pub, msg, ctx)) {
		return errors.New("bad stand-in signature")
	}
	return nil
}

type testRoot struct {
	slh []byte
	ed  ed25519.PrivateKey
}

func newTestRoot() *testRoot {
	slh := make([]byte, SLHPublicKeySize)
	rand.Read(slh)
	_, ed, _ := ed25519.GenerateKey(nil)
	return &testRoot{slh: slh, ed: ed}
}

func (r *testRoot) key() RootKey {
	k, err := ParseRootKey(r.slh, r.ed.Public().(ed25519.PublicKey))
	if err != nil {
		panic(err)
	}
	return k
}

func (r *testRoot) keyring(t *testing.T, serial uint64, keys ...*Keys) *Keyring {
	t.Helper()
	raw, err := MarshalKeyring(serial, keys)
	if err != nil {
		t.Fatal(err)
	}
	return &Keyring{Serial: serial, Keys: keys, Raw: raw, SLHSig: fakeSLHSig(r.slh, raw, []byte(KeyringContext)), EdSig: ed25519.Sign(r.ed, raw)}
}

func fps(ks KeySet) string {
	var s []string
	for _, k := range ks {
		s = append(s, k.Fingerprint())
	}
	return strings.Join(s, ",")
}

// keyringSite serves a keyring, or nothing, and returns a setter.
func keyringSite(t *testing.T) (*httptest.Server, func(*Keyring)) {
	var mu sync.Mutex
	var cur *Keyring
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		k := cur
		mu.Unlock()
		if k == nil {
			http.NotFound(w, r)
			return
		}
		files := map[string][]byte{"/KEYRING": k.Raw, "/KEYRING.slhdsa.sig": k.SLHSig, "/KEYRING.ed25519.sig": k.EdSig}
		if b, ok := files[r.URL.Path]; ok {
			w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, func(k *Keyring) { mu.Lock(); cur = k; mu.Unlock() }
}

func TestTrustFollowsTheNewestKeyring(t *testing.T) {
	a, b := newSigner(t).keys(t), newSigner(t).keys(t)
	root := newTestRoot()
	ring1, ring2 := root.keyring(t, 1, a, b), root.keyring(t, 2, a)
	stranger := newTestRoot().keyring(t, 3, b)
	srv, serve := keyringSite(t)
	var warn bytes.Buffer
	kept := t.TempDir()
	tr := &Truster{HTTP: srv.Client(), Base: srv.URL, Kept: kept, SLH: fakeSLH{}, Roots: []RootKey{root.key()}, BuiltIn: ring1, Warn: &warn}
	ctx := context.Background()

	// Site down: the built-in keyring, a warning, and it is kept.
	ks, ring, err := tr.Trust(ctx)
	if err != nil || ring.Serial != 1 || fps(ks) != fps(ring1.Keys) || !strings.Contains(warn.String(), "could not get the keyring") {
		t.Fatalf("site down: %v %v %q", fps(ks), err, warn.String())
	}
	if b, _ := os.ReadFile(filepath.Join(kept, "KEYRING")); !bytes.Equal(b, ring1.Raw) {
		t.Fatal("the built-in keyring was not kept")
	}
	// Serial 2 on the site drops b.
	serve(ring2)
	if ks, _, err = tr.Trust(ctx); err != nil || fps(ks) != fps(ring2.Keys) {
		t.Fatalf("serial 2: %v %v", fps(ks), err)
	}
	// The site rolled back: the kept serial 2 still wins.
	serve(ring1)
	if ks, _, err = tr.Trust(ctx); err != nil || fps(ks) != fps(ring2.Keys) {
		t.Fatalf("rollback: %v %v", fps(ks), err)
	}
	// Another root's keyring counts for nothing.
	serve(stranger)
	warn.Reset()
	if ks, _, err = tr.Trust(ctx); err != nil || fps(ks) != fps(ring2.Keys) || !strings.Contains(warn.String(), "not signed by the root") {
		t.Fatalf("stranger: %v %v %q", fps(ks), err, warn.String())
	}
	// Without SLH-DSA on the machine, only the built-in keyring counts.
	tr.SLH = fakeSLH{noSLH: true}
	if ks, _, err = tr.Trust(ctx); err != nil || fps(ks) != fps(ring1.Keys) {
		t.Fatalf("no SLH-DSA: %v %v", fps(ks), err)
	}
	if b, _ := os.ReadFile(filepath.Join(kept, "KEYRING")); !bytes.Equal(b, ring2.Raw) {
		t.Fatal("without SLH-DSA, the kept serial 2 was replaced")
	}
	// A kept file whose signature fails is still not replaced by a lower
	// serial.
	tr.SLH = fakeSLH{}
	serve(nil)
	os.WriteFile(filepath.Join(kept, "KEYRING.ed25519.sig"), make([]byte, 64), 0o644)
	if ks, _, err = tr.Trust(ctx); err != nil || fps(ks) != fps(ring1.Keys) {
		t.Fatalf("damaged kept: %v %v", fps(ks), err)
	}
	if b, _ := os.ReadFile(filepath.Join(kept, "KEYRING")); !bytes.Equal(b, ring2.Raw) {
		t.Fatal("a damaged kept serial 2 was replaced by serial 1")
	}
	serve(ring2)
	if _, _, err = tr.Trust(ctx); err != nil {
		t.Fatal(err)
	}
	// Two keyrings with one serial are refused.
	tr.SLH = fakeSLH{}
	serve(root.keyring(t, 2, b))
	if _, _, err = tr.Trust(ctx); err == nil || !strings.Contains(err.Error(), "two different keyrings carry serial 2") {
		t.Fatalf("same serial: %v", err)
	}
}

// The live ISO keeps nothing.
func TestTrustWithoutKeptDir(t *testing.T) {
	a := newSigner(t).keys(t)
	root := newTestRoot()
	srv, serve := keyringSite(t)
	serve(root.keyring(t, 5, a))
	tr := &Truster{HTTP: srv.Client(), Base: srv.URL, SLH: fakeSLH{}, Roots: []RootKey{root.key()}, BuiltIn: root.keyring(t, 1, a)}
	_, ring, err := tr.Trust(context.Background())
	if err != nil || ring.Serial != 5 {
		t.Fatalf("%v %v", ring, err)
	}
}

func TestKeySetVerifyManifest(t *testing.T) {
	s1, s2, s3 := newSigner(t), newSigner(t), newSigner(t)
	msg := []byte("sums\n")
	m, e := s2.sign(t, msg)
	if err := (KeySet{s1.keys(t), s2.keys(t)}).VerifyManifest(msg, m, e); err != nil {
		t.Fatal(err)
	}
	if err := (KeySet{s1.keys(t), s3.keys(t)}).VerifyManifest(msg, m, e); err == nil {
		t.Fatal("a manifest signed by an untrusted key verified")
	}
	m1, _ := s1.sign(t, msg)
	if err := (KeySet{s1.keys(t), s2.keys(t)}).VerifyManifest(msg, m1, e); err == nil {
		t.Fatal("halves of two keys verified")
	}
	if err := (KeySet{}).VerifyManifest(msg, m, e); err == nil {
		t.Fatal("an empty key set verified")
	}
}

// The keyring format is LXC UI's, byte for byte: keyring 1 listing the
// first release key is the file lxc-ui's releasetool and root-ceremony.sh
// both write.
func TestKeyringFormatMatchesLXCUI(t *testing.T) {
	k, err := EmbeddedKeys()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalKeyring(1, []*Keys{k})
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	if got := hex.EncodeToString(sum[:]); got != "0b1b33499c84434271d40d12142bfa76131c5a623bebf36062187749d7ab2e4b" {
		t.Fatalf("keyring 1 hashes to %s", got)
	}
	if _, keys, err := ParseKeyring(raw); err != nil || keys[0].Fingerprint() != "e19ac144155558a3adb329faaf2143ae" {
		t.Fatalf("parse: %v", err)
	}
}

func TestBuiltInTrust(t *testing.T) {
	roots, err := EmbeddedRoots()
	if err != nil {
		t.Fatal(err)
	}
	ks, err := BuiltIn()
	if err != nil {
		t.Fatal(err)
	}
	if roots == nil {
		if len(ks) != 1 {
			t.Fatalf("no root but %d keys", len(ks))
		}
		return
	}
	ring, err := EmbeddedKeyring()
	if err != nil || ring == nil || fps(ks) != fps(ring.Keys) {
		t.Fatalf("built-in keyring: %v", err)
	}
	if _, err := VerifyKeyring(OpenSSL{Path: opensslSLH(t)}, roots, ring.Raw, ring.SLHSig, ring.EdSig); err != nil {
		t.Fatalf("built-in keyring SLH-DSA: %v", err)
	}
}

func opensslSLH(t *testing.T) string {
	t.Helper()
	path := os.Getenv("OPENSSL")
	if path == "" {
		path = DefaultOpenSSL
	}
	out, err := exec.Command(path, "list", "-signature-algorithms").Output()
	if err != nil || !strings.Contains(string(out), "SLH-DSA-SHA2-256s") {
		t.Skipf("%s cannot do SLH-DSA (OpenSSL 3.5 or newer can)", path)
	}
	return path
}

// The real path: a root made by OpenSSL signs a keyring that VerifyKeyring
// checks through OpenSSL.
func TestOpenSSLRoundTrip(t *testing.T) {
	ossl := opensslSLH(t)
	dir := t.TempDir()
	run := func(args ...string) []byte {
		t.Helper()
		cmd := exec.Command(ossl, args...)
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("openssl %v: %v", args, err)
		}
		return out
	}
	run("genpkey", "-algorithm", "SLH-DSA-SHA2-256s", "-out", "slh.pem")
	run("genpkey", "-algorithm", "ED25519", "-out", "ed.pem")
	slhDER := run("pkey", "-in", "slh.pem", "-pubout", "-outform", "DER")
	edDER := run("pkey", "-in", "ed.pem", "-pubout", "-outform", "DER")
	slhPub := slhDER[len(slhDER)-SLHPublicKeySize:]
	if !bytes.Equal(slhDER, SLHSPKI(slhPub)) {
		t.Fatalf("OpenSSL's SLH-DSA SubjectPublicKeyInfo differs: %x", slhDER)
	}
	root, err := ParseRootKey(slhPub, edDER[len(edDER)-32:])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalKeyring(1, []*Keys{newSigner(t).keys(t)})
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "KEYRING"), raw, 0o600)
	run("pkeyutl", "-sign", "-inkey", "slh.pem", "-rawin", "-in", "KEYRING", "-out", "slh.sig", "-pkeyopt", "context-string:"+KeyringContext)
	run("pkeyutl", "-sign", "-inkey", "ed.pem", "-rawin", "-in", "KEYRING", "-out", "ed.sig")
	slhSig, _ := os.ReadFile(filepath.Join(dir, "slh.sig"))
	edSig, _ := os.ReadFile(filepath.Join(dir, "ed.sig"))
	if _, err := VerifyKeyring(OpenSSL{Path: ossl}, []RootKey{root}, raw, slhSig, edSig); err != nil {
		t.Fatalf("OpenSSL-signed keyring refused: %v", err)
	}
	bad := bytes.Clone(slhSig)
	bad[1000] ^= 1
	if _, err := VerifyKeyring(OpenSSL{Path: ossl}, []RootKey{root}, raw, bad, edSig); err == nil {
		t.Error("a damaged SLH-DSA signature was accepted")
	}
}
