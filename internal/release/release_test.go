package release

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
)

type signer struct {
	m *mldsa.PrivateKey
	e ed25519.PrivateKey
}

func newSigner(t *testing.T) *signer {
	m, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	_, e, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return &signer{m, e}
}

func (s *signer) keys(t *testing.T) *Keys {
	k, err := ParseKeys(s.m.PublicKey().Bytes(), s.e.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (s *signer) sign(t *testing.T, msg []byte) (sigM, sigE []byte) {
	sigM, err := s.m.Sign(rand.Reader, msg, &mldsa.Options{Context: Context})
	if err != nil {
		t.Fatal(err)
	}
	return sigM, ed25519.Sign(s.e, msg)
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func kitTar(t *testing.T, files map[string]string, extra func(*tar.Writer)) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(files[n]))
	}
	if extra != nil {
		extra(tw)
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

// site builds a fake Pages site for tag, with sums naming sumsTag.
func site(t *testing.T, s *signer, tag, sumsTag string, tamper func(map[string][]byte)) (*httptest.Server, map[string][]byte) {
	kitFiles := map[string]string{"kit/skills/lxc-ui/SKILL.md": "skill", "deploy/lxc-ui.service": "[Unit]"}
	files := map[string][]byte{
		"lxc-ui_linux_amd64":    []byte("app"),
		"lxc-uictl_linux_amd64": []byte("ctl"),
		"lxc-ui-kit.tar.gz":     kitTar(t, kitFiles, nil),
	}
	var sums strings.Builder
	for _, n := range []string{"lxc-ui-kit.tar.gz", "lxc-ui_linux_amd64", "lxc-uictl_linux_amd64"} {
		fmt.Fprintf(&sums, "%s  %s\n", digest(files[n]), n)
	}
	for _, n := range []string{"deploy/lxc-ui.service", "kit/skills/lxc-ui/SKILL.md"} {
		fmt.Fprintf(&sums, "%s  %s\n", digest([]byte(kitFiles[n])), n)
	}
	fmt.Fprintf(&sums, "%s  release\n", digest([]byte(sumsTag+"\n")))
	files["SHA256SUMS"] = []byte(sums.String())
	files["SHA256SUMS.mldsa87.sig"], files["SHA256SUMS.ed25519.sig"] = s.sign(t, files["SHA256SUMS"])
	if tamper != nil {
		tamper(files)
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/lxc-ui/latest" {
			fmt.Fprintln(w, tag)
			return
		}
		name, ok := strings.CutPrefix(r.URL.Path, "/lxc-ui/releases/"+tag+"/")
		if b, found := files[name]; ok && found {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv, files
}

func client(t *testing.T, srv *httptest.Server, k *Keys) *Client {
	hc := pqtls.Client(10 * time.Second)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	hc.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	return &Client{Base: srv.URL + "/lxc-ui", HTTP: hc, Keys: KeySet{k}, MaxSize: 1 << 20}
}

func TestFetchVerified(t *testing.T) {
	s := newSigner(t)
	srv, _ := site(t, s, "v0.3.0", "v0.3.0", nil)
	c := client(t, srv, s.keys(t))
	tag, err := c.Latest(context.Background())
	if err != nil || tag != "v0.3.0" {
		t.Fatalf("latest: %q %v", tag, err)
	}
	r, err := c.Fetch(context.Background(), tag, "amd64")
	if err != nil {
		t.Fatal(err)
	}
	if string(r.Files["lxc-uictl_linux_amd64"]) != "ctl" {
		t.Error("asset")
	}
	kit, err := r.Kit()
	if err != nil || string(kit["kit/skills/lxc-ui/SKILL.md"]) != "skill" {
		t.Fatalf("kit: %v %v", kit, err)
	}
}

func TestFetchRefuses(t *testing.T) {
	ctx := context.Background()
	s := newSigner(t)
	other := newSigner(t)
	cases := map[string]struct {
		tag, sumsTag string
		keys         *Keys
		tamper       func(map[string][]byte)
		want         string
	}{
		"wrong ML-DSA key":  {"v0.3.0", "v0.3.0", &Keys{MLDSA: other.keys(t).MLDSA, Ed25519: s.keys(t).Ed25519}, nil, "ML-DSA-87"},
		"wrong Ed25519 key": {"v0.3.0", "v0.3.0", &Keys{MLDSA: s.keys(t).MLDSA, Ed25519: other.keys(t).Ed25519}, nil, "Ed25519"},
		"downgrade":         {"v0.4.0", "v0.3.0", nil, nil, "different release"},
		"tampered binary":   {"v0.3.0", "v0.3.0", nil, func(f map[string][]byte) { f["lxc-uictl_linux_amd64"] = []byte("evil") }, "does not match"},
		"tampered sums": {"v0.3.0", "v0.3.0", nil, func(f map[string][]byte) {
			f["SHA256SUMS"] = append(f["SHA256SUMS"], []byte(digest([]byte("x"))+"  extra\n")...)
		}, "signature invalid"},
		"missing sig": {"v0.3.0", "v0.3.0", nil, func(f map[string][]byte) { delete(f, "SHA256SUMS.ed25519.sig") }, "404"},
		"too old":     {"v0.2.3", "v0.2.3", nil, nil, "older than"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			srv, _ := site(t, s, c.tag, c.sumsTag, c.tamper)
			k := c.keys
			if k == nil {
				k = s.keys(t)
			}
			_, err := client(t, srv, k).Fetch(ctx, c.tag, "amd64")
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestKitRefusesLinksAndStrays(t *testing.T) {
	files := map[string]string{"kit/a": "a"}
	sums := Sums{"kit/a": digest([]byte("a"))}
	r := &Release{Sums: sums, Files: map[string][]byte{"lxc-ui-kit.tar.gz": kitTar(t, files, func(tw *tar.Writer) {
		_ = tw.WriteHeader(&tar.Header{Name: "kit/link", Linkname: "/etc/shadow", Typeflag: tar.TypeSymlink})
	})}}
	if _, err := r.Kit(); err == nil || !strings.Contains(err.Error(), "not a plain file") {
		t.Fatalf("symlink: %v", err)
	}
	r.Files["lxc-ui-kit.tar.gz"] = kitTar(t, map[string]string{"kit/a": "a", "kit/stray": "s"}, nil)
	if _, err := r.Kit(); err == nil || !strings.Contains(err.Error(), "does not list") {
		t.Fatalf("stray: %v", err)
	}
	sums["deploy/x"] = digest([]byte("x"))
	r.Files["lxc-ui-kit.tar.gz"] = kitTar(t, files, nil)
	if _, err := r.Kit(); err == nil || !strings.Contains(err.Error(), "lacks deploy/x") {
		t.Fatalf("missing: %v", err)
	}
}

func TestParseSums(t *testing.T) {
	good := digest([]byte("a")) + "  kit/a\n"
	if _, err := ParseSums([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"abc  x\n",
		strings.ToUpper(digest([]byte("a"))) + "  x\n",
		digest([]byte("a")) + "  ../etc/passwd\n",
		digest([]byte("a")) + " x\n",
		good + good,
	} {
		if _, err := ParseSums([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNoEmbeddedKeysFailsClosed(t *testing.T) {
	if _, err := EmbeddedKeys(); err == nil {
		t.Skip("keys are embedded")
	}
	if _, err := NewClient(nil); err == nil {
		t.Fatal("client without keys")
	}
}

// TestEmbeddedKeysFingerprint pins the key pair to the one lxc-ui's
// docs/release-interface.md names.
func TestEmbeddedKeysFingerprint(t *testing.T) {
	k, err := EmbeddedKeys()
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(append(k.MLDSA.Bytes(), k.Ed25519...))
	if got := hex.EncodeToString(h[:16]); got != "e19ac144155558a3adb329faaf2143ae" {
		t.Fatalf("fingerprint %s", got)
	}
}

// TestLive fetches the newest release from the real site with the embedded
// keys and verifies everything the installer would. It needs the internet.
func TestLive(t *testing.T) {
	if os.Getenv("LXCUI_LIVE_NET") == "" {
		t.Skip("set LXCUI_LIVE_NET=1 to verify the live release site")
	}
	c, err := NewClient(nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tag, err := c.Latest(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		r, err := c.Fetch(ctx, tag, arch)
		if err != nil {
			t.Fatalf("%s %s: %v", tag, arch, err)
		}
		kit, err := r.Kit()
		if err != nil {
			t.Fatalf("%s kit: %v", tag, err)
		}
		t.Logf("%s %s: verified, %d kit files, %d manifest lines", tag, arch, len(kit), len(r.Sums))
	}
}
