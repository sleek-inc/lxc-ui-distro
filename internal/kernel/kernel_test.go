package kernel

import (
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
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
	"github.com/sleek-inc/lxc-ui-distro/internal/release"
)

const pkg = "linux-lxcui-7.3.7.arch1-1-x86_64.pkg.tar.zst"

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

type site struct {
	keys  *release.Keys
	files map[string][]byte
	tag   string
}

func newSite(t *testing.T, tag, sumsTag string, names ...string) *site {
	m, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatal(err)
	}
	_, e, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := release.ParseKeys(m.PublicKey().Bytes(), e.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	var sums strings.Builder
	for _, n := range names {
		files[n] = []byte("package " + n)
		fmt.Fprintf(&sums, "%s  %s\n", digest(files[n]), n)
	}
	fmt.Fprintf(&sums, "%s  release\n", digest([]byte(sumsTag+"\n")))
	files["SHA256SUMS"] = []byte(sums.String())
	files["SHA256SUMS.mldsa87.sig"], err = m.Sign(rand.Reader, files["SHA256SUMS"], &mldsa.Options{Context: release.Context})
	if err != nil {
		t.Fatal(err)
	}
	files["SHA256SUMS.ed25519.sig"] = ed25519.Sign(e, files["SHA256SUMS"])
	return &site{keys: k, files: files, tag: tag}
}

func (s *site) client(t *testing.T) *Client {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/kernel/latest" {
			fmt.Fprintln(w, s.tag)
			return
		}
		name, ok := strings.CutPrefix(r.URL.Path, "/kernel/"+s.tag+"/")
		if b, found := s.files[name]; ok && found {
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	hc := pqtls.Client(10 * time.Second)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	hc.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	return &Client{R: &release.Client{Base: srv.URL + "/kernel", HTTP: hc, Keys: release.KeySet{s.keys}, MaxSize: 1 << 20}}
}

func TestFetchVerified(t *testing.T) {
	s := newSite(t, "v20261206.0512.0", "v20261206.0512.0", pkg)
	c := s.client(t)
	ctx := context.Background()
	tag, err := c.Latest(ctx)
	if err != nil || tag != s.tag {
		t.Fatalf("latest: %q %v", tag, err)
	}
	b, err := c.Fetch(ctx, tag, "v20261201.0000.0")
	if err != nil {
		t.Fatal(err)
	}
	if b.File != pkg || b.Version != "7.3.7.arch1-1" || string(b.Data) != "package "+pkg {
		t.Fatalf("build: %+v", b)
	}
}

func TestFetchRefuses(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		site     *site
		notOlder string
		tamper   func(*site)
		want     string
	}{
		"downgrade by tag":  {newSite(t, "v20261206.0512.0", "v20261206.0512.0", pkg), "v20261207.0000.0", nil, "downgrade refused"},
		"old sums, new tag": {newSite(t, "v20261207.0000.0", "v20261206.0512.0", pkg), "", nil, "different release"},
		"tampered package": {newSite(t, "v20261206.0512.0", "v20261206.0512.0", pkg), "", func(s *site) {
			s.files[pkg] = []byte("evil")
		}, "does not match"},
		"tampered sums": {newSite(t, "v20261206.0512.0", "v20261206.0512.0", pkg), "", func(s *site) {
			s.files["SHA256SUMS"] = append(s.files["SHA256SUMS"], []byte(digest([]byte("x"))+"  extra\n")...)
		}, "signature invalid"},
		"no package":     {newSite(t, "v20261206.0512.0", "v20261206.0512.0", "README"), "", nil, "no linux-lxcui"},
		"two packages":   {newSite(t, "v20261206.0512.0", "v20261206.0512.0", pkg, "linux-lxcui-7.3.8.arch1-1-x86_64.pkg.tar.zst"), "", nil, "want one"},
		"bad tag":        {newSite(t, "v0.3.0", "v0.3.0", pkg), "", nil, "not a kernel build tag"},
		"impossible tag": {newSite(t, "v20261340.0512.0", "v20261340.0512.0", pkg), "", nil, "not a kernel build tag"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if c.tamper != nil {
				c.tamper(c.site)
			}
			_, err := c.site.client(t).Fetch(ctx, c.site.tag, c.notOlder)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestNewer(t *testing.T) {
	if !Newer("v20261206.0512.0", "v20261205.2359.0") || Newer("v20261205.2359.0", "v20261206.0000.0") {
		t.Fatal("order")
	}
}
