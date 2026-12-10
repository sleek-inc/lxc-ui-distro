package tools

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
	"github.com/sleek-inc/lxc-ui-distro/internal/release"
)

var elf = []byte("\x7fELF a static Go binary")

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
	return newSiteData(t, tag, sumsTag, elf, names...)
}

func newSiteData(t *testing.T, tag, sumsTag string, data []byte, names ...string) *site {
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
		files[n] = data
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
		if r.URL.Path == "/releases/latest" {
			fmt.Fprintln(w, s.tag)
			return
		}
		name, ok := strings.CutPrefix(r.URL.Path, "/releases/"+s.tag+"/")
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
	return &Client{R: &release.Client{Base: srv.URL + "/releases", HTTP: hc, Keys: release.KeySet{s.keys}, MaxSize: 1 << 20}}
}

func TestFetchVerified(t *testing.T) {
	s := newSite(t, "v0.1.0", "v0.1.0", Binary)
	c := s.client(t)
	ctx := context.Background()
	tag, err := c.Latest(ctx)
	if err != nil || tag != "v0.1.0" {
		t.Fatalf("latest: %q %v", tag, err)
	}
	// A pre-release build (a date version) is replaced by the first release.
	inst, ok := Installed("2026.12.06")
	if ok {
		t.Fatal("a date version parsed as a release")
	}
	b, err := c.Fetch(ctx, tag, inst, ok)
	if err != nil {
		t.Fatal(err)
	}
	if b.Tag != "v0.1.0" || string(b.Data) != string(elf) {
		t.Fatalf("build: %+v", b)
	}
	// The same version again is allowed (the caller skips it as up to date).
	if _, err := c.Fetch(ctx, tag, Version{0, 1, 0}, true); err != nil {
		t.Fatal(err)
	}
}

func TestFetchRefuses(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		site      *site
		installed string
		tamper    func(*site)
		want      string
	}{
		"downgrade":         {newSite(t, "v0.1.0", "v0.1.0", Binary), "v0.2.0", nil, "downgrade refused"},
		"old sums, new tag": {newSite(t, "v0.2.0", "v0.1.0", Binary), "", nil, "different release"},
		"tampered binary": {newSite(t, "v0.1.0", "v0.1.0", Binary), "", func(s *site) {
			s.files[Binary] = []byte("\x7fELF evil")
		}, "does not match"},
		"tampered sums": {newSite(t, "v0.1.0", "v0.1.0", Binary), "", func(s *site) {
			s.files["SHA256SUMS"] = append(s.files["SHA256SUMS"], []byte(digest([]byte("x"))+"  extra\n")...)
		}, "signature invalid"},
		"no binary":    {newSite(t, "v0.1.0", "v0.1.0", "README"), "", nil, "lists no " + Binary},
		"not ELF":      {newSiteData(t, "v0.1.0", "v0.1.0", []byte("#!/bin/sh"), Binary), "", nil, "not an ELF binary"},
		"bad tag":      {newSite(t, "v0.1", "v0.1", Binary), "", nil, "not a release tag"},
		"leading zero": {newSite(t, "v0.01.0", "v0.01.0", Binary), "", nil, "not a release tag"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if c.tamper != nil {
				c.tamper(c.site)
			}
			inst, ok := Installed(c.installed)
			_, err := c.site.client(t).Fetch(ctx, c.site.tag, inst, ok)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want %q", err, c.want)
			}
		})
	}
}

func TestVersionOrder(t *testing.T) {
	for _, c := range []struct {
		a, b string
		less bool
	}{
		{"v0.1.0", "v0.1.1", true},
		{"v0.9.0", "v0.10.0", true},
		{"v1.0.0", "v0.99.99", false},
		{"v0.1.0", "v0.1.0", false},
	} {
		a, _ := ParseTag(c.a)
		b, _ := ParseTag(c.b)
		if a.Less(b) != c.less {
			t.Errorf("%s < %s: got %v", c.a, c.b, !c.less)
		}
	}
}

func TestLatestNotPublished(t *testing.T) {
	s := newSite(t, "v0.1.0", "v0.1.0", Binary)
	c := s.client(t)
	c.R.Base += "/nothing"
	_, err := c.Latest(context.Background())
	if !errors.Is(err, release.ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
}

func TestPackage(t *testing.T) {
	ctx := context.Background()
	const name = "cowsql-1.15.9-1.1-x86_64.pkg.tar.zst"
	zst := []byte("\x28\xb5\x2f\xfdpackage")
	s := newSiteData(t, "v0.1.5", "v0.1.5", zst, name)
	c := s.client(t)
	b, err := c.Package(ctx, "v0.1.5", name)
	if err != nil || string(b) != string(zst) {
		t.Fatalf("got %q %v", b, err)
	}
	for what, c2 := range map[string]struct {
		name, want string
		tamper     func(*site)
	}{
		"not listed": {"other-1.0-1-x86_64.pkg.tar.zst", "lists no", nil},
		"bad name":   {"../SHA256SUMS", "not a package file name", nil},
		"tampered":   {name, "does not match", func(s *site) { s.files[name] = []byte("\x28\xb5\x2f\xfdevil") }},
	} {
		s := newSiteData(t, "v0.1.5", "v0.1.5", zst, name)
		if c2.tamper != nil {
			c2.tamper(s)
		}
		if _, err := s.client(t).Package(ctx, "v0.1.5", c2.name); err == nil || !strings.Contains(err.Error(), c2.want) {
			t.Errorf("%s: got %v, want %q", what, err, c2.want)
		}
	}
	notZst := newSiteData(t, "v0.1.5", "v0.1.5", []byte("plain"), name)
	if _, err := notZst.client(t).Package(ctx, "v0.1.5", name); err == nil || !strings.Contains(err.Error(), "not a zstd") {
		t.Errorf("not zstd: %v", err)
	}
}
