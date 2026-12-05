package cloudflare

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
)

const token = "cfut_TOPSECRET"

type fake struct {
	records string // JSON array for dns_records
	denied  map[string]bool
}

func (f *fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+token {
		w.WriteHeader(401)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/client/v4")
	for prefix := range f.denied {
		if strings.HasPrefix(p, prefix) {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`)
			return
		}
	}
	switch {
	case p == "/zones":
		if r.URL.Query().Get("name") == "example.com" {
			fmt.Fprint(w, `{"success":true,"result":[{"id":"z1","name":"example.com","status":"active","account":{"id":"a1"}}]}`)
			return
		}
		fmt.Fprint(w, `{"success":true,"result":[]}`)
	case p == "/zones/z1/dns_records":
		fmt.Fprintf(w, `{"success":true,"result":%s}`, f.records)
	case strings.HasPrefix(p, "/accounts/a1/"):
		fmt.Fprint(w, `{"success":true,"result":[]}`)
	default:
		w.WriteHeader(404)
		fmt.Fprint(w, `{"success":false,"errors":[{"code":7003,"message":"not found"}]}`)
	}
}

func client(t *testing.T, h http.Handler, tok string) *Client {
	t.Helper()
	s := httptest.NewTLSServer(h)
	t.Cleanup(s.Close)
	hc := pqtls.Client(5 * time.Second)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	hc.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	c := New(tok)
	c.Base, c.HTTP = s.URL+"/client/v4", hc
	return c
}

func TestCheckOK(t *testing.T) {
	c := client(t, &fake{records: "[]"}, token)
	r, errs := c.Check(context.Background(), "lxc.lab.example.com")
	if len(errs) != 0 {
		t.Fatalf("errors: %v", errs)
	}
	if r.ZoneName != "example.com" || r.AccountID != "a1" {
		t.Errorf("result: %+v", r)
	}
}

func TestExistingRecord(t *testing.T) {
	c := client(t, &fake{records: `[{"type":"A","name":"lxc.example.com"}]`}, token)
	_, errs := c.Check(context.Background(), "lxc.example.com")
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "already has a A record") {
		t.Fatalf("errors: %v", errs)
	}
}

func TestMissingPermissions(t *testing.T) {
	c := client(t, &fake{records: "[]", denied: map[string]bool{"/accounts/a1/access": true}}, token)
	_, errs := c.Check(context.Background(), "lxc.example.com")
	if len(errs) != 2 {
		t.Fatalf("want apps and organizations refused, got %v", errs)
	}
	for _, e := range errs {
		if !errors.Is(e, ErrToken) {
			t.Errorf("%v is not ErrToken", e)
		}
	}
}

func TestBadTokenNeverPrinted(t *testing.T) {
	c := client(t, &fake{}, "wrong_TOPSECRET2")
	_, errs := c.Check(context.Background(), "lxc.example.com")
	if len(errs) != 1 || !errors.Is(errs[0], ErrToken) {
		t.Fatalf("errors: %v", errs)
	}
	if strings.Contains(errs[0].Error(), "TOPSECRET") {
		t.Fatal("token in error")
	}
}

func TestNoZone(t *testing.T) {
	c := client(t, &fake{}, token)
	_, errs := c.Check(context.Background(), "lxc.other.org")
	if len(errs) != 1 || !strings.Contains(errs[0].Error(), "no zone") {
		t.Fatalf("errors: %v", errs)
	}
}
