package pqtls

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func server(t *testing.T, groups []tls.CurveID, maxVer uint16) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	s.TLS = &tls.Config{CurvePreferences: groups, MaxVersion: maxVer}
	s.StartTLS()
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return s, pool
}

func client(pool *x509.CertPool) *http.Client {
	c := Client(5 * time.Second)
	c.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	return c
}

func TestHybridAccepted(t *testing.T) {
	s, pool := server(t, nil, 0)
	resp, err := client(pool).Get(s.URL)
	if err != nil {
		t.Fatalf("hybrid server refused: %v", err)
	}
	defer resp.Body.Close()
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("negotiated %v", resp.TLS.CurveID)
	}
}

func TestClassicalRefused(t *testing.T) {
	for name, cfg := range map[string]struct {
		groups []tls.CurveID
		maxVer uint16
	}{
		"x25519 only": {[]tls.CurveID{tls.X25519}, 0},
		"p256 only":   {[]tls.CurveID{tls.CurveP256}, 0},
		"tls 1.2":     {nil, tls.VersionTLS12},
	} {
		t.Run(name, func(t *testing.T) {
			s, pool := server(t, cfg.groups, cfg.maxVer)
			if resp, err := client(pool).Get(s.URL); err == nil {
				resp.Body.Close()
				t.Fatal("classical server accepted")
			}
		})
	}
}

func TestRedirectToHTTPRefused(t *testing.T) {
	s, pool := server(t, nil, 0)
	s.Config.Handler = http.RedirectHandler("http://example.invalid/", http.StatusFound)
	_, err := client(pool).Get(s.URL)
	if err == nil || !strings.Contains(err.Error(), "refusing redirect") {
		t.Fatalf("got %v", err)
	}
}

func TestVerifyConnectionGuard(t *testing.T) {
	err := Config().VerifyConnection(tls.ConnectionState{CurveID: tls.X25519})
	if err == nil {
		t.Fatal("classical group passed the post-handshake check")
	}
}
