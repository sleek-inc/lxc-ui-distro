// Package pqtls builds TLS clients that accept only hybrid post-quantum key
// exchange.
//
// Go ignores openssl.cnf, so the distro's system-wide policy does not reach
// Go programs; every HTTPS client in this repository is built here instead.
// The client offers only ML-KEM hybrids, requires TLS 1.3 and checks the
// negotiated group after the handshake, so a server that only speaks
// classical X25519 or ECDHE is refused, never fallen back to.
package pqtls

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"time"
)

// Groups are the key exchange groups offered, in order of preference:
// X25519 + ML-KEM-768 first, the NIST-curve hybrids after it.
var Groups = []tls.CurveID{
	tls.X25519MLKEM768,
	tls.SecP384r1MLKEM1024,
	tls.SecP256r1MLKEM768,
}

// ErrClassical is returned when a handshake ends on a group that is not a
// hybrid. With the curve preferences above this cannot happen against a
// correct server; the check guards against a library change.
var ErrClassical = errors.New("server did not negotiate a post-quantum hybrid key exchange")

// Config returns a TLS client configuration that accepts only hybrid groups.
func Config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: slices.Clone(Groups),
		VerifyConnection: func(cs tls.ConnectionState) error {
			if !slices.Contains(Groups, cs.CurveID) {
				return fmt.Errorf("%w (got %v)", ErrClassical, cs.CurveID)
			}
			return nil
		},
	}
}

// Client returns an HTTPS client built on Config. It never uses a proxy from
// the environment, and refuses redirects that leave HTTPS.
func Client(timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: 15 * time.Second}).DialContext,
		TLSClientConfig:     Config(),
		TLSHandshakeTimeout: 15 * time.Second,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        4,
		IdleConnTimeout:     30 * time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("refusing redirect to %s", req.URL.Scheme)
			}
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// Probe completes one TLS handshake with addr ("host:port") and returns the
// negotiated group. It sends no request.
func Probe(addr, serverName string, timeout time.Duration) (tls.CurveID, error) {
	d := &net.Dialer{Timeout: timeout}
	cfg := Config()
	cfg.ServerName = serverName
	conn, err := tls.DialWithDialer(d, "tcp", addr, cfg)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	return conn.ConnectionState().CurveID, nil
}
