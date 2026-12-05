// Package mirrors writes a pacman mirrorlist of stock Arch mirrors that pass
// a hybrid post-quantum TLS handshake and are synced.
//
// pacman fetches over libcurl and OpenSSL, and the distro's openssl.cnf
// allows only ML-KEM hybrid groups, so a classical mirror would fail every
// download. Listing only mirrors that pass keeps updates working instead of
// failing over mirror after mirror.
//
// archlinux.org's mirror status API is classical-only, so it cannot be used.
// Candidates come from the pacman-mirrorlist package instead, and sync state
// is read from each mirror's own lastsync file, over hybrid TLS.
package mirrors

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
)

// Fallback is used last when it passes: Fastly's CDN in front of Arch's own
// mirror, which negotiates X25519MLKEM768.
const Fallback = "https://fastly.mirror.pkgbuild.com/$repo/os/$arch"

// Excluded mirrors are never listed. geo.mirror.pkgbuild.com offered only
// classical X25519 when measured on 2026-12-05.
var Excluded = []string{"geo.mirror.pkgbuild.com"}

// MaxLag is how far behind the newest mirror a mirror may be.
const MaxLag = time.Hour

// Mirror is one candidate and what the probe found.
type Mirror struct {
	// Server is the pacman Server value, with $repo and $arch.
	Server   string
	Country  string
	Group    tls.CurveID
	LastSync time.Time
	Latency  time.Duration
	Err      error
}

// Host returns the mirror's host name.
func (m Mirror) Host() string {
	u, err := url.Parse(m.Server)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// Candidates reads a pacman-mirrorlist file. Commented Server lines count,
// since the package ships every mirror commented out. Only HTTPS mirrors are
// kept, and excluded hosts are dropped.
func Candidates(r io.Reader) ([]Mirror, error) {
	var out []Mirror
	seen := map[string]bool{}
	country := ""
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if c, ok := strings.CutPrefix(line, "## "); ok {
			country = c
			continue
		}
		line = strings.TrimLeft(line, "# ")
		rest, ok := strings.CutPrefix(line, "Server")
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		rest, ok = strings.CutPrefix(rest, "=")
		if !ok {
			continue
		}
		srv := strings.TrimSpace(rest)
		if !strings.HasPrefix(srv, "https://") || !strings.Contains(srv, "$repo") || seen[srv] {
			continue
		}
		m := Mirror{Server: srv, Country: country}
		if slices.Contains(Excluded, m.Host()) {
			continue
		}
		seen[srv] = true
		out = append(out, m)
	}
	return out, sc.Err()
}

// base is the mirror's root, where lastsync lives.
func base(server string) string {
	i := strings.Index(server, "$repo")
	if i < 0 {
		return server
	}
	return server[:i]
}

// Prober probes mirrors.
type Prober struct {
	HTTP        *http.Client
	Concurrency int
	Timeout     time.Duration
	Now         func() time.Time
}

// NewProber returns a prober on the hybrid-only TLS client.
func NewProber() *Prober {
	return &Prober{HTTP: pqtls.Client(10 * time.Second), Concurrency: 32, Timeout: 8 * time.Second, Now: time.Now}
}

// Probe fetches lastsync from every candidate in parallel. A mirror passes
// when the hybrid handshake completes and lastsync is a timestamp.
func (p *Prober) Probe(ctx context.Context, ms []Mirror) []Mirror {
	out := slices.Clone(ms)
	sem := make(chan struct{}, max(1, p.Concurrency))
	var wg sync.WaitGroup
	for i := range out {
		wg.Add(1)
		go func(m *Mirror) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			p.probeOne(ctx, m)
		}(&out[i])
	}
	wg.Wait()
	return out
}

func (p *Prober) probeOne(ctx context.Context, m *Mirror) {
	ctx, cancel := context.WithTimeout(ctx, p.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base(m.Server)+"lastsync", nil)
	if err != nil {
		m.Err = err
		return
	}
	start := time.Now()
	resp, err := p.HTTP.Do(req)
	if err != nil {
		m.Err = err
		return
	}
	defer resp.Body.Close()
	m.Latency = time.Since(start)
	if resp.TLS != nil {
		m.Group = resp.TLS.CurveID
	}
	if resp.StatusCode != http.StatusOK {
		m.Err = fmt.Errorf("lastsync: HTTP %d", resp.StatusCode)
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64))
	if err != nil {
		m.Err = err
		return
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil || ts <= 0 {
		m.Err = fmt.Errorf("lastsync is not a timestamp")
		return
	}
	m.LastSync = time.Unix(ts, 0)
}

// Select keeps mirrors that passed and are within MaxLag of the newest one,
// fastest first, at most n of them. The fallback is appended last when it
// passed and is not already listed.
func Select(ms []Mirror, n int) []Mirror {
	var newest time.Time
	for _, m := range ms {
		if m.Err == nil && m.LastSync.After(newest) {
			newest = m.LastSync
		}
	}
	var ok []Mirror
	var fallback *Mirror
	for i, m := range ms {
		if m.Err != nil || newest.Sub(m.LastSync) > MaxLag || !slices.Contains(pqtls.Groups, m.Group) {
			continue
		}
		if m.Server == Fallback {
			fallback = &ms[i]
			continue
		}
		ok = append(ok, m)
	}
	sort.SliceStable(ok, func(i, j int) bool { return ok[i].Latency < ok[j].Latency })
	if len(ok) > n {
		ok = ok[:n]
	}
	if fallback != nil {
		ok = append(ok, *fallback)
	}
	return ok
}

// Render writes a mirrorlist.
func Render(w io.Writer, ms []Mirror, now time.Time) error {
	bw := bufio.NewWriter(w)
	fmt.Fprintf(bw, "# Written by lxcui-install mirrors on %s.\n", now.UTC().Format(time.RFC3339))
	fmt.Fprintln(bw, "# Only mirrors that completed a hybrid post-quantum TLS handshake")
	fmt.Fprintf(bw, "# and were within %v of the newest sync are listed, fastest first.\n", MaxLag)
	fmt.Fprintln(bw, "# lxcui-mirrors.timer rewrites this file weekly; edits are lost.")
	for _, m := range ms {
		fmt.Fprintf(bw, "\n# %s, %v, %s\nServer = %s\n", m.Country, m.Group, m.Latency.Round(time.Millisecond), m.Server)
	}
	return bw.Flush()
}

// WithFallback adds the fallback mirror to the candidates when the list does
// not have it.
func WithFallback(ms []Mirror) []Mirror {
	for _, m := range ms {
		if m.Server == Fallback {
			return ms
		}
	}
	return append(ms, Mirror{Server: Fallback, Country: "Worldwide"})
}
