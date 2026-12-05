package mirrors

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sleek-inc/lxc-ui-distro/internal/pqtls"
)

const list = `##
## Arch Linux repository mirrorlist
##

## Worldwide
#Server = https://fastly.mirror.pkgbuild.com/$repo/os/$arch
#Server = https://geo.mirror.pkgbuild.com/$repo/os/$arch
#Server = http://mirror.rackspace.com/archlinux/$repo/os/$arch

## Germany
#Server = https://mirror.example.de/archlinux/$repo/os/$arch
Server = https://mirror.example.de/archlinux/$repo/os/$arch
`

func TestCandidates(t *testing.T) {
	ms, err := Candidates(strings.NewReader(list))
	if err != nil {
		t.Fatal(err)
	}
	if len(ms) != 2 {
		t.Fatalf("want fastly and the German mirror, got %+v", ms)
	}
	if ms[0].Server != Fallback || ms[1].Country != "Germany" {
		t.Errorf("%+v", ms)
	}
	if got := WithFallback(ms[1:]); len(got) != 2 || got[1].Server != Fallback {
		t.Errorf("fallback not added: %+v", got)
	}
}

func lastsyncServer(t *testing.T, ts int64, groups []tls.CurveID, delay time.Duration) *httptest.Server {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/archlinux/lastsync" {
			http.NotFound(w, r)
			return
		}
		time.Sleep(delay)
		fmt.Fprintf(w, "%d\n", ts)
	}))
	s.TLS = &tls.Config{CurvePreferences: groups}
	s.StartTLS()
	t.Cleanup(s.Close)
	return s
}

func TestProbeAndSelect(t *testing.T) {
	now := time.Unix(1796493710, 0)
	fresh := lastsyncServer(t, now.Unix(), nil, 30*time.Millisecond)
	faster := lastsyncServer(t, now.Unix()-600, nil, 0)
	stale := lastsyncServer(t, now.Unix()-2*3600, nil, 0)
	classical := lastsyncServer(t, now.Unix(), []tls.CurveID{tls.X25519}, 0)

	pool := x509.NewCertPool()
	var ms []Mirror
	for name, s := range map[string]*httptest.Server{"fresh": fresh, "faster": faster, "stale": stale, "classical": classical} {
		pool.AddCert(s.Certificate())
		ms = append(ms, Mirror{Server: s.URL + "/archlinux/$repo/os/$arch", Country: name})
	}
	hc := pqtls.Client(5 * time.Second)
	hc.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	p := &Prober{HTTP: hc, Concurrency: 2, Timeout: 5 * time.Second, Now: func() time.Time { return now }}
	got := Select(p.Probe(context.Background(), ms), 10)
	if len(got) != 2 || got[0].Country != "faster" || got[1].Country != "fresh" {
		for _, m := range got {
			t.Logf("%s %v %v", m.Country, m.Latency, m.Err)
		}
		t.Fatalf("want faster, fresh; got %d", len(got))
	}
	var buf bytes.Buffer
	if err := Render(&buf, got, now); err != nil {
		t.Fatal(err)
	}
	if strings.Count(buf.String(), "\nServer = ") != 2 || !strings.Contains(buf.String(), "X25519MLKEM768") {
		t.Errorf("mirrorlist:\n%s", buf.String())
	}
}

func TestSelectFallbackLastAndLimit(t *testing.T) {
	now := time.Now()
	ms := []Mirror{
		{Server: Fallback, Group: tls.X25519MLKEM768, LastSync: now, Latency: time.Millisecond},
		{Server: "https://a/$repo", Group: tls.X25519MLKEM768, LastSync: now, Latency: 3 * time.Millisecond},
		{Server: "https://b/$repo", Group: tls.X25519MLKEM768, LastSync: now, Latency: 2 * time.Millisecond},
		{Server: "https://c/$repo", Group: tls.X25519, LastSync: now},
	}
	got := Select(ms, 1)
	if len(got) != 2 || got[0].Server != "https://b/$repo" || got[1].Server != Fallback {
		t.Fatalf("%+v", got)
	}
}
