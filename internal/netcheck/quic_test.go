package netcheck

import (
	"context"
	"encoding/binary"
	"net"
	"os"
	"testing"
	"time"
)

// fakeQUIC answers like a QUIC server: a Version Negotiation packet whose
// DCID is the probe's SCID. With wrongID it echoes garbage.
func fakeQUIC(t *testing.T, wrongID bool) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 23 {
				continue
			}
			scid := buf[15:23]
			if wrongID {
				scid = []byte("12345678")
			}
			resp := []byte{0x80}
			resp = binary.BigEndian.AppendUint32(resp, 0)
			resp = append(resp, 8)
			resp = append(resp, scid...)
			resp = append(resp, 8)
			resp = append(resp, buf[6:14]...)
			resp = binary.BigEndian.AppendUint32(resp, 1)
			_, _ = pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().(*net.UDPAddr).Port
}

func TestQUICReachable(t *testing.T) {
	ctx := context.Background()
	port := fakeQUIC(t, false)
	if err := QUICReachable(ctx, []string{"localhost"}, port, time.Second); err != nil {
		t.Fatalf("answering server: %v", err)
	}
	bad := fakeQUIC(t, true)
	if err := QUICReachable(ctx, []string{"localhost"}, bad, 200*time.Millisecond); err == nil {
		t.Fatal("wrong connection ID accepted")
	}
}

func TestQUICSilentIsBlocked(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port
	if err := QUICReachable(context.Background(), []string{"127.0.0.1"}, port, 100*time.Millisecond); err == nil {
		t.Fatal("silent port reported reachable")
	}
}

// TestLiveCloudflare runs only when asked, since it needs the internet.
func TestLiveCloudflare(t *testing.T) {
	if os.Getenv("LXCUI_LIVE_NET") == "" {
		t.Skip("set LXCUI_LIVE_NET=1 to probe Cloudflare")
	}
	if err := QUICReachable(context.Background(), TunnelEdges, TunnelPort, 3*time.Second); err != nil {
		t.Fatal(err)
	}
}
