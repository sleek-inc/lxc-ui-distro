// Package netcheck tests the network paths an install needs.
package netcheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"time"
)

// TunnelEdges are Cloudflare's tunnel edge names. cloudflared dials them on
// UDP 7844 for QUIC, the only transport where the tunnel offers
// post-quantum key agreement.
var TunnelEdges = []string{"region1.v2.argotunnel.com", "region2.v2.argotunnel.com"}

// TunnelPort is the tunnel's QUIC port.
const TunnelPort = 7844

// greaseVersion is a reserved QUIC version (RFC 9000, section 15). A server
// that receives an Initial-sized datagram with a version it does not support
// must answer with a Version Negotiation packet, so the reply proves that
// UDP reaches a QUIC endpoint and back, without any handshake.
const greaseVersion = 0x1a2a3a4a

// QUICReachable reports whether any of hosts answers a QUIC version
// negotiation probe on port. Every address of every host is tried until one
// answers.
func QUICReachable(ctx context.Context, hosts []string, port int, perTry time.Duration) error {
	var last error = errors.New("no addresses")
	r := net.DefaultResolver
	for _, h := range hosts {
		addrs, err := r.LookupIPAddr(ctx, h)
		if err != nil {
			last = err
			continue
		}
		for _, a := range addrs {
			if err := versionProbe(ctx, &net.UDPAddr{IP: a.IP, Port: port, Zone: a.Zone}, perTry); err != nil {
				last = fmt.Errorf("%s (%s): %w", h, a.IP, err)
				continue
			}
			return nil
		}
	}
	return last
}

func versionProbe(ctx context.Context, addr *net.UDPAddr, timeout time.Duration) error {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr.String())
	if err != nil {
		return err
	}
	defer c.Close()
	pkt, scid, err := probePacket()
	if err != nil {
		return err
	}
	for try := 0; try < 2; try++ {
		if _, err := c.Write(pkt); err != nil {
			return err
		}
		_ = c.SetReadDeadline(time.Now().Add(timeout))
		buf := make([]byte, 1500)
		n, err := c.Read(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			return err
		}
		if err := checkVersionNegotiation(buf[:n], scid); err != nil {
			return err
		}
		return nil
	}
	return errors.New("no answer: UDP is blocked or dropped on the way")
}

// probePacket builds a 1200-byte long-header packet with a reserved version.
func probePacket() (pkt, scid []byte, err error) {
	pkt = make([]byte, 1200)
	pkt[0] = 0xc0
	binary.BigEndian.PutUint32(pkt[1:5], greaseVersion)
	pkt[5] = 8
	if _, err := rand.Read(pkt[6:14]); err != nil {
		return nil, nil, err
	}
	pkt[14] = 8
	if _, err := rand.Read(pkt[15:23]); err != nil {
		return nil, nil, err
	}
	return pkt, bytes.Clone(pkt[15:23]), nil
}

// checkVersionNegotiation accepts a Version Negotiation packet whose
// destination connection ID echoes our source connection ID, so a stray or
// spoofed datagram does not count.
func checkVersionNegotiation(b, scid []byte) error {
	if len(b) < 7 || b[0]&0x80 == 0 {
		return errors.New("answer is not a QUIC long-header packet")
	}
	if binary.BigEndian.Uint32(b[1:5]) != 0 {
		return errors.New("answer is not a QUIC version negotiation")
	}
	dl := int(b[5])
	if len(b) < 6+dl || !bytes.Equal(b[6:6+dl], scid) {
		return errors.New("answer does not echo the probe's connection ID")
	}
	return nil
}
