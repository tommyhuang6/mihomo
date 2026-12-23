package mpquic

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

var reserved = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"), // cloud platform address
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalV6 = netip.MustParsePrefix("2000::/3")

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || (ip.Is6() && !globalV6.Contains(ip)) {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

// Resolve once, then dial only the approved numeric address (no second DNS lookup).
func dial(ctx context.Context, network, target string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(target)
	if err != nil || host == "" || strings.Contains(host, "%") {
		return nil, errFrame
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return nil, errFrame
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 4 * time.Second}
	for _, ip := range ips {
		if !public(ip) {
			continue
		}
		address := netip.AddrPortFrom(ip.Unmap(), uint16(n)).String()
		if c, e := d.DialContext(ctx, network, address); e == nil {
			return c, nil
		}
	}
	return nil, errors.New("mpquic: no reachable public destination")
}

func Serve(ctx context.Context, addr string, tlsConfig *tls.Config) error {
	if tlsConfig == nil || tlsConfig.ClientCAs == nil || tlsConfig.GetConfigForClient != nil {
		return errors.New("mpquic: static client trust pool required")
	}
	tc := tlsConfig.Clone()
	tc.ClientAuth = tls.RequireAndVerifyClientCert
	tc.MinVersion = tls.VersionTLS13
	tc.NextProtos = []string{ALPN}
	cfg := Config()
	cfg.MaxIncomingStreams = 128
	cfg.MaxIncomingUniStreams = -1
	ln, err := quic.ListenAddr(addr, tc, cfg)
	if err != nil {
		return err
	}
	defer ln.Close()
	leases := make(chan struct{}, 16)
	for {
		c, err := ln.Accept(ctx)
		if err != nil {
			return err
		}
		state := c.ConnectionState()
		if !state.SupportsMultipath || state.TLS.NegotiatedProtocol != ALPN || len(state.TLS.VerifiedChains) == 0 {
			c.CloseWithError(1, "connection requirements not met")
			continue
		}
		select {
		case leases <- struct{}{}:
			go func(c *quic.Conn) {
				defer func() { <-leases }()
				defer c.CloseWithError(0, "")
				go auditPaths(c)
				if c.ConnectionState().SupportsDatagrams.Remote {
					go serveUDP(c)
				}
				for {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go serveTCP(c.Context(), s)
				}
			}(c)
		default:
			c.CloseWithError(2, "busy")
		}
	}
}

func serveTCP(ctx context.Context, s *quic.Stream) {
	defer s.CancelRead(0)
	defer s.Close()
	s.SetDeadline(time.Now().Add(12 * time.Second))
	var length [2]byte
	if _, err := io.ReadFull(s, length[:]); err != nil {
		return
	}
	n := int(binary.BigEndian.Uint16(length[:]))
	if n == 0 || n > maxTarget {
		return
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(s, buf); err != nil {
		return
	}
	dst, err := dial(ctx, "tcp", string(buf))
	if err != nil {
		s.Write([]byte{1})
		return
	}
	defer dst.Close()
	stop := context.AfterFunc(ctx, func() { dst.Close() })
	defer stop()
	if _, err = s.Write([]byte{0}); err != nil {
		return
	}
	s.SetDeadline(time.Time{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(dst, s); err != nil {
			dst.Close()
			return
		}
		dst.(*net.TCPConn).CloseWrite()
		dst.SetReadDeadline(time.Now().Add(2 * time.Minute))
	}()
	_, err = io.Copy(s, dst)
	if err != nil {
		s.CancelWrite(1)
	} else {
		s.Close()
	}
	s.SetReadDeadline(time.Now().Add(2 * time.Minute))
	dst.SetWriteDeadline(time.Now().Add(2 * time.Minute))
	<-done
}

type flowKey struct {
	id     uint32
	target string
}

func serveUDP(c *quic.Conn) {
	var a Assembler
	var mu sync.Mutex
	flows := make(map[flowKey]net.Conn)
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, dst := range flows {
			dst.Close()
		}
	}()
	for {
		p, err := c.ReceiveDatagram(c.Context())
		if err != nil {
			return
		}
		id, t, b, err := a.Push(p)
		if err != nil || b == nil {
			continue
		}
		key := flowKey{id, t}
		mu.Lock()
		dst, exists := flows[key]
		full := len(flows) >= 64
		mu.Unlock()
		if !exists {
			if full {
				continue
			}
			dst, err = dial(c.Context(), "udp", t)
			if err != nil {
				continue
			}
			mu.Lock()
			flows[key] = dst
			mu.Unlock()
			go func(k flowKey, d net.Conn) {
				defer func() {
					d.Close()
					mu.Lock()
					delete(flows, k)
					mu.Unlock()
				}()
				buf := make([]byte, 65535)
				for {
					d.SetReadDeadline(time.Now().Add(90 * time.Second))
					n, err := d.Read(buf)
					if err != nil {
						return
					}
					if err = SendPacket(c, k.id, d.RemoteAddr().String(), buf[:n]); err != nil {
						return
					}
				}
			}(key, dst)
		}
		dst.SetDeadline(time.Now().Add(90 * time.Second))
		if _, err = dst.Write(b); err != nil {
			dst.Close()
		}
	}
}

// Report path diversity and use without logging addresses, identities or traffic.
func auditPaths(c *quic.Conn) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-c.Context().Done():
			return
		case <-tick.C:
			ips := map[string]bool{}
			active := 0
			for _, p := range c.Paths() {
				if p.State == quic.PathStateActive && p.RemoteAddr != nil {
					active++
					host, _, err := net.SplitHostPort(p.RemoteAddr.String())
					if err == nil {
						ips[host] = true
					}
				}
			}
			if m, ok := c.MultipathController().(*scheduler); ok {
				for id, stat := range m.GetStatistics() {
					log.Printf("active=%d distinct_ips=%d path=%d sent=%d lost=%d rtt=%v", active, len(ips), id, stat.BytesSent, stat.PacketsLost, stat.SmoothedRTT)
				}
			}
		}
	}
}
