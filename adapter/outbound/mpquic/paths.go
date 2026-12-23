package mpquic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"net"
	"sync/atomic"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Config is shared by the opt-in client and server only.
func Config() *quic.Config {
	return &quic.Config{
		EnableDatagrams:            true,
		DisablePathMTUDiscovery:    true,
		InitialPacketSize:          1200,
		KeepAlivePeriod:            10 * time.Second,
		MaxIdleTimeout:             60 * time.Second,
		MaxPaths:                   3,
		MultipathControllerFactory: NewScheduler,
	}
}

// Each local relay forwards to the same QUIC listener. AddPath targets the
// handshake peer, so expose one logical address to QUIC on both sockets.
// Embed only PacketConn: optimized UDP methods would bypass this mapping.
type relayConn struct {
	net.PacketConn
	target, peer *net.UDPAddr
	tx, rx       atomic.Uint64
}

func (r *relayConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	n, err := r.PacketConn.WriteTo(b, r.target)
	r.tx.Add(uint64(n))
	return n, err
}

func (r *relayConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := r.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		if addr, ok := from.(*net.UDPAddr); ok && addr.AddrPort() == r.target.AddrPort() {
			r.rx.Add(uint64(n))
			return n, r.peer, nil
		}
	}
}

func relayAddress(addr string) (*net.UDPAddr, error) {
	a, err := net.ResolveUDPAddr("udp4", addr)
	if err != nil {
		return nil, err
	}
	if !a.IP.IsLoopback() || a.Port == 0 {
		return nil, errors.New("mpquic: expected local UDP relay with nonzero port")
	}
	a.IP = a.IP.To4()
	return a, nil
}

type route struct {
	relay *relayConn
	tr    *quic.Transport
	id    quic.PathID
}

func newRoute(target, peer *net.UDPAddr) (*route, error) {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: target.IP})
	if err != nil {
		return nil, err
	}
	r := &relayConn{PacketConn: pc, target: target, peer: peer}
	return &route{relay: r, tr: &quic.Transport{Conn: r}}, nil
}

func (r *route) close() {
	r.tr.Close()
	r.relay.Close()
}

// DialPaths returns after the first handshake. A slow backup never blocks
// opening application streams. Subsequent probes belong to the session, not
// to the caller's dial context.
func DialPaths(ctx context.Context, tlsConfig *tls.Config, first, second string) (*quic.Conn, error) {
	a, err := relayAddress(first)
	if err != nil {
		return nil, err
	}
	addrs := []*net.UDPAddr{a}
	if second != "" {
		b, err := relayAddress(second)
		if err != nil {
			return nil, err
		}
		if a.AddrPort() == b.AddrPort() {
			return nil, errors.New("mpquic: identical local relays")
		}
		addrs = append(addrs, b)
	}
	var failures error
	for i, addr := range addrs {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		r, err := newRoute(addr, a)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		timeout := 6 * time.Second
		if i == 0 && len(addrs) > 1 {
			timeout = 2 * time.Second
		}
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		c, err := r.tr.Dial(dialCtx, a, tlsConfig, Config())
		cancel()
		if err != nil {
			r.close()
			failures = errors.Join(failures, fmt.Errorf("relay %d: %w", i, err))
			continue
		}
		if !c.ConnectionState().SupportsMultipath {
			c.CloseWithError(0, "multipath required")
			r.close()
			return nil, errors.New("mpquic: peer did not negotiate multipath")
		}
		log.Printf("mpquic: validated path 0 via local relay %d", addr.Port)
		if len(addrs) == 1 {
			go func() { <-c.Context().Done(); r.close() }()
		} else {
			go maintainPaths(c, r, addrs[1-i])
		}
		return c, nil
	}
	return nil, failures
}

func (r *route) join(c *quic.Conn) error {
	p, err := c.AddPath(r.tr)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(c.Context(), 6*time.Second)
	defer cancel()
	if err := p.Probe(ctx); err != nil {
		p.Close()
		return err
	}
	id, ok := p.ID()
	if !ok {
		p.Close()
		return errors.New("mpquic: missing validated path ID")
	}
	r.id = id
	log.Printf("mpquic: validated path %d via local relay %d", id, r.relay.target.Port)
	return nil
}

// Never close a registered Transport until the session ends: it owns
// connection IDs for the entire connection, not just the failed path.
// The library's ACK-based failure detector handles transient stalls; probe
// again only after abandonment or a failed initial validation.
func maintainPaths(c *quic.Conn, first *route, other *net.UDPAddr) {
	defer first.close()
	second, err := newRoute(other, first.relay.peer)
	if err != nil {
		log.Printf("mpquic: cannot bind second socket: %v", err)
		<-c.Context().Done()
		return
	}
	defer second.close()
	routes := [2]*route{first, second}
	live := [2]bool{true, false}
	tick := time.NewTicker(3 * time.Second)
	defer tick.Stop()
	lastLog := time.Now()
	for c.Context().Err() == nil {
		paths := c.Paths()
		report := time.Since(lastLog) >= 30*time.Second
		for i, r := range routes {
			if live[i] && len(paths) != 0 {
				live[i] = false
				for _, p := range paths {
					if p.ID == r.id && p.State != quic.PathStateAbandoned {
						live[i] = true
						break
					}
				}
			}
			if !live[i] {
				err := r.join(c)
				live[i] = err == nil
				if err != nil && c.Context().Err() == nil {
					log.Printf("mpquic: relay %d probe failed: %v", r.relay.target.Port, err)
				}
			}
			if report {
				log.Printf("mpquic: relay=%d path=%d registered=%v wire_tx=%d wire_rx=%d",
					r.relay.target.Port, r.id, live[i], r.relay.tx.Load(), r.relay.rx.Load())
			}
		}
		if report {
			if stats, ok := c.MultipathController().(interface {
				GetStatistics() map[quic.PathID]quic.PathStatistics
			}); ok {
				for id, p := range stats.GetStatistics() {
					log.Printf("mpquic: path=%d srtt=%v rttvar=%v packets=%d lost=%d cwnd=%d",
						id, p.SmoothedRTT, p.RTTVar, p.PacketsSent, p.PacketsLost, p.CongestionWindow)
				}
			}
			lastLog = time.Now()
		}
		select {
		case <-c.Context().Done():
			return
		case <-tick.C:
		}
	}
}
