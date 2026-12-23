package mpquic

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Config is shared by the opt-in client and server only.
func Config() *quic.Config {
	cfg := &quic.Config{
		// Allow useful progress while a gap on the slower path is repaired.
		// This is receive credit, not the congestion window. Keep the normal
		// 1.5x connection/stream ratio and both existing maximum windows.
		InitialStreamReceiveWindow:     1536 << 10,
		InitialConnectionReceiveWindow: 2304 << 10,
		EnableDatagrams:                true,
		DisablePathMTUDiscovery:        true,
		InitialPacketSize:              1200,
		KeepAlivePeriod:                10 * time.Second,
		MaxIdleTimeout:                 60 * time.Second,
		MaxPaths:                       3,
		MultipathControllerFactory:     NewScheduler,
	}
	ConfigureCC(cfg)
	return cfg
}

// Each local relay forwards to the same QUIC listener. AddPath targets the
// handshake peer, so expose one logical address to QUIC on both sockets.
// Embed only PacketConn: optimized UDP methods would bypass this mapping.
type relayConn struct {
	net.PacketConn
	target, peer *net.UDPAddr
	tx, rx       atomic.Uint64
	lastRX       atomic.Int64
	probeTX      atomic.Pointer[time.Time] // nil: idle; zero time: awaiting first write
}

// Forward buffer tuning but not ReadMsgUDP/WriteMsgUDP, which bypass remapping.
func (r *relayConn) SetReadBuffer(n int) error {
	if pc, ok := r.PacketConn.(interface{ SetReadBuffer(int) error }); ok {
		return pc.SetReadBuffer(n)
	}
	return errors.ErrUnsupported
}

func (r *relayConn) SetWriteBuffer(n int) error {
	if pc, ok := r.PacketConn.(interface{ SetWriteBuffer(int) error }); ok {
		return pc.SetWriteBuffer(n)
	}
	return errors.ErrUnsupported
}

func (r *relayConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if armed := r.probeTX.Load(); armed != nil && armed.IsZero() {
		now := time.Now()
		r.probeTX.CompareAndSwap(armed, &now)
	}
	n, err := r.PacketConn.WriteTo(b, r.target)
	r.tx.Add(uint64(n))
	return n, err
}

func (r *relayConn) finishProbe() time.Duration {
	if first := r.probeTX.Swap(nil); first != nil && !first.IsZero() {
		return time.Since(*first)
	}
	return 0
}

func (r *relayConn) ReadFrom(b []byte) (int, net.Addr, error) {
	for {
		n, from, err := r.PacketConn.ReadFrom(b)
		if err != nil {
			return 0, nil, err
		}
		if addr, ok := from.(*net.UDPAddr); ok && addr.AddrPort() == r.target.AddrPort() {
			if n > 0 {
				r.lastRX.Store(time.Now().UnixNano())
			}
			r.rx.Add(uint64(n))
			return n, r.peer, nil
		}
	}
}

func relayAddress(addr string) (*net.UDPAddr, error) {
	// Never invoke DNS on a configuration value. Both endpoints must be
	// numeric loopback relays and are not arbitrary UDP destinations.
	a, err := netip.ParseAddrPort(addr)
	if err != nil || !a.Addr().Is4() || !a.Addr().IsLoopback() || a.Port() == 0 {
		return nil, errors.New("mpquic: expected local IPv4 UDP relay with nonzero port")
	}
	return net.UDPAddrFromAddrPort(a), nil
}

type route struct {
	relay *relayConn
	tr    *quic.Transport
	id    quic.PathID
	rtt   time.Duration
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

// DialPaths retains the two-endpoint API.
func DialPaths(ctx context.Context, tlsConfig *tls.Config, first, second string) (*quic.Conn, error) {
	var group []string
	if second != "" {
		group = []string{second}
	}
	return DialCandidates(ctx, tlsConfig, first, group, 0, 0)
}

// DialCandidates binds a single session to one direct route and a relay pool.
// Only the first handshake blocks application streams. Path validation and
// rotation are scoped to the session, not to the initiating request.
func DialCandidates(ctx context.Context, tlsConfig *tls.Config, first string, group []string, tolerance, interval time.Duration) (*quic.Conn, error) {
	m, err := newRotation(first, group, tolerance, interval)
	if err != nil {
		return nil, err
	}
	var failures error
	for i, addr := range m.addrs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		r, err := newRoute(addr, m.addrs[0])
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		timeout := 6 * time.Second
		if i+1 < len(m.addrs) {
			timeout = 2 * time.Second
		}
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		c, err := r.tr.Dial(dialCtx, m.addrs[0], tlsConfig, Config())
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
		r.rtt = time.Since(start)
		m.routes[i] = r
		m.current = i
		m.direct = i == 0
		rotations.Store(c, m)
		StatusSession(ctx, c)
		m.register(c, i)
		go m.maintain(c)
		return c, nil
	}
	return nil, failures
}

// Probe a candidate as a backup, so ordinary data is not assigned to it
// during comparison. After the first validation, path IDs are never reused.
func (r *route) join(c *quic.Conn, candidate bool) error {
	p, err := c.AddPath(r.tr)
	if err != nil {
		return err
	}
	if candidate {
		if err := p.SetStatus(quic.PathStatusBackup); err != nil {
			p.Close()
			return err
		}
	}
	ctx, cancel := context.WithTimeout(c.Context(), 6*time.Second)
	defer cancel()
	// Probe may queue behind the previous path's retirement (3 PTOs).
	// Keep the overall deadline but only score time since the first send.
	r.relay.probeTX.Store(new(time.Time))
	err = p.Probe(ctx)
	rtt := r.relay.finishProbe()
	if err != nil {
		p.Close()
		return err
	}
	id, ok := p.ID()
	if !ok {
		p.Close()
		return errors.New("mpquic: missing validated path ID")
	}
	r.id, r.rtt = id, rtt
	return nil
}
