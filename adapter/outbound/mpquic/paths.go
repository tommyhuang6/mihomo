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
	rebound           atomic.Pointer[net.UDPConn]
	readBuf, writeBuf atomic.Int64
	target, peer      *net.UDPAddr
	tx, rx            atomic.Uint64
	lastRX            atomic.Int64
	probeTX           atomic.Pointer[time.Time] // nil: idle; zero time: awaiting first write
}

// Forward buffer tuning but not ReadMsgUDP/WriteMsgUDP, which bypass remapping.
func (r *relayConn) SetReadBuffer(n int) error {
	r.readBuf.Store(int64(n))
	if pc, ok := r.socket().(interface{ SetReadBuffer(int) error }); ok {
		return pc.SetReadBuffer(n)
	}
	return errors.ErrUnsupported
}

func (r *relayConn) SetWriteBuffer(n int) error {
	r.writeBuf.Store(int64(n))
	if pc, ok := r.socket().(interface{ SetWriteBuffer(int) error }); ok {
		return pc.SetWriteBuffer(n)
	}
	return errors.ErrUnsupported
}

func (r *relayConn) WriteTo(b []byte, _ net.Addr) (int, error) {
	if armed := r.probeTX.Load(); armed != nil && armed.IsZero() {
		now := time.Now()
		r.probeTX.CompareAndSwap(armed, &now)
	}
	n, err := r.socket().WriteTo(b, r.target)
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
		pc := r.socket()
		n, from, err := pc.ReadFrom(b)
		if err != nil && r.rebound.Load() != nil && pc != r.socket() {
			continue
		}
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

type fallbackKey struct{}

// WithFallback requests native QUIC backup paths for all relays on this
// dial. The default remains aggregation. The peer learns the path status
// over the existing connection; no server configuration change is needed.
func WithFallback(ctx context.Context) context.Context {
	return context.WithValue(ctx, fallbackKey{}, true)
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
	var selection *PathSelection
	if fallback, _ := ctx.Value(fallbackKey{}).(bool); fallback {
		selection, _ = ctx.Value(selectionKey{}).(*PathSelection)
	}
	m, err := newSelectedRotation(first, group, tolerance, interval, selection)
	if err != nil {
		return nil, err
	}
	m.fallback, _ = ctx.Value(fallbackKey{}).(bool)
	if m.fallback {
		m.policy, _ = ctx.Value(groupPolicyKey{}).(GroupPolicy)
	}
	var failures error
	var history *DialHistory
	if m.policy != nil {
		history, _ = ctx.Value(dialHistoryKey{}).(*DialHistory)
	}
	next := 0
	if history != nil {
		next = history.next
	}
	order, pinned := m.dialOrderFrom(next)
	for pos, i := range order {
		if m.paused() {
			return nil, errors.New("mpquic: no physical network")
		}
		addr := m.addrs[i]
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if history != nil && pos >= pinned {
			history.next = i // zero-based successor of this 1-based candidate
		}
		r, err := newRoute(addr, m.addrs[0])
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		timeout := 6 * time.Second
		if pos+1 < len(order) {
			timeout = 2 * time.Second
		}
		if deadline, ok := ctx.Deadline(); ok && history != nil && pos < pinned && pinned < len(order) {
			// A short caller deadline must still leave room for an automatic
			// candidate and the subsequent application handshake.
			timeout = min(timeout, time.Until(deadline)/time.Duration(pinned-pos+2))
		}
		generation := underlayGeneration.Load()
		dialCtx, cancel := context.WithTimeout(ctx, timeout)
		start := time.Now()
		cfg := Config()
		if m.fallback {
			cfg.MaxPaths = handoverPathIDs
			cfg.MultipathControllerFactory = newFallbackScheduler
			// A receiver with no outstanding packets otherwise waits up to
			// 10s before noticing a silent relay. Only the explicit group
			// bridge with another relay to try needs the shorter idle PING.
			if m.policy != nil && len(group) > 1 {
				cfg.KeepAlivePeriod = time.Second
			}
		}
		c, err := r.tr.Dial(dialCtx, m.addrs[0], tlsConfig, cfg)
		cancel()
		if err != nil {
			r.close()
			if history != nil && pos > pinned && ctx.Err() != nil {
				history.next = i - 1 // retry a truncated final slot with a full budget
			}
			failures = errors.Join(failures, fmt.Errorf("relay %d: %w", i, err))
			continue
		}
		if !c.ConnectionState().SupportsMultipath {
			c.CloseWithError(0, "multipath required")
			r.close()
			return nil, errors.New("mpquic: peer did not negotiate multipath")
		}
		// Even a standby can complete the handshake when the preferred
		// route is down. A lone backup remains usable.
		m.relayPrimary = i > 0 && (m.requestedPath() == i || (i <= m.automaticCount() && (m.relayPoolSelected() || m.slowDirect())))
		if m.backup(i) {
			if err := c.SetPathStatus(0, quic.PathStatusBackup); err != nil {
				c.CloseWithError(0, "")
				r.close()
				return nil, err
			}
		}
		r.rtt = time.Since(start)
		if history != nil && i > 0 && i <= m.automaticCount() {
			history.next = i - 1 // last successful handshake, after pinned choices
		}
		m.routes[i] = r
		m.current = i
		m.direct = i == 0
		m.publish(c, generation)
		StatusSession(ctx, c)
		m.register(c, i)
		go m.maintain(c)
		return c, nil
	}
	return nil, failures
}

// Signal backup status before the first probe, including for the first
// relay in fallback mode. Path IDs are never reused.
func (r *route) join(ctx context.Context, c *quic.Conn, backup bool) error {
	p, err := c.AddPath(r.tr)
	if err != nil {
		return err
	}
	if backup {
		if err := p.SetStatus(quic.PathStatusBackup); err != nil {
			p.Close()
			return err
		}
	}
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
