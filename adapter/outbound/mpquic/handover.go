package mpquic

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Both peers must have spare connection IDs *before* losing all routes.
// Retiring IDs cannot be reused for several PTOs. Allow three consecutive
// replacements of a direct+backup pair, not eight concurrent data paths.
const handoverPathIDs = 8

// NotifyNetworkChange is a hint from the Android network observer, not a
// request to change the system network. Don't block its callback on QUIC.
// Only explicit fallback sessions opt into physical-network handover.
func NotifyNetworkChange() { NotifyUnderlay(true) }

var offline atomic.Bool
var underlayGeneration atomic.Uint64

func (m *rotation) paused() bool { return m.policy != nil && offline.Load() }

// Publish before checking the generation. A change during the initial
// handshake must be seen either here or by NotifyUnderlay's scan. The
// worker hasn't started yet, so concurrent hints share its one-slot queue.
func (m *rotation) publish(c *quic.Conn, generation uint64) {
	rotations.Store(c, m)
	if generation != underlayGeneration.Load() {
		m.networkHint(!offline.Load())
	}
}

func (m *rotation) networkHint(online bool) {
	if !m.fallback || (!online && m.policy == nil) {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	select {
	case m.changed <- struct{}{}:
	default:
	}
	if m.cancelProbe != nil {
		m.cancelProbe()
	}
}

// NotifyUnderlay cancels local probes on loss. A real handover starts only
// after the host reports an available network, even if it has the same ID.
func NotifyUnderlay(online bool) {
	offline.Store(!online)
	underlayGeneration.Add(1)
	rotations.Range(func(_, value any) bool {
		value.(*rotation).networkHint(online)
		return true
	})
}

// A path's registered Transport must stay open until the QUIC connection
// ends. Recycle only a *parked* transport, with a newly allocated loopback
// source port: the outer Mihomo UDP tunnel keys its NAT table on this port.
// Closing the previous socket wakes the reader, not the owning Transport.
func (r *relayConn) socket() net.PacketConn {
	if pc := r.rebound.Load(); pc != nil {
		return pc
	}
	return r.PacketConn
}
func (r *relayConn) LocalAddr() net.Addr                { return r.socket().LocalAddr() }
func (r *relayConn) Close() error                       { return r.socket().Close() }
func (r *relayConn) SetDeadline(t time.Time) error      { return r.socket().SetDeadline(t) }
func (r *relayConn) SetReadDeadline(t time.Time) error  { return r.socket().SetReadDeadline(t) }
func (r *relayConn) SetWriteDeadline(t time.Time) error { return r.socket().SetWriteDeadline(t) }

func (r *relayConn) rebind() error {
	pc, err := net.ListenUDP("udp4", &net.UDPAddr{IP: r.target.IP})
	if err != nil {
		return err
	}
	// Preserve the transport's buffer requests where the platform permits.
	if n := r.readBuf.Load(); n > 0 {
		_ = pc.SetReadBuffer(int(n))
	}
	if n := r.writeBuf.Load(); n > 0 {
		_ = pc.SetWriteBuffer(int(n))
	}
	old := r.socket()
	r.lastRX.Store(0)
	r.tx.Store(0)
	r.rx.Store(0)
	r.rebound.Store(pc)
	_ = old.Close()
	return nil
}

// Only the rotation worker owns a probe window. A network change cancels
// the whole window, including both candidates of a staggered handover.
func (m *rotation) probeContext(c *quic.Conn, timeout time.Duration) (context.Context, context.CancelFunc) {
	m.mu.Lock()
	if m.paused() || len(m.changed) != 0 || (m.inProbe && len(m.wake) != 0) {
		m.mu.Unlock()
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(c.Context(), timeout)
	m.cancelProbe = cancel
	m.mu.Unlock()
	return ctx, func() {
		cancel()
		m.mu.Lock()
		m.cancelProbe = nil
		m.mu.Unlock()
	}
}

func (m *rotation) validate(c *quic.Conn, r *route, backup bool, timeout time.Duration) error {
	ctx, stop := m.probeContext(c, timeout)
	if ctx == nil {
		return context.Canceled
	}
	defer stop()
	// A cold upstream UDP proxy may still be opening when QUIC's first
	// validation expires. Only retry the explicitly requested relay, once,
	// on the same NAT mapping and within the original cancellation window.
	before := r.relay.tx.Load()
	err := r.join(ctx, c, backup)
	if err != nil && ctx.Err() == nil && r.relay.tx.Load() != before {
		if i := m.requestedPath(); i > 0 && m.routes[i] == r {
			return r.join(ctx, c, backup)
		}
	}
	return err
}

func (m *rotation) prepareNetworkPath(i int) (*route, error) {
	fresh := m.parked[i]
	if fresh == nil {
		r, err := newRoute(m.addrs[i], m.addrs[0])
		if err != nil {
			return nil, err
		}
		m.parked[i], fresh = r, r
	} else if err := fresh.relay.rebind(); err != nil {
		return nil, err
	}
	return fresh, nil
}

func (m *rotation) replaceNetworkPath(c *quic.Conn, i int) error {
	fresh, err := m.prepareNetworkPath(i)
	if err != nil {
		return err
	}
	if err := m.validate(c, fresh, true, 3*time.Second); err != nil {
		return err
	}
	return m.commitNetworkPath(c, i)
}

// Only the rotation worker may publish a validated path or close its
// predecessor. Never close a working route just because a probe timed out.
func (m *rotation) commitNetworkPath(c *quic.Conn, i int) error {
	old, fresh := m.routes[i], m.parked[i]
	if m.paused() || len(m.changed) != 0 {
		_ = c.ClosePath(fresh.id)
		return context.Canceled
	}
	if !m.backup(i) {
		if err := c.SetPathStatus(fresh.id, quic.PathStatusAvailable); err != nil {
			_ = c.ClosePath(fresh.id)
			return err
		}
	}
	if old != nil && ((i == 0 && m.direct) || (i != 0 && i == m.current)) {
		if err := c.ClosePath(old.id); err != nil && !errors.Is(err, quic.ErrPathClosed) {
			_ = c.ClosePath(fresh.id)
			return err
		}
		statusRoute(c, old.id, nil, 0)
	}
	m.routes[i], m.parked[i] = fresh, old
	m.stale[i] = false
	m.register(c, i)
	if i == 0 {
		m.mu.Lock()
		m.direct = true
		m.mu.Unlock()
	}
	// A fresh path can serve immediately while its partner is still probing.
	if m.policy != nil {
		m.applySelection(c)
	}
	return nil
}

// Let a healthy primary finish first, but don't spend its entire validation
// timeout before testing the other route. Both use distinct parked sockets
// and initially advertise Backup. Drain both before reusing either socket.
func (m *rotation) replaceNetworkPair(c *quic.Conn, first, second int) {
	ctx, stop := m.probeContext(c, 3*time.Second)
	if ctx == nil {
		return
	}
	defer stop()
	type result struct {
		index int
		err   error
	}
	done := make(chan result, 2)
	start := func(i int) {
		fresh, err := m.prepareNetworkPath(i)
		if err != nil {
			done <- result{i, err}
			return
		}
		go func() { done <- result{i, fresh.join(ctx, c, true)} }()
	}
	finish := func(r result) {
		if r.err == nil {
			// Failures leave the stale flag set for the second round.
			_ = m.commitNetworkPath(c, r.index)
		}
	}
	start(first)
	pending := 1
	timer := time.NewTimer(140 * time.Millisecond)
	defer timer.Stop()
	select {
	case r := <-done:
		finish(r)
		pending--
	case <-timer.C:
	case <-ctx.Done():
	}
	if ctx.Err() == nil {
		start(second)
		pending++
	}
	for ; pending > 0; pending-- {
		finish(<-done)
	}
}

func (m *rotation) handover(c *quic.Conn) {
	if m.paused() {
		return
	}
	m.quotaRetry = time.Time{}
	m.refresh(c)
	for i, r := range m.routes {
		m.stale[i] = r != nil
	}
	m.stale[0] = true // Re-probe direct even when the first dial used a relay.
	// Prefer the healthy foreground, including an explicitly pinned relay.
	order := []int{0}
	if m.current != 0 {
		order = append(order, m.current)
		direct, relay := m.routes[0], m.routes[m.current]
		if m.policy != nil && (m.backup(0) || !m.direct || direct == nil || failedRoute(c, direct)) &&
			relay != nil && !failedRoute(c, relay) {
			order[0], order[1] = order[1], order[0]
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		if m.policy != nil && len(order) == 2 && m.stale[0] && m.stale[m.current] {
			m.replaceNetworkPair(c, order[0], order[1])
			continue
		}
		for _, i := range order {
			if c.Context().Err() != nil || len(m.changed) != 0 || m.paused() {
				return
			}
			if m.stale[i] && (attempt == 0 || !m.reserveForHandover(c, i)) {
				_ = m.replaceNetworkPath(c, i)
			}
		}
	}
}
