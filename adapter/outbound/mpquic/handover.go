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

func (m *rotation) paused() bool { return m.policy != nil && offline.Load() }

// NotifyUnderlay cancels local probes on loss. A real handover starts only
// after the host reports an available network, even if it has the same ID.
func NotifyUnderlay(online bool) {
	offline.Store(!online)
	rotations.Range(func(_, value any) bool {
		m := value.(*rotation)
		if m.fallback && (online || m.policy != nil) {
			m.mu.Lock()
			select {
			case m.changed <- struct{}{}:
			default:
			}
			if m.cancelProbe != nil {
				m.cancelProbe()
			}
			m.mu.Unlock()
		}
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

// An in-progress challenger on the old network must not hold up recovery.
func (m *rotation) validate(c *quic.Conn, r *route, backup bool, timeout time.Duration) error {
	m.mu.Lock()
	if m.paused() || len(m.changed) != 0 {
		m.mu.Unlock()
		return context.Canceled
	}
	ctx, cancel := context.WithTimeout(c.Context(), timeout)
	m.cancelProbe = cancel
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		m.cancelProbe = nil
		m.mu.Unlock()
	}()
	return r.join(ctx, c, backup)
}

// Called only by maintain. No stream, application socket, or TLS session
// is recreated. Keep both old paths until their replacements validate.
func (m *rotation) replaceNetworkPath(c *quic.Conn, i int) error {
	old := m.routes[i]
	fresh := m.parked[i]
	if fresh == nil {
		r, err := newRoute(m.addrs[i], m.addrs[0])
		if err != nil {
			return err
		}
		m.parked[i], fresh = r, r
	} else if err := fresh.relay.rebind(); err != nil {
		return err
	}
	if err := m.validate(c, fresh, true, 3*time.Second); err != nil {
		return err
	}
	if len(m.changed) != 0 {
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
	return nil
}

func (m *rotation) handover(c *quic.Conn) {
	if m.paused() {
		return
	}
	m.refresh(c)
	for i, r := range m.routes {
		m.stale[i] = r != nil
	}
	// Refresh direct first unless only a healthy relay was carrying the
	// bound session. This changes probe order, never the replacement roles.
	order := []int{0}
	if m.current != 0 {
		order = append(order, m.current)
		direct, relay := m.routes[0], m.routes[m.current]
		if m.policy != nil && (!m.direct || direct == nil || failedRoute(c, direct)) &&
			relay != nil && !failedRoute(c, relay) {
			order[0], order[1] = order[1], order[0]
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		for _, i := range order {
			if c.Context().Err() != nil || len(m.changed) != 0 {
				return
			}
			if i == 0 && !m.direct || m.stale[i] {
				if err := m.replaceNetworkPath(c, i); err != nil && c.Context().Err() == nil && len(m.changed) == 0 {
					// A subsequent attempt opens another port, never the old mapping.
					m.stale[i] = true
				}
			}
		}
	}
}
