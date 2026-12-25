package mpquic

import (
	"context"
	"sync/atomic"

	quic "github.com/qoke/mp-quic-go"
)

// PathSelection follows one opt-in selector across connection lifetimes.
// The zero value is Auto. The automatic pool is a prefix; the last endpoint
// may be explicitly selectable without joining automatic probes or failover.
type PathSelection struct {
	// AutoPreferRelay is set before dialing. It reads cached measurements
	// only and cannot override a concrete selector request.
	AutoPreferRelay func() bool
	automatic       int
	request         atomic.Int32 // index + 1
}

func NewPathSelection(automatic int) *PathSelection {
	return &PathSelection{automatic: automatic}
}

type selectionKey struct{}

func WithPathSelection(ctx context.Context, selection *PathSelection) context.Context {
	return context.WithValue(ctx, selectionKey{}, selection)
}

// Set selects Auto (-1), direct (0), the URL-test winner (-2), or a
// 1-based relay. The worker, not the UI, validates and changes path roles.
func (s *PathSelection) Set(index int) {
	if index < -2 || index > 16 {
		return
	}
	if v := int32(index + 1); s.request.Swap(v) == v {
		return
	}
	rotations.Range(func(_, value any) bool {
		m := value.(*rotation)
		if m.selection == s {
			m.mu.Lock()
			select {
			case m.wake <- struct{}{}:
			default:
			}
			// A blocked candidate must not delay a new manual selection.
			// Physical-network handovers have independent cancellation.
			if m.inProbe && m.cancelProbe != nil {
				m.cancelProbe()
			}
			m.mu.Unlock()
		}
		return true
	})
}

func (m *rotation) automaticCount() int {
	if m.selection != nil && m.selection.automatic > 0 {
		return m.selection.automatic
	}
	return len(m.addrs) - 1
}

// Called only by the connection's rotation worker (or before publication).
func (m *rotation) requestedPath() int {
	if m.selection == nil {
		return -1
	}
	i := int(m.selection.request.Load()) - 1
	if i == -2 {
		return m.choice
	}
	if i >= len(m.addrs) {
		return -1
	}
	return i
}

// Selection -2 names the automatic relay pool, not a pinned endpoint.
// Keep chasing its URL-test winner independently of the serving member.
func (m *rotation) relayPoolSelected() bool {
	return m.selection != nil && m.selection.request.Load() == -1
}

func (m *rotation) slowDirect() bool {
	return m.selection != nil && m.selection.AutoPreferRelay != nil &&
		m.selection.request.Load() == 0 && m.selection.AutoPreferRelay()
}

// Keep the currently serving route until its requested replacement is
// validated. Promote before demoting; signal both ends over the same QUIC
// connection. A failed promotion leaves the current role intact.
func (m *rotation) applySelection(c *quic.Conn) {
	if (m.selection == nil && m.policy == nil) || m.paused() || len(m.changed) != 0 {
		return
	}
	want := m.requestedPath()
	// Use a validated automatic relay, never a manual-only tunnel or a
	// merely nominated candidate. Rotation still follows the URL-test winner.
	if m.relayPoolSelected() {
		want = 0
		if m.current <= m.automaticCount() {
			want = m.current
		}
	} else if want == -1 && m.slowDirect() && m.current <= m.automaticCount() {
		want = m.current
	}
	// Active describes QUIC validation, not the current network. Prefer the
	// one fresh mapping until both are revalidated, without changing the
	// user's request. If neither is fresh leave native failover in control.
	if m.policy != nil && m.direct && m.current != 0 {
		switch {
		case m.stale[0] && m.stale[m.current]:
			return
		case m.stale[m.current]:
			want = 0
		case m.stale[0] && (m.current <= m.automaticCount() || want == m.current):
			want = m.current
		}
	}
	relay := want > 0 && m.current != 0
	if relay == m.relayPrimary || (relay && want != m.current) {
		return
	}

	main, spare := 0, m.current
	if relay {
		main, spare = m.current, 0
	} else if !m.direct {
		return
	}
	if m.policy != nil && m.stale[main] {
		return
	}
	r := m.routes[main]
	if failedRoute(c, r) || c.SetPathStatus(r.id, quic.PathStatusAvailable) != nil {
		return
	}
	if m.direct && m.current != 0 {
		if err := c.SetPathStatus(m.routes[spare].id, quic.PathStatusBackup); err != nil {
			// The other path may have closed concurrently. Retry on refresh.
			return
		}
	}
	m.relayPrimary = relay
}
