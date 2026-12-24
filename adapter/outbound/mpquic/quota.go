package mpquic

import (
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Paths includes validating IDs and abandoned IDs awaiting retirement. This
// is local pressure, not a promise that the peer has issued another CID.
// Only defer background work. A network change's first attempt, explicit
// choices and emergency recovery must not wait for old paths to retire.
func (m *rotation) reserveForHandover(c *quic.Conn, i int) bool {
	if !m.fallback || m.policy == nil || m.requestedPath() == i {
		return false
	}
	m.mu.RLock()
	preferred := i > 0 && m.preferred == i
	m.mu.RUnlock()
	if preferred {
		return false
	}
	used := len(c.Paths())
	if used < handoverPathIDs-2 {
		m.quotaRetry = time.Time{}
		return false
	}
	live := func(index int) bool {
		r := m.routes[index]
		return r != nil && !m.stale[index] && !failedRoute(c, r) && activeRoute(c, r)
	}
	return m.deferMaintenance(time.Now(), used, m.direct && live(0), m.current != 0 && live(m.current))
}

func (m *rotation) deferMaintenance(now time.Time, used int, direct, relay bool) bool {
	// With both paths healthy, keep room for a replacement pair. With
	// neither usable, spend any IDs we have on recovering service.
	if direct == relay || used < handoverPathIDs-1 {
		m.quotaRetry = time.Time{}
		return direct && relay && used >= handoverPathIDs-2
	}
	// One path is working. Give retirement a chance to return an ID, but
	// never wait indefinitely for a high-RTT peer to restore redundancy.
	if m.quotaRetry.IsZero() {
		m.quotaRetry = now.Add(3 * time.Second)
	}
	if used >= handoverPathIDs || now.Before(m.quotaRetry) {
		return true
	}
	m.quotaRetry = time.Time{}
	return false
}
