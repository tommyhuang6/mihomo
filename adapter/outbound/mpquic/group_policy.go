package mpquic

import (
	"context"

	quic "github.com/qoke/mp-quic-go"
)

// GroupPolicy returns a 1-based candidate index (0 if unavailable), and
// whether the fallback group currently prefers the relay over direct.
// It is called serially and must only read cached results, never dial.
type GroupPolicy func() (relay int, preferRelay bool)

type groupPolicyKey struct{}

func WithGroupPolicy(ctx context.Context, policy GroupPolicy) context.Context {
	return context.WithValue(ctx, groupPolicyKey{}, policy)
}

func (m *rotation) readPolicy() bool {
	if m.policy == nil {
		return false
	}
	i, prefer := m.policy()
	if i < 1 || i >= len(m.addrs) {
		// No known target: retain the validated spare, not a stale
		// instruction to prefer it over a recovered direct path.
		i, prefer = 0, false
	}
	changed := m.choice != i
	m.choice, m.relayFirst = i, prefer
	return changed
}

// Place the two group choices first without renumbering the candidates.
func (m *rotation) dialOrder() []int {
	order := make([]int, 0, len(m.addrs))
	order = append(order, 0)
	if m.choice != 0 {
		order = append(order, m.choice)
		if m.relayFirst {
			order[0], order[1] = order[1], order[0]
		}
	}
	for i := 1; i < len(m.addrs); i++ {
		if i != m.choice {
			order = append(order, i)
		}
	}
	return order
}

func (m *rotation) backup(i int) bool {
	return m.fallback && ((i != 0) != m.relayFirst)
}

// Only the worker changes roles. Promote before demoting and keep the
// transport's own failure detector in charge while a route is unreachable.
func (m *rotation) reconcile(c *quic.Conn) {
	if m.policy == nil || !m.direct || m.current == 0 {
		return
	}
	main, spare := m.routes[0], m.routes[m.current]
	if m.relayFirst {
		main, spare = spare, main
	}
	if failedRoute(c, main) {
		return
	}
	var usable, promote, demote bool
	for _, p := range c.Paths() {
		if p.State != quic.PathStateActive {
			continue
		}
		switch p.ID {
		case main.id:
			usable = p.PeerStatus != quic.PathStatusBackup
			promote = p.Status == quic.PathStatusBackup
		case spare.id:
			demote = p.Status != quic.PathStatusBackup
		}
	}
	if !usable || (promote && c.SetPathStatus(main.id, quic.PathStatusAvailable) != nil) {
		return
	}
	if demote {
		_ = c.SetPathStatus(spare.id, quic.PathStatusBackup)
	}
}
