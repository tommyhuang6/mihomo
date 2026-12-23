package mpquic

import "context"

// GroupPolicy returns a 1-based candidate index (0 if unavailable), and
// whether to try that relay first for the initial handshake only.
// It is called serially and must only read cached results, never dial.
type GroupPolicy func() (relay int, preferRelay bool)

type groupPolicyKey struct{}

func WithGroupPolicy(ctx context.Context, policy GroupPolicy) context.Context {
	return context.WithValue(ctx, groupPolicyKey{}, policy)
}

// Retain the relay choice but never store the fallback group's HTTP result
// as a path role. Only dialOrder consumes the second return value.
func (m *rotation) readPolicy() (changed, dialRelayFirst bool) {
	if m.policy == nil {
		return false, false
	}
	i, prefer := m.policy()
	if i < 1 || i > m.automaticCount() {
		// No known target: retain the validated spare.
		i, prefer = 0, false
	}
	changed = m.choice != i
	m.choice = i
	return changed, prefer
}

// Place the two group choices first without renumbering the candidates.
func (m *rotation) dialOrder() []int {
	_, relayFirst := m.readPolicy()
	order := make([]int, 0, len(m.addrs))
	order = append(order, 0)
	choice := m.choice
	if m.slowDirect() {
		relayFirst = true
	}
	if i := m.requestedPath(); i >= 0 {
		relayFirst = i > 0
		if relayFirst {
			choice = i
		}
	}
	if choice != 0 {
		order = append(order, choice)
		if relayFirst {
			order[0], order[1] = order[1], order[0]
		}
	}
	for i := 1; i <= m.automaticCount(); i++ {
		if i != choice {
			order = append(order, i)
		}
	}
	return order
}

// Candidate zero is direct, even when QUIC path zero is a relay. Native
// QUIC uses a backup when no healthy primary exists and switches back on
// recovery without the rotation worker rewriting either role.
func (m *rotation) backup(i int) bool {
	return m.fallback && ((i != 0) != m.relayPrimary)
}
