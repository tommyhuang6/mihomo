package mpquic

import (
	"context"
	"errors"
	"log"
	"net"
	"sync"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// A registered Transport owns connection IDs until the whole connection
// closes. Reuse it on subsequent probes of the same endpoint. There are at
// most 17 transports (one per endpoint), plus one reusable spare each.
// Handover may briefly validate two replacements alongside two old paths.
var rotations sync.Map // *quic.Conn -> *rotation

type rotation struct {
	changed         chan struct{}
	cancelProbe     context.CancelFunc // guarded by mu
	inProbe         bool               // guarded by mu; not a network handover
	parked          [17]*route
	stale           [17]bool
	retryMapping    [17]time.Time // worker only; failed NAT renewal isn't a bad relay
	quotaRetry      time.Time     // worker only: bound the wait to restore a missing standby
	addrs           []*net.UDPAddr
	routes          []*route
	tolerance, step time.Duration
	wake            chan struct{}
	failureWake     chan struct{} // coalesced QUIC state changes, not user requests
	failedRelay     *route        // worker only: consume each failure edge once
	cursor          int
	fallback        bool
	policy          GroupPolicy
	selection       *PathSelection
	relayPrimary    bool // worker-owned, true when a validated relay is preferred
	choice          int  // latest group result, distinct from a user's preference

	// One worker owns the routes and updates the public snapshot. Callers
	// never wait on network operations while inspecting/changing preference.
	mu                 sync.RWMutex
	direct             bool
	current, preferred int            // indexes, 0 = no current relay / automatic choice
	retries            [17]relayRetry // same indexes as routes; primary is never penalized
}

type relayRetry struct {
	failures int
	until    time.Time
}

// RelayBackoff is the address-free retry state of one candidate.
type RelayBackoff struct {
	Failures         int `json:"failures"`
	RemainingSeconds int `json:"remaining_seconds"`
}

// RelayBackoffs follows RelayCandidates order and excludes the direct path.
func RelayBackoffs(c *quic.Conn) []RelayBackoff {
	v, ok := rotations.Load(c)
	if !ok {
		return nil
	}
	m := v.(*rotation)
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := time.Now()
	out := make([]RelayBackoff, len(m.addrs)-1)
	for i := range out {
		b := m.retries[i+1]
		remaining := max(0, b.until.Sub(now))
		out[i] = RelayBackoff{b.failures, int((remaining + time.Second - 1) / time.Second)}
	}
	return out
}

func newRotation(first string, group []string, tolerance, interval time.Duration) (*rotation, error) {
	return newSelectedRotation(first, group, tolerance, interval, nil)
}

func newSelectedRotation(first string, group []string, tolerance, interval time.Duration, selection *PathSelection) (*rotation, error) {
	if selection != nil && selection.automatic != 0 {
		if n := selection.automatic; n < 1 || n > 15 || len(group) < n || len(group) > n+1 {
			return nil, errors.New("mpquic: expected up to 15 automatic relays and one optional manual relay")
		}
	} else if len(group) > 15 {
		return nil, errors.New("mpquic: at most 15 relay candidates")
	}
	if tolerance <= 0 {
		tolerance = 25 * time.Millisecond
	}
	if interval <= 0 {
		interval = 180 * time.Second
	}
	m := &rotation{
		changed:   make(chan struct{}, 1),
		selection: selection,
		tolerance: tolerance, step: max(3*time.Second, interval/time.Duration(max(1, len(group)-1))),
		routes: make([]*route, len(group)+1), wake: make(chan struct{}, 1),
	}
	seen := make(map[string]bool)
	for _, s := range append([]string{first}, group...) {
		a, err := relayAddress(s)
		if err != nil {
			return nil, err
		}
		if seen[a.String()] {
			return nil, errors.New("mpquic: duplicate local relay")
		}
		seen[a.String()] = true
		m.addrs = append(m.addrs, a)
	}
	return m, nil
}

// RelayCandidates returns the configured relays in preference-index order,
// excluding the primary, with no references into live state.
func RelayCandidates(c *quic.Conn) []string {
	v, ok := rotations.Load(c)
	if !ok {
		return nil
	}
	var out []string
	for _, a := range v.(*rotation).addrs[1:] {
		out = append(out, a.String())
	}
	return out
}

// RelayStatus distinguishes a requested relay from an actually validated one.
func RelayStatus(c *quic.Conn) (primary, secondary, preferred string) {
	v, ok := rotations.Load(c)
	if !ok {
		return
	}
	m := v.(*rotation)
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.direct {
		primary = m.addrs[0].String()
	}
	if m.current != 0 {
		secondary = m.addrs[m.current].String()
	}
	if m.preferred != 0 {
		preferred = m.addrs[m.preferred].String()
	}
	return
}

// PreferRelay is asynchronous. An unreachable requested relay never displaces
// a working path. Pass "" to resume automatic selection.
func PreferRelay(c *quic.Conn, endpoint string) error {
	v, ok := rotations.Load(c)
	if !ok || c.Context().Err() != nil {
		return net.ErrClosed
	}
	m := v.(*rotation)
	idx := 0
	if endpoint != "" {
		for i, a := range m.addrs[1:] {
			if a.String() == endpoint {
				idx = i + 1
				break
			}
		}
		if idx == 0 {
			return errors.New("mpquic: not a configured relay")
		}
	}
	m.mu.Lock()
	m.preferred = idx
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return nil
}

func (m *rotation) preference() int {
	if i := m.requestedPath(); i > 0 {
		return i
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.preferred == 0 || m.preferred > m.automaticCount() {
		return m.choice
	}
	return m.preferred
}

func (m *rotation) register(c *quic.Conn, i int) {
	r := m.routes[i]
	if s, ok := c.MultipathController().(*scheduler); ok {
		s.bindRoute(r.id, i, &r.relay.lastRX)
		if m.fallback && len(m.addrs) > 2 && m.failureWake == nil {
			m.failureWake = make(chan struct{}, 1)
			s.mu.Lock()
			s.failureWake = m.failureWake
			s.mu.Unlock()
		}
	}
	statusRoute(c, r.id, r.relay, i)
	log.Printf("mpquic: validated path %d via local relay %d", r.id, r.relay.target.Port)
}

func activeRoute(c *quic.Conn, r *route) bool {
	for _, p := range c.Paths() {
		if p.ID == r.id && p.State == quic.PathStateActive {
			return true
		}
	}
	return false
}

func failedRoute(c *quic.Conn, r *route) bool {
	s, ok := c.MultipathController().(*scheduler)
	return ok && s.pathFailed(r.id)
}

// A newly failed or removed relay must not wait for the previous probe's
// pacing deadline. Keep candidate backoffs, even on an emergency handoff.
func (m *rotation) relayFailureEdge(previous int, failed bool) bool {
	if !m.fallback || len(m.addrs) <= 2 {
		return false
	}
	var lost *route
	if failed && m.current != 0 {
		lost = m.routes[m.current]
	}
	first := lost != nil && lost != m.failedRelay
	m.failedRelay = lost
	return first || previous != m.current
}

func (m *rotation) refresh(c *quic.Conn) {
	for _, i := range []int{0, m.current} {
		if (i == 0 && !m.direct) || (i != 0 && i != m.current) {
			continue
		}
		r := m.routes[i]
		if !activeRoute(c, r) {
			statusRoute(c, r.id, nil, 0)
			m.mu.Lock()
			if i == 0 {
				m.direct = false
			} else {
				m.current = 0
			}
			m.mu.Unlock()
		}
		if m.current == 0 {
			break
		}
	}
}

func (m *rotation) probe(c *quic.Conn, i int) error {
	r := m.routes[i]
	if r == nil {
		var err error
		r, err = newRoute(m.addrs[i], m.addrs[0])
		if err != nil {
			return err
		}
		m.routes[i] = r
	} else if m.stale[i] {
		if err := r.relay.rebind(); err != nil {
			return err
		}
	}
	m.stale[i] = false
	replacing := i != 0 && m.current != 0
	before := r.relay.tx.Load()
	m.mu.Lock()
	m.inProbe = m.selection != nil
	m.mu.Unlock()
	err := m.validate(c, r, replacing || m.backup(i), 6*time.Second)
	m.mu.Lock()
	m.inProbe = false
	m.mu.Unlock()
	if err == nil && i != 0 && m.selection != nil && len(m.wake) > 0 {
		// A successful validation raced a newer request. Do not retire
		// the working path, or charge a failure to either candidate.
		if closeErr := c.ClosePath(r.id); closeErr == nil || errors.Is(closeErr, quic.ErrPathClosed) {
			return context.Canceled
		}
	}
	if errors.Is(err, context.Canceled) || (err != nil && m.paused()) {
		return context.Canceled
	}
	// Do not blame a relay for a local path-ID shortage. A validated
	// candidate is healthy even when it loses the latency comparison.
	if i != 0 && (err == nil || (c.Context().Err() == nil && r.relay.tx.Load() != before)) {
		m.recordProbe(i, time.Now(), err == nil)
	}
	if err != nil {
		return err
	}
	m.register(c, i)
	if i == 0 {
		m.mu.Lock()
		m.direct = true
		m.mu.Unlock()
		m.applySelection(c)
		return nil
	}
	if replacing {
		old := m.routes[m.current]
		m.readPolicy() // the group could have changed while validating
		want := m.preference()
		oldRTT := old.rtt
		if s, ok := c.MultipathController().(*scheduler); ok {
			if t := s.GetStatistics()[old.id].SmoothedRTT; t > 0 {
				oldRTT = t
			}
		}
		// The candidate is still marked Backup. A preference may have
		// changed while validating it, so re-check before retiring anything.
		replace := want == i || (m.current > m.automaticCount() && (m.requestedPath() <= 0 || m.relayPoolSelected())) || !activeRoute(c, old) || failedRoute(c, old) ||
			(m.policy == nil && want == 0 && r.rtt > 0 && oldRTT > m.tolerance && r.rtt < oldRTT-m.tolerance)
		status := quic.PathStatusAvailable
		if m.backup(i) {
			status = quic.PathStatusBackup
		}
		if !replace || failedRoute(c, r) || c.SetPathStatus(r.id, status) != nil {
			if err := c.ClosePath(r.id); err == nil || errors.Is(err, quic.ErrPathClosed) {
				statusRoute(c, r.id, nil, 0)
				return nil
			}
			// QUIC refused to remove the only remaining usable route.
			if err := c.SetPathStatus(r.id, status); err != nil {
				return err
			}
		}
		if err := c.ClosePath(old.id); err != nil && !errors.Is(err, quic.ErrPathClosed) {
			if c.ClosePath(r.id) == nil {
				statusRoute(c, r.id, nil, 0)
			}
			return err
		}
		statusRoute(c, old.id, nil, 0)
	}
	m.mu.Lock()
	m.current = i
	m.mu.Unlock()
	m.applySelection(c)
	return nil
}

func (m *rotation) report(c *quic.Conn) {
	for i, r := range m.routes {
		if r == nil || !(i == 0 && m.direct || i > 0 && i == m.current) {
			continue
		}
		log.Printf("mpquic: relay=%d path=%d wire_tx=%d wire_rx=%d", r.relay.target.Port, r.id, r.relay.tx.Load(), r.relay.rx.Load())
	}
	if s, ok := c.MultipathController().(*scheduler); ok {
		for id, p := range s.GetStatistics() {
			log.Printf("mpquic: path=%d srtt=%v rttvar=%v packets=%d lost=%d cwnd=%d", id, p.SmoothedRTT, p.RTTVar, p.PacketsSent, p.PacketsLost, p.CongestionWindow)
		}
	}
}

// Keep a failed preference but let other candidates restore redundancy
// before retrying it. An explicit user selection clears this hold.
const preferredBackoff = 15 * time.Second

func (m *rotation) recordProbe(i int, now time.Time, success bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b := &m.retries[i]
	if success {
		*b = relayRetry{}
		return
	}
	b.failures++
	base := 3 * time.Minute
	if i == m.preferred || i == m.requestedPath() {
		base = preferredBackoff
	}
	delay := min(30*time.Minute, base<<min(b.failures-1, 7))
	if len(m.addrs) == 2 {
		delay = 3 * time.Second // no other relay to try
	}
	b.until = now.Add(delay)
}

func (m *rotation) holdPreferred(i int, now time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if until := now.Add(preferredBackoff); m.retries[i].until.Before(until) && len(m.addrs) > 2 {
		m.retries[i].until = until
	}
}

func (m *rotation) retryPreferred() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.retries[m.preferred].until = time.Time{}
	if i := m.requestedPath(); i >= 0 {
		m.retryMapping[i] = time.Time{}
		if i != 0 {
			m.retries[i].until = time.Time{}
		}
	}
}

// A standby can remain Active indefinitely after its old network disappears:
// no data is sent on it to trip the failure detector. Repair at most one
// mapping per pass, on a parked socket, after foreground work.
func (m *rotation) repairStale(c *quic.Conn, now time.Time) bool {
	if m.policy == nil || m.paused() {
		return false
	}
	order := [2]int{0, m.current}
	if m.current != 0 && (m.requestedPath() == m.current || m.slowDirect()) {
		order[0], order[1] = order[1], order[0]
	}
	for _, i := range order {
		if !m.stale[i] || (i == 0 && !m.direct) || now.Before(m.retryMapping[i]) || m.reserveForHandover(c, i) {
			continue
		}
		m.retryMapping[i] = now.Add(3 * time.Second)
		fresh, err := m.prepareNetworkPath(i)
		if err != nil {
			return true
		}
		m.mu.Lock()
		m.inProbe = true
		m.mu.Unlock()
		defer func() {
			m.mu.Lock()
			m.inProbe = false
			m.mu.Unlock()
		}()
		ctx, stop := m.probeContext(c, 1500*time.Millisecond)
		if ctx == nil {
			return true
		}
		// Handovers and manual requests cancel via probeContext. A failure
		// edge must also preempt this background check. Drain before reuse.
		done := make(chan error, 1)
		go func() { done <- fresh.join(ctx, c, true) }()
		select {
		case err = <-done:
			stop()
		case <-m.failureWake:
			stop()
			err = <-done
		}
		if err == nil {
			_ = m.commitNetworkPath(c, i)
		}
		return true
	}
	return false
}

func (m *rotation) nextRelay(now time.Time, want int, failed, due bool) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.automaticCount()
	if want != 0 && want != m.current && !now.Before(m.retries[want].until) {
		return want
	}
	// Do not keep a manual-only tunnel as the automatic spare merely
	// because the URL-test winner is cooling down. Try another member.
	retireManual := m.current > n && (m.requestedPath() <= 0 || m.relayPoolSelected())
	if m.current != 0 && !failed && !retireManual && (want != 0 || !due) {
		return 0
	}
	rescue := 0
	for range n {
		m.cursor = 1 + m.cursor%n
		if m.cursor == m.current {
			continue
		}
		if !now.Before(m.retries[m.cursor].until) {
			return m.cursor
		}
		if rescue == 0 {
			rescue = m.cursor
		}
	}
	// If all alternatives are cooling down, bound the wait for just one
	// candidate. A complete pass leaves cursor unchanged, so repeated ticks
	// shorten the same deadline, never postpone it or retry in a tight loop.
	if rescue != 0 && (failed || m.current == 0) {
		b := &m.retries[rescue]
		if until := now.Add(preferredBackoff); b.until.After(until) {
			b.until = until
		}
	}
	return 0
}

// Only this worker probes paths. Stagger automatic probes over one interval;
// while both routes are usable at most one challenger is in flight.
func (m *rotation) maintain(c *quic.Conn) {
	defer func() {
		rotations.Delete(c)
		for _, r := range m.parked {
			if r != nil {
				r.close()
			}
		}
		for _, r := range m.routes {
			if r != nil {
				r.close()
			}
		}
	}()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	next, report := time.Now().Add(m.step), time.Now().Add(30*time.Second)
	var retryDirect, retryRelay time.Time
	var retryRequested bool
	for c.Context().Err() == nil {
		if m.paused() {
			select {
			case <-c.Context().Done():
				return
			case <-m.changed:
				m.handover(c)
				continue
			}
		}
		select {
		case <-m.changed:
			m.handover(c)
			continue
		default:
		}
		select {
		case <-m.wake:
			retryRequested = true
		default:
		}
		previous := m.current
		m.refresh(c)
		if changed, _ := m.readPolicy(); changed {
			retryRelay = time.Time{}
		}
		// A group selection can race a new URL-test winner. Retry that
		// winner, not the cached one, only on an explicit wake.
		if retryRequested {
			retryRequested = false
			retryDirect, retryRelay = time.Time{}, time.Time{}
			m.retryPreferred()
		}
		m.applySelection(c)
		now := time.Now()
		failed := m.current != 0 && failedRoute(c, m.routes[m.current])
		urgent := m.relayFailureEdge(previous, failed)
		manual := m.requestedPath()
		firstRelay := manual > 0 && manual != m.current && !now.Before(retryRelay) && !now.Before(m.retries[manual].until)
		if !urgent && !firstRelay && !m.direct && !now.Before(retryDirect) && !m.reserveForHandover(c, 0) {
			err := m.probe(c, 0)
			if errors.Is(err, context.Canceled) {
				continue
			}
			if err != nil {
				log.Printf("mpquic: direct probe: %v", err)
			}
			retryDirect = time.Now().Add(5 * time.Second)
			now = time.Now()
			failed = m.current != 0 && failedRoute(c, m.routes[m.current])
			urgent = m.relayFailureEdge(previous, failed)
		}
		want := m.preference()
		if m.paused() {
			continue
		}
		if want != 0 && want == previous && (failed || m.current != previous) {
			m.holdPreferred(want, now)
		}
		var i int
		if urgent || !now.Before(retryRelay) {
			// If all paths are backups, QUIC may use them all. Do not
			// introduce a second healthy relay just to measure it during
			// an outage. Manual requests and failure recovery still run.
			due := m.policy == nil && !now.Before(next) && (!m.fallback || (m.direct && !failedRoute(c, m.routes[0])))
			i = m.nextRelay(now, want, failed, due)
		}
		if i != 0 && !m.reserveForHandover(c, i) {
			if err := m.probe(c, i); errors.Is(err, context.Canceled) {
				continue
			} else if err != nil {
				log.Printf("mpquic: relay %d probe: %v", i, err)
			}
			if i == want && m.current != i && !m.paused() {
				m.holdPreferred(i, time.Now())
			}
			next = now.Add(m.step)
			retryRelay = time.Now().Add(3 * time.Second)
			if m.policy != nil && m.preference() != want {
				retryRelay = time.Time{}
			}
		} else if m.repairStale(c, now) {
			continue
		}
		if !now.Before(report) {
			m.report(c)
			report = now.Add(30 * time.Second)
		}
		select {
		case <-c.Context().Done():
			return
		case <-tick.C:
		case <-m.failureWake:
			// Re-read the current path's state; never reset a preferred
			// relay's cooldown on a stale or unrelated notification.
		case <-m.changed:
			m.handover(c)
		case <-m.wake:
			retryRequested = true
		}
	}
}

// ValidateRelays rejects invalid proxy configuration before opening a socket.
func ValidateRelays(primary string, candidates []string) error {
	_, err := newRotation(primary, candidates, 0, 0)
	return err
}

// ValidateSelectionRelays accepts an extra manual-only route only for an
// explicitly shared selector. Ordinary relay configurations retain their cap.
func ValidateSelectionRelays(primary string, candidates []string, automatic int) error {
	_, err := newSelectedRotation(primary, candidates, 0, 0, NewPathSelection(automatic))
	return err
}
