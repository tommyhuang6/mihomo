package mpquic

import (
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Sender-side feedback, per connection and direction. Samples are delivered
// QUIC packet bytes (not file bytes). scheduler.mu covers all fields.
type loadHistory struct {
	bytes              int64
	floor, previousRTT time.Duration
	solo               float64
	soloAt             time.Time
	soloSamples        int
	penalty            float64 // smoothed cost, in RTT units
}

type loadPolicy struct {
	start      time.Time
	coMovement int
}

type loadWindow struct {
	path         *pathMetrics
	rate         float64
	queue, delta time.Duration
	busy         bool
}

func (h *loadHistory) window(p *pathMetrics, now time.Time, elapsed time.Duration) loadWindow {
	rtt := p.SmoothedRTT
	w := loadWindow{path: p}
	if rtt > 0 && h.bytes > 0 {
		if h.floor == 0 || rtt < h.floor {
			h.floor = rtt
		}
		w.queue = rtt - h.floor
		// Let an obsolete minimum age out after a permanent route change.
		h.floor += w.queue / 32
		if h.previousRTT > 0 {
			w.delta = rtt - h.previousRTT
		}
		h.previousRTT = rtt
		w.rate = float64(h.bytes) / elapsed.Seconds()
		sample := p.bw.snapshot(now)
		w.busy = !p.failed && h.bytes >= 8*1200 && !sample.AppLimited &&
			sample.Confidence >= 0.4 && now.Sub(p.bw.lastLoaded) <= 2*elapsed
	}
	h.bytes = 0
	if now.Sub(h.soloAt) > 18*time.Second {
		h.solo, h.soloSamples = 0, 0
	}
	return w
}

// Repeated co-movement of two inflated queues suggests, but does not prove,
// a shared bottleneck. Neither high delay alone nor a single coincident
// sample is enough. Require useful traffic on both routes.
func (m *loadPolicy) compare(now time.Time, a, b loadWindow) {
	if b.rate > a.rate {
		a, b = b, a
	}
	if !a.busy || !b.busy {
		m.coMovement = 0
		if a.busy && b.rate == 0 {
			h := &a.path.history
			if h.soloSamples == 0 {
				h.solo = a.rate
			} else {
				h.solo += (a.rate - h.solo) / 4
			}
			h.soloAt = now
			h.soloSamples++
		}
		return
	}
	correlated := (a.delta >= 5*time.Millisecond && b.delta >= 5*time.Millisecond) ||
		(a.delta <= -5*time.Millisecond && b.delta <= -5*time.Millisecond)
	if correlated && min(a.queue, b.queue) >= 10*time.Millisecond {
		m.coMovement = min(5, m.coMovement+1)
	} else {
		m.coMovement = max(0, m.coMovement-1)
	}
	// Actual combined delivery below a recent loaded single-path baseline
	// is stronger evidence than correlation. Without such a baseline, only
	// penalize a very small contributor with persistently correlated queues.
	h := a.path.history
	negative := h.soloSamples >= 2 && a.rate+b.rate < 0.85*h.solo
	risk := m.coMovement >= 3 && 4*b.rate < a.rate
	if (negative || risk) && b.path.SmoothedRTT > a.path.SmoothedRTT &&
		b.queue >= 10*time.Millisecond {
		b.path.history.penalty += 0.25
	}
}

// O(1) per packet, with one bounded aggregation per second. Isolated ACKs
// and idle periods cannot train a rate. Three-path make-before-break briefly
// suspends pairwise inference; a new route never inherits a prior penalty.
func (s *scheduler) observe(p *pathMetrics, e quic.PathEvent) {
	if e.IsDuplicate || e.EventAt.IsZero() || e.PacketSize <= 0 {
		return
	}
	now := e.EventAt
	m := &s.policy
	if m.start.IsZero() {
		m.start = now
	}
	if elapsed := now.Sub(m.start); elapsed >= time.Second {
		m.start = now
		if elapsed > 2*time.Second || len(s.paths) > 2 {
			m.coMovement = 0
			for _, path := range s.paths {
				path.history = loadHistory{}
			}
		} else {
			var pair [2]loadWindow
			i := 0
			for _, path := range s.paths {
				path.history.penalty *= 0.75
				pair[i] = path.history.window(path, now, elapsed)
				i++
			}
			m.compare(now, pair[0], pair[1])
		}
	}
	p.history.bytes += int64(e.PacketSize)
}
