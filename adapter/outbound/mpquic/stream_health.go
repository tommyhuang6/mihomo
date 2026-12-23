package mpquic

import (
	"math/bits"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Declared losses among the last 64 resolved non-duplicate data packets.
// This is not a count of physical link drops. Keep timestamps only for
// loss bits so a single batch of callbacks cannot look like sustained loss.
type streamHealth struct {
	mask        uint64
	count, next int
	losses      [64]time.Time
	last, until time.Time
	holds       uint64
	retryUntil  time.Time
	repeated    uint8
}

func (h *streamHealth) reset() { *h = streamHealth{holds: h.holds} }

// A completed hold opens a fresh trial. Only another independently
// measured failure soon afterwards can increase the next hold. Recovery,
// path changes and loss of progress on the survivor clear the backoff.
func (h *streamHealth) expire(now time.Time) {
	if h.until.IsZero() || now.Before(h.until) {
		return
	}
	retry, level := h.until.Add(2*time.Second), h.repeated
	h.reset()
	if now.Before(retry) {
		h.retryUntil = retry
		h.repeated = level
	}
}

func (h *streamHealth) hold(now time.Time, rtt time.Duration, loaded bool) {
	if !loaded || !now.Before(h.retryUntil) {
		h.repeated = 0
	} else {
		h.repeated = min(2, h.repeated+1)
	}
	base := min(2500*time.Millisecond, max(800*time.Millisecond, 5*rtt))
	h.until = now.Add(min(5*time.Second, base<<h.repeated))
	h.holds++
}

func (h *streamHealth) sample(e quic.PathEvent, lost bool) {
	if e.IsDuplicate || e.PacketSize < 600 || e.EventAt.IsZero() {
		return
	}
	now := e.EventAt
	if now.Before(h.last) {
		return
	}
	h.expire(now)
	if h.until.IsZero() && !h.last.IsZero() && now.Sub(h.last) > 2*time.Second {
		h.reset()
	}
	h.last = now
	h.mask <<= 1
	if lost {
		h.mask |= 1
		h.losses[h.next] = now
	}
	h.next = (h.next + 1) % 64
	h.count = min(64, h.count+1)
}

func (h *streamHealth) fraction() float64 {
	return float64(bits.OnesCount64(h.mask)) / float64(max(1, h.count))
}

func (h *streamHealth) sustained(now time.Time, rtt time.Duration) bool {
	if h.count < 24 || h.fraction() < 0.21 {
		return false
	}
	first := h.losses[(h.next+64-bits.Len64(h.mask))%64]
	last := h.losses[(h.next+63-bits.TrailingZeros64(h.mask))%64]
	return last.Sub(first) >= 25*time.Millisecond && now.Sub(last) <= max(200*time.Millisecond, rtt)
}

// PreferStreamPath is a hint for fresh STREAM data only. It does not
// retire a path or change the user's selection. A hold has a fixed expiry;
// failure or loss of progress on the survivor must invalidate it earlier.
func (s *scheduler) PreferStreamPath(now time.Time, first, second quic.PathID) (quic.PathID, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, b := s.paths[first], s.paths[second]
	if len(s.paths) != 2 || first == second || a == nil || b == nil {
		return 0, false
	}
	a.health.expire(now)
	b.health.expire(now)
	// Path 0 completed the handshake. It is not necessarily DIRECT.
	if p := s.paths[0]; p != nil && (first == 0 || second == 0) && p.health.until.IsZero() && s.access.sufficient(now, p) {
		return 0, true
	}
	// A relay's RTT can drop as soon as we stop filling its queue.
	// Falling delay is not evidence that the loss burst has ended.
	if !a.health.until.IsZero() || (b.health.until.IsZero() && a.health.fraction() > b.health.fraction()) {
		a, b = b, a
	}
	h := &b.health
	holding := !h.until.IsZero()
	if a.failed || b.failed || a.SmoothedRTT <= 0 || b.SmoothedRTT <= 0 || a.health.count < 16 || a.health.fraction() >= 0.08 ||
		now.Sub(a.bw.lastACK) > min(300*time.Millisecond, max(55*time.Millisecond, 2*a.SmoothedRTT)) ||
		(holding && h.fraction() < 0.08) {
		if holding {
			h.reset()
		}
		return 0, false
	}
	if holding {
		return a.PathID, true
	}
	if !h.sustained(now, b.SmoothedRTT) {
		return 0, false
	}
	primary := a.bw.snapshot(now)
	secondary := b.bw.snapshot(now)
	if primary.DeliveryBps <= 0 || max(secondary.DeliveryBps, secondary.BandwidthBps)*2 >= primary.DeliveryBps {
		return 0, false
	}
	// A loaded delivery window is required: an idle, newly joined or
	// application-limited relay is not known to be a low-capacity path.
	loaded := !secondary.AppLimited && secondary.Confidence > 0 && min(secondary.DeliveryBps, secondary.BandwidthBps) > 0
	if !loaded && !b.bw.slowStartEvidence(now, b.SmoothedRTT, primary.DeliveryBps) {
		return 0, false
	}
	h.hold(now, b.SmoothedRTT, loaded)
	return a.PathID, true
}

func (s *scheduler) streamHolds(id quic.PathID) uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.paths[id]; p != nil {
		return p.health.holds
	}
	return 0
}

// At startup the 2-RTT estimator has no complete window yet. Allow an
// earlier comparison only over multiple ACK batches after the path met
// its load threshold. Never train the capacity estimate from it.
func (d *deliveryEstimator) slowStartEvidence(now time.Time, rtt time.Duration, peer float64) bool {
	if d.delivery > 0 || d.bytes < 8*1200 || d.firstBusy.IsZero() || now.Sub(d.lastBusy) > 2*rtt ||
		d.start.IsZero() || now.Sub(d.lastACK) > rtt {
		return false
	}
	span := d.lastACK.Sub(d.start)
	return span >= 25*time.Millisecond && float64(d.bytes)*2 < span.Seconds()*peer
}
