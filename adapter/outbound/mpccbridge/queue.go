//go:build with_mpbbr && go1.21

package mpccbridge

import (
	quic "github.com/qoke/mp-quic-go"
	"time"
)

// The controller is connection-specific. A single active path, or a slower
// but productive path on a high-bandwidth link, must retain the full BBR window.
type queuePolicy interface {
	WeakerPath(id quic.PathID, rate float64, now time.Time) bool
}

func (s *sender) BindMultipathController(c quic.MultipathController) {
	s.policy, _ = c.(queuePolicy)
}

// A persistent queue on a weak path delays subsequent offsets even when
// the other path is fast. Limit BBR's allowed flight for a short period
// only. Never change its delivery-rate model or override its recovery.
type queueGuard struct {
	start, last, until, retry   time.Time
	delivered, maxFlight, limit int64
	peak                        float64
	inflated                    int
	onset                       time.Duration
}

func (q *queueGuard) observe(now time.Time, prior, mtu int64, rtt quic.CCRTTStats, acked []quic.CCPacket, policy queuePolicy, id quic.PathID) {
	if policy == nil || len(acked) == 0 {
		return
	}
	minimum, smooth := rtt.MinRTT(), rtt.SmoothedRTT()
	if minimum <= 0 || smooth <= 0 || now.Sub(q.last) > max(time.Second, 4*smooth) {
		*q = queueGuard{start: now, last: now}
		return
	}
	q.last = now
	if q.limit > 0 && !now.Before(q.until) {
		// Hold the window open for a fresh capacity measurement. If reducing
		// flight didn't lower RTT, suspect a changed route, not a persistent queue.
		hold := smooth
		if smooth >= q.onset-q.onset/10 {
			hold = max(2*time.Second, 4*smooth)
		}
		*q = queueGuard{start: now, last: now, retry: now.Add(hold)}
		return
	}
	q.maxFlight = max(q.maxFlight, prior)
	for _, p := range acked {
		q.delivered += p.Bytes
	}
	elapsed := now.Sub(q.start)
	if elapsed < min(180*time.Millisecond, max(60*time.Millisecond, minimum*3/4)) {
		return
	}
	bytes, flight := q.delivered, q.maxFlight
	q.delivered = 0
	q.maxFlight = 0
	q.start = now
	if bytes < 6*mtu || flight < 8*mtu || now.Before(q.retry) {
		q.limit = 0
		q.inflated = 0
		return
	}
	rate := float64(bytes) / elapsed.Seconds()
	// Never learn a lower bandwidth from a window we constrained ourselves.
	if q.limit == 0 {
		q.peak *= 0.95
	}
	q.peak = max(q.peak, rate)
	if smooth < 100*time.Millisecond || smooth-minimum < max(35*time.Millisecond, minimum/4) {
		q.limit = 0
		q.inflated = 0
		return
	}
	q.inflated++
	if q.inflated < 2 || !policy.WeakerPath(id, q.peak, now) {
		q.limit = 0
		return
	}
	target := int64(q.peak * (minimum + max(minimum/5, 20*time.Millisecond)).Seconds())
	if q.limit == 0 {
		q.onset = smooth
		q.until = now.Add(min(time.Second, 3*smooth))
	}
	q.limit = max(q.limit, 12*mtu, target)
}
