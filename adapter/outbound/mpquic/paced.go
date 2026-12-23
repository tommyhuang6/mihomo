package mpquic

import (
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// ShouldWaitForPacedPath is a hint for the transport's pacing timer, not
// permission to sleep or to wait on congestion control. The transport must
// exclude retransmissions and keep servicing ACKs and PTO probes.
func (s *scheduler) ShouldWaitForPacedPath(ready, paced quic.PathID, delay time.Duration, inFlight quic.ByteCount) bool {
	if ready == paced || delay <= 0 || delay > 2*time.Millisecond || inFlight < 4*1200 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ackOnly || len(s.paths) != 2 {
		return false
	}
	return deferForPacing(s.paths[ready], s.paths[paced], time.Now())
}

func deferForPacing(ready, paced *pathMetrics, now time.Time) bool {
	if ready == nil || paced == nil || ready.failed || paced.failed || paced.loss >= 0.10 {
		return false
	}
	slow, fast := ready.SmoothedRTT, paced.SmoothedRTT
	if fast <= 0 || slow < 2*fast || slow-fast < 25*time.Millisecond {
		return false
	}
	// Always let the ready path sample recovery. Repeated calls, including
	// wakeups before the pacing deadline, cannot extend this interval.
	if now.Sub(ready.LastPacketTime) >= min(slow, 100*time.Millisecond) {
		return false
	}
	a, b := ready.bw.snapshot(now), paced.bw.snapshot(now)
	if a.AppLimited || b.AppLimited || min(a.Confidence, b.Confidence) < 0.5 ||
		now.Sub(ready.bw.lastACK) > max(2*slow, 50*time.Millisecond) ||
		now.Sub(paced.bw.lastACK) > max(2*fast, 50*time.Millisecond) {
		return false
	}
	// Protect a productive high-RTT route even if *either* the latest
	// delivery sample or the loaded EWMA still shows substantial capacity.
	if min(a.BandwidthBps, a.DeliveryBps, b.BandwidthBps, b.DeliveryBps) <= 0 {
		return false
	}
	contribution := max(a.BandwidthBps, a.DeliveryBps) / min(b.BandwidthBps, b.DeliveryBps)
	if contribution >= 0.25 {
		return false
	}
	floor := ready.history.floor
	queued := floor > 0 && slow-floor >= max(50*time.Millisecond, floor/2)
	return contribution <= 0.125 || ready.history.penalty >= 0.25 || queued
}

// WeakerPath supplies feedback to an optional per-path window guard.
// Only ACKed delivery on the peer can justify throttling this path. Do
// not classify by path ID, because either path can be the initial route.
func (s *scheduler) WeakerPath(id quic.PathID, rate float64, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	slow := s.paths[id]
	if len(s.paths) != 2 || slow == nil || slow.failed || rate <= 0 {
		return false
	}
	for other, p := range s.paths {
		if other == id {
			continue
		}
		if p.failed || p.SmoothedRTT <= 0 || slow.SmoothedRTT < 2*p.SmoothedRTT ||
			now.Sub(p.bw.lastACK) > max(2*p.SmoothedRTT, 100*time.Millisecond) {
			return false
		}
		return p.bw.snapshot(now).DeliveryBps > rate*1.5
	}
	return false
}
