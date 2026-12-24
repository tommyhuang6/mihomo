package mpquic

import (
	"sync"
	"sync/atomic"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// NewScheduler is a per-connection factory, used independently in both directions.
func NewScheduler() quic.MultipathController {
	return &scheduler{paths: make(map[quic.PathID]*pathMetrics)}
}

func newFallbackScheduler() quic.MultipathController {
	s := NewScheduler().(*scheduler)
	s.stallTimeout = 900 * time.Millisecond
	return s
}

// Optional extension of the paired QUIC fork. The stock library ignores
// this hint; ordinary aggregation and non-MPQUIC proxies are unchanged.
func (s *scheduler) MultipathStreamStallTimeout() time.Duration { return s.stallTimeout }

type scheduler struct {
	stallTimeout time.Duration
	access       accessGate
	policy       loadPolicy
	mu           sync.Mutex
	paths        map[quic.PathID]*pathMetrics
	lastACK      quic.PathID
	ackOnly      bool
	ackRun       uint32
	ackStart     time.Time

	// Only attached to fallback clients with multiple relay candidates.
	failureWake chan<- struct{}
}

type pathMetrics struct {
	health  streamHealth
	history loadHistory
	quic.PathStatistics
	loss   float64 // recent loss fraction, not a lifetime average
	bw     deliveryEstimator
	lastRX *atomic.Int64 // local UDP relay, if available
	route  int           // index bound to this validated path; path ID 0 can be a relay
	failed bool
}

var _ quic.MultipathObserver = (*scheduler)(nil)

func (s *scheduler) RegisterPath(info quic.PathInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.paths {
		p.health.reset()
	}
	s.paths[info.ID] = &pathMetrics{PathStatistics: quic.PathStatistics{PathID: info.ID}}
}

// The library owns path validation, loss detection and recovery. Mirror
// health for the route manager; never initiate a probe on the QUIC run loop.
func (s *scheduler) UpdatePathState(id quic.PathID, u quic.PathStateUpdate) {
	if u.PotentiallyFailed == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.paths[id]; p != nil {
		if p.failed != *u.PotentiallyFailed {
			for _, path := range s.paths {
				path.health.reset()
			}
			select {
			case s.failureWake <- struct{}{}:
			default:
			}
		}
		p.failed = *u.PotentiallyFailed
	}
}

func (s *scheduler) pathFailed(id quic.PathID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.paths[id]
	return p != nil && p.failed
}

func (s *scheduler) bindRoute(id quic.PathID, index int, last *atomic.Int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.paths[id]; p != nil {
		p.route, p.lastRX = index, last
	}
}

func (s *scheduler) RemovePath(id quic.PathID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.paths, id)
	s.policy.coMovement = 0
	for _, p := range s.paths {
		p.health.reset()
		p.history.penalty = 0
		p.history.previousRTT = 0
	}
}

func (s *scheduler) GetStatistics() map[quic.PathID]quic.PathStatistics {
	s.mu.Lock()
	defer s.mu.Unlock()
	stats := make(map[quic.PathID]quic.PathStatistics, len(s.paths))
	for id, p := range s.paths {
		stats[id] = p.PathStatistics
	}
	return stats
}

func (s *scheduler) OnPacketSent(e quic.PathEvent) {
	if e.IsPathProbe || e.IsPathMTUProbe {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ackOnly = !e.AckEliciting
	if s.ackOnly {
		if s.lastACK != e.PathID || s.ackRun == 0 {
			s.ackRun = 0
			s.ackStart = e.SentAt
		}
		s.ackRun++
		s.lastACK = e.PathID
		return
	}
	s.ackRun = 0
	if p := s.paths[e.PathID]; p != nil {
		p.bw.sent(e)
		p.PacketsSent++
		p.BytesSent += e.PacketSize
		p.LastPacketTime = e.SentAt
		p.CongestionWindow, p.BytesInFlight = e.CongestionWindow, e.BytesInFlight
	}
}

func (s *scheduler) OnPacketAcked(e quic.PathEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.paths[e.PathID]; p != nil {
		if e.SmoothedRTT > 0 {
			p.SmoothedRTT, p.RTTVar = e.SmoothedRTT, e.RTTVar
		}
		p.CongestionWindow, p.BytesInFlight = e.CongestionWindow, e.BytesInFlight
		if e.AckEliciting && !e.IsPathProbe && !e.IsPathMTUProbe {
			s.observe(p, e)
			p.bw.acked(e)
			if s.access.rate > 0 && p.PathID == 0 {
				s.access.observe(e, p)
			}
			p.health.sample(e, false)
			p.loss *= 31.0 / 32
		}
	}
}

func (s *scheduler) OnPacketLost(e quic.PathEvent) {
	if !e.AckEliciting || e.IsPathProbe || e.IsPathMTUProbe {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.paths[e.PathID]; p != nil {
		p.PacketsLost++
		p.health.sample(e, true)
		p.loss += (1 - p.loss) / 32
	}
}

// Path cost is in nanoseconds. Start with propagation, variation and recent
// loss. Blend the drain time at the observed delivery rate with a window/RTT
// prior. A short application-limited transfer is not a capacity measurement.
func (p *pathMetrics) cost(ctx quic.PathSelectionContext, bulk bool) float64 {
	rtt := p.SmoothedRTT
	if rtt <= 0 {
		rtt = 333 * time.Millisecond
	}
	cost := float64(rtt)*(0.5+2*p.loss) + float64(p.RTTVar)*0.5
	if !bulk || ctx.PathCongestion == nil {
		return cost
	}
	cwnd, flight, ok := ctx.PathCongestion(p.PathID)
	if !ok || cwnd <= 0 {
		return cost
	}
	queue := float64(rtt) * float64(flight) / float64(cwnd)
	sample := p.bw.snapshot(ctx.Now)
	if sample.BandwidthBps > 0 && sample.Confidence > 0 {
		// Bound the influence of a stale sample, in particular after a path
		// recovers. Include the next datagram to distinguish two empty queues.
		measured := float64(flight+1200) * float64(time.Second) / sample.BandwidthBps
		weight := min(0.85, sample.Confidence)
		queue += weight * (min(measured, 4*float64(rtt)) - queue)
	}
	return cost + queue + float64(rtt)*p.history.penalty
}

// Choose a stable ACK route. qoke v0.3.1 selects before packing, so AckOnly
// isn't generally populated. Count only actual consecutive ACKs. Alternating
// every ACK on asymmetric links makes RTT samples for a single forward path
// oscillate between two different return delays. Pure ACKs, however, cannot
// themselves trip the ACK-based failure detector. Escape a silent route as
// soon as another relay is active, and periodically hedge one ACK even when
// only the reverse direction is broken.
func (s *scheduler) ackPath(ctx quic.PathSelectionContext, best, alt quic.PathInfo) quic.PathInfo {
	p, q := s.paths[best.ID], s.paths[alt.ID]
	if p == nil || q == nil || best.ID == alt.ID {
		return best
	}
	if p.lastRX != nil && q.lastRX != nil && !ctx.Now.IsZero() {
		now := ctx.Now.UnixNano()
		grace := int64(max(40*time.Millisecond, min(2*p.SmoothedRTT, 250*time.Millisecond)))
		if now-p.lastRX.Load() > grace && now-q.lastRX.Load() < grace {
			return alt
		}
	}
	if s.lastACK == best.ID && s.ackRun > 0 &&
		(s.ackRun >= 16 || s.ackStart.IsZero() || ctx.Now.Sub(s.ackStart) >= 60*time.Millisecond) {
		return alt
	}
	return best
}

// SelectPath only sees validated, sendable paths. QUIC filters failed and
// backup paths, schedules PTO probes and enforces pacing and congestion limits.
// Never wait for a preferred path when only the other one is available.
func (s *scheduler) SelectPath(ctx quic.PathSelectionContext) (quic.PathInfo, bool) {
	if len(ctx.Paths) == 0 {
		return quic.PathInfo{}, false
	}
	best := ctx.Paths[0]
	if len(ctx.Paths) == 1 {
		return best, true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	bulk := !ctx.AckOnly && !ctx.HasRetransmission && ctx.BytesInFlight >= 4*1200
	alt := best
	var bestCost, altCost float64
	for _, path := range ctx.Paths {
		p := s.paths[path.ID]
		if p == nil {
			continue
		}
		if bulk && ((p.SmoothedRTT == 0 && p.PacketsSent == 0) ||
			(!p.LastPacketTime.IsZero() && ctx.Now.Sub(p.LastPacketTime) > 10*time.Second)) {
			// One packet to sample an unused route, only while under load.
			return path, true
		}
		cost := p.cost(ctx, bulk)
		if bestCost == 0 || cost < bestCost {
			alt, altCost = best, bestCost
			best, bestCost = path, cost
		} else if altCost == 0 || cost < altCost {
			alt, altCost = path, cost
		}
	}
	if (s.ackOnly || ctx.AckOnly) && !bulk && !ctx.HasRetransmission && altCost > 0 {
		return s.ackPath(ctx, best, alt), true
	}
	return best, true
}
