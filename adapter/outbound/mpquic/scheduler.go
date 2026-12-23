package mpquic

import (
	"sync"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// NewScheduler is a per-connection factory, used independently in both directions.
func NewScheduler() quic.MultipathController {
	return &scheduler{paths: make(map[quic.PathID]*pathMetrics)}
}

type scheduler struct {
	mu      sync.Mutex
	paths   map[quic.PathID]*pathMetrics
	lastACK quic.PathID
	ackOnly bool
}

type pathMetrics struct {
	quic.PathStatistics
	loss float64 // recent loss fraction, not a lifetime average
}

var _ quic.MultipathObserver = (*scheduler)(nil)

func (s *scheduler) RegisterPath(info quic.PathInfo) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.paths[info.ID] = &pathMetrics{PathStatistics: quic.PathStatistics{PathID: info.ID}}
}

func (s *scheduler) RemovePath(id quic.PathID) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.paths, id)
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
		s.lastACK = e.PathID
		return
	}
	if p := s.paths[e.PathID]; p != nil {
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
		p.loss += (1 - p.loss) / 32
	}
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

	// In-flight bytes are a pressure signal, not a file-size classifier.
	// Keep short bursts and repairs latency-first. Under sustained load,
	// estimate the cost of draining the flight at the window/RTT rate.
	bulk := !ctx.AckOnly && !ctx.HasRetransmission && ctx.BytesInFlight >= 4*1200
	// ACK-only packets can't trigger ACK-based failure detection. Rotate
	// after an actual ACK send, not on scheduler calls (the packer may have
	// nothing to send). v0.3.1 doesn't set ctx.AckOnly before packing.
	if s.ackOnly && !bulk && !ctx.HasRetransmission {
		for i, p := range ctx.Paths {
			if p.ID == s.lastACK {
				return ctx.Paths[(i+1)%len(ctx.Paths)], true
			}
		}
	}
	bestCost := 0.0
	for _, path := range ctx.Paths {
		p := s.paths[path.ID]
		if p == nil {
			continue
		}
		rtt := p.SmoothedRTT
		if bulk && ((rtt == 0 && p.PacketsSent == 0) ||
			(!p.LastPacketTime.IsZero() && ctx.Now.Sub(p.LastPacketTime) > 10*time.Second)) {
			// Sample a cold route with one packet. No idle probe traffic.
			return path, true
		}
		if rtt <= 0 {
			rtt = 333 * time.Millisecond // QUIC initial RTT
		}
		cost := float64(rtt)*(0.5+2*p.loss) + float64(p.RTTVar)/2
		if bulk && ctx.PathCongestion != nil {
			if cwnd, flight, ok := ctx.PathCongestion(path.ID); ok && cwnd > 0 {
				cost += float64(rtt) * float64(flight) / float64(cwnd)
			}
		}
		if bestCost == 0 || cost < bestCost {
			best, bestCost = path, cost
		}
	}
	return best, true
}
