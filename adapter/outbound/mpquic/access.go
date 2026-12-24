package mpquic

import (
	"time"

	quic "github.com/qoke/mp-quic-go"
)

// Optional access-link hint for a single-user endpoint, not a rate limit.
// If the handshake path is already filling the shared link, avoid creating
// holes by assigning unique STREAM offsets to a second queue. Never assume
// the first path is always available or always the fastest one.
type accessGate struct {
	rate                          float64 // bytes/s; zero disables even the initial sampling period
	start, last, fullUntil, trial time.Time
}

func (g *accessGate) observe(e quic.PathEvent, p *pathMetrics) {
	if e.PacketSize < 600 || e.IsDuplicate || e.EventAt.IsZero() {
		return
	}
	now := e.EventAt
	if now.Sub(g.last) > staleDelivery {
		g.start = now
		g.fullUntil = time.Time{}
	}
	g.last = now
	g.trial = time.Time{}
	// Demand actual progress over a complete estimator window. An old
	// capacity estimate or a single compressed ACK is not enough.
	if p.bw.start.Equal(now) && now.Sub(g.start) >= max(100*time.Millisecond, p.SmoothedRTT) &&
		p.bw.delivery >= g.rate*0.85 {
		g.fullUntil = now.Add(max(650*time.Millisecond, min(1500*time.Millisecond, 4*p.SmoothedRTT)))
	}
}

func (g *accessGate) sufficient(now time.Time, p *pathMetrics) bool {
	if g.rate <= 0 || p.failed || (p.health.count >= 24 && p.health.fraction() >= 0.21) {
		return false
	}
	rtt := p.SmoothedRTT
	if rtt <= 0 {
		rtt = 100 * time.Millisecond
	}
	grace := min(450*time.Millisecond, max(120*time.Millisecond, 3*rtt))
	if g.last.IsZero() || now.Sub(g.last) > staleDelivery {
		// No evidence yet. Bound even the initial preference if the path
		// never returns a data ACK. Repeated calls cannot renew it.
		if g.trial.IsZero() {
			g.trial = now
		}
		return now.Sub(g.trial) < grace
	}
	if now.Sub(g.last) > grace {
		return false
	}
	return now.Before(g.fullUntil) || now.Sub(g.start) < min(time.Second, max(500*time.Millisecond, 6*rtt))
}

// ServerOptions applies only to a dedicated experimental listener.
// Zero values keep the regular opt-in MPQUIC behavior.
type ServerOptions struct {
	AccessMbps uint
	Handover   bool
}

func (o ServerOptions) config() *quic.Config {
	cfg := Config()
	if o.Handover {
		cfg.MaxPaths = handoverPathIDs
		cfg.MultipathControllerFactory = newFallbackScheduler
	}
	if o.AccessMbps != 0 {
		newController := cfg.MultipathControllerFactory
		cfg.MultipathControllerFactory = func() quic.MultipathController {
			m := newController().(*scheduler)
			m.access.rate = float64(o.AccessMbps) * 125000
			return m
		}
	}
	return cfg
}
