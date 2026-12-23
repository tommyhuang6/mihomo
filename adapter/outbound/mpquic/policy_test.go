package mpquic

import (
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestLoadFeedback(t *testing.T) {
	s := NewScheduler().(*scheduler)
	for i := range 2 {
		s.RegisterPath(quic.PathInfo{ID: quic.PathID(i)})
	}
	a, b := s.paths[0], s.paths[1]
	now := time.Unix(1000, 0)
	s.policy.start = now
	// Simulate complete windows of confirmed delivery (ACK batching and
	// app-limited filtering are tested separately by estimator_test.go).
	step := func(aBytes, bBytes int64, delay time.Duration, limited bool) {
		now = now.Add(time.Second)
		a.SmoothedRTT, b.SmoothedRTT = 50*time.Millisecond+delay, 85*time.Millisecond+delay
		a.history.bytes, b.history.bytes = aBytes, bBytes
		for _, p := range s.paths {
			p.bw.lastLoaded, p.bw.lastACK = now, now
			p.bw.limited, p.bw.confidence = limited, 0.8
		}
		s.observe(a, quic.PathEvent{PacketSize: 1200, EventAt: now})
	}
	// Establish unloaded RTT minima on both links with a small burst.
	// A completely unused link cannot provide a queueing baseline.
	step(1200, 1200, 0, true)
	if b.history.floor != 85*time.Millisecond {
		t.Fatal("missing observed idle RTT floor")
	}
	step(1_000_000, 0, 0, false)
	step(1_000_000, 0, 0, false)
	step(450_000, 120_000, 25*time.Millisecond, true)
	if b.history.penalty != 0 {
		t.Fatal("application-limited window trained a penalty")
	}
	step(850_000, 300_000, 25*time.Millisecond, false)
	if b.history.penalty != 0 {
		t.Fatal("positive gain was penalized")
	}
	step(400_000, 150_000, 25*time.Millisecond, false)
	if b.history.penalty != 0.25 || a.history.penalty != 0 {
		t.Fatal("expected bounded penalty on lower net delivery")
	}
	ctx := quic.PathSelectionContext{Now: now, PathCongestion: func(quic.PathID) (quic.ByteCount, quic.ByteCount, bool) { return 12000, 0, true }}
	if delta := b.cost(ctx, true) - b.cost(ctx, false); delta != float64(b.SmoothedRTT)/4 {
		t.Fatalf("actual bulk scheduling penalty %v", delta)
	}
	s.OnPacketAcked(quic.PathEvent{PathID: 1, AckEliciting: true, EventAt: now.Add(time.Millisecond), PacketSize: 1200})
	if b.history.penalty != 0.25 {
		t.Fatal("one ACK changed the history score")
	}
	step(950_000, 200_000, 0, false)
	if b.history.penalty <= 0 || b.history.penalty >= 0.25 {
		t.Fatal("feedback did not decay smoothly")
	}
	s.observe(a, quic.PathEvent{PacketSize: 1200, EventAt: now.Add(time.Minute)})
	if b.history.penalty != 0 || a.history.soloSamples != 0 {
		t.Fatal("stale history retained")
	}
}

func TestCorrelatedQueuesAreOnlyWeakEvidence(t *testing.T) {
	var m loadPolicy
	a := loadWindow{path: &pathMetrics{}, busy: true, rate: 1_000_000, queue: 40 * time.Millisecond, delta: 10 * time.Millisecond}
	b := a
	b.path = &pathMetrics{}
	b.rate = 50_000
	a.path.SmoothedRTT, b.path.SmoothedRTT = 80*time.Millisecond, 180*time.Millisecond
	now := time.Unix(1000, 0)
	for range 2 {
		m.compare(now, a, b)
	}
	if b.path.history.penalty != 0 {
		t.Fatal("premature correlation")
	}
	m.compare(now, b, a)
	if b.path.history.penalty == 0 {
		t.Fatal("no reaction to sustained low marginal delivery")
	}
	b.rate = 800_000
	last := b.path.history.penalty
	m.compare(now, a, b)
	if b.path.history.penalty != last {
		t.Fatal("correlation alone penalized a productive path")
	}
}
