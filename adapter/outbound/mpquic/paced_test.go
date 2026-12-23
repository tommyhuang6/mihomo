package mpquic

import (
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func pacedPair(now time.Time) *scheduler {
	s := NewScheduler().(*scheduler)
	for i, rate := range []float64{1_000_000, 100_000} {
		id := quic.PathID(i)
		s.RegisterPath(quic.PathInfo{ID: id})
		p := s.paths[id]
		p.SmoothedRTT = time.Duration(50+450*i) * time.Millisecond
		p.LastPacketTime = now
		p.bw = deliveryEstimator{
			lastACK: now, lastLoaded: now, confidence: 0.8,
			delivery: rate, bandwidth: rate,
		}
	}
	return s
}

func TestPacedPathBounds(t *testing.T) {
	s := pacedPair(time.Now())
	const limit = 2 * time.Millisecond
	if !s.ShouldWaitForPacedPath(1, 0, limit, 12000) {
		t.Fatal("expected a bounded wait for the productive route")
	}
	if s.ShouldWaitForPacedPath(1, 0, limit+1, 12000) ||
		s.ShouldWaitForPacedPath(1, 0, 0, 12000) ||
		s.ShouldWaitForPacedPath(1, 0, limit, 4799) ||
		s.ShouldWaitForPacedPath(0, 1, limit, 12000) ||
		s.ShouldWaitForPacedPath(1, 2, limit, 12000) {
		t.Fatal("waited outside pacing or load bounds")
	}
	s.ackOnly = true
	if s.ShouldWaitForPacedPath(1, 0, limit, 12000) {
		t.Fatal("held an ACK train")
	}
	s.ackOnly = false
	s.RegisterPath(quic.PathInfo{ID: 2})
	if s.ShouldWaitForPacedPath(1, 0, limit, 12000) {
		t.Fatal("pairwise policy applied during route rotation")
	}
}

func TestPacedPathEvidence(t *testing.T) {
	now := time.Unix(1000, 0)
	for _, tc := range []struct {
		name string
		edit func(ready, paced *pathMetrics)
		want bool
	}{
		{"weak delivery", func(a, b *pathMetrics) {}, true},
		{"similar RTT", func(a, b *pathMetrics) { a.SmoothedRTT = 80 * time.Millisecond }, false},
		{"failed", func(a, b *pathMetrics) { b.failed = true }, false},
		{"lossy", func(a, b *pathMetrics) { b.loss = 0.2 }, false},
		{"silent", func(a, b *pathMetrics) { b.bw.lastACK = now.Add(-time.Second) }, false},
		{"limited", func(a, b *pathMetrics) { a.bw.limited = true }, false},
		{"cold", func(a, b *pathMetrics) { a.bw.confidence = 0.25 }, false},
		{"no new sample", func(a, b *pathMetrics) { a.bw.delivery = 0 }, false},
		{"RTT alone", func(a, b *pathMetrics) { a.bw.bandwidth = 200_000 }, false},
		{"negative history", func(a, b *pathMetrics) {
			a.bw.bandwidth, a.history.penalty = 200_000, 0.25
		}, true},
		{"inflated queue", func(a, b *pathMetrics) {
			a.bw.bandwidth, a.history.floor = 200_000, 250*time.Millisecond
		}, true},
		{"productive 500ms", func(a, b *pathMetrics) {
			a.history.penalty, a.history.floor = 0.8, 250*time.Millisecond
			a.bw.bandwidth = 4_000_000
		}, false},
		{"recovering 500ms", func(a, b *pathMetrics) {
			a.history.penalty, a.bw.delivery = 0.8, 4_000_000
		}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := pacedPair(now)
			a, b := s.paths[1], s.paths[0]
			tc.edit(a, b)
			if got := deferForPacing(a, b, now); got != tc.want {
				t.Fatalf("wait=%v, want %v", got, tc.want)
			}
		})
	}
}

func TestPacedPathCannotStarveRecovery(t *testing.T) {
	now := time.Unix(1000, 0)
	s := pacedPair(now)
	a, b := s.paths[1], s.paths[0]
	for i := range 101 {
		at := now.Add(time.Duration(i) * time.Millisecond)
		b.bw.lastACK = at
		if got := deferForPacing(a, b, at); got != (i < 100) {
			t.Fatalf("wait=%v after %d ms without a send", got, i)
		}
	}
}

func TestWindowGuardOnlyOnWeakerPath(t *testing.T) {
	s := NewScheduler().(*scheduler)
	now := time.Now()
	s.RegisterPath(quic.PathInfo{ID: 0})
	slow := s.paths[0]
	slow.SmoothedRTT = 200 * time.Millisecond
	if s.WeakerPath(0, 1e6, now) {
		t.Fatal("no other path")
	}
	s.RegisterPath(quic.PathInfo{ID: 1})
	fast := s.paths[1]
	fast.SmoothedRTT = 50 * time.Millisecond
	fast.bw.delivery = 4e6
	fast.bw.lastACK = now
	if !s.WeakerPath(0, 1e6, now) {
		t.Fatal("failed to detect slower primary")
	}
	if s.WeakerPath(0, 3e6, now) {
		t.Fatal("penalized productive path")
	}
	if s.WeakerPath(0, 1e6, now.Add(time.Second)) {
		t.Fatal("stale peer sample")
	}
	fast.failed = true
	if s.WeakerPath(0, 1e6, now) {
		t.Fatal("peer failed")
	}
}
