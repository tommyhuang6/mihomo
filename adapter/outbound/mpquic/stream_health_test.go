package mpquic

import (
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestWeakStreamGuard(t *testing.T) {
	now := time.Unix(100, 0)
	s := NewScheduler().(*scheduler)
	for _, id := range []quic.PathID{1, 2} {
		s.RegisterPath(quic.PathInfo{ID: id})
	}
	fast, slow := s.paths[2], s.paths[1]
	fast.SmoothedRTT = 65 * time.Millisecond
	slow.SmoothedRTT = 320 * time.Millisecond
	fast.bw.delivery, slow.bw.delivery = 1800000, 240000
	for i := 0; i < 64; i++ {
		now = now.Add(3 * time.Millisecond)
		ev := quic.PathEvent{EventAt: now, PacketSize: 1200}
		fast.health.sample(ev, false)
		slow.health.sample(ev, i%3 == 0)
	}
	fast.bw.lastACK, slow.bw.lastACK = now, now
	choose := func(at time.Time, want bool) {
		t.Helper()
		id, ok := s.PreferStreamPath(at, 1, 2)
		if ok != want || (ok && id != 2) {
			t.Fatalf("got id=%d ok=%v; want guard=%v", id, ok, want)
		}
	}
	choose(now, false) // no loaded window yet
	slow.bw.record(now, 240000)
	slow.bw.limited = true
	choose(now, false)
	slow.bw.limited = false
	slow.bw.delivery = 1400000
	choose(now, false) // productive high latency path
	slow.bw.delivery = 240000
	choose(now, true)
	expiry := slow.health.until
	fast.bw.lastACK = now.Add(40 * time.Millisecond)
	slow.SmoothedRTT = 60 * time.Millisecond // draining a queue is not recovery
	choose(fast.bw.lastACK, true)
	slow.SmoothedRTT = 320 * time.Millisecond
	if !slow.health.until.Equal(expiry) {
		t.Fatal("extended the hold without fresh evidence")
	}
	backup := slow.health
	fast.failed = true
	choose(now, false)
	if !slow.health.until.IsZero() {
		t.Fatal("hold survived a peer failure")
	}
	fast.failed = false
	slow.health = backup
	choose(now.Add(350*time.Millisecond), false)
	if !slow.health.until.IsZero() {
		t.Fatal("hold survived a silent peer")
	}
	slow.health = backup
	fast.bw.lastACK = expiry
	choose(expiry, false)
	slow.health.sample(quic.PathEvent{EventAt: expiry, PacketSize: 1200}, false)
	if slow.health.count != 1 || slow.health.fraction() != 0 {
		t.Fatal("stale loss blocked recovery")
	}
	slow.health = backup
	s.RemovePath(2)
	if slow.health.count != 0 || !slow.health.until.IsZero() {
		t.Fatal("hold survived a path change")
	}
	choose(expiry, false)
}
func TestLossEvidenceIgnoresCopiesAndNoise(t *testing.T) {
	var h streamHealth
	now := time.Unix(200, 0)
	for i := 0; i < 64; i++ {
		h.sample(quic.PathEvent{EventAt: now, PacketSize: 1200, IsDuplicate: true}, true)
		h.sample(quic.PathEvent{EventAt: now, PacketSize: 100}, true)
		h.sample(quic.PathEvent{EventAt: now, PacketSize: 1200}, i%6 == 0)
	}
	if h.fraction() >= 0.21 || h.count != 64 {
		t.Fatal("small frames or copies contaminated loss samples")
	}
	h.sample(quic.PathEvent{EventAt: now.Add(5 * time.Second), PacketSize: 1200}, false)
	if h.count != 1 || h.mask != 0 {
		t.Fatal("idle path kept stale history")
	}
}

func TestLossEvidenceExpiresWithinWindow(t *testing.T) {
	var h streamHealth
	now := time.Unix(200, 0)
	h.sample(quic.PathEvent{EventAt: now, PacketSize: 1200}, true)
	now = now.Add(80 * time.Millisecond)
	for i := 0; i < 63; i++ {
		h.sample(quic.PathEvent{EventAt: now, PacketSize: 1200}, i%3 == 0)
	}
	if !h.sustained(now, time.Second) {
		t.Fatal("missed separate loss batches")
	}
	h.sample(quic.PathEvent{EventAt: now, PacketSize: 1200}, false)
	if h.sustained(now, time.Second) {
		t.Fatal("expired batch counted as sustained loss")
	}
}

func TestStartupNeedsMultipleLoadedACKs(t *testing.T) {
	now := time.Unix(100, 0)
	d := deliveryEstimator{bytes: 18000, start: now.Add(-90 * time.Millisecond), lastACK: now}
	check := func(want bool) {
		t.Helper()
		if d.slowStartEvidence(now, 300*time.Millisecond, 1000000) != want {
			t.Fatalf("want startup evidence: %v", want)
		}
	}
	check(false) // never loaded
	d.firstBusy = now.Add(-350 * time.Millisecond)
	d.lastBusy = d.firstBusy
	check(true)
	d.start = now.Add(-5 * time.Millisecond)
	check(false) // compressed ACKs
	d.start = now.Add(-90 * time.Millisecond)
	d.bytes = 60000
	check(false) // productive
	d.bytes = 18000
	d.delivery = 200000
	check(false) // already has a regular sample
}

func TestStreamHoldBackoffNeedsNewEvidence(t *testing.T) {
	var h streamHealth
	now := time.Unix(100, 0)
	step := func(want time.Duration, loaded bool) {
		t.Helper()
		h.hold(now, 200*time.Millisecond, loaded)
		if h.until.Sub(now) != want {
			t.Fatalf("hold=%v want %v", h.until.Sub(now), want)
		}
		now = h.until
		h.expire(now)
		if !h.until.IsZero() || h.count != 0 {
			t.Fatal("expiry did not open a trial")
		}
	}
	step(time.Second, true)
	step(2*time.Second, true)
	step(4*time.Second, true)
	step(time.Second, false)
	now = now.Add(3 * time.Second)
	step(time.Second, true)
	h.reset()
	step(time.Second, true)
}
