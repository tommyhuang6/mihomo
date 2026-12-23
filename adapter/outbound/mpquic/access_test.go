package mpquic

import (
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestAccessHintIsOptInAndBounded(t *testing.T) {
	now := time.Unix(100, 0)
	makeScheduler := func(rate uint) *scheduler {
		m := (ServerOptions{AccessMbps: rate}).config().MultipathControllerFactory().(*scheduler)
		for _, id := range []quic.PathID{0, 2} {
			m.RegisterPath(quic.PathInfo{ID: id})
		}
		return m
	}
	if _, ok := makeScheduler(0).PreferStreamPath(now, 0, 2); ok {
		t.Fatal("hint enabled by default")
	}
	s := makeScheduler(15)
	p := s.paths[0]
	p.SmoothedRTT = 80 * time.Millisecond
	check := func(at time.Time, want bool) {
		t.Helper()
		id, ok := s.PreferStreamPath(at, 2, 0)
		if ok != want || id != 0 {
			t.Fatalf("got path %d preferred=%v at %v", id, ok, at.Sub(now))
		}
	}
	check(now, true)
	check(now.Add(250*time.Millisecond), false) // no data ACK
	ack := func(at time.Time, rate float64) {
		p.bw.delivery, p.bw.start = rate, at
		s.access.observe(quic.PathEvent{EventAt: at, PacketSize: 1200}, p)
	}
	ack(now.Add(300*time.Millisecond), 0)
	check(now.Add(400*time.Millisecond), true)
	ack(now.Add(900*time.Millisecond), 500000)
	check(now.Add(901*time.Millisecond), false) // only 4 Mbps, aggregate
	ack(now.Add(time.Second), 1800000)
	check(now.Add(time.Second), true)
	p.failed = true
	check(now.Add(time.Second), false)
	p.failed = false
	check(now.Add(1300*time.Millisecond), false) // no recent ACK
	ack(now.Add(1800*time.Millisecond), 500000)
	check(now.Add(1800*time.Millisecond), false)
	s.RemovePath(0)
	check(now.Add(2*time.Second), false)
}
