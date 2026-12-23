package mpquic

import (
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestAdaptiveScheduler(t *testing.T) {
	s := NewScheduler().(*scheduler)
	now := time.Unix(1000, 0)
	paths := []quic.PathInfo{{ID: 0}, {ID: 1}}
	for _, p := range paths {
		s.RegisterPath(p)
	}
	ctx := quic.PathSelectionContext{
		Paths: paths,
		Now:   now,
		PathCongestion: func(id quic.PathID) (quic.ByteCount, quic.ByteCount, bool) {
			if id == 0 {
				return 12000, 10800, true
			}
			return 24000, 1200, true
		},
	}
	want := func(reason string, id quic.PathID) {
		t.Helper()
		if got, ok := s.SelectPath(ctx); !ok || got.ID != id {
			t.Fatalf("%s: got path %d ok=%v, want %d", reason, got.ID, ok, id)
		}
	}
	ack := func(id quic.PathID, rtt time.Duration) {
		s.OnPacketAcked(quic.PathEvent{PathID: id, AckEliciting: true, SmoothedRTT: rtt})
	}
	ack(0, 50*time.Millisecond)
	want("short burst", 0)
	ctx.BytesInFlight = 12000
	want("sample unknown secondary", 1)
	s.OnPacketSent(quic.PathEvent{PathID: 1, SentAt: now, PacketSize: 1200, AckEliciting: true})
	want("wait for sample", 0)
	ack(1, 80*time.Millisecond)
	want("spare window under load", 1)
	ctx.HasRetransmission = true
	want("repair prefers low latency", 0)
	ctx.HasRetransmission = false
	ack(1, 500*time.Millisecond)
	want("avoid excessive reordering", 0)
	ctx.Paths = paths[1:] // QUIC has removed failed path 0 from candidates
	want("fail over immediately", 1)
	ctx.Paths = nil
	if _, ok := s.SelectPath(ctx); ok {
		t.Fatal("selected a path without any candidates")
	}
	s.RemovePath(1)
	if _, ok := s.GetStatistics()[1]; ok {
		t.Fatal("retained obsolete path state")
	}
}

func TestSchedulerLossRecovery(t *testing.T) {
	s := NewScheduler().(*scheduler)
	ctx := quic.PathSelectionContext{Paths: []quic.PathInfo{{ID: 0}, {ID: 1}}}
	for _, p := range ctx.Paths {
		s.RegisterPath(p)
		s.OnPacketAcked(quic.PathEvent{PathID: p.ID, SmoothedRTT: time.Duration(50+int(p.ID)) * time.Millisecond})
	}
	e := quic.PathEvent{PathID: 0, AckEliciting: true}
	s.OnPacketLost(e)
	if got, _ := s.SelectPath(ctx); got.ID != 1 {
		t.Fatal("did not react to loss")
	}
	for i := 0; i < 100; i++ {
		s.OnPacketAcked(e)
	}
	if got, _ := s.SelectPath(ctx); got.ID != 0 {
		t.Fatal("stale loss penalty did not decay")
	}
}

func TestAdaptiveSchedulerACKBlackhole(t *testing.T) {
	s := NewScheduler().(*scheduler)
	ctx := quic.PathSelectionContext{Paths: []quic.PathInfo{{ID: 0}, {ID: 1}}}
	for _, p := range ctx.Paths {
		s.RegisterPath(p)
		s.OnPacketAcked(quic.PathEvent{PathID: p.ID, SmoothedRTT: time.Duration(2-int(p.ID)) * time.Millisecond})
	}
	for _, want := range []quic.PathID{1, 0, 1, 0} {
		for i := 0; i < 3; i++ {
			if got, ok := s.SelectPath(ctx); !ok || got.ID != want {
				t.Fatalf("got path %d, want %d", got.ID, want)
			}
		}
		s.OnPacketSent(quic.PathEvent{PathID: want})
	}
	s.OnPacketSent(quic.PathEvent{PathID: 1, AckEliciting: true})
	if got, _ := s.SelectPath(ctx); got.ID != 1 {
		t.Fatal("data transmission should restore latency-first scheduling")
	}
}
