package mpquic

import (
	"sync/atomic"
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

func TestACKAffinityAndEscape(t *testing.T) {
	s := NewScheduler().(*scheduler)
	now := time.Unix(100, 0)
	ctx := quic.PathSelectionContext{Now: now, Paths: []quic.PathInfo{{ID: 0}, {ID: 1}}}
	var rx [2]atomic.Int64
	for i, p := range ctx.Paths {
		s.RegisterPath(p)
		s.OnPacketAcked(quic.PathEvent{PathID: p.ID, SmoothedRTT: time.Duration(50+i*200) * time.Millisecond})
		s.bindRoute(p.ID, i, &rx[i])
		rx[i].Store(now.UnixNano())
	}
	for i := 0; i < 16; i++ {
		ctx.Now = now.Add(time.Duration(i) * time.Millisecond)
		chosen, _ := s.SelectPath(ctx)
		if chosen.ID != 0 {
			t.Fatalf("alternated on healthy ACK %d", i)
		}
		s.OnPacketSent(quic.PathEvent{PathID: chosen.ID, SentAt: ctx.Now})
	}
	alt, _ := s.SelectPath(ctx)
	if alt.ID != 1 {
		t.Fatal("pure ACKs never sample alternate path")
	}
	s.OnPacketSent(quic.PathEvent{PathID: alt.ID, SentAt: ctx.Now})
	if p, _ := s.SelectPath(ctx); p.ID != 0 {
		t.Fatal("failed to resume low RTT path")
	}
	ctx.Now = now.Add(150 * time.Millisecond)
	rx[1].Store(ctx.Now.UnixNano())
	if p, _ := s.SelectPath(ctx); p.ID != 1 {
		t.Fatal("stayed on silent return path")
	}
	rx[0].Store(ctx.Now.UnixNano())
	if p, _ := s.SelectPath(ctx); p.ID != 0 {
		t.Fatal("ignores recovered path")
	}
	s.OnPacketSent(quic.PathEvent{PathID: 0, SentAt: ctx.Now})
	ctx.Now = ctx.Now.Add(65 * time.Millisecond)
	if p, _ := s.SelectPath(ctx); p.ID != 1 {
		t.Fatal("small cwnd needs time-based escape")
	}
}

func TestDeliveryAwareQueue(t *testing.T) {
	s := NewScheduler().(*scheduler)
	ctx := quic.PathSelectionContext{
		Now: time.Unix(1000, 0), Paths: []quic.PathInfo{{ID: 0}, {ID: 1}},
		BytesInFlight:  24000,
		PathCongestion: func(id quic.PathID) (quic.ByteCount, quic.ByteCount, bool) { return 50000, 12000, true },
	}
	for i, p := range ctx.Paths {
		s.RegisterPath(p)
		s.OnPacketAcked(quic.PathEvent{PathID: p.ID, SmoothedRTT: time.Duration(50+i*30) * time.Millisecond})
	}
	for range 4 {
		s.paths[0].bw.record(ctx.Now, 80000)
		s.paths[1].bw.record(ctx.Now, 4000000)
	}
	if p, _ := s.SelectPath(ctx); p.ID != 1 {
		t.Fatal("loaded path should use faster delivery")
	}
	ctx.BytesInFlight = 0
	if p, _ := s.SelectPath(ctx); p.ID != 0 {
		t.Fatal("short bursts must still prefer latency")
	}
	ctx.BytesInFlight = 24000
	ctx.Now = ctx.Now.Add(time.Minute)
	if p, _ := s.SelectPath(ctx); p.ID != 0 {
		t.Fatal("stale rate must not pin bulk selection")
	}
}

func TestMirrorPathFailure(t *testing.T) {
	s := NewScheduler().(*scheduler)
	s.RegisterPath(quic.PathInfo{ID: 1})
	for _, failed := range []bool{true, false, true} {
		s.UpdatePathState(1, quic.PathStateUpdate{PotentiallyFailed: &failed})
		if s.pathFailed(1) != failed {
			t.Fatal("failure state not propagated")
		}
	}
	s.RemovePath(1)
	if s.pathFailed(1) {
		t.Fatal("stale failure state retained")
	}
}
