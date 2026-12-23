package mpquic

import (
	"sync/atomic"
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestActiveCandidate(t *testing.T) {
	if _, ok := ActiveCandidate(nil); ok {
		t.Fatal("no session")
	}
	s := NewScheduler().(*scheduler)
	paths := []quic.PathInfo{
		{ID: 0, State: quic.PathStateActive, Status: quic.PathStatusBackup},
		{ID: 7, State: quic.PathStateActive},
	}
	for _, p := range paths {
		s.RegisterPath(p)
	}
	check := func(want int, usable bool) {
		t.Helper()
		if got, ok := s.activeCandidate(paths); got != want || ok != usable {
			t.Fatalf("got (%d, %t), want (%d, %t)", got, ok, want, usable)
		}
	}
	check(0, false) // unbound paths must not look like direct
	s.bindRoute(0, 3, new(atomic.Int64))
	s.bindRoute(7, 0, new(atomic.Int64))
	check(0, true)
	failed := true
	s.UpdatePathState(7, quic.PathStateUpdate{PotentiallyFailed: &failed})
	check(3, true)
	paths[0].State = quic.PathStateAbandoned
	check(0, false)
	paths[0].State = quic.PathStateActive
	failed = false
	s.UpdatePathState(7, quic.PathStateUpdate{PotentiallyFailed: &failed})
	paths[0].Status = quic.PathStatusAvailable
	paths[1].PeerStatus = quic.PathStatusBackup
	s.OnPacketSent(quic.PathEvent{PathID: 7, AckEliciting: true, SentAt: time.Unix(3, 0)})
	check(3, true)
	paths[1].PeerStatus = quic.PathStatusAvailable
	check(0, true)
	s.RemovePath(7)
	check(3, true)
}
