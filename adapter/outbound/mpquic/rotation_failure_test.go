package mpquic

import (
	"testing"
	"time"

	quic "github.com/qoke/mp-quic-go"
)

func TestFallbackRelayFailureWake(t *testing.T) {
	s := NewScheduler().(*scheduler)
	s.RegisterPath(quic.PathInfo{ID: 1})
	wake := make(chan struct{}, 1)
	s.failureWake = wake
	update := func(failed bool) {
		s.UpdatePathState(1, quic.PathStateUpdate{PotentiallyFailed: &failed})
	}
	update(true)
	update(false)
	update(true) // coalesce events, never block the QUIC worker
	if len(wake) != 1 || !s.pathFailed(1) {
		t.Fatal("missing current failure state")
	}
	<-wake
	update(true)
	if len(wake) != 0 {
		t.Fatal("a persistent failure repeatedly woke the worker")
	}
	update(false)
	if len(wake) != 1 || s.pathFailed(1) {
		t.Fatal("missing recovery edge")
	}
}

func TestFallbackRelayFailureEdge(t *testing.T) {
	m, err := newRotation("127.0.0.1:1000", []string{
		"127.0.0.1:1001", "127.0.0.1:1002", "127.0.0.1:1003",
	}, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	m.current, m.preferred = 1, 2
	m.routes[1], m.routes[3] = &route{id: 1}, &route{id: 3}
	if m.relayFailureEdge(1, true) {
		t.Fatal("aggregation must keep its pacing")
	}
	m.fallback = true
	now := time.Now()
	m.recordProbe(2, now, false)
	if m.relayFailureEdge(1, false) || !m.relayFailureEdge(1, true) {
		t.Fatal("must only bypass pacing at the failure edge")
	}
	if i := m.nextRelay(now, m.preference(), true, false); i != 3 {
		t.Fatalf("failed manual preference blocked rescue: got %d, want 3", i)
	}
	if m.relayFailureEdge(1, true) || !m.retries[2].until.After(now) {
		t.Fatal("repeated failure bypassed cooldown")
	}
	if m.relayFailureEdge(1, false) || !m.relayFailureEdge(1, true) {
		t.Fatal("a recovered relay must be eligible for fresh rescue")
	}
	m.current = 3
	if !m.relayFailureEdge(3, true) {
		t.Fatal("the replacement path must have its own failure edge")
	}
	m.current = 0
	if !m.relayFailureEdge(3, false) || m.relayFailureEdge(0, false) {
		t.Fatal("removal must wake exactly one rescue attempt")
	}
}
