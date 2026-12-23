package mpquic

import (
	"net"
	"testing"
	"testing/synctest"
	"time"
)

type probeTestConn struct{ net.PacketConn }

func (probeTestConn) WriteTo(b []byte, _ net.Addr) (int, error) { return len(b), nil }

func TestRelayProbeTiming(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := &relayConn{PacketConn: probeTestConn{}}
		send := func() {
			if _, err := r.WriteTo([]byte{1}, nil); err != nil {
				t.Fatal(err)
			}
		}
		send() // ordinary traffic must not start a timer
		if r.probeTX.Load() != nil {
			t.Fatal("idle relay started a probe timer")
		}
		for _, wait := range []time.Duration{4 * time.Second, 0} {
			r.probeTX.Store(new(time.Time))
			time.Sleep(wait) // no available path ID yet
			send()
			time.Sleep(50 * time.Millisecond)
			send() // a retry must not reset the first-send timestamp
			time.Sleep(20 * time.Millisecond)
			if got := r.finishProbe(); got != 70*time.Millisecond {
				t.Fatalf("with ID wait %v: got %v, want 70ms", wait, got)
			}
		}
		r.probeTX.Store(new(time.Time))
		time.Sleep(time.Second)
		if r.finishProbe() != 0 || r.probeTX.Load() != nil {
			t.Fatal("canceled probe without a write must not leave a sample")
		}
	})
}

func TestRelayPreferenceBackoff(t *testing.T) {
	now := time.Now()
	m := &rotation{addrs: make([]*net.UDPAddr, 4), preferredAfter: now.Add(preferredBackoff)}
	// An unreachable first choice cannot starve other relays on startup.
	for _, want := range []int{2, 3, 2} {
		if got := m.nextRelay(now, 1, false, false); got != want {
			t.Fatalf("fallback %d, want %d", got, want)
		}
	}
	m.current = 2
	if got := m.nextRelay(now, 1, false, true); got != 0 {
		t.Fatalf("prematurely displaced healthy fallback with %d", got)
	}
	if got := m.nextRelay(now, 1, true, false); got != 3 {
		t.Fatalf("failed fallback: picked %d, want 3", got)
	}
	if got := m.nextRelay(m.preferredAfter, 1, false, false); got != 1 {
		t.Fatalf("preference did not resume: %d", got)
	}
	if got := m.nextRelay(now, 0, false, false); got != 0 {
		t.Fatalf("automatic probe ran before its interval: %d", got)
	}
	if got := m.nextRelay(now, 0, false, true); got != 1 {
		t.Fatalf("automatic rotation skipped an eligible candidate: %d", got)
	}
}
