package mpquic

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	quic "github.com/qoke/mp-quic-go"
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
	m := &rotation{addrs: make([]*net.UDPAddr, 4), preferred: 1}
	m.recordProbe(1, now, false)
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
	if got := m.nextRelay(now.Add(preferredBackoff), 1, false, false); got != 1 {
		t.Fatalf("preference did not resume: %d", got)
	}
	m.retryPreferred()
	if got := m.nextRelay(now, 1, false, false); got != 1 {
		t.Fatalf("explicit retry blocked: %d", got)
	}
	if got := m.nextRelay(now, 0, false, false); got != 0 {
		t.Fatalf("automatic probe ran before its interval: %d", got)
	}
	if got := m.nextRelay(now, 0, false, true); got != 1 {
		t.Fatalf("automatic rotation skipped an eligible candidate: %d", got)
	}
}

func TestRelayBackoffSnapshot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := &rotation{addrs: make([]*net.UDPAddr, 4), current: 1}
		c := new(quic.Conn)
		rotations.Store(c, m)
		defer rotations.Delete(c)
		for i, seconds := range []int{180, 360, 720, 1440, 1800, 1800} {
			m.recordProbe(2, time.Now(), false)
			b := RelayBackoffs(c)
			if len(b) != 3 || b[0] != (RelayBackoff{}) || b[1] != (RelayBackoff{i + 1, seconds}) {
				t.Fatalf("attempt %d: %+v", i+1, b)
			}
			b[1] = RelayBackoff{}
			time.Sleep(time.Duration(seconds)*time.Second - time.Millisecond)
			if RelayBackoffs(c)[1].RemainingSeconds != 1 || m.nextRelay(time.Now(), 0, false, true) != 3 {
				t.Fatal("cooling candidate probed before deadline or snapshot aliased worker state")
			}
			time.Sleep(time.Millisecond)
			if m.nextRelay(time.Now(), 0, false, true) != 2 {
				t.Fatal("candidate not eligible at deadline")
			}
		}
		m.recordProbe(2, time.Now(), true)
		if RelayBackoffs(c)[1] != (RelayBackoff{}) {
			t.Fatal("validation did not clear accumulated failures")
		}
	})
}

func TestRelayBackoffRescue(t *testing.T) {
	now := time.Now()
	m := &rotation{addrs: make([]*net.UDPAddr, 4), current: 1}
	for i := 2; i <= 3; i++ {
		m.recordProbe(i, now, false)
	}
	if m.nextRelay(now, 0, false, true) != 0 || !m.retries[2].until.Equal(now.Add(3*time.Minute)) {
		t.Fatal("healthy current path must not shorten retry deadlines")
	}
	for elapsed := time.Duration(0); elapsed < preferredBackoff; elapsed += time.Second {
		if m.nextRelay(now.Add(elapsed), 0, true, true) != 0 {
			t.Fatal("repeated ticks caused early retries")
		}
	}
	now = now.Add(preferredBackoff)
	if m.nextRelay(now, 0, true, false) != 2 {
		t.Fatal("failed relay starved eligible backup")
	}
	m.recordProbe(2, now, false)
	m.current = 0
	m.recordProbe(1, now, false)
	if m.nextRelay(now, 0, false, false) != 0 || m.nextRelay(now.Add(preferredBackoff), 0, false, false) != 3 {
		t.Fatal("rescue did not rotate through cooling alternatives")
	}
	only := &rotation{addrs: make([]*net.UDPAddr, 2)}
	only.recordProbe(1, now, false)
	if only.nextRelay(now, 0, false, false) != 0 || only.nextRelay(now.Add(3*time.Second), 0, false, false) != 1 {
		t.Fatal("single candidate must retain bounded retries")
	}
}
