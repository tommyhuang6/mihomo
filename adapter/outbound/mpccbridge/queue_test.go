//go:build with_mpbbr && go1.21

package mpccbridge

import (
	quic "github.com/qoke/mp-quic-go"
	"testing"
	"time"
)

type guardRTT struct{ testRTT }

func (guardRTT) MinRTT() time.Duration { return 50 * time.Millisecond }

type weak bool

func (w weak) WeakerPath(quic.PathID, float64, time.Time) bool { return bool(w) }
func TestGuardReopensWithoutRateSpiral(t *testing.T) {
	now := time.Unix(1000, 0)
	const mtu = 1200
	var q queueGuard
	sample := func(ms, bytes int64, eligible bool) {
		now = now.Add(60 * time.Millisecond)
		q.observe(now, 100*mtu, mtu, guardRTT{testRTT(time.Duration(ms) * time.Millisecond)}, []quic.CCPacket{{Number: 1, Bytes: bytes}}, weak(eligible), 1)
	}
	for i := 0; i < 4; i++ {
		sample(50, 72000, true)
	}
	sample(120, 72000, true)
	if q.limit != 0 {
		t.Fatal("one jitter spike reduced flight")
	}
	sample(120, 72000, true)
	limit := q.limit
	if limit < 12*mtu || limit >= 100*mtu {
		t.Fatalf("unexpected limit: %d", limit)
	}
	for i := 0; i < 5; i++ {
		sample(120, 24000, true)
		if q.limit < limit {
			t.Fatal("learned a lower rate under self-limiting")
		}
	}
	sample(120, 24000, true)
	if q.limit != 0 {
		t.Fatal("guard extended past its deadline")
	}
	for i := 0; i < 20; i++ {
		sample(120, 72000, true)
		if q.limit != 0 {
			t.Fatal("persistent route change should back off")
		}
	}
	now = now.Add(3 * time.Second)
	for i := 0; i < 5; i++ {
		sample(120, 72000, false)
	}
	if q.limit != 0 {
		t.Fatal("capped the sole or faster path")
	}
	sample(120, 72000, true)
	sample(120, 72000, true)
	if q.limit == 0 {
		t.Fatal("weak link not limited")
	}
	sample(60, 72000, true)
	if q.limit != 0 {
		t.Fatal("did not release drained queue")
	}
}
