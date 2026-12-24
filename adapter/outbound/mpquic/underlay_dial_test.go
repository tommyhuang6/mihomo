package mpquic

import (
	"testing"

	quic "github.com/qoke/mp-quic-go"
)

func TestUnderlayChangeDuringDial(t *testing.T) {
	wasOnline := !offline.Load()
	defer NotifyUnderlay(wasOnline)
	NotifyUnderlay(true)
	for _, tc := range []struct {
		name     string
		fallback bool
		changed  bool
		want     int
	}{
		{"missed", true, true, 1},
		{"unchanged", true, false, 0},
		{"aggregation", false, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := new(quic.Conn)
			m := &rotation{fallback: tc.fallback, changed: make(chan struct{}, 1)}
			defer rotations.Delete(c)
			generation := underlayGeneration.Load()
			if tc.changed {
				// Change after dial started but before publication, without
				// going through an intermediate offline state.
				NotifyUnderlay(true)
			}
			m.publish(c, generation)
			if got := len(m.changed); got != tc.want {
				t.Fatalf("pending network hints = %d, want %d", got, tc.want)
			}
			NotifyUnderlay(true)
			NotifyUnderlay(true)
			if len(m.changed) > 1 || (len(m.changed) != 0) != tc.fallback {
				t.Fatalf("unexpected coalesced hint count: %d", len(m.changed))
			}
		})
	}
}
