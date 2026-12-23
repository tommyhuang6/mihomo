package provider

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

// The app's timer and manual checks both call this provider path.
func TestUnifiedDelayHealthBudget(t *testing.T) {
	expected, err := utils.NewUnsignedRanges[uint16]("204")
	require.NoError(t, err)
	for _, tc := range []struct {
		name         string
		unified      bool
		warm, sample time.Duration
		budget       uint
		requests     int32
		alive        bool
	}{
		{"cold-start", true, 320 * time.Millisecond, 30 * time.Millisecond, 200, 2, true},
		{"slow-sample", true, 0, 400 * time.Millisecond, 150, 2, false},
		{"disabled", false, 400 * time.Millisecond, 0, 150, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer adapter.UnifiedDelay.Store(adapter.UnifiedDelay.Swap(tc.unified))
			var count atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				pause := tc.warm
				if count.Add(1) == 2 {
					pause = tc.sample
				}
				select {
				case <-r.Context().Done():
					return
				case <-time.After(pause):
					w.WriteHeader(204)
				}
			}))
			defer server.Close()
			p := adapter.NewProxy(outbound.NewDirect())
			hc := NewHealthCheck([]C.Proxy{p}, server.URL, tc.budget, 30, false, expected)
			defer hc.close()
			start := time.Now()
			hc.check()
			t.Logf("elapsed %v, sample %d ms", time.Since(start), p.LastDelayForTestUrl(server.URL))
			require.Equal(t, tc.requests, count.Load())
			require.Equal(t, tc.alive, p.AliveForTestUrl(server.URL))
			history := p.DelayHistoryForTestUrl(server.URL)
			require.Len(t, history, 1)
			if tc.alive {
				require.GreaterOrEqual(t, history[0].Delay, uint16(tc.sample/time.Millisecond))
				require.Less(t, history[0].Delay, uint16(tc.budget))
			} else {
				require.Zero(t, history[0].Delay)
			}
		})
	}
}
