package provider

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/underlay"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/stretchr/testify/require"
)

func underlayCheck(t *testing.T, url string, guarded bool) (*HealthCheck, *adapter.Proxy) {
	t.Helper()
	expected, err := utils.NewUnsignedRanges[uint16]("204")
	require.NoError(t, err)
	p := adapter.NewProxy(outbound.NewDirect())
	hc := NewHealthCheck([]C.Proxy{p}, url, 3000, 180, false, expected)
	if guarded {
		(&baseProvider{healthCheck: hc}).GuardUnderlay(url)
	}
	return hc, p
}

func TestUnderlayOfflineOnlyGuarded(t *testing.T) {
	defer adapter.UnifiedDelay.Store(adapter.UnifiedDelay.Swap(false))
	defer underlay.Change(true)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(204)
	}))
	defer server.Close()
	guarded, p := underlayCheck(t, server.URL, true)
	defer guarded.close()
	plain, other := underlayCheck(t, server.URL, false)
	defer plain.close()

	underlay.Change(false)
	guarded.check()
	require.Zero(t, hits.Load())
	require.Empty(t, p.DelayHistory())
	require.Empty(t, p.DelayHistoryForTestUrl(server.URL))
	plain.check()
	require.Equal(t, int32(1), hits.Load())
	require.Len(t, other.DelayHistoryForTestUrl(server.URL), 1)
	require.True(t, other.AliveForTestUrl(server.URL))
}

func TestUnderlayDiscardStaleSample(t *testing.T) {
	defer adapter.UnifiedDelay.Store(adapter.UnifiedDelay.Swap(true))
	for _, tc := range []struct {
		name   string
		online bool
		status int
	}{
		{"roam-success", true, 204},
		{"roam-failure", true, 503},
		{"offline-failure", false, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			underlay.Change(true)
			defer underlay.Change(true)
			var hits atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				// Change networks inside the timed HEAD, after one good pair.
				if hits.Add(1) == 4 {
					underlay.Change(tc.online)
					w.WriteHeader(tc.status)
					return
				}
				w.WriteHeader(204)
			}))
			defer server.Close()
			hc, p := underlayCheck(t, server.URL, true)
			defer hc.close()
			hc.check()
			history := p.DelayHistoryForTestUrl(server.URL)
			require.Len(t, history, 1)
			require.NotZero(t, history[0].Delay)
			hc.singleDo.Reset()
			hc.check()
			require.Equal(t, int32(4), hits.Load())
			require.Equal(t, history, p.DelayHistoryForTestUrl(server.URL))
			require.Equal(t, history, p.DelayHistory())
			require.True(t, p.AliveForTestUrl(server.URL))
		})
	}
}

func TestUnderlayRecoveryRechecks(t *testing.T) {
	defer adapter.UnifiedDelay.Store(adapter.UnifiedDelay.Swap(false))
	underlay.Change(true)
	defer underlay.Change(true)
	var hits atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(204)
	}))
	defer server.Close()
	hc, p := underlayCheck(t, server.URL, true)
	// Make cache expiry impossible during the test, independent of machine speed.
	hc.singleDo = singledo.NewSingle[struct{}](time.Hour)
	done := make(chan struct{})
	go func() {
		defer close(done)
		hc.process()
	}()
	defer func() {
		hc.close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("health check worker did not stop")
		}
	}()
	await := func(n int) {
		t.Helper()
		require.Eventually(t, func() bool {
			return len(p.DelayHistoryForTestUrl(server.URL)) == n
		}, 5*time.Second, 10*time.Millisecond)
		require.Equal(t, int32(n), hits.Load())
	}
	await(1)
	underlay.Change(false)
	underlay.Change(true)
	await(2)
}
