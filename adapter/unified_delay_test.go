package adapter

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

type delayTestAdapter struct {
	*outbound.Base
	dials atomic.Int32
}

func (a *delayTestAdapter) DialContext(ctx context.Context, m *C.Metadata) (C.Conn, error) {
	a.dials.Add(1)
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", m.RemoteAddress())
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(conn, a), nil
}

func TestUnifiedDelay(t *testing.T) {
	expected, err := utils.NewUnsignedRanges[uint16]("204")
	require.NoError(t, err)
	for _, tc := range []struct {
		name     string
		unified  bool
		requests int32
		wantErr  bool
	}{
		{"second-only", true, 2, false},
		{"second-status", true, 2, true},
		{"second-eof", true, 2, true},
		{"cannot-reuse", true, 1, true},
		{"cancel-second", true, 2, true},
		{"disabled", false, 1, false},
		{"disabled-status", false, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer UnifiedDelay.Store(UnifiedDelay.Swap(tc.unified))
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var requests atomic.Int32
			const warmup = 120 * time.Millisecond
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodHead {
					t.Errorf("expected HEAD, got %s", r.Method)
				}
				if requests.Add(1) == 1 {
					switch tc.name {
					case "cannot-reuse":
						w.Header().Set("Connection", "close")
					case "second-only":
						time.Sleep(warmup)
						w.WriteHeader(503) // status of the warmup is not the sample
						return
					case "disabled-status":
						w.WriteHeader(503)
						return
					}
				} else {
					switch tc.name {
					case "second-only":
						time.Sleep(15 * time.Millisecond)
					case "second-status":
						w.WriteHeader(503)
						return
					case "second-eof":
						panic(http.ErrAbortHandler)
					case "cancel-second":
						cancel()
						select {
						case <-r.Context().Done():
						case <-time.After(2 * time.Second):
							t.Error("cancellation did not reach the second request")
						}
						return
					}
				}
				w.WriteHeader(204)
			}))
			defer server.Close()

			a := &delayTestAdapter{Base: outbound.NewBase(outbound.BaseOption{Name: "loopback"})}
			p := NewProxy(a)
			start := time.Now()
			delay, err := p.URLTest(ctx, server.URL, expected)
			elapsed := time.Since(start)
			require.Equal(t, tc.requests, requests.Load())
			require.Equal(t, int32(1), a.dials.Load())
			if tc.wantErr {
				require.Error(t, err)
				require.Zero(t, delay)
			} else {
				require.NoError(t, err)
				require.NotZero(t, delay)
			}
			if tc.name == "second-only" {
				// Compare with the wall time, not a fixed upper bound on CI latency.
				require.GreaterOrEqual(t, delay, uint16(15))
				require.GreaterOrEqual(t, elapsed-time.Duration(delay)*time.Millisecond, warmup)
			}
			if tc.name == "cancel-second" {
				require.ErrorIs(t, err, context.Canceled)
			}
			alive := !tc.wantErr && tc.name != "disabled-status"
			require.Equal(t, alive, p.AliveForTestUrl(server.URL))
			history := p.DelayHistoryForTestUrl(server.URL)
			require.Len(t, history, 1)
			if alive {
				require.Equal(t, delay, history[0].Delay)
			} else {
				require.Zero(t, history[0].Delay)
			}
		})
	}
}
