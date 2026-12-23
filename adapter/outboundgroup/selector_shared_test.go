package outboundgroup

import (
	"context"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

type selectorTestSession struct {
	*outbound.Base
	closed bool
}

type selectorTestConn struct {
	C.Conn
	chain C.Chain
}

func (c *selectorTestConn) AppendToChains(a C.ProxyAdapter) { c.chain = append(c.chain, a.Name()) }
func (c *selectorTestConn) Chains() C.Chain                 { return c.chain }

func (s *selectorTestSession) ActivePathName(string) string  { return "" }
func (s *selectorTestSession) IsL3Protocol(*C.Metadata) bool { return true }
func (s *selectorTestSession) Close() error                  { s.closed = true; return nil }
func (s *selectorTestSession) DialContext(context.Context, *C.Metadata) (C.Conn, error) {
	return &selectorTestConn{chain: C.Chain{s.Name()}}, nil
}
func (s *selectorTestSession) ListenPacketContext(context.Context, *C.Metadata) (C.PacketConn, error) {
	return nil, context.Canceled // distinguish the session from the unsupported ordinary member
}

func TestSharedSelector(t *testing.T) {
	var members []C.Proxy
	for _, name := range []string{"Auto", "Direct", "Best", "Relay", "Other"} {
		members = append(members, adapter.NewProxy(outbound.NewBase(outbound.BaseOption{Name: name})))
	}
	hc := provider.NewHealthCheck(members, "", 0, 0, true, nil)
	pd, err := provider.NewCompatibleProvider("Oracle", members, hc)
	require.NoError(t, err)
	defer pd.Close()
	s, err := NewSelector(GroupCommonOption{Name: "Oracle"}, SelectorOption{DefaultSelected: "Best"}, members[0], []P.ProxyProvider{pd})
	require.NoError(t, err)
	ctx := context.Background()
	require.NoError(t, s.Set("Relay"))
	_, err = s.DialContext(ctx, nil)
	require.ErrorIs(t, err, C.ErrNotSupport)
	require.False(t, s.SharesMPQUIC("Auto", "Relay"))

	choices := map[string]int{"Auto": -1, "Direct": 0, "Best": -2, "Relay": 1}
	session := &selectorTestSession{Base: outbound.NewBase(outbound.BaseOption{Name: "Auto", UDP: true})}
	var selected []int
	s.BindSharedSession(session, choices, func(i int) { selected = append(selected, i) })
	require.Equal(t, []int{1}, selected)
	require.True(t, s.SharesMPQUIC("Auto", "Relay"))
	require.True(t, s.SharesMPQUIC("Relay", "Best"))
	require.False(t, s.SharesMPQUIC("Auto", "Other"))
	require.False(t, s.SharesMPQUIC("Other", "Auto"))
	for _, p := range members[:4] {
		require.NoError(t, s.Set(p.Name()))
		require.Equal(t, p.Name(), s.Now())
		require.Same(t, p, s.Unwrap(nil, false))
		require.True(t, s.SupportUDP())
		require.True(t, s.IsL3Protocol(nil))
		conn, e := s.DialContext(ctx, nil)
		require.NoError(t, e)
		require.Equal(t, C.Chain{"Auto", "Oracle"}, conn.Chains())
		_, e = s.ListenPacketContext(ctx, nil)
		require.ErrorIs(t, e, context.Canceled)
		_, e = p.DialContext(ctx, nil)
		require.ErrorIs(t, e, C.ErrNotSupport, "individual health checks keep original members")
	}
	require.NoError(t, s.Set("Relay"))
	require.Error(t, s.Set("missing"))
	require.Equal(t, []int{1, -1, 0, -2, 1}, selected)
	s.ForceSet("Other")
	require.False(t, s.SupportUDP())
	_, err = s.ListenPacketContext(ctx, nil)
	require.ErrorIs(t, err, C.ErrNotSupport)
	s.ForceSet("Direct")
	s.ForceSet("")
	require.Equal(t, "Auto", s.Now())
	require.Equal(t, []int{1, -1, 0, -2, 1, -1, 0, -1}, selected)

	var wg sync.WaitGroup
	for name := range choices {
		wg.Add(1)
		go func(n string) {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				s.ForceSet(n)
				_, _ = s.DialContext(ctx, nil)
				_ = s.Now()
			}
		}(name)
	}
	wg.Wait()
	require.Equal(t, choices[s.Now()], selected[len(selected)-1])
	require.NoError(t, s.Close())
	require.False(t, session.closed)
}
