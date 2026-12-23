//go:build with_mpquic

package outbound_test

import (
	"context"
	"testing"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/adapter/provider"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// Supply only cached, per-URL health. The policy must not start its own tests.
type mpPolicyLeaf struct {
	C.Proxy
	url   string
	delay uint16
}

func (p *mpPolicyLeaf) AliveForTestUrl(url string) bool {
	return url == p.url && p.delay != 0
}

func (p *mpPolicyLeaf) LastDelayForTestUrl(url string) uint16 {
	if !p.AliveForTestUrl(url) {
		return 0xffff
	}
	return p.delay
}

func (*mpPolicyLeaf) URLTest(context.Context, string, utils.IntRanges[uint16]) (uint16, error) {
	panic("unexpected additional health check")
}

type mpPolicyProvider struct {
	P.ProxyProvider
	touches int
}

func (p *mpPolicyProvider) Touch() {
	p.touches++
	p.ProxyProvider.Touch()
}

func TestMPGroupPolicy(t *testing.T) {
	const directURL = "http://127.0.0.1/direct"
	const relayURL = "http://127.0.0.1/relay"
	leaf := func(name, url string, delay uint16) *mpPolicyLeaf {
		base := outbound.NewBase(outbound.BaseOption{Name: name, Type: C.Hysteria2, UDP: true})
		return &mpPolicyLeaf{Proxy: adapter.NewProxy(base), url: url, delay: delay}
	}
	source := func(name, url string, nodes ...C.Proxy) *mpPolicyProvider {
		hc := provider.NewHealthCheck(nodes, url, 1000, 0, true, nil)
		p, err := provider.NewCompatibleProvider(name, nodes, hc)
		require.NoError(t, err)
		t.Cleanup(func() { _ = p.Close() })
		return &mpPolicyProvider{ProxyProvider: p}
	}
	o := outbound.MPQUICOption{
		Name: "MP", Primary: "127.0.0.1:19862", PathMode: "fallback",
		FallbackGroup: "Auto", RelayGroup: "Oracle链式优选",
		Candidates:     []string{"127.0.0.1:19863", "127.0.0.1:19864"},
		CandidateNames: []string{"宝可梦 A", "宝可梦 B"},
	}
	direct := leaf("hysteria2-hop", directURL, 600)
	a, b := leaf(o.CandidateNames[0], relayURL, 90), leaf(o.CandidateNames[1], relayURL, 120)
	other := leaf("unmapped", relayURL, 300)
	empty := adapter.NewProxy(outbound.NewCompatible())
	// Group order deliberately differs from the MP candidate order.
	rs := source(o.RelayGroup, relayURL, b, a, other)
	relays, err := outboundgroup.NewURLTest(outboundgroup.GroupCommonOption{Name: o.RelayGroup, URL: relayURL},
		outboundgroup.URLTestOption{Tolerance: 25}, empty, []P.ProxyProvider{rs})
	require.NoError(t, err)
	relay := adapter.NewProxy(relays)
	fallback := func(p *mpPolicyProvider) *outboundgroup.Fallback {
		group, err := outboundgroup.NewFallback(outboundgroup.GroupCommonOption{Name: o.FallbackGroup, URL: directURL},
			outboundgroup.FallbackOption{}, empty, []P.ProxyProvider{p})
		require.NoError(t, err)
		return group
	}
	fs := source(o.FallbackGroup, directURL, direct, relay)
	auto := fallback(fs)
	groups := func(root, chain C.Proxy) map[string]C.Proxy {
		return map[string]C.Proxy{o.FallbackGroup: root, o.RelayGroup: chain}
	}
	for _, invalid := range []map[string]C.Proxy{
		groups(direct, relay),
		groups(adapter.NewProxy(auto), a),
		groups(adapter.NewProxy(fallback(source("reversed", directURL, relay, direct))), relay),
		groups(adapter.NewProxy(fallback(source("extra", directURL, direct, relay, other))), relay),
	} {
		_, err := outbound.MPGroupPolicy(o, invalid)
		require.Error(t, err)
	}
	proxies := groups(adapter.NewProxy(auto), relay)
	invalidNames := o
	invalidNames.CandidateNames = []string{a.Name(), a.Name()}
	_, err = outbound.MPGroupPolicy(invalidNames, proxies)
	require.Error(t, err)
	self := adapter.NewProxy(outbound.NewBase(outbound.BaseOption{Name: o.Name, Type: C.MPQUIC}))
	loop, err := outboundgroup.NewURLTest(outboundgroup.GroupCommonOption{Name: o.RelayGroup, URL: relayURL},
		outboundgroup.URLTestOption{}, empty, []P.ProxyProvider{source("loop", relayURL, a, self)})
	require.NoError(t, err)
	loopGroup := adapter.NewProxy(loop)
	_, err = outbound.MPGroupPolicy(o, groups(adapter.NewProxy(fallback(source("bad", directURL, direct, loopGroup))), loopGroup))
	require.Error(t, err)
	policy, err := outbound.MPGroupPolicy(o, proxies)
	require.NoError(t, err)
	require.NotNil(t, policy)
	require.Zero(t, fs.touches)
	require.Zero(t, rs.touches)
	check := func(index int, prefer bool) {
		t.Helper()
		got, viaRelay := policy()
		require.Equal(t, index, got)
		require.Equal(t, prefer, viaRelay)
	}
	check(1, false) // slower direct still wins; keep A as standby
	require.Positive(t, fs.touches)
	require.Positive(t, rs.touches)
	direct.delay = 0
	check(1, true)
	b.delay = 65
	relays.ForceSet("") // expire the URLTest cache without waiting ten seconds
	check(1, true)      // exactly 25 ms is still inside the tolerance
	b.delay = 64
	relays.ForceSet("")
	check(2, true)
	b.delay = 0
	relays.ForceSet("")
	check(1, true)

	b.delay = 120
	require.NoError(t, relays.Set(b.Name()))
	check(2, true)
	direct.delay = 600
	check(2, false)
	require.NoError(t, auto.Set(relays.Name()))
	check(2, true)
	require.NoError(t, relays.Set(other.Name()))
	check(0, false)
	require.Equal(t, other.Name(), relays.Now())
	require.Equal(t, relays.Name(), auto.Now())
}

func TestMPGroupPolicyOptIn(t *testing.T) {
	for _, mode := range []string{"", "aggregate", "fallback"} {
		policy, err := outbound.MPGroupPolicy(outbound.MPQUICOption{PathMode: mode}, nil)
		require.NoError(t, err)
		require.Nil(t, policy)
	}
	for _, o := range []outbound.MPQUICOption{
		{PathMode: "fallback", FallbackGroup: "Auto"},
		{PathMode: "fallback", RelayGroup: "Relays"},
		{PathMode: "fallback", FallbackGroup: "Auto", RelayGroup: "Relays"},
	} {
		_, err := outbound.MPGroupPolicy(o, nil)
		require.Error(t, err)
	}
}
