//go:build with_mpquic

package outbound

import (
	"fmt"
	"strings"

	mp "github.com/metacubex/mihomo/adapter/outbound/mpquic"
	C "github.com/metacubex/mihomo/constant"
)

type mpMembers interface{ Proxies() []C.Proxy }

// A monitored group must not dial the monitored session from a health
// check, even through an intermediate selector or a dialer-proxy.
func containsMP(root C.Proxy, proxies map[string]C.Proxy, seen map[C.Proxy]bool) bool {
	if root == nil || seen[root] {
		return false
	}
	seen[root] = true
	if root.Type() == C.MPQUIC {
		return true
	}
	if group, ok := root.Adapter().(mpMembers); ok {
		for _, member := range group.Proxies() {
			if containsMP(member, proxies, seen) {
				return true
			}
		}
	}
	return containsMP(proxies[root.ProxyInfo().DialerProxy], proxies, seen)
}

// Bind once after proxy groups have been parsed, before publishing the config.
// Keep only these two groups, never the global tunnel or the entire proxy map.
func BindMPQUICGroups(proxies map[string]C.Proxy) error {
	for _, proxy := range proxies {
		if proxy.Type() != C.MPQUIC {
			continue
		}
		a := proxy.Adapter()
		if wrapper, ok := a.(*autoCloseProxyAdapter); ok {
			a = wrapper.ProxyAdapter
		}
		if mux, ok := a.(*SingMux); ok {
			a = mux.ProxyAdapter
		}
		p, ok := a.(*mpProxy)
		if !ok {
			return fmt.Errorf("mpquic: unexpected adapter for %q", proxy.Name())
		}
		policy, err := MPGroupPolicy(p.opt, proxies)
		if err != nil {
			return fmt.Errorf("mpquic %q: %w", proxy.Name(), err)
		}
		p.policy = policy
	}
	return nil
}

// MPGroupPolicy reads the original groups' cached decisions. Neither group is
// used as a dialer: every data path must lead to the SAME authenticated peer.
func MPGroupPolicy(o MPQUICOption, proxies map[string]C.Proxy) (mp.GroupPolicy, error) {
	if o.FallbackGroup == "" && o.RelayGroup == "" {
		return nil, nil
	}
	f, r := proxies[o.FallbackGroup], proxies[o.RelayGroup]
	if o.PathMode != "fallback" || f == nil || f.Type() != C.Fallback || r == nil || r.Type() != C.URLTest {
		return nil, fmt.Errorf("require path-mode: fallback, a fallback-group and a url-test relay-group")
	}
	group, ok := f.Adapter().(mpMembers)
	if !ok || containsMP(f, proxies, make(map[C.Proxy]bool)) {
		return nil, fmt.Errorf("invalid fallback-group or recursive MPQUIC reference")
	}
	members := group.Proxies()
	if len(members) != 2 || members[0].Type() == C.MPQUIC || members[0].Name() == o.Name ||
		members[0].Name() == r.Name() || members[1].Type() != C.URLTest || members[1].Name() != r.Name() {
		return nil, fmt.Errorf("fallback-group must contain [primary, relay-group] in that order")
	}
	if _, nested := members[0].Adapter().(mpMembers); nested {
		return nil, fmt.Errorf("primary must be a single outbound")
	}
	if relays, ok := r.Adapter().(mpMembers); ok {
		for _, relay := range relays.Proxies() {
			if _, nested := relay.Adapter().(mpMembers); nested {
				return nil, fmt.Errorf("relay-group must contain individual outbounds")
			}
		}
	}
	if len(o.Candidates) == 0 || len(o.CandidateNames) != len(o.Candidates) {
		return nil, fmt.Errorf("require one candidate-name per relay")
	}
	indices := make(map[string]int, len(o.Candidates))
	for i, name := range o.CandidateNames {
		if strings.TrimSpace(name) == "" || name == o.Name || indices[name] != 0 {
			return nil, fmt.Errorf("invalid or duplicate candidate-name at index %d", i)
		}
		indices[name] = i + 1
	}
	return func() (int, bool) {
		selected, relay := f.Unwrap(nil, true), r.Unwrap(nil, true)
		if selected == nil || relay == nil || relay.Type() == C.MPQUIC {
			return 0, false
		}
		idx := indices[relay.Name()]
		return idx, idx != 0 && selected.Name() == r.Name()
	}, nil
}

// NewGroupSession builds a private transport, not a selectable proxy. Use the
// group's own name for connection chains, and derive policy from its members.
func NewGroupSession(o MPQUICOption, proxies map[string]C.Proxy) (*mpProxy, error) {
	return NewSharedGroupSession(o, proxies, 0)
}

// NewSharedGroupSession reserves the first automatic paths for the relay
// group and keeps any additional tunnel strictly manual. Zero is legacy.
func NewSharedGroupSession(o MPQUICOption, proxies map[string]C.Proxy, automatic int) (*mpProxy, error) {
	policy, err := MPGroupPolicy(o, proxies)
	if err != nil {
		return nil, err
	}
	if policy == nil || o.Name != o.FallbackGroup {
		return nil, fmt.Errorf("mpquic: expected the owning fallback group")
	}
	inner, err := newMPQUIC(o, automatic)
	if err != nil {
		return nil, err
	}
	p := inner.(*mpProxy)
	p.policy = policy
	return p, nil
}

// BindAutoDelay is config-time only. A fallback can opt into the delay
// policy even without a shared parent selector.
func (p *mpProxy) BindAutoDelay(preferRelay func() bool) {
	if p.selection == nil {
		p.selection = mp.NewPathSelection(len(p.opt.Candidates))
	}
	p.selection.AutoPreferRelay = preferRelay
}

// SelectPath updates the next dial and wakes an existing session without
// taking the dial mutex or tearing down any application streams.
func (p *mpProxy) SelectPath(index int) {
	if p.selection != nil {
		p.selection.Set(index)
	}
}
