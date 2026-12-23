//go:build with_mpquic

package config

import (
	"errors"
	"fmt"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/mihomo/common/yaml"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"golang.org/x/exp/slices"
)

// An underlay cannot dial back through a session, including via an outer
// selector, or a group member's dialer-proxy.
func recursiveMPPath(p C.Proxy, proxies map[string]C.Proxy, owners map[string]bool, seen map[C.Proxy]bool) bool {
	if p == nil || seen[p] {
		return false
	}
	seen[p] = true
	if owners[p.Name()] || p.Type() == C.MPQUIC {
		return true
	}
	if g, ok := p.Adapter().(outboundgroup.ProxyGroup); ok {
		for _, child := range g.Proxies() {
			if recursiveMPPath(child, proxies, owners, seen) {
				return true
			}
		}
	}
	return recursiveMPPath(proxies[p.ProxyInfo().DialerProxy], proxies, owners, seen)
}

func bindMPQUICFallbacks(cfg *RawConfig, proxies map[string]C.Proxy) ([]LC.Tunnel, error) {
	owners := map[string]bool{}
	for _, g := range cfg.ProxyGroup {
		if _, ok := g["x-mpquic"]; ok {
			name, _ := g["name"].(string)
			if name == "" || g["type"] != "fallback" {
				return nil, errors.New("x-mpquic requires a named fallback group")
			}
			owners[name] = true
			if opts, ok := g["x-mpquic"].(map[string]any); ok {
				if parent, ok := opts["selector-group"].(string); ok && parent != "" {
					if owners[parent] {
						return nil, errors.New("duplicate MPQUIC selector owner")
					}
					owners[parent] = true
				}
			}
		}
	}
	if len(owners) == 0 {
		return cfg.Tunnels, nil
	}
	tunnels := slices.Clone(cfg.Tunnels)
	for _, g := range cfg.ProxyGroup {
		raw, ok := g["x-mpquic"]
		if !ok {
			continue
		}
		name := g["name"].(string)
		expanded, err := nativeMPOptions(name, raw)
		if err != nil {
			return nil, err
		}
		o := outbound.MPQUICOption{FallbackGroup: name, PathMode: "fallback"}
		if err := structure.NewDecoder(structure.Option{TagName: "proxy"}).Decode(expanded, &o); err != nil {
			return nil, fmt.Errorf("invalid x-mpquic options for %q", name)
		}
		if proxies[name] == nil {
			return nil, fmt.Errorf("unknown x-mpquic group %q", name)
		}
		f, ok := proxies[name].Adapter().(*outboundgroup.Fallback)
		if !ok || o.FallbackGroup != name || o.PathMode != "fallback" || o.RelayGroup == "" {
			return nil, fmt.Errorf("x-mpquic requires its owning fallback and a relay-group for %q", name)
		}
		selector, automatic, err := expandSharedSelector(expanded, &o, proxies)
		if err != nil {
			return nil, err
		}
		listeners, err := parseMPQUICListeners(expanded)
		if err != nil {
			return nil, err
		}
		for _, t := range listeners {
			for _, prior := range tunnels {
				if prior.Address == t.Address && slices.Contains(prior.Network, "udp") {
					return nil, errors.New("duplicate x-mpquic listener")
				}
			}
			tunnels = append(tunnels, t)
		}
		// Include top-level tunnels as well as group-local declarations.
		addresses := append([]string{o.Primary, o.Secondary}, o.Candidates...)
		for _, t := range tunnels {
			if slices.Contains(addresses, t.Address) && slices.Contains(t.Network, "udp") {
				if proxies[t.Proxy] == nil || recursiveMPPath(proxies[t.Proxy], proxies, owners, make(map[C.Proxy]bool)) {
					return nil, fmt.Errorf("missing or recursive x-mpquic tunnel proxy for %q", name)
				}
			}
		}
		var choices map[string]int
		if selector != nil {
			members := f.Proxies()
			if len(members) != 2 {
				return nil, errors.New("invalid MPQUIC selector fallback")
			}
			choices = map[string]int{name: -1, members[0].Name(): 0, o.RelayGroup: -2}
			for i, n := range o.CandidateNames {
				if _, dup := choices[n]; dup {
					return nil, errors.New("ambiguous MPQUIC selector path")
				}
				choices[n] = i + 1
			}
		}
		var preferRelay func() bool
		if value, set := expanded["direct-delay-threshold"]; set {
			delay, ok := value.(int)
			if !ok || delay < 0 || delay > 60000 {
				return nil, errors.New("x-mpquic: direct-delay-threshold must be 0..60000 ms")
			}
			if delay > 0 {
				preferRelay, err = f.WatchMPQUICDelay(uint16(delay))
				if err != nil {
					return nil, err
				}
			}
		}
		transport, err := outbound.NewSharedGroupSession(o, proxies, automatic)
		if err != nil {
			return nil, fmt.Errorf("x-mpquic group %q: %w", name, err)
		}
		if preferRelay != nil {
			transport.BindAutoDelay(preferRelay)
		}
		f.BindMPQUIC(transport)
		if selector != nil {
			selector.BindSharedSession(transport, choices, transport.SelectPath)
		}
	}
	return tunnels, nil
}

// Manual tunnels live outside the original candidate list so older Alpha
// builds continue to see their original pool. Validate all listeners together
// against the same loopback/interface and destination constraints.
func expandSharedSelector(opts map[string]any, o *outbound.MPQUICOption, proxies map[string]C.Proxy) (*outboundgroup.Selector, int, error) {
	raw, hasParent := opts["selector-group"]
	extra, hasExtra := opts["manual-tunnels"]
	if !hasParent && !hasExtra {
		return nil, 0, nil
	}
	invalid := errors.New("invalid x-mpquic selector-group or manual-tunnels")
	name, ok := raw.(string)
	if !ok || name == "" || proxies[name] == nil {
		return nil, 0, invalid
	}
	parent, ok := proxies[name].Adapter().(*outboundgroup.Selector)
	automatic := len(o.Candidates)
	if !ok || automatic == 0 || len(o.CandidateNames) != automatic {
		return nil, 0, invalid
	}
	members := make(map[string]bool)
	for _, p := range parent.Proxies() {
		members[p.Name()] = true
	}
	if !members[o.Name] {
		return nil, 0, invalid
	}
	if hasExtra {
		var tunnels, manual []LC.Tunnel
		data, err := yaml.Marshal(extra)
		if err != nil || yaml.Unmarshal(data, &manual) != nil || len(manual) == 0 {
			return nil, 0, invalid
		}
		data, err = yaml.Marshal(opts["tunnels"])
		if err != nil || yaml.Unmarshal(data, &tunnels) != nil || len(tunnels) != automatic+1 {
			return nil, 0, invalid
		}
		for _, t := range manual {
			p := proxies[t.Proxy]
			if !members[t.Proxy] || p == nil || !p.SupportUDP() {
				return nil, 0, invalid
			}
			if _, group := p.Adapter().(outboundgroup.ProxyGroup); group {
				return nil, 0, invalid
			}
			o.CandidateNames = append(o.CandidateNames, t.Proxy)
			o.Candidates = append(o.Candidates, t.Address)
		}
		opts["tunnels"] = append(tunnels, manual...)
		opts["candidates"] = o.Candidates
	}
	return parent, automatic, nil
}
