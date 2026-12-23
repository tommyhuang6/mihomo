//go:build with_mpquic

package config

import (
	"errors"
	"fmt"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/outboundgroup"
	"github.com/metacubex/mihomo/common/structure"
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
		listeners, err := parseMPQUICListeners(expanded)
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
		transport, err := outbound.NewGroupSession(o, proxies)
		if err != nil {
			return nil, fmt.Errorf("x-mpquic group %q: %w", name, err)
		}
		f.BindMPQUIC(transport)
	}
	return tunnels, nil
}
