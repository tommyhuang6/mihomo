//go:build with_mpquic

package config

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"

	mp "github.com/metacubex/mihomo/adapter/outbound/mpquic"
	"github.com/metacubex/mihomo/common/structure"

	"golang.org/x/exp/slices"
)

// Expand only explicitly opted-in top-level proxies. Providers and the original
// profile retain the legacy SOCKS5 mapping, including on subsequent reloads.
func withMPQUICOverrides(cfg *RawConfig) (*RawConfig, error) {
	out := cfg
	for i, mapping := range cfg.Proxy {
		if _, ok := mapping["x-mpquic"]; !ok {
			continue
		}
		expanded, err := expandMPQUIC(mapping)
		if err != nil {
			return nil, fmt.Errorf("proxy %d: %w", i, err)
		}
		listeners, err := parseMPQUICListeners(expanded)
		if err != nil {
			return nil, fmt.Errorf("proxy %d: %w", i, err)
		}
		if out == cfg {
			clone := *cfg
			clone.Proxy = slices.Clone(cfg.Proxy)
			clone.Tunnels = slices.Clone(cfg.Tunnels)
			out = &clone
		}
		out.Proxy[i] = expanded
		for _, listener := range listeners {
			for _, existing := range out.Tunnels {
				if existing.Address == listener.Address && slices.Contains(existing.Network, "udp") {
					return nil, fmt.Errorf("proxy %d: duplicate x-mpquic UDP listener", i)
				}
			}
			out.Tunnels = append(out.Tunnels, listener)
		}
	}
	return out, nil
}

func expandMPQUIC(mapping map[string]any) (map[string]any, error) {
	raw, ok := mapping["x-mpquic"]
	if !ok {
		return mapping, nil
	}
	host, _ := mapping["server"].(string)
	ip, err := netip.ParseAddr(host)
	name, _ := mapping["name"].(string)
	if mapping["type"] != "socks5" || name == "" || err != nil || !ip.IsLoopback() || ip.Zone() != "" {
		return nil, errors.New("x-mpquic requires a named loopback SOCKS5 proxy")
	}
	return nativeMPOptions(name, raw)
}

func nativeMPOptions(name string, raw any) (map[string]any, error) {
	options, ok := raw.(map[string]any)
	if !ok {
		return nil, errors.New("x-mpquic must be a mapping")
	}
	// Never merge the outer proxy's credentials or dialer settings.
	expanded := map[string]any{"type": "mpquic", "name": name}
	for k, v := range options {
		if strings.EqualFold(k, "name") || strings.EqualFold(k, "type") {
			return nil, errors.New("x-mpquic cannot override name or type")
		}
		expanded[k] = v
	}
	var paths struct {
		Primary    string   `proxy:"primary"`
		Secondary  string   `proxy:"secondary,omitempty"`
		Candidates []string `proxy:"candidates,omitempty"`
	}
	if err := structure.NewDecoder(structure.Option{TagName: "proxy"}).Decode(options, &paths); err != nil {
		return nil, errors.New("invalid x-mpquic relay fields")
	}
	if paths.Secondary != "" {
		if len(paths.Candidates) != 0 {
			return nil, errors.New("x-mpquic: choose secondary or candidates, not both")
		}
		paths.Candidates = []string{paths.Secondary}
	}
	if err := mp.ValidateRelays(paths.Primary, paths.Candidates); err != nil {
		return nil, err
	}
	return expanded, nil
}
