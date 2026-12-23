//go:build with_mpquic

package config

import (
	"errors"
	"net/netip"

	"github.com/metacubex/mihomo/common/yaml"
	LC "github.com/metacubex/mihomo/listener/config"
)

// Nested tunnels are private to the native build. They may only expose the
// loopback UDP endpoints of this node, all going to the same MP listener.
func parseMPQUICListeners(expanded map[string]any) ([]LC.Tunnel, error) {
	if _, ok := expanded["tunnels"]; !ok {
		return nil, nil
	}
	var spec struct {
		Primary    string      `yaml:"primary"`
		Secondary  string      `yaml:"secondary"`
		Candidates []string    `yaml:"candidates"`
		Tunnels    []LC.Tunnel `yaml:"tunnels"`
	}
	invalid := errors.New("x-mpquic: invalid UDP tunnels")
	data, err := yaml.Marshal(expanded)
	if err != nil || yaml.Unmarshal(data, &spec) != nil {
		return nil, invalid
	}
	want := map[string]bool{spec.Primary: true}
	if spec.Secondary != "" {
		want[spec.Secondary] = true
	}
	for _, a := range spec.Candidates {
		want[a] = true
	}
	if len(spec.Tunnels) != len(want) {
		return nil, invalid
	}
	for _, t := range spec.Tunnels {
		ap, err := netip.ParseAddrPort(t.Address)
		if err != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 || !want[t.Address] ||
			len(t.Network) != 1 || t.Network[0] != "udp" || t.Proxy == "" || t.Proxy == expanded["name"] {
			return nil, invalid
		}
		target, err := netip.ParseAddrPort(t.Target)
		if err != nil || target.Port() == 0 || t.Target != spec.Tunnels[0].Target {
			return nil, invalid
		}
		delete(want, t.Address)
	}
	delete(expanded, "tunnels")
	return spec.Tunnels, nil
}
