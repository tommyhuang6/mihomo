//go:build !with_mpquic

package config

import (
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
)

func bindMPQUICFallbacks(cfg *RawConfig, _ map[string]C.Proxy) ([]LC.Tunnel, error) {
	return cfg.Tunnels, nil
}

func withMPQUICOverrides(cfg *RawConfig) (*RawConfig, error) {
	return cfg, nil
}
