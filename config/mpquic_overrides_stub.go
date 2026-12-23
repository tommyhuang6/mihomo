//go:build !with_mpquic

package config

func withMPQUICOverrides(cfg *RawConfig) (*RawConfig, error) {
	return cfg, nil
}
