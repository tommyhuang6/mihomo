//go:build with_mpquic

package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestMPQUICDictNative(t *testing.T) {
	// Load real PEM files without using production credentials or opening a socket.
	home := t.TempDir()
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(home)
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(home, "test.crt"), []byte(cert), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(home, "test.key"), []byte(key), 0600))

	const config = `
proxies:
  - {name: Other, type: socks5, server: 127.0.0.1, port: 1080}
  - name: MP
    type: socks5
    server: 127.0.0.1
    port: 19861
    username: local
    password: test-only
    x-mpquic:
      primary: "127.0.0.1:21862"
      candidates: ["127.0.0.1:21863"]
      candidate-names: [Other]
      path-mode: fallback
      fallback-group: Auto
      relay-group: Relay
      servername: mp.example
      ca: test.crt
      certificate: test.crt
      private-key: test.key
proxy-groups:
  - {name: Relay, type: url-test, proxies: [Other]}
  - {name: Auto, type: fallback, proxies: [DIRECT, Relay]}
  - {name: Oracle, type: select, proxies: [Auto, MP]}
`
	raw, err := UnmarshalRawConfig([]byte(config))
	require.NoError(t, err)
	before, err := UnmarshalRawConfig([]byte(config))
	require.NoError(t, err)
	cfg, err := withMPQUICOverrides(raw)
	require.NoError(t, err)
	require.Equal(t, before.Proxy, raw.Proxy)
	require.Equal(t, raw.Proxy[0], cfg.Proxy[0])
	mp := cfg.Proxy[1]
	for _, k := range []string{"username", "password", "server", "port", "x-mpquic"} {
		require.NotContains(t, mp, k)
	}
	require.Equal(t, "mpquic", mp["type"])
	require.Equal(t, "Auto", mp["fallback-group"])
	require.Equal(t, "Relay", mp["relay-group"])
	proxies, _, err := parseProxies(cfg)
	require.NoError(t, err)
	require.Contains(t, proxies, "MP")
	defer proxies["MP"].Close()
	require.Equal(t, C.MPQUIC, proxies["MP"].Type())
	require.Equal(t, "127.0.0.1:21862", proxies["MP"].Addr())
	require.Equal(t, C.Socks5, proxies["Other"].Type())
	require.Equal(t, C.Fallback, proxies["Auto"].Type())
	require.Equal(t, "Auto", proxies["Oracle"].Unwrap(nil, false).Name())
}

func TestMPQUICDictInvalid(t *testing.T) {
	for _, tc := range []struct {
		field string
		value any
	}{
		{"type", "http"},
		{"server", "localhost"},
		{"server", "192.0.2.1"},
		{"x-mpquic", "test-secret"},
		{"x-mpquic", nil},
		{"x-mpquic", map[string]any{"primary": "127.0.0.1:1", "name": "test-secret"}},
		{"x-mpquic", map[string]any{"primary": "127.0.0.1:1", "type": "socks5"}},
		{"x-mpquic", map[string]any{"primary": "192.0.2.1:1"}},
		{"x-mpquic", map[string]any{"primary": "127.0.0.1:1", "secondary": "192.0.2.1:2"}},
		{"x-mpquic", map[string]any{"primary": "127.0.0.1:1", "candidates": []any{"127.0.0.1:2", "192.0.2.1:3"}}},
		{"x-mpquic", map[string]any{"primary": "127.0.0.1:1", "candidates": []string{"127.0.0.1:1"}}},
	} {
		proxy := map[string]any{
			"name": "MP", "type": "socks5", "server": "127.0.0.1", "port": 19861,
			"password": "test-secret", "x-mpquic": map[string]any{"primary": "127.0.0.1:1"},
		}
		proxy[tc.field] = tc.value
		_, err := withMPQUICOverrides(&RawConfig{Proxy: []map[string]any{proxy}})
		require.Error(t, err, "invalid %s accepted: %v", tc.field, tc.value)
		require.NotContains(t, err.Error(), "test-secret")
	}
}
