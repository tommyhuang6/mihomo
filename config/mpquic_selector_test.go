//go:build with_mpquic

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestMPQUICSelector(t *testing.T) {
	home := t.TempDir()
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(home)
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(home, "test.crt"), []byte(cert), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(home, "test.key"), []byte(key), 0600))

	// Raw is an ordinary selectable proxy and an underlay, not a mapped path.
	const fixture = `
proxies:
  - {name: Raw, type: socks5, server: 127.0.0.1, port: 1080, udp: true}
  - {name: RelayA, type: socks5, server: 127.0.0.1, port: 1081, udp: true}
  - {name: RelayB, type: socks5, server: 127.0.0.1, port: 1082, udp: true}
  - {name: Reality, type: socks5, server: 127.0.0.1, port: 1083, udp: true}
proxy-groups:
  - {name: Relay, type: url-test, proxies: [RelayA, RelayB]}
  - name: Auto
    type: fallback
    url: http://127.0.0.1/generate_204
    proxies: [DIRECT, Relay]
    x-mpquic:
      primary: "127.0.0.1:21862"
      candidates: ["127.0.0.1:21863", "127.0.0.1:21864"]
      candidate-names: [RelayA, RelayB]
      path-mode: fallback
      fallback-group: Auto
      relay-group: Relay
      selector-group: Oracle
      direct-delay-threshold: 300
      servername: mp.example
      ca: test.crt
      certificate: test.crt
      private-key: test.key
      tunnels:
        - "udp,127.0.0.1:21862,192.0.2.2:9000,DIRECT"
        - "udp,127.0.0.1:21863,192.0.2.2:9000,Raw"
        - "udp,127.0.0.1:21864,192.0.2.2:9000,RelayB"
      manual-tunnels:
        - {network: [udp], address: "127.0.0.1:21865", target: "192.0.2.2:9000", proxy: Reality}
  - {name: Oracle, type: select, proxies: [Auto, DIRECT, Relay, RelayA, RelayB, Reality, Raw]}
`
	for _, tc := range []struct{ name, old, replacement string }{
		{"shared", "", ""},
		{"auto-only", "", ""},
		{"negative-delay", "direct-delay-threshold: 300", "direct-delay-threshold: -1"},
		{"huge-delay", "direct-delay-threshold: 300", "direct-delay-threshold: 60001"},
		{"non-numeric-delay", "direct-delay-threshold: 300", "direct-delay-threshold: true"},
		{"missing-selector", "selector-group: Oracle", "selector-group: Missing"},
		{"wrong-type", "selector-group: Oracle", "selector-group: Relay"},
		{"non-loopback", "127.0.0.1:21865", "0.0.0.0:21865"},
		{"duplicate-address", "127.0.0.1:21865", "127.0.0.1:21863"},
		{"different-target", "target: \"192.0.2.2:9000\"", "target: \"192.0.2.2:9001\""},
		{"not-udp", "network: [udp]", "network: [tcp]"},
		{"recursive", "proxy: Reality", "proxy: Oracle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := fixture
			if tc.old != "" {
				src = strings.Replace(src, tc.old, tc.replacement, 1)
				require.NotEqual(t, fixture, src)
			}
			raw, err := UnmarshalRawConfig([]byte(src))
			require.NoError(t, err)
			if tc.name == "auto-only" {
				opts := raw.ProxyGroup[1]["x-mpquic"].(map[string]any)
				delete(opts, "selector-group")
				delete(opts, "manual-tunnels")
			}
			proxies, _, err := parseProxies(raw)
			require.NoError(t, err)
			defer proxies["Auto"].Close()
			listeners, err := bindMPQUICFallbacks(raw, proxies)
			if tc.old != "" {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Empty(t, raw.Tunnels)
			require.Equal(t, "Auto", proxies["Oracle"].Unwrap(nil, false).Name())
			group := proxies["Oracle"].Adapter().(interface {
				SharesMPQUIC(string, string) bool
			})
			if tc.name == "auto-only" {
				require.Len(t, listeners, 3)
				require.False(t, group.SharesMPQUIC("Auto", "RelayA"))
				return
			}
			require.Len(t, listeners, 4)
			shared := []string{"Auto", "DIRECT", "Relay", "RelayA", "RelayB", "Reality"}
			for _, from := range shared {
				for _, to := range shared {
					require.True(t, group.SharesMPQUIC(from, to), "%s -> %s", from, to)
				}
				require.False(t, group.SharesMPQUIC(from, "Raw"))
				require.False(t, group.SharesMPQUIC("Raw", from))
			}
		})
	}
}
