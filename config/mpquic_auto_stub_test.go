//go:build !with_mpquic

package config

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestMPQUICAutoLegacy(t *testing.T) {
	// A legacy build must neither load MP credentials nor create MP listeners.
	raw, err := UnmarshalRawConfig([]byte(`
tunnels: ["udp,127.0.0.1:10001,192.0.2.2:9000,DIRECT"]
proxies:
  - {name: RelayA, type: socks5, server: 127.0.0.1, port: 1080}
proxy-groups:
  - {name: Relay, type: url-test, proxies: [RelayA]}
  - name: Auto
    type: fallback
    proxies: [DIRECT, Relay]
    x-mpquic:
      selector-group: Oracle
      direct-delay-threshold: 300
      manual-tunnels: ["udp,127.0.0.1:21863,192.0.2.2:9000,RelayA"]
      primary: "127.0.0.1:21862"
      tunnels: ["udp,127.0.0.1:21862,192.0.2.2:9000,DIRECT"]
  - {name: Oracle, type: select, proxies: [Auto, DIRECT, Relay, RelayA]}
`))
	require.NoError(t, err)
	proxies, _, err := parseProxies(raw)
	require.NoError(t, err)
	listeners, err := bindMPQUICFallbacks(raw, proxies)
	require.NoError(t, err)
	require.Len(t, listeners, 1)
	require.Equal(t, raw.Tunnels, listeners)
	require.Equal(t, C.Fallback, proxies["Auto"].Type())
	require.Equal(t, "DIRECT", proxies["Auto"].Unwrap(nil, false).Name())
	selector := proxies["Oracle"].Adapter().(interface{ Set(string) error })
	if shared, ok := selector.(interface{ SharesMPQUIC(string, string) bool }); ok {
		require.False(t, shared.SharesMPQUIC("Auto", "RelayA"))
	}
	require.NoError(t, selector.Set("RelayA"))
	require.Equal(t, "RelayA", proxies["Oracle"].Unwrap(nil, false).Name())
	if auto, ok := proxies["Auto"].Adapter().(interface{ MPQUICEnabled() bool }); ok {
		require.False(t, auto.MPQUICEnabled())
	}
}
