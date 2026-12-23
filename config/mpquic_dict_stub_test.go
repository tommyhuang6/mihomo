//go:build !with_mpquic

package config

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

func TestMPQUICDictLegacy(t *testing.T) {
	// Even an incomplete extension must not require MP credentials on a stock build.
	raw, err := UnmarshalRawConfig([]byte(`
proxies:
  - {name: MP, type: socks5, server: 127.0.0.1, port: 19861, x-mpquic: {primary: "127.0.0.1:21862"}}
  - {name: Other, type: socks5, server: 127.0.0.1, port: 1080, x-mpquic: false}
`))
	require.NoError(t, err)
	cfg, err := withMPQUICOverrides(raw)
	require.NoError(t, err)
	require.Contains(t, cfg.Proxy[0], "x-mpquic")
	proxies, _, err := parseProxies(cfg)
	require.NoError(t, err)
	require.Equal(t, C.Socks5, proxies["MP"].Type())
	require.Equal(t, "127.0.0.1:19861", proxies["MP"].Addr())
	require.Equal(t, C.Socks5, proxies["Other"].Type())
}
