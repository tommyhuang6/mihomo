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

func TestMPQUICAuto(t *testing.T) {
	home := t.TempDir()
	defer C.SetHomeDir(C.Path.HomeDir())
	C.SetHomeDir(home)
	cert, key, _, err := ca.NewRandomTLSKeyPair(ca.KeyPairTypeP256)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(home, "test.crt"), []byte(cert), 0600))
	require.NoError(t, os.WriteFile(filepath.Join(home, "test.key"), []byte(key), 0600))

	const fixture = `
tunnels: ["udp,127.0.0.1:10001,192.0.2.2:9000,DIRECT"]
proxies:
  - {name: Raw, type: socks5, server: 127.0.0.1, port: 1080, udp: true}
  - {name: RelayA, type: socks5, server: 127.0.0.1, port: 1081, udp: true, dialer-proxy: Raw}
proxy-groups:
  - {name: Relay, type: url-test, proxies: [RelayA]}
  - name: Auto
    type: fallback
    proxies: [DIRECT, Relay]
    x-mpquic:
      primary: "127.0.0.1:21862"
      candidates: ["127.0.0.1:21863"]
      candidate-names: [RelayA]
      path-mode: fallback
      fallback-group: Auto
      relay-group: Relay
      servername: mp.example
      ca: test.crt
      certificate: test.crt
      private-key: test.key
      tunnels:
        - "udp,127.0.0.1:21862,192.0.2.2:9000,DIRECT"
        - "udp,127.0.0.1:21863,192.0.2.2:9000,Raw"
  - {name: Oracle, type: select, proxies: [Auto, DIRECT]}
`
	for _, mode := range []string{"plain", "native", "indirect-loop"} {
		t.Run(mode, func(t *testing.T) {
			src := fixture
			if mode == "indirect-loop" {
				src = strings.Replace(src, ":9000,Raw", ":9000,Oracle", 1)
			}
			raw, err := UnmarshalRawConfig([]byte(src))
			require.NoError(t, err)
			if mode == "plain" {
				delete(raw.ProxyGroup[1], "x-mpquic")
			}
			proxies, _, err := parseProxies(raw)
			require.NoError(t, err)
			defer proxies["Auto"].Close()
			count := len(proxies)
			listeners, err := bindMPQUICFallbacks(raw, proxies)
			if mode == "indirect-loop" {
				require.Error(t, err, "Oracle routes the tunnel back to Auto")
				return
			}
			require.NoError(t, err)
			require.Len(t, raw.Tunnels, 1)
			require.Len(t, proxies, count)
			for _, proxy := range proxies {
				require.NotEqual(t, C.MPQUIC, proxy.Type())
			}
			require.Equal(t, C.Fallback, proxies["Auto"].Type())
			require.Equal(t, "Auto", proxies["Oracle"].Unwrap(nil, false).Name())
			auto := proxies["Auto"].Adapter().(interface {
				MPQUICEnabled() bool
				MPQUICPath() string
				MPQUICPreferred() string
				Proxies() []C.Proxy
				Now() string
				ForceSet(string)
			})
			require.Equal(t, mode == "native", auto.MPQUICEnabled())
			require.Len(t, auto.Proxies(), 2)
			require.Equal(t, "DIRECT", auto.Proxies()[0].Name())
			require.Equal(t, "Relay", auto.Proxies()[1].Name())
			if mode == "native" {
				require.Len(t, listeners, 3)
				require.Equal(t, raw.Tunnels[0], listeners[0])
				require.Equal(t, "DIRECT", listeners[1].Proxy)
				require.Equal(t, "Raw", listeners[2].Proxy)
			} else {
				require.Equal(t, raw.Tunnels, listeners)
			}
			// A policy preference is not an active path until a session exists.
			for _, choice := range []string{"DIRECT", "Relay", "DIRECT"} {
				auto.ForceSet(choice)
				require.Equal(t, choice, proxies["Auto"].Unwrap(nil, false).Name())
				require.Equal(t, choice, auto.Now())
				require.Empty(t, auto.MPQUICPath())
				if mode == "native" {
					want := choice
					if want == "Relay" {
						want = "RelayA"
					}
					require.Equal(t, want, auto.MPQUICPreferred())
				}
			}
		})
	}
}
