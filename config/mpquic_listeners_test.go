//go:build with_mpquic

package config

import "testing"

func TestMPQUICDictListeners(t *testing.T) {
	const a = "udp,127.0.0.1:20001,192.0.2.2:9000,DIRECT"
	const b = "udp,127.0.0.1:20002,192.0.2.2:9000,relay"
	node := func(tunnels ...string) map[string]any {
		return map[string]any{"name": "MP", "primary": "127.0.0.1:20001", "candidates": []string{"127.0.0.1:20002"}, "tunnels": tunnels}
	}
	good := node(a, b)
	listeners, err := parseMPQUICListeners(good)
	if err != nil || len(listeners) != 2 || listeners[1].Proxy != "relay" || good["tunnels"] != nil {
		t.Fatal("valid tunnels not extracted")
	}
	for _, bad := range [][]string{
		{a}, {b, b}, {a, "tcp,127.0.0.1:20002,192.0.2.2:9000,relay"},
		{a, "udp,127.0.0.1:20002,192.0.2.2:9001,relay"},
		{a, "udp,127.0.0.1:20002,192.0.2.2:9000,MP"},
		{a, "udp,0.0.0.0:20002,192.0.2.2:9000,relay"},
	} {
		if _, err := parseMPQUICListeners(node(bad...)); err == nil {
			t.Fatal("unsafe, partial or inconsistent tunnels accepted")
		}
	}
}
