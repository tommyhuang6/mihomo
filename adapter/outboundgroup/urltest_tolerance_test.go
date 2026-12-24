package outboundgroup

import (
	"testing"

	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
	"github.com/stretchr/testify/require"
)

type toleranceLeaf struct {
	C.Proxy
	name  string
	delay uint16
}

func (p *toleranceLeaf) Name() string                      { return p.name }
func (p *toleranceLeaf) AliveForTestUrl(string) bool       { return p.delay != 0 }
func (p *toleranceLeaf) LastDelayForTestUrl(string) uint16 { return p.delay }

type toleranceProvider struct {
	P.ProxyProvider
	members []C.Proxy
	version uint32
}

func (p *toleranceProvider) Proxies() []C.Proxy { return p.members }
func (p *toleranceProvider) Version() uint32    { return p.version }

func TestURLTestTolerance(t *testing.T) {
	for _, order := range []string{"first", "second"} {
		t.Run(order, func(t *testing.T) {
			a := &toleranceLeaf{name: "A", delay: 250}
			b := &toleranceLeaf{name: "B", delay: 300}
			p := &toleranceProvider{members: []C.Proxy{a, b}}
			if order == "second" {
				p.members = []C.Proxy{b, a}
			}
			g, err := NewURLTest(GroupCommonOption{}, URLTestOption{Tolerance: 25}, b, []P.ProxyProvider{p})
			require.NoError(t, err)
			check := func(want C.Proxy) {
				t.Helper()
				g.fastSingle.Reset()
				require.Same(t, want, g.fast(false))
			}
			check(a)
			for _, gain := range []uint16{1, 25} {
				b.delay = a.delay - gain
				check(a)
			}
			b.delay = a.delay - 26
			check(b)
			b.delay = 0 // failed
			check(a)
			b.delay = 249
			p.members = []C.Proxy{b} // A removed, still alive in the old snapshot
			p.version++
			check(b)
			fresh := &toleranceLeaf{name: "B", delay: 65530}
			a.delay = 65520
			p.members = []C.Proxy{a, fresh}
			p.version++
			check(fresh) // use the current instance, without uint16 wraparound
			g.tolerance = 0
			check(a)
		})
	}
}
