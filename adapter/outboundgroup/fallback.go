package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/callback"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type FallbackOption struct{}

// SessionTransport carries data only. The original members remain responsible
// for health checks and policy, never for dialing streams in this session.
type SessionTransport interface {
	C.ProxyAdapter
	ActivePathName(primary string) string
}

type Fallback struct {
	session   SessionTransport
	autoDelay func() bool
	*GroupBase
	disableUDP     bool
	testUrl        string
	selected       atomic.TypedValue[string]
	expectedStatus string
}

// WatchMPQUICDelay attaches to the primary leaf, not to a test of the
// session itself. A fixed choice inside the fallback also takes precedence.
func (f *Fallback) WatchMPQUICDelay(limit uint16) (func() bool, error) {
	members := f.Proxies()
	if len(members) != 2 || f.testUrl == "" {
		return nil, errors.New("x-mpquic: direct-delay-threshold requires a fallback test URL")
	}
	w, ok := members[0].(interface {
		WatchUnifiedDelay(string, uint16) func() bool
	})
	if !ok {
		return nil, errors.New("x-mpquic: primary does not support unified delay")
	}
	slow := w.WatchUnifiedDelay(f.testUrl, limit)
	f.autoDelay = func() bool { return f.selected.Load() == "" && slow() }
	return f.autoDelay, nil
}

// BindMPQUIC is called once, before the configuration is published.
func (f *Fallback) BindMPQUIC(t SessionTransport) {
	f.session = t
	// Bind only the two monitored URLs, never all health checks in the app.
	guard := func(providers []P.ProxyProvider, url string) {
		for _, p := range providers {
			if g, ok := p.(interface{ GuardUnderlay(string) }); ok {
				g.GuardUnderlay(url)
			}
		}
	}
	guard(f.Providers(), f.testUrl)
	for _, member := range f.Proxies() {
		if r, ok := member.Adapter().(*URLTest); ok {
			guard(r.Providers(), r.testUrl)
		}
	}
}

func (f *Fallback) MPQUICEnabled() bool { return f.session != nil }

func (f *Fallback) MPQUICPath() string {
	if f.session == nil {
		return ""
	}
	return f.session.ActivePathName(f.GetProxies(false)[0].Name())
}

// Never present a policy hint as a validated transport path.
func (f *Fallback) MPQUICPreferred() string {
	if f.session == nil {
		return ""
	}
	p := f.findAliveProxy(false)
	if p.Type() == C.URLTest {
		if leaf := p.Unwrap(nil, false); leaf != nil {
			return leaf.Name()
		}
	}
	return p.Name()
}

func (f *Fallback) Close() error {
	if f.session != nil {
		return f.session.Close()
	}
	return f.GroupBase.Close()
}

func (f *Fallback) Now() string {
	// Show the branch carrying traffic. Never feed this display value
	// back into Unwrap or the URL-test policy.
	if f.autoDelay != nil && f.session != nil && f.selected.Load() == "" {
		paths := f.Proxies()
		if len(paths) == 2 {
			active := f.session.ActivePathName(paths[0].Name())
			if active == paths[0].Name() {
				return active
			}
			if g, ok := paths[1].Adapter().(*URLTest); ok && active != "" {
				for _, p := range g.Proxies() {
					if active == p.Name() {
						return paths[1].Name()
					}
				}
			}
			if active == "" && f.autoDelay() {
				return paths[1].Name()
			}
		}
	}
	proxy := f.findAliveProxy(false)
	return proxy.Name()
}

// DialContext implements C.ProxyAdapter
func (f *Fallback) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if f.session != nil {
		return f.session.DialContext(ctx, metadata)
	}
	proxy := f.findAliveProxy(true)
	c, err := proxy.DialContext(ctx, metadata)
	if err == nil {
		c.AppendToChains(f)
	} else {
		f.onDialFailed(proxy.Type(), err, f.healthCheck)
	}

	if N.NeedHandshake(c) {
		c = callback.NewFirstWriteCallBackConn(c, func(err error) {
			if err == nil {
				f.onDialSuccess()
			} else {
				f.onDialFailed(proxy.Type(), err, f.healthCheck)
			}
		})
	}

	return c, err
}

// ListenPacketContext implements C.ProxyAdapter
func (f *Fallback) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	if f.session != nil {
		return f.session.ListenPacketContext(ctx, metadata)
	}
	proxy := f.findAliveProxy(true)
	pc, err := proxy.ListenPacketContext(ctx, metadata)
	if err == nil {
		pc.AppendToChains(f)
	}

	return pc, err
}

// SupportUDP implements C.ProxyAdapter
func (f *Fallback) SupportUDP() bool {
	if f.disableUDP {
		return false
	}

	if f.session != nil {
		return f.session.SupportUDP()
	}
	proxy := f.findAliveProxy(false)
	return proxy.SupportUDP()
}

// IsL3Protocol implements C.ProxyAdapter
func (f *Fallback) IsL3Protocol(metadata *C.Metadata) bool {
	if f.session != nil {
		return f.session.IsL3Protocol(metadata)
	}
	return f.findAliveProxy(false).IsL3Protocol(metadata)
}

// MarshalJSON implements C.ProxyAdapter
func (f *Fallback) MarshalJSON() ([]byte, error) {
	all := []string{}
	for _, proxy := range f.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	fields := map[string]any{
		"type":           f.Type().String(),
		"now":            f.Now(),
		"all":            all,
		"testUrl":        f.testUrl,
		"expectedStatus": f.expectedStatus,
		"fixed":          f.selected.Load(),
		"hidden":         f.Hidden(),
		"icon":           f.Icon(),
		"emptyFallback":  f.EmptyFallback().Name(),
	}
	if f.session != nil {
		fields["mpquicPath"] = f.MPQUICPath()
		fields["mpquicPreferred"] = f.MPQUICPreferred()
	}
	return json.Marshal(fields)
}

// Unwrap implements C.ProxyAdapter
func (f *Fallback) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	proxy := f.findAliveProxy(touch)
	return proxy
}

func (f *Fallback) findAliveProxy(touch bool) C.Proxy {
	proxies := f.GetProxies(touch)
	selected := f.selected.Load()
	for _, proxy := range proxies {
		if len(selected) == 0 {
			if proxy.AliveForTestUrl(f.testUrl) {
				return proxy
			}
		} else {
			if proxy.Name() == selected {
				if proxy.AliveForTestUrl(f.testUrl) {
					return proxy
				} else {
					f.selected.CompareAndSwap(selected, "")
					selected = ""
				}
			}
		}
	}

	return proxies[0]
}

func (f *Fallback) Set(name string) error {
	var p C.Proxy
	for _, proxy := range f.GetProxies(false) {
		if proxy.Name() == name {
			p = proxy
			break
		}
	}

	if p == nil {
		return errors.New("proxy not exist")
	}

	f.selected.Store(name)
	if !p.AliveForTestUrl(f.testUrl) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*time.Duration(5000))
		defer cancel()
		expectedStatus, _ := utils.NewUnsignedRanges[uint16](f.expectedStatus)
		_, _ = p.URLTest(ctx, f.testUrl, expectedStatus)
	}

	return nil
}

func (f *Fallback) ForceSet(name string) {
	f.selected.Store(name)
}

func (f *Fallback) Providers() []P.ProxyProvider {
	return f.providers
}

func (f *Fallback) Proxies() []C.Proxy {
	return f.GetProxies(false)
}

func NewFallback(option GroupCommonOption, fallbackOption FallbackOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*Fallback, error) {
	return &Fallback{
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:           option.Name,
			Type:           C.Fallback,
			Hidden:         option.Hidden,
			Icon:           option.Icon,
			Filter:         option.Filter,
			ExcludeFilter:  option.ExcludeFilter,
			ExcludeType:    option.ExcludeType,
			TestTimeout:    option.TestTimeout,
			MaxFailedTimes: option.MaxFailedTimes,
			EmptyFallback:  emptyFallback,
			Providers:      providers,
		}),
		disableUDP:     option.DisableUDP,
		testUrl:        option.URL,
		expectedStatus: option.ExpectedStatus,
	}, nil
}
