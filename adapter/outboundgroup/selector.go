package outboundgroup

import (
	"context"
	"encoding/json"
	"errors"
	"sync"

	"github.com/metacubex/mihomo/common/atomic"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"
)

type SelectorOption struct {
	DefaultSelected string `group:"default-selected,omitempty"`
}

type Selector struct {
	*GroupBase
	disableUDP bool
	selected   atomic.TypedValue[string]
	testUrl    string
	shared     *selectorSession
}

// The owning fallback closes the transport. This selector only changes which
// path it prefers; normal group inspection and per-member tests stay separate.
type selectorSession struct {
	transport SessionTransport
	choices   map[string]int
	set       func(int)
	mu        sync.Mutex
	applied   string
}

// BindSharedSession is called once before publishing the config. set signals
// the transport without dialing or waiting for path validation.
func (s *Selector) BindSharedSession(t SessionTransport, choices map[string]int, set func(int)) {
	s.shared = &selectorSession{transport: t, choices: choices, set: set}
	s.ForceSet(s.selected.Load())
}

func (s *Selector) SharesMPQUIC(from, to string) bool {
	if s.shared == nil {
		return false
	}
	_, a := s.shared.choices[from]
	_, b := s.shared.choices[to]
	return a && b
}

// Caller holds mu. A provider update may remove or restore the selected
// member without another Set. Never signal a stale pre-Set choice on a dial.
func (sh *selectorSession) apply(member C.Proxy) C.ProxyAdapter {
	name := member.Name()
	index, mapped := sh.choices[name]
	if name != sh.applied {
		if !mapped {
			index = -1 // release any manual preference on the shared session
		}
		sh.set(index)
		sh.applied = name
	}
	if mapped {
		return sh.transport
	}
	return member
}

func (s *Selector) selectedAdapter(touch bool) C.ProxyAdapter {
	sh := s.shared
	if sh == nil {
		return s.selectedProxy(touch)
	}
	// Provider calls must happen outside the lock, as must the actual dial.
	members := s.GetProxies(touch)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	return sh.apply(selectorMember(members, s.selected.Load()))
}

// DialContext implements C.ProxyAdapter
func (s *Selector) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	c, err := s.selectedAdapter(true).DialContext(ctx, metadata)
	if err == nil {
		c.AppendToChains(s)
	}
	return c, err
}

// ListenPacketContext implements C.ProxyAdapter
func (s *Selector) ListenPacketContext(ctx context.Context, metadata *C.Metadata) (C.PacketConn, error) {
	pc, err := s.selectedAdapter(true).ListenPacketContext(ctx, metadata)
	if err == nil {
		pc.AppendToChains(s)
	}
	return pc, err
}

// SupportUDP implements C.ProxyAdapter
func (s *Selector) SupportUDP() bool {
	if s.disableUDP {
		return false
	}

	return s.selectedAdapter(false).SupportUDP()
}

// IsL3Protocol implements C.ProxyAdapter
func (s *Selector) IsL3Protocol(metadata *C.Metadata) bool {
	return s.selectedAdapter(false).IsL3Protocol(metadata)
}

// MarshalJSON implements C.ProxyAdapter
func (s *Selector) MarshalJSON() ([]byte, error) {
	all := []string{}
	for _, proxy := range s.GetProxies(false) {
		all = append(all, proxy.Name())
	}
	// When testurl is the default value
	// do not append a value to ensure that the web dashboard follows the settings of the dashboard
	var url string
	if s.testUrl != C.DefaultTestURL {
		url = s.testUrl
	}

	return json.Marshal(map[string]any{
		"type":          s.Type().String(),
		"now":           s.Now(),
		"all":           all,
		"testUrl":       url,
		"hidden":        s.Hidden(),
		"icon":          s.Icon(),
		"emptyFallback": s.EmptyFallback().Name(),
	})
}

func (s *Selector) Now() string {
	return s.selectedProxy(false).Name()
}

func (s *Selector) Set(name string) error {
	for _, proxy := range s.GetProxies(false) {
		if proxy.Name() == name {
			s.selectMember(name, proxy)
			return nil
		}
	}

	return errors.New("proxy not exist")
}

func (s *Selector) ForceSet(name string) {
	if s.shared == nil {
		s.selected.Store(name)
		return
	}
	s.selectMember(name, selectorMember(s.GetProxies(false), name))
}

func (s *Selector) selectMember(name string, proxy C.Proxy) {
	if sh := s.shared; sh != nil {
		sh.mu.Lock()
		defer sh.mu.Unlock()
		sh.apply(proxy)
	}
	s.selected.Store(name)
}

// Unwrap implements C.ProxyAdapter
func (s *Selector) Unwrap(metadata *C.Metadata, touch bool) C.Proxy {
	return s.selectedProxy(touch)
}

func (s *Selector) selectedProxy(touch bool) C.Proxy {
	return selectorMember(s.GetProxies(touch), s.selected.Load())
}

func selectorMember(proxies []C.Proxy, name string) C.Proxy {
	for _, proxy := range proxies {
		if proxy.Name() == name {
			return proxy
		}
	}

	return proxies[0]
}

func (s *Selector) Providers() []P.ProxyProvider {
	return s.providers
}

func (s *Selector) Proxies() []C.Proxy {
	return s.GetProxies(false)
}

func NewSelector(option GroupCommonOption, selectorOption SelectorOption, emptyFallback C.Proxy, providers []P.ProxyProvider) (*Selector, error) {
	return &Selector{
		GroupBase: NewGroupBase(GroupBaseOption{
			Name:           option.Name,
			Type:           C.Selector,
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
		selected:   atomic.NewTypedValue(selectorOption.DefaultSelected),
		disableUDP: option.DisableUDP,
		testUrl:    option.URL,
	}, nil
}
