// Package underlay scopes opt-in health probes to one physical network.
// Changing or losing that network invalidates the entire in-flight batch.
package underlay

import (
	"context"
	"sync"

	"github.com/metacubex/mihomo/common/contextutils"
)

type Epoch struct {
	context.Context
	cancel context.CancelFunc
	Online bool
}

func newEpoch(online bool) *Epoch {
	ctx, cancel := context.WithCancel(context.Background())
	return &Epoch{ctx, cancel, online}
}

var (
	mu      sync.RWMutex
	current = newEpoch(true)
)

func Current() *Epoch {
	mu.RLock()
	defer mu.RUnlock()
	return current
}

// Change(true) also covers online-to-online handover.
func Change(online bool) {
	mu.Lock()
	old := current
	current = newEpoch(online)
	mu.Unlock()
	old.cancel()
}

type key struct{}

// ScopeSample also covers manual tests without replacing an existing
// provider epoch. BeginSample checks the captured epoch at publication.
func ScopeSample(ctx context.Context) (context.Context, *Epoch) {
	if e, ok := ctx.Value(key{}).(*Epoch); ok {
		return ctx, e
	}
	e := Current()
	return context.WithValue(ctx, key{}, e), e
}

func (e *Epoch) Guard(parent context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.WithValue(parent, key{}, e))
	stop := contextutils.AfterFunc(e, cancel)
	return ctx, func() { stop(); cancel() }
}

// BeginSample serializes the history update with Change, not with the network
// request. A real timeout on the current network is still a failed sample.
func BeginSample(ctx context.Context) (release func(), valid bool) {
	e, _ := ctx.Value(key{}).(*Epoch)
	if e == nil {
		return nil, true
	}
	mu.RLock()
	if e != current || !e.Online {
		mu.RUnlock()
		return nil, false
	}
	return mu.RUnlock, true
}
