//go:build !with_mpquic

package outbound

import (
	"errors"

	C "github.com/metacubex/mihomo/constant"
)

func BindMPQUICGroups(map[string]C.Proxy) error { return nil }

type MPQUICOption struct{ BasicOption }

func NewMPQUIC(MPQUICOption) (ProxyAdapter, error) {
	return nil, errors.New("mpquic requires a build with with_mpquic")
}
