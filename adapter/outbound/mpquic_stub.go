//go:build !with_mpquic

package outbound

import "errors"

type MPQUICOption struct{ BasicOption }

func NewMPQUIC(MPQUICOption) (ProxyAdapter, error) {
	return nil, errors.New("mpquic requires a build with with_mpquic")
}
