//go:build !ee && !dev

package gateway

import (
	"net/http"
	"sync"
)

// OSS-build factory for the EE TokenExchangeMiddleware. Returns a
// noop shim that logs once per spec when an operator has configured
// tokenExchange.enabled=true on a build that excludes EE features.
//
// Mirrors the pattern in mw_oauth2_auth.go (upstreamoauth) and
// mw_streaming.go.
func getOAuth2ExchangeMw(base *BaseMiddleware) TykMiddleware {
	return &noopOAuth2Exchange{BaseMiddleware: base}
}

type noopOAuth2Exchange struct {
	*BaseMiddleware
	logOnce sync.Once
}

func (d *noopOAuth2Exchange) ProcessRequest(_ http.ResponseWriter, _ *http.Request, _ interface{}) (error, int) {
	return nil, http.StatusOK
}

// EnabledForSpec always returns false (OSS noop) but logs a one-time
// warning when an operator has configured tokenExchange.enabled=true
// — surfacing the EE-only nature of the feature without spamming the
// log on every request.
func (d *noopOAuth2Exchange) EnabledForSpec() bool {
	if d.Spec == nil || !d.Spec.IsOAS {
		return false
	}
	if _, cfg := d.Spec.GetOAuth2Config(); cfg != nil && cfg.TokenExchange != nil && cfg.TokenExchange.Enabled {
		d.logOnce.Do(func() {
			d.Logger().Error("OAuth2 token exchange is supported only in Tyk Enterprise Edition; the configured tokenExchange block is being ignored on this build")
		})
	}
	return false
}

func (d *noopOAuth2Exchange) Name() string {
	return "NoopOAuth2Exchange"
}
