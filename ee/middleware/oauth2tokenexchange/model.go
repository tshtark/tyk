//go:build ee || dev

package oauth2tokenexchange

import (
	"time"

	"github.com/TykTechnologies/tyk/internal/model"
)

const (
	// MiddlewareName is the identifier emitted in logs.
	MiddlewareName = "OAuth2TokenExchangeMiddleware"

	// DefaultIdPTimeout is applied when the operator left the per-call
	// timeout zero (field absent or "0s").
	DefaultIdPTimeout = 15 * time.Second
)

// BaseMiddleware is the subset of the gateway's BaseMiddleware that
// this package needs. Defined as an interface so the EE package does
// not import gateway directly (avoids the circular import). Mirrors
// the pattern in ee/middleware/upstreamoauth/model.go.
type BaseMiddleware interface {
	model.LoggerProvider
}

// EffectiveIdPTimeout resolves the per-call timeout for an outbound
// IdP HTTP request. When the operator-supplied duration is zero,
// falls back to DefaultIdPTimeout.
func EffectiveIdPTimeout(d time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return DefaultIdPTimeout
}
