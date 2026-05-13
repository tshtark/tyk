//go:build ee || dev

// Package oauth2tokenexchange contains the EE-only runtime for the
// RFC 8693 token exchange feature of Tyk's new oauth2 security scheme.
//
// The OSS-side OAuth2Middleware in gateway/mw_oauth2.go runs RFC 7662
// introspection + OAS-native scope check, then stashes claims + raw
// token + the resolved OAS oauth2 config in the request context (see
// oauth2common.State). This package's Middleware reads that state and
// runs the RFC 8693 exchange, mutating the request's Authorization
// header on success and rendering an RFC 6750 challenge + JSON body
// on failure.
//
// The OSS build replaces this Middleware with a noop in
// gateway/mw_oauth2_exchange.go that emits a one-time warning when an
// operator has configured tokenExchange.enabled=true without an
// EE-capable build.
package oauth2tokenexchange

import (
	"fmt"
	"net/http"

	"github.com/sirupsen/logrus"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/internal/middleware"
	"github.com/TykTechnologies/tyk/internal/model"
	"github.com/TykTechnologies/tyk/internal/oauth2common"
)

// Middleware implements the EE-side TokenExchangeMiddleware.
type Middleware struct {
	Spec model.MergedAPI
	Base BaseMiddleware
}

// NewMiddleware returns a new instance of Middleware. Story 06 wires
// no cache and no actor token; Stories 07 (actor) and 08 (caching)
// extend the constructor.
func NewMiddleware(base BaseMiddleware, spec model.MergedAPI) *Middleware {
	return &Middleware{Base: base, Spec: spec}
}

// Logger returns a logger with the middleware name attached.
func (m *Middleware) Logger() *logrus.Entry {
	return m.Base.Logger().WithField("mw", m.Name())
}

// Name returns the canonical name for this middleware.
func (m *Middleware) Name() string {
	return MiddlewareName
}

// Init is required by model.Middleware.
func (m *Middleware) Init() {}

// Unload is required by model.Middleware.
func (m *Middleware) Unload() {}

// EnabledForSpec reports whether the EE exchange runtime should run
// for this spec. True only when the OAS oauth2 block has
// tokenExchange.enabled=true.
func (m *Middleware) EnabledForSpec() bool {
	cfg := m.lookupOAuth2Config()
	if cfg == nil {
		return false
	}
	return cfg.TokenExchange != nil && cfg.TokenExchange.Enabled
}

// lookupOAuth2Config walks the OAS Tyk extension to find the oauth2
// security scheme config. Equivalent to gateway's
// *APISpec.GetOAuth2Config but available without importing gateway.
func (m *Middleware) lookupOAuth2Config() *oas.OAuth2 {
	if m.Spec.OAS.GetTykExtension() == nil {
		return nil
	}
	ext := m.Spec.OAS.GetTykExtension()
	if ext.Server.Authentication == nil {
		return nil
	}
	for name := range ext.Server.Authentication.SecuritySchemes {
		if cfg := m.Spec.OAS.GetTykOAuth2Config(name); cfg != nil {
			return cfg
		}
	}
	return nil
}

// errExchangeRendered is the sentinel error returned with
// middleware.StatusRespond when ProcessRequest has already written the
// JSON failure body + WWW-Authenticate header to the response. Wrapped
// with middleware.ErrResponseRendered so the gateway chain
// dispatcher's `errors.Is` check suppresses HandleError's default body
// write — otherwise the OSS error handler would overlay a JSON-RPC
// envelope on top of the structured exchange-error body and break
// clients that rely on the documented `error="..."` / `iss="..."`
// JSON shape.
var errExchangeRendered = fmt.Errorf("%w: oauth2 exchange failure response written", middleware.ErrResponseRendered)

// ProcessRequest runs the RFC 8693 token exchange when enabled. It
// reads request state set by the gateway-side OAuth2Middleware; if no
// state is present, no-ops (e.g. the OSS middleware ran but
// tokenExchange wasn't enabled, or the request didn't reach the OSS
// middleware at all).
func (m *Middleware) ProcessRequest(w http.ResponseWriter, r *http.Request, _ interface{}) (error, int) {
	if oauth2common.IsExchangeDone(r) {
		return nil, http.StatusOK
	}

	st := oauth2common.GetState(r)
	if st == nil || st.OASConfig == nil {
		return nil, http.StatusOK
	}
	if st.OASConfig.TokenExchange == nil || !st.OASConfig.TokenExchange.Enabled {
		return nil, http.StatusOK
	}

	_, err := m.runExchange(r, st)
	if err != nil {
		switch e := err.(type) {
		case *oauth2common.NoMatchingProviderError:
			m.writeNoMatchingProviderResponse(w, r, e)
		case *oauth2common.MisconfigError:
			m.writeMisconfigResponse(w, r, e)
		default:
			m.writeExchangeFailedResponse(w, r, err)
		}
		return errExchangeRendered, middleware.StatusRespond
	}

	oauth2common.MarkExchangeDone(r)
	return nil, http.StatusOK
}
