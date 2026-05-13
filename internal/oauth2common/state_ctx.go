package oauth2common

import (
	"context"
	"net/http"

	"github.com/golang-jwt/jwt/v4"

	"github.com/TykTechnologies/tyk/apidef/oas"
)

// State carries everything the EE TokenExchangeMiddleware needs to
// honour the request. Populated by the gateway OAuth2Middleware after
// the OSS-side checks (introspection, scope check) succeed, then read
// by the EE middleware to drive the RFC 8693 exchange.
//
// Why a struct, not separate ctx keys: the EE middleware needs every
// field together to do its work; bundling them lets the gateway side
// build the state once.
type State struct {
	// Claims is the JWT-parsed (unverified) claim set on the inbound
	// token. The EE middleware reads `iss` to dispatch to the right
	// provider.
	Claims jwt.MapClaims

	// RawToken is the inbound Bearer (after stripping the prefix). The
	// EE middleware uses it as the RFC 8693 subject_token.
	RawToken string

	// OASConfig is the resolved OAS-side oauth2 block. Cached here so
	// the EE side does not re-walk the OAS document.
	OASConfig *oas.OAuth2

	// APIID is the matched API definition ID — equals Spec.APIID.
	APIID string

	// MatchedOperationID is the OAS operationId for the request, when
	// the OAS router resolved one. Empty for keyless / non-OAS flows.
	// Used by the EE side to look up per-operation exchange blocks via
	// Spec.OAS.GetTykMiddleware().Operations[opID].
	MatchedOperationID string

	// MatchedPrimitiveName is the MCP primitive name (tool / resource /
	// prompt) the request resolved to, if any. Empty for REST.
	MatchedPrimitiveName string

	// InferredScopes is the flattened union of OR-of-AND scope
	// alternatives for the request. The EE side uses it only when an
	// exchange block has Enabled=true and empty Scopes (RFC 8693
	// §4.5.5 inferred-scopes fallback).
	InferredScopes []string
}

type stateCtxKey struct{}

// SetState attaches s to the request's context. Replaces any prior
// value.
//
// CONTRACT: this function mutates the underlying *http.Request value
// (`*r = *r.WithContext(ctx)`), not just the context. That works
// because Tyk's middleware chain shares one *http.Request pointer
// across the chain — every downstream middleware sees the updated
// context. A consumer that constructs a *new* request mid-chain
// (e.g. `r2 := r.Clone(ctx)` and uses r2 onwards) will silently
// break the State handoff because the EE TokenExchangeMiddleware
// reads from the original pointer that the OSS middleware updated.
func SetState(r *http.Request, s *State) {
	ctx := context.WithValue(r.Context(), stateCtxKey{}, s)
	*r = *r.WithContext(ctx)
}

// GetState returns the request's State or nil when none was set
// (e.g. exchange is disabled, or this request didn't go through the
// OSS gateway middleware).
func GetState(r *http.Request) *State {
	v, _ := r.Context().Value(stateCtxKey{}).(*State)
	return v
}

type exchangeDoneCtxKey struct{}

// MarkExchangeDone sets an idempotency flag on the request's context.
// Used by the EE exchange middleware so a JSONRPC fan-out (one inbound
// MCP tool call dispatching multiple internal sub-requests through the
// same auth chain) does not re-run the exchange against an already-
// rewritten Authorization header. Same shared-pointer contract as
// SetState — see its godoc.
func MarkExchangeDone(r *http.Request) {
	ctx := context.WithValue(r.Context(), exchangeDoneCtxKey{}, true)
	*r = *r.WithContext(ctx)
}

// IsExchangeDone reports whether the flag is set on the request's
// context.
func IsExchangeDone(r *http.Request) bool {
	v, _ := r.Context().Value(exchangeDoneCtxKey{}).(bool)
	return v
}
