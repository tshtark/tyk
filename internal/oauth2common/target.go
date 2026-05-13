package oauth2common

import "github.com/TykTechnologies/tyk/apidef/oas"

// Target is the resolved (audience, scopes) pair the exchange should
// send to the IdP. A nil Target means "no exchange target could be
// resolved" — the caller decides whether that's a misconfig (operator
// intent was clear) or simply "no exchange for this request" (no
// per-op block, no provider default).
type Target struct {
	Audience string
	Scopes   []string
}

// SelectExchangeProvider picks the matching provider for an inbound
// token's iss claim. With multiple providers configured, a non-empty
// iss must match exactly one provider's Issuers list. The empty-iss /
// single-provider fallback is intentionally narrow: only when exactly
// one provider is configured do we route an iss-less token to it —
// with two or more providers we refuse to pick silently (returning
// nil), which the caller surfaces as no_matching_provider.
func SelectExchangeProvider(providers []oas.OAuth2TokenExchangeProvider, iss string) *oas.OAuth2TokenExchangeProvider {
	if iss != "" {
		for i := range providers {
			p := &providers[i]
			for _, allowed := range p.Issuers {
				if allowed == iss {
					return p
				}
			}
		}
		return nil
	}
	if len(providers) == 1 {
		return &providers[0]
	}
	return nil
}

// MergeTargetForProvider applies the operation-level exchange override
// on top of the matched provider's defaultTarget. Resolution is
// "most-specific wins": explicit ex.Audience and ex.Scopes beat
// provider defaults; empty fields fall through. Inferred scopes (from
// the request's OAS `security:` requirement) are used only when ex
// scopes are empty AND ex.InfersScopesFromSecurity() is true. Returns
// nil when audience could not be resolved from any source.
func MergeTargetForProvider(ex *oas.OAuth2Exchange, provider *oas.OAuth2TokenExchangeProvider, inferredScopes []string) *Target {
	t := &Target{}
	if ex != nil {
		t.Audience = ex.Audience
		t.Scopes = append([]string(nil), ex.Scopes...)
	}
	if len(t.Scopes) == 0 && ex.InfersScopesFromSecurity() && len(inferredScopes) > 0 {
		t.Scopes = append([]string(nil), inferredScopes...)
	}
	if (t.Audience == "" || len(t.Scopes) == 0) && provider != nil && provider.DefaultTarget != nil {
		if t.Audience == "" {
			t.Audience = provider.DefaultTarget.Audience
		}
		if len(t.Scopes) == 0 {
			t.Scopes = append([]string(nil), provider.DefaultTarget.Scopes...)
		}
	}
	if t.Audience == "" {
		return nil
	}
	return t
}
