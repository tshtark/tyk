//go:build ee || dev

package oauth2tokenexchange

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/internal/oauth2common"
)

// runExchange runs the RFC 8693 exchange when configured for the
// matched operation/primitive (or for the matched provider's
// defaultTarget). Without a target audience the exchange is skipped
// and the inbound token is forwarded unchanged.
//
// Returns the outcome state alongside any error so future stories
// (caching, observability) can label by provider without re-deriving.
func (m *Middleware) runExchange(r *http.Request, st *oauth2common.State) (oauth2common.Outcome, error) {
	out := oauth2common.Outcome{}
	cfg := st.OASConfig
	if cfg.TokenExchange == nil || len(cfg.TokenExchange.Providers) == 0 {
		return out, nil
	}

	// Whether *any* applicable exchange config exists must be decided
	// before provider matching — per RFC 8693 §4.8 a request that
	// would not have fired any exchange must not be 403-blocked for
	// provider mismatch.
	if !m.exchangeWouldFire(st, cfg) {
		return out, nil
	}

	iss, _ := st.Claims["iss"].(string)
	provider := oauth2common.SelectExchangeProvider(cfg.TokenExchange.Providers, iss)
	if provider == nil {
		return out, &oauth2common.NoMatchingProviderError{Iss: iss}
	}
	out.ProviderName = provider.Name

	target := m.resolveExchangeTarget(st, provider)
	if target == nil {
		return out, &oauth2common.MisconfigError{
			Reason: fmt.Sprintf("token exchange is configured for this request but audience could not be resolved (per-op exchange.audience and provider %q defaultTarget.audience are both empty)", provider.Name),
		}
	}
	out.Audience = target.Audience
	out.Scopes = target.Scopes

	exchanged, err := m.exchangeAtIdP(r.Context(), provider, st.RawToken, target)
	if err != nil {
		return out, err
	}
	out.ExchangedToken = exchanged
	r.Header.Set(header.Authorization, oas.OAuth2AuthSchemeBearer+" "+exchanged)
	return out, nil
}

// exchangeWouldFire reports whether token exchange would actually
// fire for this request — i.e. there's an applicable exchange target
// on the matched operation/primitive, OR at least one provider has a
// defaultTarget.audience configured. Used to gate provider matching
// per RFC 8693 §4.8 (lazy provider matching).
func (m *Middleware) exchangeWouldFire(st *oauth2common.State, cfg *oas.OAuth2) bool {
	if mw := m.Spec.OAS.GetTykMiddleware(); mw != nil {
		if st.MatchedPrimitiveName != "" {
			for _, prims := range []oas.MCPPrimitives{mw.McpTools, mw.McpResources, mw.McpPrompts} {
				if prim, ok := prims[st.MatchedPrimitiveName]; ok && prim != nil && prim.Exchange.IsActive() {
					return true
				}
			}
		}
		if st.MatchedOperationID != "" {
			if tykOp, ok := mw.Operations[st.MatchedOperationID]; ok && tykOp != nil && tykOp.Exchange.IsActive() {
				return true
			}
		}
	}
	for _, p := range cfg.TokenExchange.Providers {
		if p.DefaultTarget != nil && p.DefaultTarget.Audience != "" {
			return true
		}
	}
	return false
}

// resolveExchangeTarget resolves the audience+scopes pair for the
// matched provider, applying per-mcpTool / per-operation overrides
// then falling back to the matched provider's defaultTarget.
//
// Resolution chain (most-specific wins):
//
//  1. Per-mcpTool / per-operation `exchange.scopes` (explicit list).
//  2. Per-mcpTool / per-operation `exchange.enabled=true` AND empty
//     scopes — inferred from State.InferredScopes.
//  3. Provider `defaultTarget` for any audience or scopes still
//     unresolved.
//
// A block with `exchange.enabled=false` is treated as inactive and
// skipped — resolution falls through to the provider default.
func (m *Middleware) resolveExchangeTarget(st *oauth2common.State, provider *oas.OAuth2TokenExchangeProvider) *oauth2common.Target {
	if mw := m.Spec.OAS.GetTykMiddleware(); mw != nil {
		if st.MatchedPrimitiveName != "" {
			for _, prims := range []oas.MCPPrimitives{mw.McpTools, mw.McpResources, mw.McpPrompts} {
				if prim, ok := prims[st.MatchedPrimitiveName]; ok && prim != nil && prim.Exchange.IsActive() {
					return oauth2common.MergeTargetForProvider(prim.Exchange, provider, st.InferredScopes)
				}
			}
		}
		if st.MatchedOperationID != "" {
			if tykOp, ok := mw.Operations[st.MatchedOperationID]; ok && tykOp != nil && tykOp.Exchange.IsActive() {
				return oauth2common.MergeTargetForProvider(tykOp.Exchange, provider, st.InferredScopes)
			}
		}
	}
	if provider.DefaultTarget != nil && provider.DefaultTarget.Audience != "" {
		return &oauth2common.Target{
			Audience: provider.DefaultTarget.Audience,
			Scopes:   append([]string(nil), provider.DefaultTarget.Scopes...),
		}
	}
	return nil
}

// exchangeAtIdP performs the RFC 8693 token exchange call. The method
// honours clientAuth.method (basic vs post). ctx is the inbound
// request context; propagating it cancels the outbound IdP call when
// the client disconnects or the gateway-level timeout trips.
func (m *Middleware) exchangeAtIdP(ctx context.Context, provider *oas.OAuth2TokenExchangeProvider, subjectToken string, target *oauth2common.Target) (string, error) {
	if provider.TokenEndpoint == "" {
		return "", errors.New("provider tokenEndpoint is empty")
	}

	method := ""
	if provider.ClientAuth != nil {
		method = provider.ClientAuth.Method
	}

	form := url.Values{}
	form.Set(oas.OAuth2FormGrantType, oas.OAuth2GrantTypeTokenExchange)
	form.Set(oas.OAuth2FormSubjectToken, subjectToken)
	form.Set(oas.OAuth2FormSubjectTokenType, oas.OAuth2TokenTypeAccessToken)
	if target.Audience != "" {
		form.Set(oas.OAuth2FormAudience, target.Audience)
		form.Set(oas.OAuth2FormResource, target.Audience)
	}
	if len(target.Scopes) > 0 {
		form.Set(oas.OAuth2FormScope, strings.Join(target.Scopes, " "))
	}
	for k, v := range provider.CustomParams {
		form.Set(k, v)
	}
	if method == oas.OAuth2ClientAuthPost && provider.ClientAuth != nil {
		if provider.ClientAuth.ClientID != "" {
			form.Set(oas.OAuth2FormClientID, provider.ClientAuth.ClientID)
		}
		if provider.ClientAuth.ClientSecret != "" {
			form.Set(oas.OAuth2FormClientSecret, provider.ClientAuth.ClientSecret)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, provider.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("building exchange request: %w", err)
	}
	req.Header.Set(header.ContentType, header.ApplicationFormURLEncoded)

	switch method {
	case oas.OAuth2ClientAuthPost:
		// credentials already injected into form above
	case "", oas.OAuth2ClientAuthBasic:
		if provider.ClientAuth != nil && provider.ClientAuth.ClientID != "" {
			req.SetBasicAuth(provider.ClientAuth.ClientID, provider.ClientAuth.ClientSecret)
		}
	default:
		return "", fmt.Errorf("unsupported clientAuth.method %q", method)
	}

	client := oauth2common.NewIdPHTTPClient(EffectiveIdPTimeout(time.Duration(provider.Timeout)))
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("exchange call failed: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, oauth2common.MaxIdPResponseBytes))

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		idpErr, idpDesc := oauth2common.DecodeIdPError(body)
		return "", &oauth2common.ExchangeFailedError{
			Status:      resp.StatusCode,
			IdpError:    idpErr,
			Description: idpDesc,
		}
	}

	var parsed struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("decoding exchange response: %w", err)
	}
	if parsed.AccessToken == "" {
		return "", errors.New("exchange response missing access_token")
	}
	return parsed.AccessToken, nil
}

// writeExchangeFailedResponse renders a 502 JSON body describing an
// IdP-side exchange failure. The body carries the OAuth2 error code,
// the IdP's reported error code, and (truncated) description.
func (m *Middleware) writeExchangeFailedResponse(w http.ResponseWriter, r *http.Request, err error) {
	oe, ok := err.(*oauth2common.ExchangeFailedError)
	body := map[string]string{"error": oas.OAuth2ErrExchangeFailed}
	desc := ""
	if ok {
		if oe.IdpError != "" {
			body["idp_error"] = oe.IdpError
		}
		if oe.Description != "" {
			body["idp_error_description"] = oe.Description
			desc = oe.Description
		}
	} else {
		body["idp_error_description"] = err.Error()
		desc = err.Error()
	}
	enc, _ := json.Marshal(body)
	m.setExchangeWWWAuthenticate(w, r, [][2]string{
		{"error", oas.OAuth2ErrExchangeFailed},
		{"error_description", desc},
	})
	w.Header().Set(header.ContentType, header.ApplicationJSON)
	w.WriteHeader(http.StatusBadGateway)
	_, _ = w.Write(enc)
}

// writeNoMatchingProviderResponse renders a 403 JSON body and an
// RFC 6750 §3 Bearer challenge when the inbound token's `iss` matches
// none of the configured exchange providers. The challenge carries
// `error="no_matching_provider"`, `error_description=` (echoes the
// inbound iss so MCP clients can surface a meaningful step-up hint),
// and `resource_metadata=` when PRM is configured.
func (m *Middleware) writeNoMatchingProviderResponse(w http.ResponseWriter, r *http.Request, oe *oauth2common.NoMatchingProviderError) {
	body, _ := json.Marshal(map[string]string{
		"error":             oas.OAuth2ErrNoMatchingProvider,
		"error_description": oe.Error(),
		"iss":               oe.Iss,
	})
	m.setExchangeWWWAuthenticate(w, r, [][2]string{
		{"error", oas.OAuth2ErrNoMatchingProvider},
		{"error_description", oe.Error()},
	})
	w.Header().Set(header.ContentType, header.ApplicationJSON)
	w.WriteHeader(http.StatusForbidden)
	_, _ = w.Write(body)
}

// writeMisconfigResponse renders a 500 JSON body when the request
// reaches the exchange runtime but the operator's config is
// incomplete (e.g. exchange.enabled=true with no resolvable audience).
func (m *Middleware) writeMisconfigResponse(w http.ResponseWriter, r *http.Request, me *oauth2common.MisconfigError) {
	body, _ := json.Marshal(map[string]string{
		"error":             oas.OAuth2ErrMisconfigured,
		"error_description": me.Error(),
	})
	m.setExchangeWWWAuthenticate(w, r, [][2]string{
		{"error", oas.OAuth2ErrMisconfigured},
		{"error_description", me.Error()},
	})
	w.Header().Set(header.ContentType, header.ApplicationJSON)
	w.WriteHeader(http.StatusInternalServerError)
	_, _ = w.Write(body)
}

// setExchangeWWWAuthenticate emits an RFC 6750 §3 Bearer challenge
// for failures rendered by the EE exchange runtime. Each (key, value)
// pair becomes `key="value"`; a `resource_metadata=` parameter is
// appended when the API has PRM configured (RFC 9728 §5.1). Per RFC
// 6750 §3 the scheme name is separated from auth-params by 1*SP (no
// comma); auth-params are then 1#auth-param (comma-delimited).
func (m *Middleware) setExchangeWWWAuthenticate(w http.ResponseWriter, r *http.Request, params [][2]string) {
	authParams := make([]string, 0, len(params)+1)
	for _, kv := range params {
		authParams = append(authParams, fmt.Sprintf("%s=%q", kv[0], kv[1]))
	}
	if u := m.prmAbsoluteURL(r); u != "" {
		authParams = append(authParams, fmt.Sprintf("resource_metadata=%q", u))
	}
	w.Header().Set(header.WWWAuthenticate, oas.OAuth2AuthSchemeBearer+" "+strings.Join(authParams, ", "))
}

// prmAbsoluteURL returns the absolute URL to this API's PRM
// well-known document, or "" when PRM isn't configured. Built from
// the request's scheme + Host plus the API's listen path joined with
// the configured well-known suffix — the same shape the OSS-side
// gateway/mw_protected_resource.go produces.
func (m *Middleware) prmAbsoluteURL(r *http.Request) string {
	cfg := m.lookupOAuth2Config()
	if cfg == nil || cfg.ProtectedResourceMetadata == nil || !cfg.ProtectedResourceMetadata.Enabled {
		return ""
	}
	wellKnown := cfg.ProtectedResourceMetadata.GetWellKnownPath()
	if wellKnown == "" {
		return ""
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	listenPath := m.Spec.APIDefinition.Proxy.ListenPath
	full := strings.TrimSuffix(listenPath, "/") + wellKnown
	return fmt.Sprintf("%s://%s%s", scheme, r.Host, full)
}
