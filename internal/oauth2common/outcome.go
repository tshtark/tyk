package oauth2common

// Outcome captures the state of one RFC 8693 exchange attempt so the
// caller can emit structured logs and (later) metrics + audit events
// without re-deriving any field. Carries no credentials — the
// exchanged token bytes pass through but only their *claims* are
// extracted by observability code.
type Outcome struct {
	// ProviderName is the matched OAuth2TokenExchangeProvider.Name;
	// empty when no provider matched (and therefore no exchange ran).
	ProviderName string

	// Audience is the resolved exchange-target audience sent to the IdP.
	Audience string

	// Scopes is the resolved exchange-target scope list sent to the IdP.
	Scopes []string

	// ExchangedToken is the IdP's exchanged access token. Populated on
	// success; empty on failure. Only claims are emitted by
	// observability — never the bytes themselves.
	ExchangedToken string
}
