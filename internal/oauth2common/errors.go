package oauth2common

import (
	"encoding/json"
	"fmt"
)

// MisconfigError is raised when the operator's intent to exchange is
// clear (per-op exchange.enabled=true OR matched provider has a
// defaultTarget) but the audience can't be resolved — per-op block has
// no audience and the matched provider has no defaultTarget.audience
// either. Per RFC 8693 §4.5.4.2 this must deny, not silently flow the
// inbound token through.
type MisconfigError struct {
	Reason string
}

func (e *MisconfigError) Error() string { return e.Reason }

// NoMatchingProviderError is raised when no provider's issuers list
// matches the inbound iss claim and exchange would otherwise have
// fired.
type NoMatchingProviderError struct {
	Iss string
}

func (e *NoMatchingProviderError) Error() string {
	if e.Iss == "" {
		return "no token-exchange provider configured for inbound token (missing iss claim)"
	}
	return fmt.Sprintf("no token-exchange provider configured for issuer %s", e.Iss)
}

// ExchangeFailedError carries a sanitized representation of a non-2xx
// IdP token-endpoint response. The IdP body bytes never enter this
// type — only the parsed `error` and capped `error_description`.
type ExchangeFailedError struct {
	Status      int
	IdpError    string
	Description string
}

func (e *ExchangeFailedError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("exchange_failed: idp_error=%s: %s", e.IdpError, e.Description)
	}
	return fmt.Sprintf("exchange_failed: idp_error=%s (status %d)", e.IdpError, e.Status)
}

// MaxIdPErrorBodyBytes caps the captured snippet from a non-JSON IdP
// error body. Stops a misconfigured IdP from echoing arbitrary HTML
// (or the inbound bearer in a "request was: ..." debug body) into the
// error chain.
const MaxIdPErrorBodyBytes = 256

// DecodeIdPError extracts the standard OAuth2 `error` /
// `error_description` pair from a non-2xx token-endpoint response.
// When the body isn't JSON (or doesn't contain those fields) it falls
// back to a length-capped slice of the raw body.
func DecodeIdPError(body []byte) (idpErr, description string) {
	var p struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	if err := json.Unmarshal(body, &p); err == nil && p.Error != "" {
		return p.Error, p.ErrorDescription
	}
	snippet := string(body)
	if len(snippet) > MaxIdPErrorBodyBytes {
		snippet = snippet[:MaxIdPErrorBodyBytes] + "...(truncated)"
	}
	return "unknown", snippet
}
