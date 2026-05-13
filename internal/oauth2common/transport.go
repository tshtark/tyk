package oauth2common

import (
	"net/http"
	"time"
)

// MaxIdPResponseBytes caps how much of an IdP response body callers
// will read into memory. RFC 8693 / OAuth2 token responses are small
// JSON documents (a few hundred bytes typical, a few KB at worst); a
// cooperating IdP never sends a megabyte. The cap stops a hostile or
// misbehaving IdP from streaming an unbounded body into the gateway's
// memory before the JSON decoder gives up. 1 MiB has generous headroom
// for legitimate responses.
const MaxIdPResponseBytes = 1 << 20

// NewIdPHTTPClient returns the standard outbound HTTP client used for
// IdP calls (RFC 8693 exchange). `timeout` is the total request budget
// applied to the client; the runtime sets it from the per-provider
// Timeout field (default 15s when unset).
//
// This release does not retry on transient IdP failures — Story 09
// adds a retry transport with bounded backoff and jitter.
func NewIdPHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:   timeout,
		Transport: http.DefaultTransport,
	}
}
