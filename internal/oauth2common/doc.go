// Package oauth2common holds the pure-function helpers, error types,
// and value types shared between the OSS-side oauth2 security scheme
// in gateway/ (introspection, scope check, PRM) and the EE-only token
// exchange runtime in ee/middleware/oauth2tokenexchange.
//
// Nothing in this package touches the gateway or EE concrete types — by
// design. The package depends only on apidef/oas, the JWT library, and
// the standard library. This keeps the dependency arrow flowing one
// direction: gateway/ and ee/middleware/oauth2tokenexchange/ both
// depend on oauth2common, never the reverse.
package oauth2common
