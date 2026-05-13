package gateway

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/TykTechnologies/tyk/apidef/oas"
	"github.com/TykTechnologies/tyk/header"
	"github.com/TykTechnologies/tyk/test"
)

// fakeIdP returns an httptest.Server that mints a deterministic
// exchanged token. The token's payload is a base64url-encoded JSON
// header `.` payload `.` "sig" string so we can decode it in
// assertions without verifying the signature.
func fakeIdP(t *testing.T, requireBasic bool) (*httptest.Server, *int32) {
	t.Helper()
	var callCount int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&callCount, 1)
		if requireBasic {
			user, pass, ok := r.BasicAuth()
			if !ok || user == "" || pass == "" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
		}
		_ = r.ParseForm()
		aud := r.PostForm.Get(oas.OAuth2FormAudience)
		scope := r.PostForm.Get(oas.OAuth2FormScope)
		payload := map[string]interface{}{"aud": aud, "scope": scope, "iss": "https://exchanged-idp", "sub": "alice"}
		payloadJSON, _ := json.Marshal(payload)
		header64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
		payload64 := base64.RawURLEncoding.EncodeToString(payloadJSON)
		access := header64 + "." + payload64 + ".sig"
		w.Header().Set(header.ContentType, header.ApplicationJSON)
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"access_token":      access,
			"issued_token_type": oas.OAuth2TokenTypeAccessToken,
			"token_type":        "Bearer",
			"expires_in":        300,
		})
	}))
	t.Cleanup(srv.Close)
	return srv, &callCount
}

// mintInboundUnverifiedJWT returns a `header.payload.sig` triple with
// `iss=<iss>, sub=alice` so the OSS middleware can extract the iss
// claim. The signature is not verified by anything in this story's
// scope.
func mintInboundUnverifiedJWT(t *testing.T, iss string) string {
	t.Helper()
	payload := map[string]string{"iss": iss, "sub": "alice", "azp": "mcp-client"}
	pj, _ := json.Marshal(payload)
	header64 := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payload64 := base64.RawURLEncoding.EncodeToString(pj)
	return header64 + "." + payload64 + ".sig"
}

// echoUpstream records the Authorization header it receives so the
// test can assert which token was forwarded.
type echoUpstream struct {
	authHeader atomic.Value // string
}

func (u *echoUpstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	u.authHeader.Store(r.Header.Get(header.Authorization))
	w.Header().Set(header.ContentType, header.ApplicationJSON)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"headers": map[string]string{header.Authorization: r.Header.Get(header.Authorization)},
	})
}

func (u *echoUpstream) ReceivedBearer() string {
	v, _ := u.authHeader.Load().(string)
	return v
}

func buildOAuth2ExchangeAPI(idpIss, idpEndpoint string, listenPath string) string {
	return fmt.Sprintf(`{
		"openapi": "3.0.3",
		"info": {"title": "story06", "version": "1.0.0"},
		"paths": {
			"/mail": {"get": {"operationId": "getMail", "responses": {"200": {"description": "ok"}}}}
		},
		"components": {
			"securitySchemes": {
				"corpOAuth": {"type": "oauth2", "flows": {"authorizationCode": {"authorizationUrl": "x", "tokenUrl": "x", "scopes": {}}}}
			}
		},
		"security": [{"corpOAuth": []}],
		"x-tyk-api-gateway": {
			"info": {"name": "story06"},
			"server": {
				"listenPath": {"value": %q, "strip": true},
				"authentication": {
					"enabled": true,
					"securitySchemes": {
						"corpOAuth": {
							"enabled": true,
							"tokenExchange": {
								"enabled": true,
								"providers": [{
									"name": "primary",
									"issuers": [%q],
									"tokenEndpoint": %q,
									"clientAuth": {"method": "client_secret_basic", "clientId": "tyk-gateway", "clientSecret": "shh"},
									"defaultTarget": {"audience": "upstream-api"}
								}]
							}
						}
					}
				}
			},
			"middleware": {
				"operations": {
					"getMail": {"exchange": {"scopes": ["users:read"]}}
				}
			}
		}
	}`, listenPath, idpIss, idpEndpoint)
}

func decodeExchangedToken(t *testing.T, bearer string) map[string]interface{} {
	t.Helper()
	parts := strings.Split(bearer, ".")
	require.Len(t, parts, 3, "expected 3 JWT segments, got %d in %q", len(parts), bearer)
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	require.NoError(t, err)
	var m map[string]interface{}
	require.NoError(t, json.Unmarshal(payload, &m))
	return m
}

// TestOAuth2Gating exercises the end-to-end EE-runs / OSS-no-ops
// behaviour. On EE builds the upstream sees the exchanged token; on
// OSS builds it sees the inbound token unchanged.
func TestOAuth2Gating_BuildFlavorParity(t *testing.T) {
	idp, idpCalls := fakeIdP(t, true)
	upstream := &echoUpstream{}
	upstreamSrv := httptest.NewServer(upstream)
	t.Cleanup(upstreamSrv.Close)

	ts := StartTest(nil)
	t.Cleanup(ts.Close)

	const listenPath = "/story06/"
	oasJSON := buildOAuth2ExchangeAPI(idp.URL, idp.URL+"/token", listenPath)

	ts.Gw.BuildAndLoadAPI(func(spec *APISpec) {
		spec.IsOAS = true
		require.NoError(t, spec.OAS.UnmarshalJSON([]byte(oasJSON)))
		spec.OAS.ExtractTo(spec.APIDefinition)
		spec.APIID = "story06-gating"
		spec.Proxy.ListenPath = listenPath
		spec.Proxy.TargetURL = upstreamSrv.URL
		spec.Proxy.StripListenPath = true
		spec.Name = "story06-gating"
		// Tyk's auth-method discovery treats the OAS oauth2 scheme as
		// "auth happens here" but the new-style block does not (yet)
		// introspect inbound tokens — leaving UseKeylessAccess off
		// would cause the auth chain to 403 the request before either
		// the scope-check or the exchange middleware runs.
		spec.UseKeylessAccess = true
	})

	inbound := mintInboundUnverifiedJWT(t, idp.URL)

	resp, err := ts.Run(t, test.TestCase{
		Path:    "/story06/mail",
		Method:  http.MethodGet,
		Headers: map[string]string{header.Authorization: oas.OAuth2AuthSchemeBearer + " " + inbound},
		Code:    http.StatusOK,
	})
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.ReadAll(resp.Body)

	upstreamSawBearer := strings.TrimPrefix(upstream.ReceivedBearer(), oas.OAuth2AuthSchemeBearer+" ")
	upstreamSawBearer = strings.TrimSpace(upstreamSawBearer)

	if oauth2BuildIsEE {
		// EE: the IdP was called, the upstream saw the exchanged token.
		assert.Equal(t, int32(1), atomic.LoadInt32(idpCalls), "EE build should call the IdP")
		assert.NotEqual(t, inbound, upstreamSawBearer, "EE build should forward the exchanged token, not the inbound")
		claims := decodeExchangedToken(t, upstreamSawBearer)
		assert.Equal(t, "upstream-api", claims["aud"])
		assert.Equal(t, "users:read", claims["scope"])
	} else {
		// OSS: IdP not called; the upstream sees the inbound token unchanged.
		assert.Equal(t, int32(0), atomic.LoadInt32(idpCalls), "OSS build must not call the IdP")
		assert.Equal(t, inbound, upstreamSawBearer, "OSS build must forward the inbound token unchanged")
	}
}
