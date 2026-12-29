package roles_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// TestTokenCannotBeChecked checks that a token whose check fails with an
// HTTP 503, such as one of a revocation list that cannot be read, fails the
// request with that error, for every way to send a token and with and without
// Strict: the caller must not be answered as a guest, who has to sign in, or
// get the identity of the client certificate. Any other error, also an httperror, keeps the rules of Strict and of cookies.
func TestTokenCannotBeChecked(t *testing.T) {
	t.Parallel()
	unavailable := httperror.New(http.StatusServiceUnavailable, "unavailable", "unable to check token revocation")
	forbidden := httperror.Forbidden("tenant disabled")

	// a certificate that has an identity, which must not take the place of the
	// one of the token
	spiffe, err := url.Parse("spiffe://trusty/client")
	require.NoError(t, err)
	peerTLS := &tls.ConnectionState{
		PeerCertificates: []*x509.Certificate{{URIs: []*url.URL{spiffe}}},
	}

	const csrf = "abc"
	for _, tc := range []struct {
		name   string
		header http.Header
		cookie bool
	}{
		{
			name:   "jwt",
			header: http.Header{header.Authorization: {"Bearer AccessToken123"}},
		},
		{
			name: "dpop",
			header: http.Header{
				header.Authorization: {"DPoP AccessToken123"},
				header.DPoP:          {testProof},
			},
		},
		{
			name: "cookie",
			header: http.Header{
				header.Cookie:     {testAuthCookie + "=AccessToken123; " + testCSRFCookie + "=" + csrf},
				header.XCSRFToken: {csrf},
			},
			cookie: true,
		},
	} {
		for _, strict := range []bool{false, true} {
			for _, tokenErr := range []*httperror.Error{unavailable, forbidden} {
				p, err := roles.New(&roles.IdentityMap{
					Strict: strict,
					Cookies: roles.CookiesConfig{
						Auth: testAuthCookie,
						CSRF: testCSRFCookie,
					},
					JWT:  roles.JWTIdentityMap{Enabled: true},
					DPoP: roles.JWTIdentityMap{Enabled: true},
					TLS: roles.GenericIdentityMap{
						Enabled:                  true,
						DefaultAuthenticatedRole: roles.TLSUserRoleName,
					},
				}, mockJWT{
					claims: jwt.MapClaims{"sub": "user"},
					// as the token parser wraps the error of its revocation
					err: errors.WithMessage(tokenErr, "invalid token"),
				})
				require.NoError(t, err)
				wantErr := tokenErr == unavailable || (strict && !tc.cookie)

				r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://api.test/v1/items", nil)
				require.NoError(t, err)
				for k, v := range tc.header {
					// Set makes the names canonical, as the server does
					r.Header.Set(k, v[0])
				}
				r.TLS = peerTLS
				restID, restErr := p.IdentityFromRequest(r)

				md := metadata.Pairs(header.Authority, "api.test")
				for k, v := range tc.header {
					md.Append(k, v...)
				}
				ctx := createPeerContext(metadata.NewIncomingContext(t.Context(), md), peerTLS)
				rpcID, rpcErr := p.IdentityFromContext(ctx, "/svc/Method")

				if wantErr {
					require.ErrorIs(t, restErr, tokenErr, "HTTP %s strict=%t", tc.name, strict)
					assert.Nil(t, restID)
					require.ErrorIs(t, rpcErr, tokenErr, "gRPC %s strict=%t", tc.name, strict)
					assert.Nil(t, rpcID)
					continue
				}
				require.NoError(t, restErr, "HTTP %s strict=%t", tc.name, strict)
				assert.Equal(t, roles.TLSUserRoleName, restID.Role())
				require.NoError(t, rpcErr, "gRPC %s strict=%t", tc.name, strict)
				assert.Equal(t, roles.TLSUserRoleName, rpcID.Role())
			}
		}
	}
}

// TestUnavailableGRPCCode checks that an HTTP 503 of the token parser is
// Unavailable for a gRPC caller when its code has no gRPC mapping, which would
// be Unauthenticated, or another one, and that the error of the parser, which
// it may share between requests, is not changed.
func TestUnavailableGRPCCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		code   string
		rpc    codes.Code
		strict bool
	}{
		{code: "revocation_unavailable", rpc: codes.OK},
		{code: "revocation_unavailable", rpc: codes.OK, strict: true},
		{code: httperror.CodeConnection, rpc: codes.Unknown},
		{code: httperror.CodeConnection, rpc: codes.Unknown, strict: true},
	} {
		shared := httperror.New(http.StatusServiceUnavailable, tc.code, "try again")
		require.Equal(t, tc.rpc, shared.RPCStatus)
		p, err := roles.New(&roles.IdentityMap{
			Strict: tc.strict,
			JWT:    roles.JWTIdentityMap{Enabled: true},
		}, mockJWT{err: errors.WithMessage(shared, "invalid token")})
		require.NoError(t, err)

		ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("authorization", "Bearer AccessToken123"))
		_, err = identity.NewAuthUnaryInterceptor(p.IdentityFromContext)(ctx, nil,
			&grpc.UnaryServerInfo{FullMethod: "/svc/Method"},
			func(context.Context, any) (any, error) {
				return nil, errors.New("the handler must not run")
			})
		st := status.Convert(err)
		assert.Equal(t, codes.Unavailable, st.Code(), "%+v", tc)
		assert.Equal(t, "try again", st.Message())
		assert.Equal(t, tc.rpc, shared.RPCStatus)
	}
}
