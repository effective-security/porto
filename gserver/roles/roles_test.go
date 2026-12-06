package roles_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
)

func Test_Empty(t *testing.T) {
	p, err := roles.New(&roles.IdentityMap{}, nil)
	require.NoError(t, err)

	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	id, err := p.IdentityFromRequest(r)
	require.NoError(t, err)
	require.NotNil(t, id)
	assert.Equal(t, identity.GuestRoleName, id.Role())
}

func Test_JWT(t *testing.T) {
	xlog.SetGlobalLogLevel(xlog.DEBUG)

	claims := jwt.MapClaims{
		"sub":    "12234",
		"email":  "denis@trusty.com",
		"tenant": "t12341234",
	}
	mock := mockJWT{
		claims:   claims,
		atClaims: claims,
		err:      nil,
	}

	p, err := roles.New(&roles.IdentityMap{
		TLS: roles.GenericIdentityMap{
			Enabled:                  true,
			DefaultAuthenticatedRole: "tls_authenticated",
			Roles: map[string][]string{
				"trusty-client": {"spiffe://trusty/client"},
			},
		},
		JWT: roles.JWTIdentityMap{
			SubjectClaim:             "email",
			RoleClaim:                "email",
			Enabled:                  true,
			DefaultAuthenticatedRole: "jwt_authenticated",
			Roles: map[string][]string{
				"trusty-client": {"denis@trusty.ca"},
			},
		},
		DPoP: roles.JWTIdentityMap{
			Enabled:                  true,
			DefaultAuthenticatedRole: "dpop_authenticated",
			RoleClaim:                "sub",
			Roles: map[string][]string{
				"trusty-admin": {"12234"},
			},
		},
	}, mock)
	require.NoError(t, err)

	t.Run("default role http", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		setAuthorizationHeader(r, "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "jwt_authenticated", id.Role())
		assert.Equal(t, "t12341234", id.Tenant())
		assert.Equal(t, "denis@trusty.com", id.Subject())
		assert.Equal(t, identity.MethodJWT, id.AuthMethod())
	})

	t.Run("AT default role http", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		setAuthorizationHeader(r, "pat.AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "jwt_authenticated", id.Role())
		assert.Equal(t, "t12341234", id.Tenant())
		assert.Equal(t, "denis@trusty.com", id.Subject())
		assert.Equal(t, identity.MethodJWT, id.AuthMethod())
	})

	t.Run("default role dpop", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodPost, "https://api.test.proveid.dev/v1/dpop/token", nil)
		setAuthorizationDPoPHeader(r, "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImRwb3Arand0IiwgImp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIk1wTmlIR1RkXzNYY240NDVVR0FlN09KY1NTekFXU2JSUWFXdWlZcW5kYzQiLCAieSI6ICJlOUMzWVAwMkdHOHVhUE5fZEUzOUNESEs3cDFyQm1HZXVUcXptNEZSMGI4In19.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hcGkudGVzdC5wcm92ZWlkLmRldi92MS9kcG9wL3Rva2VuIiwiaWF0IjoxNjQ1MjA0OTI3LCJqdGkiOiIxQlJNbUZHSkVZX01MN3pLZjEwaWhxVTJuRjk0Wk01clhyUnlET1g0Rk0wIn0.mMUL2A-TE1L7i8J9cbxLAiuDOT0OpnATcaoyQKpq_ji7FO8WsFV_rf2TIFugA9NV4lk-QfBJAse5Ny5pRtHVLg", "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		dpop.TimeNowFn = func() time.Time {
			return time.Unix(1645204927, 0)
		}
		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "guest", id.Role()) // no DPoP accepted
		assert.Equal(t, "unknown", id.Subject())
	})

	t.Run("default role grpc", func(t *testing.T) {
		ctx := context.Background()
		assert.False(t, p.ApplicableForContext(ctx))
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "AccessToken123"))

		id, err := p.IdentityFromContext(ctx, "/test")
		require.NoError(t, err)
		assert.Equal(t, "jwt_authenticated", id.Role())
		assert.Equal(t, "t12341234", id.Tenant())
		assert.Equal(t, "denis@trusty.com", id.Subject())
		assert.Equal(t, identity.MethodJWT, id.AuthMethod())
	})

	t.Run("tls:trusty-client", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)

		u, _ := url.Parse("spiffe://trusty/client")
		state := &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{
				{
					URIs: []*url.URL{u},
				},
			},
		}
		r.TLS = state

		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "trusty-client", id.Role())
		assert.Equal(t, identity.MethodCertificate, id.AuthMethod())

		//
		// gRPC
		//
		ctx := createPeerContext(context.Background(), state)
		id, err = p.IdentityFromContext(ctx, "/")
		require.NoError(t, err)
		assert.Equal(t, "trusty-client", id.Role())
		assert.Equal(t, identity.MethodCertificate, id.AuthMethod())
	})
}

func Test_JWT_CookieAuth(t *testing.T) {
	xlog.SetGlobalLogLevel(xlog.DEBUG)

	claims := jwt.MapClaims{
		"sub":    "12234",
		"email":  "denis@trusty.com",
		"tenant": "t12341234",
	}
	mock := mockJWT{
		claims:   claims,
		atClaims: claims,
		err:      nil,
	}

	p, err := roles.New(&roles.IdentityMap{
		Cookies: roles.CookiesConfig{
			Auth: "auth_token",
			CSRF: "csrf_token",
		},
		JWT: roles.JWTIdentityMap{
			SubjectClaim:             "email",
			RoleClaim:                "email",
			Enabled:                  true,
			DefaultAuthenticatedRole: "jwt_authenticated",
			Roles: map[string][]string{
				"trusty-client": {"denis@trusty.ca"},
			},
		},
	}, mock)
	require.NoError(t, err)

	t.Run("GET_cookie_without_authorization", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		r.AddCookie(&http.Cookie{Name: "auth_token", Value: "AccessToken123"})
		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "jwt_authenticated", id.Role())
		assert.Equal(t, identity.MethodJWTCookie, id.AuthMethod())
	})

	t.Run("POST_cookie_without_csrf_falls_back_to_guest", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodPost, "https://example.com/api", nil)
		r.AddCookie(&http.Cookie{Name: "auth_token", Value: "AccessToken123"})
		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, identity.GuestRoleName, id.Role())
	})

	t.Run("POST_cookie_with_csrf_and_origin", func(t *testing.T) {
		const csrfTok = "abc"
		r := httptest.NewRequest(http.MethodPost, "https://example.com/api", nil)
		r.AddCookie(&http.Cookie{Name: "auth_token", Value: "AccessToken123"})
		r.Header.Set("X-CSRF-Token", csrfTok)
		r.AddCookie(&http.Cookie{Name: "csrf_token", Value: csrfTok})
		r.Header.Set("Origin", "https://example.com")
		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "jwt_authenticated", id.Role())
		assert.Equal(t, identity.MethodJWTCookie, id.AuthMethod())
	})

	t.Run("strict_invalid_jwt_cookie_does_not_fail_request", func(t *testing.T) {
		badMock := mockJWT{claims: claims, err: errors.New("invalid token")}
		pStrict, err := roles.New(&roles.IdentityMap{
			Strict: true,
			Cookies: roles.CookiesConfig{
				Auth: "auth_token",
				CSRF: "csrf_token",
			},
			JWT: roles.JWTIdentityMap{
				SubjectClaim:             "email",
				RoleClaim:                "email",
				Enabled:                  true,
				DefaultAuthenticatedRole: "jwt_authenticated",
				Roles: map[string][]string{
					"trusty-client": {"denis@trusty.ca"},
				},
			},
		}, badMock)
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		r.AddCookie(&http.Cookie{Name: "auth_token", Value: "nope"})
		id, err := pStrict.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, identity.GuestRoleName, id.Role())
	})

	t.Run("strict_invalid_jwt_header_returns_error", func(t *testing.T) {
		badMock := mockJWT{claims: claims, err: errors.New("invalid token")}
		pStrict, err := roles.New(&roles.IdentityMap{
			Strict: true,
			Cookies: roles.CookiesConfig{
				Auth: "auth_token",
				CSRF: "csrf_token",
			},
			JWT: roles.JWTIdentityMap{
				SubjectClaim:             "email",
				RoleClaim:                "email",
				Enabled:                  true,
				DefaultAuthenticatedRole: "jwt_authenticated",
				Roles: map[string][]string{
					"trusty-client": {"denis@trusty.ca"},
				},
			},
		}, badMock)
		require.NoError(t, err)

		r := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
		setAuthorizationHeader(r, "nope")
		id, err := pStrict.IdentityFromRequest(r)
		require.Error(t, err)
		assert.Nil(t, id)
	})
}

func TestNewCookieAuthRequiresCSRF(t *testing.T) {
	t.Parallel()

	_, err := roles.New(&roles.IdentityMap{
		Cookies: roles.CookiesConfig{
			Auth: "auth_token",
		},
		JWT: roles.JWTIdentityMap{
			Enabled: true,
		},
	}, mockJWT{})
	require.EqualError(t, err, "cookies: csrf is required when auth is set")

	// the auth cookie is only used with JWT
	p, err := roles.New(&roles.IdentityMap{
		Cookies: roles.CookiesConfig{
			Auth: "auth_token",
		},
	}, nil)
	require.NoError(t, err)
	assert.NotNil(t, p)
}

func Test_JWT_CookieAuthGRPC(t *testing.T) {
	t.Parallel()

	claims := jwt.MapClaims{
		"sub":    "12234",
		"email":  "denis@trusty.com",
		"tenant": "t12341234",
	}
	cfg := roles.IdentityMap{
		Cookies: roles.CookiesConfig{
			Auth: "auth_token",
			CSRF: "csrf_token",
		},
		JWT: roles.JWTIdentityMap{
			SubjectClaim:             "email",
			RoleClaim:                "email",
			Enabled:                  true,
			DefaultAuthenticatedRole: "jwt_authenticated",
		},
	}
	strictCfg := cfg
	strictCfg.Strict = true

	for _, tc := range []struct {
		name   string
		strict bool
		md     metadata.MD
		role   string
		method identity.AuthMethod
	}{
		{
			name: "csrf_match",
			md: metadata.Pairs(
				"cookie", "auth_token=AccessToken123; csrf_token=abc",
				"x-csrf-token", "abc",
			),
			role:   "jwt_authenticated",
			method: identity.MethodJWTCookie,
		},
		{
			name: "cookies_in_separate_entries",
			md: metadata.Pairs(
				"cookie", "auth_token=AccessToken123",
				"cookie", "csrf_token=abc",
				"x-csrf-token", "abc",
			),
			role:   "jwt_authenticated",
			method: identity.MethodJWTCookie,
		},
		{
			name: "missing_csrf_metadata",
			md: metadata.Pairs(
				"cookie", "auth_token=AccessToken123; csrf_token=abc",
			),
			role:   identity.GuestRoleName,
			method: identity.MethodNone,
		},
		{
			name: "missing_csrf_cookie",
			md: metadata.Pairs(
				"cookie", "auth_token=AccessToken123",
				"x-csrf-token", "abc",
			),
			role:   identity.GuestRoleName,
			method: identity.MethodNone,
		},
		{
			name: "csrf_mismatch",
			md: metadata.Pairs(
				"cookie", "auth_token=AccessToken123; csrf_token=abc",
				"x-csrf-token", "other",
			),
			role:   identity.GuestRoleName,
			method: identity.MethodNone,
		},
		{
			name:   "strict_csrf_mismatch_falls_back_to_guest",
			strict: true,
			md: metadata.Pairs(
				"cookie", "auth_token=AccessToken123; csrf_token=abc",
				"x-csrf-token", "other",
			),
			role:   identity.GuestRoleName,
			method: identity.MethodNone,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			c := cfg
			if tc.strict {
				c = strictCfg
			}
			p, err := roles.New(&c, mockJWT{claims: claims, atClaims: claims})
			require.NoError(t, err)

			ctx := metadata.NewIncomingContext(context.Background(), tc.md)
			assert.True(t, p.ApplicableForContext(ctx))
			id, err := p.IdentityFromContext(ctx, "/test")
			require.NoError(t, err)
			assert.Equal(t, tc.role, id.Role())
			assert.Equal(t, tc.method, id.AuthMethod())
		})
	}
}

func Test_DPoP(t *testing.T) {
	xlog.SetGlobalLogLevel(xlog.DEBUG)

	claims := jwt.MapClaims{
		"sub":    "12234",
		"email":  "denis@trusty.com",
		"tenant": "t12341234",
		"cnf": map[string]any{
			dpop.CnfThumbprint: "C8kBamVR4FbaWBy4nsR6yRMWsf1dSoUqvRp5i-ixux4",
		},
	}
	mock := mockJWT{
		claims:   claims,
		atClaims: claims,
		err:      nil,
	}

	p, err := roles.New(&roles.IdentityMap{
		TLS: roles.GenericIdentityMap{
			Enabled:                  true,
			DefaultAuthenticatedRole: "tls_authenticated",
			Roles: map[string][]string{
				"trusty-client": {"spiffe://trusty/client"},
			},
		},
		JWT: roles.JWTIdentityMap{
			SubjectClaim:             "email",
			RoleClaim:                "email",
			Enabled:                  true,
			DefaultAuthenticatedRole: "jwt_authenticated",
			Roles: map[string][]string{
				"trusty-client": {"denis@trusty.ca"},
			},
		},
		DPoP: roles.JWTIdentityMap{
			Enabled:                  true,
			DefaultAuthenticatedRole: "dpop_authenticated",
			RoleClaim:                "sub",
			Roles: map[string][]string{
				"trusty-admin": {"12234"},
			},
		},
	}, mock)
	require.NoError(t, err)

	t.Run("default role http", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		setAuthorizationHeader(r, "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "guest", id.Role()) // DPoP not accepted
		assert.Equal(t, "", id.Tenant())
		assert.Equal(t, "unknown", id.Subject())
	})

	t.Run("default role dpop", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodPost, "https://api.test.proveid.dev/v1/dpop/token", nil)
		setAuthorizationDPoPHeader(r, "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImRwb3Arand0IiwgImp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIk1wTmlIR1RkXzNYY240NDVVR0FlN09KY1NTekFXU2JSUWFXdWlZcW5kYzQiLCAieSI6ICJlOUMzWVAwMkdHOHVhUE5fZEUzOUNESEs3cDFyQm1HZXVUcXptNEZSMGI4In19.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hcGkudGVzdC5wcm92ZWlkLmRldi92MS9kcG9wL3Rva2VuIiwiaWF0IjoxNjQ1MjA0OTI3LCJqdGkiOiIxQlJNbUZHSkVZX01MN3pLZjEwaWhxVTJuRjk0Wk01clhyUnlET1g0Rk0wIn0.mMUL2A-TE1L7i8J9cbxLAiuDOT0OpnATcaoyQKpq_ji7FO8WsFV_rf2TIFugA9NV4lk-QfBJAse5Ny5pRtHVLg", "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		dpop.TimeNowFn = func() time.Time {
			return time.Unix(1645204927, 0)
		}
		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "trusty-admin", id.Role())
		assert.Equal(t, "12234", id.Subject())
		assert.Equal(t, identity.MethodDPoP, id.AuthMethod())
	})
}

func TestInvalidIssuer(t *testing.T) {
	xlog.SetGlobalLogLevel(xlog.DEBUG)

	claims := jwt.MapClaims{
		"sub":   "12234",
		"iss":   "issuer",
		"email": "denis@trusty.com",
		"cnf": map[string]any{
			dpop.CnfThumbprint: "C8kBamVR4FbaWBy4nsR6yRMWsf1dSoUqvRp5i-ixux4",
		},
	}
	mock := mockJWT{
		claims: claims,
		err:    nil,
	}
	p, err := roles.New(&roles.IdentityMap{
		JWT: roles.JWTIdentityMap{
			Enabled:                  true,
			DefaultAuthenticatedRole: "jwt_authenticated",
			Issuer:                   "expected_issuer",
			Roles: map[string][]string{
				"trusty-client": {"denis@trusty.ca"},
			},
		},
		DPoP: roles.JWTIdentityMap{
			Enabled:                  true,
			Issuer:                   "expected_issuer",
			DefaultAuthenticatedRole: "dpop_authenticated",
			Roles: map[string][]string{
				"trusty-admin": {"denis@trusty.ca"},
			},
		},
	}, mock)
	require.NoError(t, err)

	t.Run("default role http", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		setAuthorizationHeader(r, "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//assert.EqualError(t, err, "unable to parse JWT token: invalid issuer: issuer, expected: expected_issuer")
	})

	t.Run("AT default role http", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		setAuthorizationHeader(r, "pat.AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//assert.EqualError(t, err, "invalid issuer: issuer, expected: expected_issuer")
	})

	t.Run("default role dpop", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodPost, "https://api.test.proveid.dev/v1/dpop/token", nil)
		setAuthorizationDPoPHeader(r, "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImRwb3Arand0IiwgImp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIk1wTmlIR1RkXzNYY240NDVVR0FlN09KY1NTekFXU2JSUWFXdWlZcW5kYzQiLCAieSI6ICJlOUMzWVAwMkdHOHVhUE5fZEUzOUNESEs3cDFyQm1HZXVUcXptNEZSMGI4In19.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hcGkudGVzdC5wcm92ZWlkLmRldi92MS9kcG9wL3Rva2VuIiwiaWF0IjoxNjQ1MjA0OTI3LCJqdGkiOiIxQlJNbUZHSkVZX01MN3pLZjEwaWhxVTJuRjk0Wk01clhyUnlET1g0Rk0wIn0.mMUL2A-TE1L7i8J9cbxLAiuDOT0OpnATcaoyQKpq_ji7FO8WsFV_rf2TIFugA9NV4lk-QfBJAse5Ny5pRtHVLg", "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		dpop.TimeNowFn = func() time.Time {
			return time.Unix(1645204927, 0)
		}
		id, err := p.IdentityFromRequest(r)
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//assert.EqualError(t, err, "invalid issuer: issuer, expected: expected_issuer")
	})

	t.Run("default role grpc", func(t *testing.T) {
		ctx := context.Background()
		assert.False(t, p.ApplicableForContext(ctx))
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "AccessToken123"))

		id, err := p.IdentityFromContext(ctx, "/test")
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//assert.EqualError(t, err, "unable to parse JWT token: invalid issuer: issuer, expected: expected_issuer")
	})
}

func TestInvalidAudience(t *testing.T) {
	xlog.SetGlobalLogLevel(xlog.DEBUG)

	claims := jwt.MapClaims{
		"sub":   "12234",
		"iss":   "expected_issuer",
		"aud":   []string{"aud"},
		"email": "denis@trusty.com",
		"cnf": map[string]any{
			dpop.CnfThumbprint: "C8kBamVR4FbaWBy4nsR6yRMWsf1dSoUqvRp5i-ixux4",
		},
	}
	mock := mockJWT{
		claims: claims,
		err:    nil,
	}
	p, err := roles.New(&roles.IdentityMap{
		JWT: roles.JWTIdentityMap{
			Enabled:                  true,
			DefaultAuthenticatedRole: "jwt_authenticated",
			Issuer:                   "expected_issuer",
			Audience:                 "expected_aud",
			Roles: map[string][]string{
				"trusty-client": {"denis@trusty.ca"},
			},
		},
		DPoP: roles.JWTIdentityMap{
			Enabled:                  true,
			Issuer:                   "expected_issuer",
			Audience:                 "expected_aud",
			DefaultAuthenticatedRole: "dpop_authenticated",
			Roles: map[string][]string{
				"trusty-admin": {"denis@trusty.ca"},
			},
		},
	}, mock)
	require.NoError(t, err)

	t.Run("default role http", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		setAuthorizationHeader(r, "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//assert.EqualError(t, err, "unable to parse JWT token: token missing audience: expected_aud")
	})

	t.Run("AT default role http", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		setAuthorizationHeader(r, "pat.AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//assert.EqualError(t, err, "token missing audience: expected_aud")
	})

	t.Run("default role dpop", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodPost, "https://api.test.proveid.dev/v1/dpop/token", nil)
		setAuthorizationDPoPHeader(r, "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImRwb3Arand0IiwgImp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIk1wTmlIR1RkXzNYY240NDVVR0FlN09KY1NTekFXU2JSUWFXdWlZcW5kYzQiLCAieSI6ICJlOUMzWVAwMkdHOHVhUE5fZEUzOUNESEs3cDFyQm1HZXVUcXptNEZSMGI4In19.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hcGkudGVzdC5wcm92ZWlkLmRldi92MS9kcG9wL3Rva2VuIiwiaWF0IjoxNjQ1MjA0OTI3LCJqdGkiOiIxQlJNbUZHSkVZX01MN3pLZjEwaWhxVTJuRjk0Wk01clhyUnlET1g0Rk0wIn0.mMUL2A-TE1L7i8J9cbxLAiuDOT0OpnATcaoyQKpq_ji7FO8WsFV_rf2TIFugA9NV4lk-QfBJAse5Ny5pRtHVLg", "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		dpop.TimeNowFn = func() time.Time {
			return time.Unix(1645204927, 0)
		}
		id, err := p.IdentityFromRequest(r)
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//assert.EqualError(t, err, "token missing audience: expected_aud")
	})

	t.Run("default role grpc", func(t *testing.T) {
		ctx := context.Background()
		assert.False(t, p.ApplicableForContext(ctx))
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "AccessToken123"))

		id, err := p.IdentityFromContext(ctx, "/test")
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//assert.EqualError(t, err, "unable to parse JWT token: token missing audience: expected_aud")
	})
}

func Test_DPoPInvalid(t *testing.T) {
	t.Run("invaliddpop", func(t *testing.T) {
		mock := mockJWT{
			claims: jwt.MapClaims{
				"sub": "denis@trusty.com",
				"cnf": "C8kBamVR4FbaWBy4nsR6yRMWsf1dSoUqvRp5i-ixux4=",
			},
			err: nil,
		}

		p, err := roles.New(&roles.IdentityMap{
			TLS: roles.GenericIdentityMap{
				Enabled: false,
			},
			JWT: roles.JWTIdentityMap{
				Enabled: false,
			},
			DPoP: roles.JWTIdentityMap{
				Enabled:                  true,
				DefaultAuthenticatedRole: "dpop_authenticated",
				Roles: map[string][]string{
					"trusty-admin": {"denis@trusty.ca"},
				},
			},
		}, mock)
		require.NoError(t, err)

		r, _ := http.NewRequest(http.MethodPost, "https://api.test.proveid.dev/v1/dpop/token", nil)
		setAuthorizationDPoPHeader(r, "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImRwb3Arand0IiwgImp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIk1wTmlIR1RkXzNYY240NDVVR0FlN09KY1NTekFXU2JSUWFXdWlZcW5kYzQiLCAieSI6ICJlOUMzWVAwMkdHOHVhUE5fZEUzOUNESEs3cDFyQm1HZXVUcXptNEZSMGI4In19.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hcGkudGVzdC5wcm92ZWlkLmRldi92MS9kcG9wL3Rva2VuIiwiaWF0IjoxNjQ1MjA0OTI3LCJqdGkiOiIxQlJNbUZHSkVZX01MN3pLZjEwaWhxVTJuRjk0Wk01clhyUnlET1g0Rk0wIn0.mMUL2A-TE1L7i8J9cbxLAiuDOT0OpnATcaoyQKpq_ji7FO8WsFV_rf2TIFugA9NV4lk-QfBJAse5Ny5pRtHVLg", "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		dpop.TimeNowFn = func() time.Time {
			return time.Unix(1645204927, 0)
		}
		id, err := p.IdentityFromRequest(r)
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//require.EqualError(t, err, "dpop: invalid cnf claim")
	})
	t.Run("dpop_mismatch", func(t *testing.T) {
		mock := mockJWT{
			claims: jwt.MapClaims{
				"sub": "denis@trusty.com",
				"cnf": map[string]any{
					dpop.CnfThumbprint: "mismatch",
				},
			},
			err: nil,
		}

		p, err := roles.New(&roles.IdentityMap{
			TLS: roles.GenericIdentityMap{
				Enabled: false,
			},
			JWT: roles.JWTIdentityMap{
				Enabled: false,
			},
			DPoP: roles.JWTIdentityMap{
				Enabled:                  true,
				DefaultAuthenticatedRole: "dpop_authenticated",
				Roles: map[string][]string{
					"trusty-admin": {"denis@trusty.ca"},
				},
			},
		}, mock)
		require.NoError(t, err)

		r, _ := http.NewRequest(http.MethodPost, "https://api.test.proveid.dev/v1/dpop/token", nil)
		setAuthorizationDPoPHeader(r, "eyJhbGciOiAiRVMyNTYiLCAidHlwIjogImRwb3Arand0IiwgImp3ayI6IHsia3R5IjogIkVDIiwgImNydiI6ICJQLTI1NiIsICJ4IjogIk1wTmlIR1RkXzNYY240NDVVR0FlN09KY1NTekFXU2JSUWFXdWlZcW5kYzQiLCAieSI6ICJlOUMzWVAwMkdHOHVhUE5fZEUzOUNESEs3cDFyQm1HZXVUcXptNEZSMGI4In19.eyJodG0iOiJQT1NUIiwiaHR1IjoiaHR0cHM6Ly9hcGkudGVzdC5wcm92ZWlkLmRldi92MS9kcG9wL3Rva2VuIiwiaWF0IjoxNjQ1MjA0OTI3LCJqdGkiOiIxQlJNbUZHSkVZX01MN3pLZjEwaWhxVTJuRjk0Wk01clhyUnlET1g0Rk0wIn0.mMUL2A-TE1L7i8J9cbxLAiuDOT0OpnATcaoyQKpq_ji7FO8WsFV_rf2TIFugA9NV4lk-QfBJAse5Ny5pRtHVLg", "AccessToken123")
		assert.True(t, p.ApplicableForRequest(r))

		dpop.TimeNowFn = func() time.Time {
			return time.Unix(1645204927, 0)
		}
		id, err := p.IdentityFromRequest(r)
		assert.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		//require.EqualError(t, err, "dpop: thumbprint mismatch")
	})
}

func TestTLSOnly(t *testing.T) {
	p, err := roles.New(&roles.IdentityMap{
		TLS: roles.GenericIdentityMap{
			Enabled:                  true,
			DefaultAuthenticatedRole: "tls_authenticated",
			Roles: map[string][]string{
				"trusty-client": {"spiffe://trusty/client"},
			},
		},
	}, nil)
	require.NoError(t, err)

	t.Run("default role http", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)
		setAuthorizationHeader(r, "AccessToken123")
		assert.False(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		assert.NotEmpty(t, id.Subject())
	})

	t.Run("default role grpc", func(t *testing.T) {
		ctx := context.Background()
		assert.False(t, p.ApplicableForContext(ctx))
		ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("authorization", "AccessToken123"))

		id, err := p.IdentityFromContext(ctx, "/test")
		require.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
		assert.Empty(t, id.Subject())
	})

	t.Run("tls:trusty-client", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)

		u, _ := url.Parse("spiffe://trusty/client")
		state := &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{
				{
					URIs:           []*url.URL{u},
					EmailAddresses: []string{"client@trusty.com"},
				},
			},
		}
		r.TLS = state

		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "trusty-client", id.Role())
		assert.Equal(t, identity.MethodCertificate, id.AuthMethod())
		claims := id.Claims()
		assert.Equal(t, "trusty-client", claims["role"])
		assert.Equal(t, "trusty/client", claims["spiffe"])
		assert.Equal(t, "client@trusty.com", claims["email"])

		//
		// gRPC
		//
		ctx := createPeerContext(context.Background(), state)
		assert.True(t, p.ApplicableForContext(ctx))
		id, err = p.IdentityFromContext(ctx, "/test")
		require.NoError(t, err)
		assert.Equal(t, "trusty-client", id.Role())
		assert.Equal(t, identity.MethodCertificate, id.AuthMethod())
		claims = id.Claims()
		assert.Equal(t, "trusty-client", claims["role"])
		assert.Equal(t, "trusty/client", claims["spiffe"])
		assert.Equal(t, "client@trusty.com", claims["email"])
	})

	t.Run("tls:invalid", func(t *testing.T) {
		r, _ := http.NewRequest(http.MethodGet, "/", nil)

		u, _ := url.Parse("spiffe://trusty/client")
		state := &tls.ConnectionState{
			PeerCertificates: []*x509.Certificate{
				{
					URIs: []*url.URL{u, u}, // spiffe must have only one URI
				},
			},
		}
		r.TLS = state

		assert.True(t, p.ApplicableForRequest(r))

		id, err := p.IdentityFromRequest(r)
		require.NoError(t, err)
		assert.Equal(t, "guest", id.Role())

		//
		// gRPC
		//
		ctx := createPeerContext(context.Background(), state)
		assert.True(t, p.ApplicableForContext(ctx))
		id, err = p.IdentityFromContext(ctx, "/test")
		require.NoError(t, err)
		assert.Equal(t, "guest", id.Role())
	})
}

func createPeerContext(ctx context.Context, TLS *tls.ConnectionState) context.Context {
	creds := credentials.TLSInfo{
		State: *TLS,
	}
	p := &peer.Peer{
		AuthInfo: creds,
	}
	return peer.NewContext(ctx, p)
}

// setAuthorizationHeader applies Authorization header
func setAuthorizationHeader(r *http.Request, token string) {
	r.Header.Set(header.Authorization, header.Bearer+" "+token)
}

// setAuthorizationDPoPHeader applies Authorization header
func setAuthorizationDPoPHeader(r *http.Request, dpop, token string) {
	r.Header.Set(header.DPoP, dpop)
	r.Header.Set(header.Authorization, header.DPoP+" "+token)
}

type mockJWT struct {
	claims   jwt.MapClaims
	atClaims jwt.MapClaims
	err      error
}

func (m mockJWT) GetRevocation() jwt.Revocation {
	return nil
}
func (m mockJWT) SetRevocation(jwt.Revocation) {
}

func (m mockJWT) ParseToken(ctx context.Context, authorization string, cfg *jwt.VerifyConfig) (jwt.MapClaims, error) {
	claims := m.claims
	if strings.HasPrefix(authorization, "pat.") {
		claims = m.atClaims
	}
	err := claims.Valid(cfg)
	if m.err != nil {
		err = m.err
	}
	return m.claims, err
}

func TestValidateSTSPresignedURL(t *testing.T) {
	tcases := []struct {
		name string
		url  string
		ok   bool
	}{
		{"global", "https://sts.amazonaws.com/?Action=GetCallerIdentity&Version=2011-06-15&X-Amz-Date=20240101T000000Z&X-Amz-Expires=60", true},
		{"regional", "https://sts.us-east-1.amazonaws.com/?Action=GetCallerIdentity", true},
		{"fips", "https://sts-fips.us-gov-west-1.amazonaws.com/?Action=GetCallerIdentity", true},
		{"china", "https://sts.cn-north-1.amazonaws.com.cn/?Action=GetCallerIdentity", true},
		{"vpce", "https://vpce-0abc.sts.us-east-1.vpce.amazonaws.com/?Action=GetCallerIdentity", true},
		{"upper case host", "https://STS.US-EAST-1.AMAZONAWS.COM/?Action=GetCallerIdentity", true},
		{"http", "http://sts.amazonaws.com/?Action=GetCallerIdentity", false},
		{"attacker host", "https://sts.amazonaws.com.evil.example/?Action=GetCallerIdentity", false},
		{"s3 bucket", "https://sts.s3.amazonaws.com/?Action=GetCallerIdentity", false},
		{"metadata", "https://169.254.169.254/latest/meta-data/?Action=GetCallerIdentity", false},
		{"user info", "https://sts.amazonaws.com@evil.example/?Action=GetCallerIdentity", false},
		{"wrong action", "https://sts.amazonaws.com/?Action=AssumeRole", false},
		{"no action", "https://sts.amazonaws.com/", false},
		{"garbage", "://bad", false},
		{"regional s3 bucket", "https://sts.s3.us-west-2.amazonaws.com/?Action=GetCallerIdentity", false},
		{"bare amazonaws", "https://amazonaws.com/?Action=GetCallerIdentity", false},
		{"empty label", "https://sts..amazonaws.com/?Action=GetCallerIdentity", false},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			err := roles.ValidateSTSPresignedURL(tc.url)
			if tc.ok {
				assert.NoError(t, err)
			} else {
				assert.Error(t, err)
			}
		})
	}
}
