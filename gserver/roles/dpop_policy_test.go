package roles_test

import (
	"context"
	"crypto"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"
)

const (
	dpopOrigin  = "https://api.example"
	dpopRESTURI = dpopOrigin + "/v1/items"
)

// recordingCache is a dpop.ReplayCache that counts the proofs it is given
// and fails with err when it is set.
type recordingCache struct {
	*dpop.MemoryReplayCache
	err error

	mu   sync.Mutex
	adds int
}

func newRecordingCache(err error) *recordingCache {
	return &recordingCache{
		MemoryReplayCache: dpop.NewMemoryReplayCache(0),
		err:               err,
	}
}

func (c *recordingCache) Add(ctx context.Context, key string, expiresAt time.Time) error {
	c.mu.Lock()
	c.adds++
	c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return c.MemoryReplayCache.Add(ctx, key, expiresAt)
}

func (c *recordingCache) count() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.adds
}

// dpopCaller signs access tokens and the proofs of the key they are bound to.
type dpopCaller struct {
	signer dpop.Signer
	issuer jwt.Provider
}

func newDPoPCaller(t *testing.T) *dpopCaller {
	t.Helper()
	key, err := dpop.GenerateKey("")
	require.NoError(t, err)
	signer, err := dpop.NewSigner(key.Key.(crypto.Signer))
	require.NoError(t, err)
	issuer, err := jwt.NewProviderFromCryptoSigner(key.Key.(crypto.Signer))
	require.NoError(t, err)
	return &dpopCaller{
		signer: signer,
		issuer: issuer,
	}
}

func (c *dpopCaller) token(t *testing.T, jkt string, expires time.Duration) string {
	t.Helper()
	token, err := c.issuer.Sign(t.Context(), jwt.MapClaims{
		"sub": "alice",
		"exp": time.Now().Add(expires),
		"cnf": map[string]any{dpop.CnfThumbprint: jkt},
	})
	require.NoError(t, err)
	return token
}

func (c *dpopCaller) proof(t *testing.T, method, uri string, extra any) string {
	t.Helper()
	u, err := url.Parse(uri)
	require.NoError(t, err)
	proof, err := c.signer.Sign(t.Context(), method, u, extra)
	require.NoError(t, err)
	return proof
}

func (c *dpopCaller) provider(t *testing.T, cfg roles.JWTIdentityMap, opts ...roles.Option) roles.IdentityProvider {
	t.Helper()
	cfg.Enabled = true
	cfg.DefaultAuthenticatedRole = roles.DPoPUserRoleName
	p, err := roles.New(&roles.IdentityMap{
		Strict: true,
		DPoP:   cfg,
	}, c.issuer, opts...)
	require.NoError(t, err)
	return p
}

// restIdentity authenticates GET target.
func restIdentity(t *testing.T, p roles.IdentityProvider, target, token, proof string) (identity.Identity, error) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, target, nil)
	r.Header.Set(header.Authorization, "DPoP "+token)
	r.Header.Set(header.DPoP, proof)
	return p.IdentityFromRequest(r)
}

// rpcIdentity authenticates a gRPC call of dpopRPCMethod.
func rpcIdentity(t *testing.T, p roles.IdentityProvider, authority, token, proof string) (identity.Identity, error) {
	t.Helper()
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs(
		header.Authorization, "DPoP "+token,
		header.DPoP, proof,
		header.Authority, authority,
	))
	return p.IdentityFromContext(ctx, dpopRPCMethod)
}

func requireDPoPUser(t *testing.T, id identity.Identity, err error) {
	t.Helper()
	require.NoError(t, err)
	assert.Equal(t, roles.DPoPUserRoleName, id.Role())
	assert.Equal(t, "alice", id.Subject())
	assert.Equal(t, identity.MethodDPoP, id.AuthMethod())
}

func TestDPoPReplay(t *testing.T) {
	t.Parallel()
	c := newDPoPCaller(t)
	token := c.token(t, c.signer.JWKThumbprint(), time.Hour)

	t.Run("off by default", func(t *testing.T) {
		t.Parallel()
		p := c.provider(t, roles.JWTIdentityMap{})
		proof := c.proof(t, http.MethodGet, dpopRESTURI, nil)
		for range 2 {
			id, err := restIdentity(t, p, dpopRESTURI, token, proof)
			requireDPoPUser(t, id, err)
		}
	})

	t.Run("refused by every provider that shares the cache", func(t *testing.T) {
		t.Parallel()
		cache := newRecordingCache(nil)
		first := c.provider(t, roles.JWTIdentityMap{}, roles.WithReplayCache(cache))
		second := c.provider(t, roles.JWTIdentityMap{}, roles.WithReplayCache(cache))

		proof := c.proof(t, http.MethodGet, dpopRESTURI, nil)
		id, err := restIdentity(t, first, dpopRESTURI, token, proof)
		requireDPoPUser(t, id, err)
		assert.Equal(t, 1, cache.count())
		for _, p := range []roles.IdentityProvider{first, second} {
			id, err = restIdentity(t, p, dpopRESTURI, token, proof)
			require.ErrorIs(t, err, dpop.ErrReplay)
			var he *httperror.Error
			assert.False(t, errors.As(err, &he), "a replay is a bad proof")
			assert.Nil(t, id)
		}

		rpcProof := c.proof(t, http.MethodPost, dpopRPCURI, nil)
		id, err = rpcIdentity(t, first, dpopRPCAuthority, token, rpcProof)
		requireDPoPUser(t, id, err)
		id, err = rpcIdentity(t, second, dpopRPCAuthority, token, rpcProof)
		require.ErrorIs(t, err, dpop.ErrReplay)
		assert.Nil(t, id)
	})

	t.Run("a failed store refuses the proof", func(t *testing.T) {
		t.Parallel()
		errStore := errors.New("store is down")
		for _, strict := range []bool{false, true} {
			p, err := roles.New(&roles.IdentityMap{
				Strict: strict,
				DPoP:   roles.JWTIdentityMap{Enabled: true},
			}, c.issuer, roles.WithReplayCache(newRecordingCache(errStore)))
			require.NoError(t, err)
			id, err := restIdentity(t, p, dpopRESTURI, token, c.proof(t, http.MethodGet, dpopRESTURI, nil))
			require.ErrorIs(t, err, errStore)
			var he *httperror.Error
			require.ErrorAs(t, err, &he)
			assert.Equal(t, http.StatusServiceUnavailable, he.HTTPStatus)
			assert.Equal(t, "unable to check DPoP proof", he.Message)
			assert.Nil(t, id)
		}
	})

	t.Run("guest without strict", func(t *testing.T) {
		t.Parallel()
		p, err := roles.New(&roles.IdentityMap{
			DPoP: roles.JWTIdentityMap{
				Enabled:                  true,
				DefaultAuthenticatedRole: roles.DPoPUserRoleName,
			},
		}, c.issuer, roles.WithReplayCache(newRecordingCache(nil)))
		require.NoError(t, err)
		proof := c.proof(t, http.MethodGet, dpopRESTURI, nil)
		id, err := restIdentity(t, p, dpopRESTURI, token, proof)
		requireDPoPUser(t, id, err)
		id, err = restIdentity(t, p, dpopRESTURI, token, proof)
		require.NoError(t, err)
		assert.Equal(t, roles.GuestRoleName, id.Role())
	})
}

// Only a proof bound to a valid token may take room in the store, else a
// client without credentials could fill it.
func TestDPoPReplayRecordsAuthenticatedProofsOnly(t *testing.T) {
	t.Parallel()
	c := newDPoPCaller(t)
	other := newDPoPCaller(t)
	jkt := c.signer.JWKThumbprint()
	bearer, err := c.issuer.Sign(t.Context(), jwt.MapClaims{
		"sub": "alice",
		"exp": time.Now().Add(time.Hour),
	})
	require.NoError(t, err)
	const unbound = "dpop: the access token is not bound to a key: cnf.jkt is missing"

	for _, tc := range []struct {
		name  string
		token string
		err   string
	}{
		{
			name:  "bearer token",
			token: bearer,
			err:   unbound,
		},
		{
			name:  "malformed token",
			token: "not-a-token",
			err:   "token",
		},
		{
			name:  "expired token",
			token: c.token(t, jkt, -time.Hour),
			err:   "expired",
		},
		{
			name:  "token of another issuer",
			token: other.token(t, jkt, time.Hour),
			err:   "verif",
		},
		{
			name:  "token bound to another key",
			token: c.token(t, other.signer.JWKThumbprint(), time.Hour),
			err:   "dpop: proof key does not match cnf.jkt",
		},
		{
			// an empty expected thumbprint must not turn the check off
			name:  "token bound to no key",
			token: c.token(t, "", time.Hour),
			err:   unbound,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cache := newRecordingCache(nil)
			p := c.provider(t, roles.JWTIdentityMap{}, roles.WithReplayCache(cache))
			id, err := restIdentity(t, p, dpopRESTURI, tc.token, c.proof(t, http.MethodGet, dpopRESTURI, nil))
			require.ErrorContains(t, err, tc.err)
			assert.Nil(t, id)
			assert.Zero(t, cache.count())
		})
	}
}

func TestDPoPAccessTokenHash(t *testing.T) {
	t.Parallel()
	c := newDPoPCaller(t)
	token := c.token(t, c.signer.JWKThumbprint(), time.Hour)
	ath := func(token string) any {
		return map[string]any{dpop.ClaimAccessTokenHash: dpop.AccessTokenHash(token)}
	}

	for _, tc := range []struct {
		name    string
		require bool
		extra   any
		err     string
	}{
		{name: "optional and absent"},
		{name: "optional and right", extra: ath(token)},
		{name: "optional and wrong", extra: ath("another"), err: "dpop: claim mismatch: ath"},
		{name: "optional and empty", extra: map[string]any{dpop.ClaimAccessTokenHash: ""}, err: "dpop: claim not found: ath"},
		{name: "optional and null", extra: map[string]any{dpop.ClaimAccessTokenHash: nil}, err: "dpop: claim not found: ath"},
		{name: "required and absent", require: true, err: "dpop: claim not found: ath"},
		{name: "required and right", require: true, extra: ath(token)},
		{name: "required and wrong", require: true, extra: ath("another"), err: "dpop: claim mismatch: ath"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := c.provider(t, roles.JWTIdentityMap{RequireATH: tc.require})
			id, err := restIdentity(t, p, dpopRESTURI, token, c.proof(t, http.MethodGet, dpopRESTURI, tc.extra))
			rpcID, rpcErr := rpcIdentity(t, p, dpopRPCAuthority, token, c.proof(t, http.MethodPost, dpopRPCURI, tc.extra))
			if tc.err != "" {
				require.EqualError(t, err, tc.err)
				require.EqualError(t, rpcErr, tc.err)
				assert.Nil(t, id)
				assert.Nil(t, rpcID)
				return
			}
			requireDPoPUser(t, id, err)
			requireDPoPUser(t, rpcID, rpcErr)
		})
	}
}

// A proof that names another access token is refused before it is recorded,
// so that it can still be used once with the token it was made for.
func TestDPoPAccessTokenHashMismatchIsNotRecorded(t *testing.T) {
	t.Parallel()
	c := newDPoPCaller(t)
	jkt := c.signer.JWKThumbprint()
	tokenA := c.token(t, jkt, time.Hour)
	tokenB := c.token(t, jkt, 2*time.Hour)
	require.NotEqual(t, tokenA, tokenB)

	for _, requireATH := range []bool{false, true} {
		cache := newRecordingCache(nil)
		p := c.provider(t, roles.JWTIdentityMap{RequireATH: requireATH}, roles.WithReplayCache(cache))
		for _, ath := range []any{"", nil, "another", dpop.AccessTokenHash(tokenB)} {
			proof := c.proof(t, http.MethodGet, dpopRESTURI, map[string]any{dpop.ClaimAccessTokenHash: ath})
			id, err := restIdentity(t, p, dpopRESTURI, tokenA, proof)
			require.ErrorContains(t, err, ": ath", "ath %v", ath)
			assert.Nil(t, id)
			assert.Zero(t, cache.count(), "ath %v", ath)
		}

		proof := c.proof(t, http.MethodGet, dpopRESTURI, map[string]any{
			dpop.ClaimAccessTokenHash: dpop.AccessTokenHash(tokenB),
		})
		_, err := restIdentity(t, p, dpopRESTURI, tokenA, proof)
		require.EqualError(t, err, "dpop: claim mismatch: ath")
		id, err := restIdentity(t, p, dpopRESTURI, tokenB, proof)
		requireDPoPUser(t, id, err)
		assert.Equal(t, 1, cache.count())
		_, err = restIdentity(t, p, dpopRESTURI, tokenB, proof)
		require.ErrorIs(t, err, dpop.ErrReplay)
	}
}

func TestDPoPExternalURL(t *testing.T) {
	t.Parallel()
	c := newDPoPCaller(t)
	token := c.token(t, c.signer.JWKThumbprint(), time.Hour)
	const mismatch = "dpop: claim mismatch: http_uri"

	for _, tc := range []struct {
		name        string
		externalURL string
		target      string // what the server receives
		proofOrigin string
		err         string
	}{
		{
			name:        "public name behind a proxy",
			externalURL: dpopOrigin,
			target:      "http://10.0.0.1:8080",
			proofOrigin: dpopOrigin,
		},
		{
			name:        "trailing slash and port",
			externalURL: "https://api.example:8443/",
			target:      "http://10.0.0.1:8080",
			proofOrigin: "https://api.example:8443",
		},
		{
			name:        "plain HTTP server",
			externalURL: "http://api.example",
			target:      "http://api.example",
			proofOrigin: "http://api.example",
		},
		{
			name:        "the name the client chose is not trusted",
			externalURL: dpopOrigin,
			target:      "https://evil.example",
			proofOrigin: "https://evil.example",
			err:         mismatch,
		},
		{
			name:        "without the setting the request names the origin",
			target:      "https://internal.example",
			proofOrigin: dpopOrigin,
			err:         mismatch,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := c.provider(t, roles.JWTIdentityMap{ExternalURL: tc.externalURL})
			// an escaped slash is not a separator
			const path = "/v1/items/a%2Fb"
			id, err := restIdentity(t, p, tc.target+path, token, c.proof(t, http.MethodGet, tc.proofOrigin+path, nil))
			target, perr := url.Parse(tc.target)
			require.NoError(t, perr)
			rpcID, rpcErr := rpcIdentity(t, p, target.Host, token, c.proof(t, http.MethodPost, tc.proofOrigin+dpopRPCMethod, nil))
			if tc.err != "" {
				require.ErrorContains(t, err, tc.err)
				require.ErrorContains(t, rpcErr, tc.err)
				assert.Nil(t, id)
				assert.Nil(t, rpcID)
				return
			}
			requireDPoPUser(t, id, err)
			requireDPoPUser(t, rpcID, rpcErr)
		})
	}
}

func TestDPoPInvalidSettings(t *testing.T) {
	t.Parallel()
	c := newDPoPCaller(t)

	for _, externalURL := range []string{
		"api.example",
		"ftp://api.example",
		"https://",
		"https://:443",
		"https://api.example/v1",
		"https://api.example?a=b",
		"https://api.example#a",
		"https://alice@api.example",
		"https://api.example:bad",
	} {
		t.Run(externalURL, func(t *testing.T) {
			t.Parallel()
			p, err := roles.New(&roles.IdentityMap{
				DPoP: roles.JWTIdentityMap{
					Enabled:     true,
					ExternalURL: externalURL,
				},
			}, c.issuer)
			require.ErrorContains(t, err, "jwt_dpop: external_url must be http(s)://host[:port]")
			assert.Nil(t, p)
		})
	}

	// the value may hold credentials wherever they were put by mistake
	for _, tc := range []struct {
		externalURL string
		err         string
	}{
		{"https://alice:s3cret@api.example:bad", "malformed URL"},
		{"https://alice:s3cret", "malformed URL"},
		{"https://alice:s3cret%zz@api.example", "malformed URL"},
		{"https://alice:s3cret@api.example", "only a scheme, a host and a port are allowed"},
		{"https://s3cret@api.example", "only a scheme, a host and a port are allowed"},
		{"https://api.example?token=s3cret", "only a scheme, a host and a port are allowed"},
		{"https://api.example/s3cret", "only a scheme, a host and a port are allowed"},
		{"alice:s3cret@api.example", "the scheme must be http or https"},
		{"https:s3cret@api.example", "the host is missing"},
	} {
		t.Run("no credentials in "+tc.externalURL, func(t *testing.T) {
			t.Parallel()
			_, err := roles.New(&roles.IdentityMap{
				DPoP: roles.JWTIdentityMap{ExternalURL: tc.externalURL},
			}, c.issuer)
			require.EqualError(t, err, "jwt_dpop: external_url must be http(s)://host[:port]: "+tc.err)
			assert.NotContains(t, fmt.Sprintf("%+v", err), "s3cret")
		})
	}

	// the settings do nothing for bearer tokens, so they are refused there
	for name, cfg := range map[string]roles.JWTIdentityMap{
		"require_ath":  {RequireATH: true},
		"external_url": {ExternalURL: dpopOrigin},
	} {
		t.Run("jwt "+name, func(t *testing.T) {
			t.Parallel()
			p, err := roles.New(&roles.IdentityMap{JWT: cfg}, c.issuer)
			require.EqualError(t, err, "jwt: require_ath and external_url are settings of jwt_dpop")
			assert.Nil(t, p)
		})
	}
}
