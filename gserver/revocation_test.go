package gserver_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/porto/pkg/revocation"
	"github.com/effective-security/porto/tests/mockappcontainer"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

// failingCache is a cache whose keys cannot be listed.
type failingCache struct {
	cache.Provider
}

func (failingCache) ListKeys(context.Context, string, string, int) ([]string, string, error) {
	return nil, "", errors.New("dial tcp 10.1.2.3:6379: connection refused")
}

// requireUnavailableStatus checks the status of a call whose token could not
// be checked, which names the request in the log.
func requireUnavailableStatus(t *testing.T, err error) {
	t.Helper()
	st := status.Convert(err)
	assert.Equal(t, codes.Unavailable, st.Code())
	assert.Equal(t, "unable to check token revocation", st.Message())
	assert.NotEmpty(t, httperror.CorrelationID(err))
}

// TestRevocationListUnavailable sends a good token, in the Authorization
// header and in a cookie, to a server whose cache of revoked tokens is down.
// The client must learn that it has to try again (HTTP 503, Unavailable) and
// not that it has to sign in, and must not see the error of the cache.
func TestRevocationListUnavailable(t *testing.T) {
	t.Parallel()
	const (
		authCookie = "auth_token"
		csrfCookie = "csrf_token"
		csrf       = "abc"
	)
	key, err := dpop.GenerateKey("")
	require.NoError(t, err)
	tokens, err := jwt.NewProviderFromCryptoSigner(key.Key.(crypto.Signer))
	require.NoError(t, err)
	tokens.SetRevocation(revocation.New(failingCache{Provider: cache.NewMemoryProvider("")}))
	token, err := tokens.Sign(t.Context(), jwt.MapClaims{
		"sub": "alice",
		"exp": time.Now().Add(time.Hour),
	})
	require.NoError(t, err)

	svc := newEchoServer()
	cfg := &gserver.Config{
		ListenURLs: []string{"https://127.0.0.1:0"},
		Services:   []string{svc.Name()},
		ServerTLS:  testServerTLS(),
		IdentityMap: &roles.IdentityMap{
			Cookies: roles.CookiesConfig{
				Auth: authCookie,
				CSRF: csrfCookie,
			},
			JWT: roles.JWTIdentityMap{Enabled: true},
		},
	}
	container := mockappcontainer.NewBuilder().
		WithDiscovery(discovery.New()).
		WithJwtParser(tokens).
		Container()
	srv, err := gserver.Start("revocation", cfg, container, map[string]gserver.ServiceFactory{
		svc.Name(): func(server gserver.GServer) any {
			return func() { server.AddService(svc) }
		},
	})
	require.NoError(t, err)
	t.Cleanup(srv.Close)

	conn := dialEcho(t, srv, cfg)
	client := &http.Client{
		Timeout: echoTimeout,
		Transport: &http.Transport{
			// the legacy test fixture has no SANs
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	t.Cleanup(client.CloseIdleConnections)
	base := "https://" + srv.(*gserver.Server).Listeners[0].Addr().String()

	for name, headers := range map[string]map[string]string{
		"header": {
			header.Authorization: "Bearer " + token,
		},
		"cookie": {
			header.Cookie:     authCookie + "=" + token + "; " + csrfCookie + "=" + csrf,
			header.XCSRFToken: csrf,
		},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, base+deadlinePath, nil)
			require.NoError(t, err)
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			require.NoError(t, err)
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
			assert.Contains(t, string(body), `"code":"unavailable"`)
			assert.Contains(t, string(body), `"message":"unable to check token revocation"`)
			assert.NotContains(t, string(body), "10.1.2.3")

			ctx, cancel := context.WithTimeout(t.Context(), echoTimeout)
			defer cancel()
			_, err = callEcho(metadata.NewOutgoingContext(ctx, metadata.New(headers)), conn, []byte("hello"))
			requireUnavailableStatus(t, err)
			_, err = callWatch(metadata.NewOutgoingContext(ctx, metadata.New(headers)), conn, "hello")
			requireUnavailableStatus(t, err)

			req, err = http.NewRequestWithContext(t.Context(), http.MethodPost, base+echoMethod, bytes.NewReader(grpcWebFrame(t, "hello")))
			require.NoError(t, err)
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			req.Header.Set(header.ContentType, header.ApplicationGRPCWebProto)
			web, err := client.Do(req)
			require.NoError(t, err)
			defer web.Body.Close()
			body, err = io.ReadAll(web.Body)
			require.NoError(t, err)
			assert.Equal(t, codes.Unavailable, grpcWebCode(t, web, string(body)))
		})
	}
	assert.Zero(t, svc.calls.Load(), "no call passes with the token")
}
