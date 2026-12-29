package gserver_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/porto/tests/mockappcontainer"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	rediscon "github.com/testcontainers/testcontainers-go/modules/redis"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// replayOrigin is the external_url of the servers: a proof that names it is
// valid on every instance, whatever address the test dials.
const replayOrigin = "https://api.example"

// countingStore counts the keys that reach a replay store, and fails with
// err when it is set.
type countingStore struct {
	dpop.ReplayStore
	calls atomic.Int32
	err   error
}

func (s *countingStore) SetIfAbsent(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	s.calls.Add(1)
	if s.err != nil {
		return false, s.err
	}
	return s.ReplayStore.SetIfAbsent(ctx, key, ttl)
}

// replayClient holds an access token and the key it is bound to.
type replayClient struct {
	issuer jwt.Provider
	signer dpop.Signer
	token  string
}

func newReplayClient(t *testing.T) *replayClient {
	t.Helper()
	key, err := dpop.GenerateKey("")
	require.NoError(t, err)
	signer, err := dpop.NewSigner(key.Key.(crypto.Signer))
	require.NoError(t, err)
	issuer, err := jwt.NewProviderFromCryptoSigner(key.Key.(crypto.Signer))
	require.NoError(t, err)
	token, err := issuer.Sign(t.Context(), jwt.MapClaims{
		"sub": "alice",
		"exp": time.Now().Add(time.Hour),
		"cnf": map[string]any{dpop.CnfThumbprint: signer.JWKThumbprint()},
	})
	require.NoError(t, err)
	return &replayClient{
		issuer: issuer,
		signer: signer,
		token:  token,
	}
}

func (c *replayClient) proof(t *testing.T, method, path string) string {
	t.Helper()
	u, err := url.Parse(replayOrigin + path)
	require.NoError(t, err)
	proof, err := c.signer.Sign(t.Context(), method, u, map[string]any{
		dpop.ClaimAccessTokenHash: dpop.AccessTokenHash(c.token),
	})
	require.NoError(t, err)
	return proof
}

// startReplayServer starts one instance over store and returns a function
// for each protocol that sends proof to it and returns the status of the call,
// as a gRPC code.
func (c *replayClient) startReplayServer(t *testing.T, store dpop.ReplayStore, serverTLS *gserver.TLSInfo) map[string]func(t *testing.T, proof string) codes.Code {
	t.Helper()
	replay, err := dpop.NewSharedReplayCache(store, dpop.SharedReplayCacheConfig{})
	require.NoError(t, err)

	svc := newEchoServer()
	scheme := "http"
	if serverTLS != nil {
		scheme = "https"
	}
	cfg := &gserver.Config{
		ListenURLs: []string{scheme + "://127.0.0.1:0"},
		Services:   []string{svc.Name()},
		ServerTLS:  serverTLS,
		IdentityMap: &roles.IdentityMap{
			Strict: true,
			DPoP: roles.JWTIdentityMap{
				Enabled:                  true,
				DefaultAuthenticatedRole: roles.DPoPUserRoleName,
				RequireATH:               true,
				ExternalURL:              replayOrigin,
			},
		},
	}
	container := mockappcontainer.NewBuilder().
		WithDiscovery(discovery.New()).
		WithJwtParser(c.issuer).
		Container()
	srv, err := gserver.Start("replay", cfg, container, map[string]gserver.ServiceFactory{
		svc.Name(): func(server gserver.GServer) any {
			return func() { server.AddService(svc) }
		},
	}, gserver.WithDPoPReplayCache(replay))
	require.NoError(t, err)
	t.Cleanup(srv.Close)

	conn := dialEcho(t, srv, cfg)
	base := scheme + "://" + srv.(*gserver.Server).Listeners[0].Addr().String()
	httpClient := &http.Client{
		Timeout: echoTimeout,
		Transport: &http.Transport{
			// the legacy test fixture has no SANs
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	t.Cleanup(httpClient.CloseIdleConnections)

	send := func(t *testing.T, method, path, contentType string, body []byte, proof string) (*http.Response, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, base+path, bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set(header.Authorization, "DPoP "+c.token)
		req.Header.Set(header.DPoP, proof)
		if contentType != "" {
			req.Header.Set(header.ContentType, contentType)
		}
		resp, err := httpClient.Do(req)
		require.NoError(t, err)
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp, string(b)
	}

	calls := map[string]func(t *testing.T, proof string) codes.Code{
		"REST": func(t *testing.T, proof string) codes.Code {
			resp, body := send(t, http.MethodGet, deadlinePath, "", nil, proof)
			switch resp.StatusCode {
			case http.StatusOK:
				return codes.OK
			case http.StatusUnauthorized:
				return codes.Unauthenticated
			case http.StatusServiceUnavailable:
				return codes.Unavailable
			}
			require.Fail(t, "unexpected HTTP status", "%s: %s", resp.Status, body)
			return codes.Unknown
		},
		"gRPC": func(t *testing.T, proof string) codes.Code {
			ctx, cancel := context.WithTimeout(t.Context(), echoTimeout)
			defer cancel()
			ctx = metadata.AppendToOutgoingContext(ctx,
				header.Authorization, "DPoP "+c.token,
				header.DPoP, proof)
			_, err := callEcho(ctx, conn, []byte("hello"))
			return status.Code(err)
		},
	}
	if serverTLS != nil {
		// plaintext listeners do not serve gRPC-Web
		calls["gRPC-Web"] = func(t *testing.T, proof string) codes.Code {
			resp, body := send(t, http.MethodPost, echoMethod, header.ApplicationGRPCWebProto, grpcWebFrame(t, "hello"), proof)
			require.Equal(t, http.StatusOK, resp.StatusCode, body)
			return grpcWebCode(t, resp, body)
		}
	}
	return calls
}

// grpcWebFrame returns the gRPC-Web request body of an Echo call.
func grpcWebFrame(t *testing.T, value string) []byte {
	t.Helper()
	msg, err := proto.Marshal(wrapperspb.Bytes([]byte(value)))
	require.NoError(t, err)
	return append(binary.BigEndian.AppendUint32([]byte{0}, uint32(len(msg))), msg...)
}

// grpcWebStatus matches the status in the trailer frame of a gRPC-Web body.
var grpcWebStatus = regexp.MustCompile(`(?i)grpc-status: *(\d+)`)

// grpcWebCode returns the status of a gRPC-Web response: a header when there
// is no message, and in the trailer frame of the body otherwise.
func grpcWebCode(t *testing.T, resp *http.Response, body string) codes.Code {
	t.Helper()
	val := resp.Header.Get("Grpc-Status")
	if val == "" {
		found := grpcWebStatus.FindStringSubmatch(body)
		require.Len(t, found, 2, "no status in %q", body)
		val = found[1]
	}
	code, err := strconv.Atoi(val)
	require.NoError(t, err)
	return codes.Code(code)
}

// replayTarget is the method and path of the call of each protocol.
var replayTarget = map[string][2]string{
	"REST":     {http.MethodGet, deadlinePath},
	"gRPC":     {http.MethodPost, echoMethod},
	"gRPC-Web": {http.MethodPost, echoMethod},
}

// testReplay sends a proof to first and again to second, over every
// protocol they serve. Each call must reach the store once: verified twice,
// a proof would be its own replay.
func testReplay(t *testing.T, c *replayClient, store *countingStore, serverTLS *gserver.TLSInfo) {
	t.Helper()
	first := c.startReplayServer(t, store, serverTLS)
	second := c.startReplayServer(t, store, serverTLS)
	for name, call := range first {
		t.Run(name, func(t *testing.T) {
			target := replayTarget[name]
			proof := c.proof(t, target[0], target[1])
			before := store.calls.Load()
			require.Equal(t, codes.OK, call(t, proof), "a new proof")
			assert.Equal(t, before+1, store.calls.Load(), "one check per call")
			assert.Equal(t, codes.Unauthenticated, second[name](t, proof), "replayed to another instance")
			assert.Equal(t, codes.Unauthenticated, call(t, proof), "replayed to the same instance")
			assert.Equal(t, before+3, store.calls.Load(), "one check per call")
			assert.Equal(t, codes.OK, second[name](t, c.proof(t, target[0], target[1])), "the next proof")
		})
	}
}

func TestDPoPReplayAcrossInstances(t *testing.T) {
	t.Parallel()
	c := newReplayClient(t)

	t.Run("redis", func(t *testing.T) {
		t.Parallel()
		redis, err := rediscon.Run(t.Context(), "redis:8.2")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, redis.Terminate(context.Background())) })
		url, err := redis.ConnectionString(t.Context())
		require.NoError(t, err)
		store, err := cache.NewRedisProvider(cache.RedisConfig{Server: url}, "replay")
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, store.Close()) })
		testReplay(t, c, &countingStore{ReplayStore: store}, testServerTLS())
	})

	t.Run("plaintext listener", func(t *testing.T) {
		t.Parallel()
		testReplay(t, c, &countingStore{ReplayStore: cache.NewMemoryProvider("replay")}, nil)
	})
}

// A replay check that cannot be made is a refusal, that asks to try again.
func TestDPoPReplayStoreFails(t *testing.T) {
	t.Parallel()
	c := newReplayClient(t)
	store := &countingStore{err: errors.New("store is down")}
	for name, call := range c.startReplayServer(t, store, testServerTLS()) {
		t.Run(name, func(t *testing.T) {
			before := store.calls.Load()
			target := replayTarget[name]
			assert.Equal(t, codes.Unavailable, call(t, c.proof(t, target[0], target[1])))
			assert.Equal(t, before+1, store.calls.Load())
		})
	}
}
