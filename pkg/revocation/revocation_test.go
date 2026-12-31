package revocation

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

func TestRevocation(t *testing.T) {
	ctx := context.Background()
	c := cache.NewMemoryProvider("test")

	p := New(c)
	assert.NoError(t, p.Validate(ctx, "token", jwt.MapClaims{"sub": "user", "exp": time.Now().Add(time.Hour).Unix()}))

	cl := jwt.MapClaims{"sub": "user", "jti": "11111", "exp": time.Now().Add(time.Hour).Unix()}
	assert.NoError(t, p.Validate(ctx, "token", cl))

	require.NoError(t, p.Revoke(ctx, "token", cl))
	assert.EqualError(t, p.Validate(ctx, "token", cl), "token revoked")

	cl = jwt.MapClaims{"sub": "user", "jti": "11111", "exp": time.Now().Add(-time.Second).Unix()}
	err := p.Validate(ctx, "token", cl)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token expired at:")
	// revoke already expired
	require.NoError(t, p.Revoke(ctx, "token", cl))
	err = p.Validate(ctx, "token", cl)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "token expired at:")

	// no expiration
	cl = jwt.MapClaims{"sub": "user", "jti": "11111"}
	assert.EqualError(t, p.Validate(ctx, "token", cl), "token revoked")

	cl = jwt.MapClaims{"sub": "user", "jti": "11112"}
	err = p.Validate(ctx, "token", cl)
	require.NoError(t, err)
	require.NoError(t, p.Revoke(ctx, "token", cl))
	assert.EqualError(t, p.Validate(ctx, "token", cl), "token revoked")
}

// TestRevokeSeenByOtherProcess checks that another process, which knows a
// revoked token only from the cache, refuses it whatever its claims hold
// (P-112), and that no other token is refused with it.
func TestRevokeSeenByOtherProcess(t *testing.T) {
	t.Parallel()
	const prefix = "test"
	exp := time.Now().Add(time.Hour).Unix()

	tcases := []struct {
		name string
		sub  string
		jti  string
		// key is the stored key when the claims are used as they are
		key string
	}{
		{name: "plain", sub: "user", jti: "1", key: "revoked/user/1"},
		{name: "no sub", jti: "1", key: "revoked/1"},
		{name: "no jti", sub: "user"},
		{name: "jti with a slash", sub: "user", jti: "a/b"},
		{name: "jti with a trailing slash", sub: "user", jti: "a/"},
		{name: "jti is dot", sub: "user", jti: "."},
		{name: "jti is dot dot", sub: "user", jti: ".."},
		{name: "jti leaves revoked", sub: "user", jti: "../../session/1"},
		{name: "sub is a URL", sub: "spiffe://domain/user", jti: "1"},
		{name: "sub is dot dot", sub: "..", jti: "1"},
		{name: "sub leaves revoked", sub: "a/../..", jti: "1"},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			store := cache.NewMemoryProvider(prefix)
			claims := jwt.MapClaims{"exp": exp}
			if tc.sub != "" {
				claims["sub"] = tc.sub
			}
			if tc.jti != "" {
				claims["jti"] = tc.jti
			}
			require.NoError(t, New(store).Revoke(ctx, "token", claims))

			keys, _, err := store.ListKeys(ctx, "*", "", 0)
			require.NoError(t, err)
			require.Len(t, keys, 1)
			assert.True(t, strings.HasPrefix(keys[0], "revoked/"), keys[0])
			if tc.key != "" {
				assert.Equal(t, tc.key, keys[0], "the layout of earlier versions")
			}

			other := New(store)
			require.ErrorIs(t, other.Validate(ctx, "token", claims), ErrRevoked)
			// the last segment of "a/b" is another ID
			assert.NoError(t, other.Validate(ctx, "token", jwt.MapClaims{"sub": tc.sub, "jti": "b", "exp": exp}))
		})
	}
}

// TestRevokeHashedIDIsDistinct checks that revoking a token whose jti is
// stored as a hash does not refuse a token whose jti is the stored text.
func TestRevokeHashedIDIsDistinct(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := cache.NewMemoryProvider("test")
	exp := time.Now().Add(time.Hour).Unix()
	require.NoError(t, New(store).Revoke(ctx, "token", jwt.MapClaims{"jti": "a/b", "exp": exp}))

	keys, _, err := store.ListKeys(ctx, "revoked/*", "", 0)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	claims := jwt.MapClaims{"jti": strings.TrimPrefix(keys[0], "revoked/"), "exp": exp}

	require.NoError(t, New(store).Validate(ctx, "other", claims))
	require.NoError(t, New(store).Revoke(ctx, "other", claims))
	assert.ErrorIs(t, New(store).Validate(ctx, "other", claims), ErrRevoked)
}

var errRedisDown = errors.New("redis down")

// requireUnavailable checks the error of a revocation list that cannot be
// read: a 503 that has the cause for the log and not in its message, and
// that is not taken for a revoked token.
func requireUnavailable(t *testing.T, err, cause error) {
	t.Helper()
	var he *httperror.Error
	require.ErrorAs(t, err, &he)
	assert.Equal(t, http.StatusServiceUnavailable, he.HTTPStatus)
	assert.Equal(t, codes.Unavailable, he.RPCStatus)
	assert.Equal(t, "unavailable: unable to check token revocation", he.Error())
	assert.ErrorIs(t, err, cause)
	assert.NotErrorIs(t, err, ErrRevoked)
}

// TestValidateErrorTypes checks that a caller can tell a revoked token from
// a revocation list that cannot be read, also behind the token parser.
func TestValidateErrorTypes(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	store := &gatingCache{Provider: cache.NewMemoryProvider("test")}
	p := New(store)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	parser, err := jwt.NewProviderFromCryptoSigner(key)
	require.NoError(t, err)
	parser.SetRevocation(p)
	claims := claimsFor("typed")
	token, err := parser.Sign(ctx, claims)
	require.NoError(t, err)

	require.NoError(t, p.Revoke(ctx, token, claims))
	_, err = parser.ParseToken(ctx, token, nil)
	require.ErrorIs(t, err, ErrRevoked)
	var he *httperror.Error
	assert.False(t, errors.As(err, &he), "a revoked token is not an answer of its own")

	ageSnapshot(p)
	gate := &keyGate{
		started: make(chan struct{}),
		release: make(chan struct{}),
		err:     errRedisDown,
	}
	close(gate.release)
	store.setGate(gate)
	_, err = parser.ParseToken(ctx, token, nil)
	requireUnavailable(t, err, errRedisDown)

	// an error that wraps another one, as those of a network do, is in the
	// chain itself, not only what it wraps
	netErr := &net.OpError{Op: "dial", Err: errRedisDown}
	gate.err = netErr
	_, err = parser.ParseToken(ctx, token, nil)
	requireUnavailable(t, err, errRedisDown)
	var got *net.OpError
	require.ErrorAs(t, err, &got)
	assert.Same(t, netErr, got)
}

func TestRevokeReplacesSnapshot(t *testing.T) {
	ctx := context.Background()
	p := New(cache.NewMemoryProvider("test"))
	prov := p.(*provider)

	first := jwt.MapClaims{"sub": "user", "jti": "first", "exp": time.Now().Add(time.Hour).Unix()}
	require.NoError(t, p.Revoke(ctx, "token", first))

	prov.mu.RLock()
	published := prov.revoked
	prov.mu.RUnlock()

	second := jwt.MapClaims{"sub": "user", "jti": "second", "exp": time.Now().Add(time.Hour).Unix()}
	require.NoError(t, p.Revoke(ctx, "token", second))

	prov.mu.RLock()
	defer prov.mu.RUnlock()
	assert.True(t, published["first"])
	_, overwritten := published["second"]
	assert.False(t, overwritten)
	assert.True(t, prov.revoked["first"])
	assert.True(t, prov.revoked["second"])
}

func TestConcurrentValidateAndRevoke(t *testing.T) {
	ctx := context.Background()
	p := New(cache.NewMemoryProvider("test"))

	const n = 32
	var wg sync.WaitGroup
	wg.Add(n)
	for i := range n {
		go func() {
			defer wg.Done()
			cl := jwt.MapClaims{
				"sub": "user",
				"jti": strconv.Itoa(i),
				"exp": time.Now().Add(time.Hour).Unix(),
			}
			if err := p.Revoke(ctx, "token", cl); err != nil {
				t.Errorf("revoke %d: %v", i, err)
			}
			_ = p.Validate(ctx, "token", cl)
		}()
	}
	wg.Wait()

	for i := range n {
		cl := jwt.MapClaims{
			"sub": "user",
			"jti": strconv.Itoa(i),
			"exp": time.Now().Add(time.Hour).Unix(),
		}
		assert.EqualError(t, p.Validate(ctx, "token", cl), "token revoked")
	}
}

func TestReloadPages(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem := cache.NewMemoryProvider("test")

	// revoked by another process: only a reload that follows the cursor
	// past the first page finds every ID
	const n = 2*reloadPageSize + 1
	exp := time.Now().Add(time.Hour)
	for i := range n {
		key := cacheKey(tokenID("token", claimsFor(strconv.Itoa(i))), claimsFor(strconv.Itoa(i)))
		require.NoError(t, mem.Set(ctx, key, exp.Format(time.RFC3339), time.Hour))
	}

	store := &gatingCache{Provider: mem}
	p := New(store)
	for i := range n {
		assert.EqualError(t, p.Validate(ctx, "token", claimsFor(strconv.Itoa(i))), "token revoked", i)
	}
	assert.NoError(t, p.Validate(ctx, "token", claimsFor("other")))
	assert.Equal(t, 1, store.callCount())
	assert.Equal(t, 3, store.pageCount())
}

func TestReloadPageErrorKeepsSnapshot(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	mem := cache.NewMemoryProvider("test")

	// two pages, so the second can fail after the first succeeded
	const n = reloadPageSize + 1
	exp := time.Now().Add(time.Hour)
	for i := range n {
		key := cacheKey(tokenID("token", claimsFor(strconv.Itoa(i))), claimsFor(strconv.Itoa(i)))
		require.NoError(t, mem.Set(ctx, key, exp.Format(time.RFC3339), time.Hour))
	}

	store := &gatingCache{Provider: mem}
	p := New(store)
	require.EqualError(t, p.Validate(ctx, "token", claimsFor("0")), "token revoked")
	ageSnapshot(p)
	prov := p.(*provider)
	prov.mu.RLock()
	published, loadedAt := prov.revoked, prov.loadedAt
	prov.mu.RUnlock()
	require.Len(t, published, n)

	// a failed later page fails the reload: nothing of the first page is
	// published and the stale snapshot stays as it was
	store.setPageErr(errRedisDown)
	requireUnavailable(t, p.Validate(ctx, "token", claimsFor("0")), errRedisDown)
	prov.mu.RLock()
	assert.Equal(t, loadedAt, prov.loadedAt)
	assert.Equal(t, published, prov.revoked)
	prov.mu.RUnlock()
	assert.Equal(t, 2, store.callCount())

	// the next Validate scans again
	store.setPageErr(nil)
	assert.EqualError(t, p.Validate(ctx, "token", claimsFor("0")), "token revoked")
	assert.Equal(t, 3, store.callCount())
	assert.Equal(t, 6, store.pageCount())
}

func TestReloadKeepsRevokeStartedBeforeStore(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		mem := cache.NewMemoryProvider("test")
		gate := &keyGate{started: make(chan struct{}), release: make(chan struct{}), freeze: true}
		store := &gatingCache{Provider: mem}
		p := New(store)

		kept := claimsFor("kept")
		require.NoError(t, p.Revoke(ctx, "token", kept))
		require.EqualError(t, p.Validate(ctx, "token", kept), "token revoked")
		ageSnapshot(p)

		store.setGate(gate)
		missed := claimsFor("missed")
		done := make(chan error, 1)
		go func() {
			done <- p.Validate(ctx, "token", missed)
		}()
		<-gate.started

		// The scan already captured keys, and this revoke is not among them.
		require.NoError(t, p.Revoke(ctx, "token", missed))
		close(gate.release)

		require.EqualError(t, <-done, "token revoked")
		assert.EqualError(t, p.Validate(ctx, "token", kept), "token revoked")
		assert.EqualError(t, p.Validate(ctx, "token", missed), "token revoked")
		assert.Equal(t, 2, store.callCount())

		prov := p.(*provider)
		prov.mu.RLock()
		_, keptLocal := prov.local["kept"]
		_, missedLocal := prov.local["missed"]
		prov.mu.RUnlock()
		assert.False(t, keptLocal)
		assert.True(t, missedLocal)

		// The next scan sees the revoke in Redis and can drop the local copy.
		store.setGate(nil)
		ageSnapshot(p)
		assert.EqualError(t, p.Validate(ctx, "token", missed), "token revoked")
		prov.mu.RLock()
		assert.Empty(t, prov.local)
		prov.mu.RUnlock()
		assert.Equal(t, 3, store.callCount())
	})
}

func TestConcurrentValidateSharesReload(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		store := &gatingCache{Provider: cache.NewMemoryProvider("test")}
		p := New(store)
		require.NoError(t, p.Validate(ctx, "token", claimsFor("user")))
		ageSnapshot(p)

		gate := &keyGate{started: make(chan struct{}), release: make(chan struct{})}
		store.setGate(gate)
		before := store.callCount()

		const n = 8
		errs := make([]error, n)
		var wg sync.WaitGroup
		wg.Add(n)
		for i := range n {
			go func() {
				defer wg.Done()
				errs[i] = p.Validate(ctx, "token", claimsFor("user"))
			}()
		}
		synctest.Wait()
		assert.Equal(t, before+1, store.callCount())

		close(gate.release)
		wg.Wait()
		for _, err := range errs {
			assert.NoError(t, err)
		}
		assert.Equal(t, before+1, store.callCount())
	})
}

func TestReloadErrorIsSharedAndRetried(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx := context.Background()
		store := &gatingCache{Provider: cache.NewMemoryProvider("test")}
		p := New(store)
		require.NoError(t, p.Validate(ctx, "token", claimsFor("user")))
		ageSnapshot(p)

		gate := &keyGate{
			started: make(chan struct{}),
			release: make(chan struct{}),
			err:     errRedisDown,
		}
		store.setGate(gate)
		before := store.callCount()

		const n = 8
		errs := make([]error, n)
		var wg sync.WaitGroup
		wg.Add(n)
		for i := range n {
			go func() {
				defer wg.Done()
				errs[i] = p.Validate(ctx, "token", claimsFor("user"))
			}()
		}
		synctest.Wait()
		assert.Equal(t, before+1, store.callCount())

		close(gate.release)
		wg.Wait()
		for _, err := range errs {
			requireUnavailable(t, err, errRedisDown)
		}
		assert.Equal(t, before+1, store.callCount())

		// A later request tries again instead of pinning the outage for the whole TTL.
		store.setGate(nil)
		assert.NoError(t, p.Validate(ctx, "token", claimsFor("user")))
		assert.Equal(t, before+2, store.callCount())
	})
}

// staleGated returns a revocation list whose snapshot is stale, over a store
// that holds the next scan at gate, and the number of scans so far.
func staleGated(t *testing.T, gate *keyGate) (jwt.Revocation, *gatingCache, int) {
	t.Helper()
	store := &gatingCache{Provider: cache.NewMemoryProvider("test")}
	p := New(store)
	require.NoError(t, p.Validate(t.Context(), "token", claimsFor("user")))
	ageSnapshot(p)
	gate.started = make(chan struct{})
	gate.release = make(chan struct{})
	store.setGate(gate)
	return p, store, store.callCount()
}

// validateAsync runs one Validate in a goroutine.
func validateAsync(ctx context.Context, p jwt.Revocation) <-chan error {
	res := make(chan error, 1)
	go func() {
		res <- p.Validate(ctx, "token", claimsFor("user"))
	}()
	return res
}

// TestReloadLeaderCanceled checks that the requests that wait for a scan do
// not fail when the request that started it ends: one of them scans again.
func TestReloadLeaderCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := &keyGate{}
		p, store, before := staleGated(t, gate)

		leaderCtx, cancel := context.WithCancel(t.Context())
		leader := validateAsync(leaderCtx, p)
		synctest.Wait()
		const n = 8
		waiters := make([]<-chan error, n)
		for i := range n {
			waiters[i] = validateAsync(t.Context(), p)
		}
		synctest.Wait()
		require.Equal(t, before+1, store.callCount())

		cancel()
		requireUnavailable(t, <-leader, context.Canceled)
		synctest.Wait()
		assert.Equal(t, before+2, store.callCount(), "one waiter scans for all")

		close(gate.release)
		for _, res := range waiters {
			assert.NoError(t, <-res)
		}
		assert.Equal(t, before+2, store.callCount())
	})
}

// failAfterGate holds the first ListKeys until its context ends and fails the
// others at once.
type failAfterGate struct {
	cache.Provider
	calls atomic.Int32
	err   error
}

func (c *failAfterGate) ListKeys(ctx context.Context, _, _ string, _ int) ([]string, string, error) {
	if c.calls.Add(1) == 1 {
		<-ctx.Done()
		return nil, "", ctx.Err()
	}
	return nil, "", c.err
}

// TestReloadRetryErrorIsShared checks that the requests that waited for a scan
// whose request ended share one new scan also when it fails at once, before
// the others look for it.
func TestReloadRetryErrorIsShared(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := &failAfterGate{
			Provider: cache.NewMemoryProvider("test"),
			err:      errors.New("cache is closed"),
		}
		p := New(store)
		leaderCtx, cancel := context.WithCancel(t.Context())
		leader := validateAsync(leaderCtx, p)
		synctest.Wait()
		const n = 50
		waiters := make([]<-chan error, n)
		for i := range n {
			waiters[i] = validateAsync(t.Context(), p)
		}
		synctest.Wait()

		cancel()
		requireUnavailable(t, <-leader, context.Canceled)
		for _, res := range waiters {
			requireUnavailable(t, <-res, store.err)
		}
		assert.Equal(t, int32(2), store.calls.Load())

		// a request that comes later scans again
		requireUnavailable(t, p.Validate(t.Context(), "token", claimsFor("user")), store.err)
		assert.Equal(t, int32(3), store.calls.Load())
	})
}

// TestReloadWaiterEndedFirst checks that a waiter whose context has ended gets
// that error also when the scan is done by the time it looks.
func TestReloadWaiterEndedFirst(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for range 100 {
		p := &provider{cache: cache.NewMemoryProvider("test")}
		call := &reloadCall{done: make(chan struct{})}
		close(call.done)
		p.inflight = call
		require.ErrorIs(t, p.load(ctx), context.Canceled)
	}
}

// TestReloadWaiterCanceled checks that a request that waits for the scan of
// another one returns when it ends, and leaves the scan running.
func TestReloadWaiterCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := &keyGate{}
		p, store, before := staleGated(t, gate)

		leader := validateAsync(t.Context(), p)
		synctest.Wait()
		waiterCtx, cancel := context.WithCancel(t.Context())
		waiter := validateAsync(waiterCtx, p)
		synctest.Wait()

		cancel()
		synctest.Wait()
		select {
		case err := <-waiter:
			requireUnavailable(t, err, context.Canceled)
		default:
			assert.Fail(t, "the waiter did not return")
		}

		close(gate.release)
		assert.NoError(t, <-leader)
		assert.Equal(t, before+1, store.callCount())
	})
}

// TestReloadPanic checks that a scan that panics fails the requests that wait
// for it, and that the next one scans again instead of waiting forever.
func TestReloadPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := &keyGate{panics: true}
		p, store, before := staleGated(t, gate)

		leader := make(chan any, 1)
		go func() {
			defer func() { leader <- recover() }()
			_ = p.Validate(t.Context(), "token", claimsFor("user"))
		}()
		synctest.Wait()
		waiter := validateAsync(t.Context(), p)
		synctest.Wait()

		close(gate.release)
		assert.Equal(t, "scan panicked", <-leader, "the panic is not hidden")
		requireUnavailable(t, <-waiter, errScanPanicked)

		store.setGate(nil)
		assert.NoError(t, p.Validate(t.Context(), "token", claimsFor("user")))
		assert.Equal(t, before+2, store.callCount())
	})
}

// expiredContext is a context whose deadline has passed and whose timer has
// not fired: a socket deadline derived from it can end a call first.
type expiredContext struct {
	context.Context
}

func (expiredContext) Deadline() (time.Time, bool) {
	return time.Now().Add(-time.Millisecond), true
}

func TestContextEnded(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), time.Hour)
	assert.False(t, contextEnded(t.Context()))
	assert.False(t, contextEnded(ctx))
	cancel()
	assert.True(t, contextEnded(ctx))
	assert.True(t, contextEnded(expiredContext{Context: t.Context()}))
}

func TestReloadLogLevel(t *testing.T) {
	t.Parallel()
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	expired, cancelExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer cancelExpired()

	assert.Equal(t, xlog.ERROR, reloadLogLevel(t.Context()))
	assert.Equal(t, xlog.ERROR, reloadLogLevel(expired), "the cache may hang")
	assert.Equal(t, xlog.DEBUG, reloadLogLevel(canceled))
}

// TestReloadLeaderDeadline checks that a scan that fails at the deadline of
// its request does not fail a request that has more time.
func TestReloadLeaderDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		gate := &keyGate{}
		p, store, before := staleGated(t, gate)

		leaderCtx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		leader := validateAsync(leaderCtx, p)
		synctest.Wait()
		waiter := validateAsync(t.Context(), p)

		requireUnavailable(t, <-leader, context.DeadlineExceeded)
		synctest.Wait()
		close(gate.release)
		assert.NoError(t, <-waiter)
		assert.Equal(t, before+2, store.callCount())
	})
}

func claimsFor(jti string) jwt.MapClaims {
	return jwt.MapClaims{"sub": "user", "jti": jti, "exp": time.Now().Add(time.Hour).Unix()}
}

func ageSnapshot(p jwt.Revocation) {
	prov := p.(*provider)
	prov.mu.Lock()
	prov.loadedAt = TimeNowFn().Add(-snapshotTTL - time.Second)
	prov.mu.Unlock()
}

// gatingCache counts the scans (ListKeys calls from an empty cursor) and the
// pages, can hold the first page of a scan open so tests can revoke while
// that scan is in flight, and can fail the pages after the first.
type gatingCache struct {
	cache.Provider
	mu    sync.Mutex
	calls int
	pages int
	gate  *keyGate
	// pageErr is returned for every page after the first.
	pageErr error
}

type keyGate struct {
	once    sync.Once
	started chan struct{}
	release chan struct{}
	err     error
	// freeze returns the page captured when the scan began, so a revoke
	// stored while the scan is blocked is absent from the result.
	freeze bool
	// panics makes the scan panic when it is released.
	panics bool
}

func (g *gatingCache) setGate(gate *keyGate) {
	g.mu.Lock()
	g.gate = gate
	g.mu.Unlock()
}

func (g *gatingCache) setPageErr(err error) {
	g.mu.Lock()
	g.pageErr = err
	g.mu.Unlock()
}

func (g *gatingCache) callCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.calls
}

func (g *gatingCache) pageCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pages
}

func (g *gatingCache) ListKeys(ctx context.Context, pattern, cursor string, count int) ([]string, string, error) {
	g.mu.Lock()
	g.pages++
	var gate *keyGate
	if cursor == "" {
		g.calls++
		gate = g.gate
	}
	pageErr := g.pageErr
	g.mu.Unlock()
	if cursor != "" && pageErr != nil {
		return nil, "", pageErr
	}
	if gate == nil {
		return g.Provider.ListKeys(ctx, pattern, cursor, count)
	}

	var (
		keys []string
		next string
		err  error
	)
	if gate.freeze {
		keys, next, err = g.Provider.ListKeys(ctx, pattern, cursor, count)
		if err != nil {
			return nil, "", err
		}
	}
	gate.once.Do(func() { close(gate.started) })
	select {
	case <-gate.release:
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	if gate.panics {
		panic("scan panicked")
	}
	if gate.err != nil {
		return nil, "", gate.err
	}
	if gate.freeze {
		return keys, next, nil
	}
	return g.Provider.ListKeys(ctx, pattern, cursor, count)
}
