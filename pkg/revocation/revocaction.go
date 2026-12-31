package revocation

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/jwt"
	"google.golang.org/grpc/codes"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/gopkg", "revocation")

var (
	// TimeNowFn to override in unit tests
	TimeNowFn = time.Now
)

// ErrRevoked is returned, wrapped, by Validate for a token that was revoked.
var ErrRevoked = errors.New("token revoked")

// msgUnavailable is the client-facing message of the error Validate returns
// when the revoked tokens cannot be read; the cause is only logged.
const msgUnavailable = "unable to check token revocation"

// snapshotTTL is how long a Redis scan of revoked token IDs is reused.
const snapshotTTL = 5 * time.Minute

// revokedPrefix starts the cache key of every revoked token.
const revokedPrefix = "/revoked/"

// hashedPrefix marks a segment of a cache key that is the hash of a claim.
const hashedPrefix = "porto-sha256:"

// reloadPageSize is the count of each cache.Provider.ListKeys call of a
// reload.
const reloadPageSize = 1000

// provider is a process-local cache of revoked token IDs in front of Redis.
//
// Validate runs on every authenticated request and Revoke runs alongside it.
// The snapshot is published by replacing the map. Writing an entry into the
// live map crashes the process with a concurrent map read and map write.
type provider struct {
	jwt.Revocation

	cache cache.Provider

	mu sync.RWMutex
	// revoked is the published snapshot. Replace the map; do not update it in place.
	revoked map[string]bool
	// local is the set of IDs revoked on this pod. A reload merges it so a
	// Redis scan that started before the revoke was stored cannot drop it.
	local    map[string]struct{}
	loadedAt time.Time
	// inflight is the shared reload. Concurrent Validates wait for it
	// instead of each running a Redis SCAN.
	inflight *reloadCall
}

// reloadCall is one in-flight Redis scan shared by every caller that
// arrived while the snapshot was stale; done is closed after err and canceled
// are set.
type reloadCall struct {
	done chan struct{}
	err  error
	// canceled is set when the scan failed after the context of the request
	// that made it ended.
	canceled bool
	// next is the scan that replaced a canceled one, guarded by provider.mu.
	// Those who waited for this one share it, even if it is done already.
	next *reloadCall
}

// errScanPanicked is what the callers that wait for a scan get when it panics.
var errScanPanicked = errors.New("scan of the revoked tokens panicked")

// New returns a jwt.Revocation that keeps the revoked tokens in cache.
//
// Its Validate refuses a token in either case, but tells a revoked token
// from a cache that does not answer: the first is ErrRevoked, the second an
// *httperror.Error with HTTP 503 (gRPC Unavailable) that wraps the error of
// the cache. gserver/roles answers the caller with the 503, so that a client
// tries again later instead of signing in again.
func New(cache cache.Provider) jwt.Revocation {
	p := &provider{cache: cache}
	// TODO: pubsub?
	// sub := cache.Subscribe(context.Background(), "revoked")
	return p
}

// snapshotFresh reports whether the published snapshot is still inside snapshotTTL.
// Caller must hold p.mu.
func (p *provider) snapshotFresh() bool {
	return p.revoked != nil && !p.loadedAt.IsZero() && TimeNowFn().Sub(p.loadedAt) < snapshotTTL
}

// load refreshes a stale snapshot. The scan runs with the context of the
// request that started it, and the others wait for it: a waiter returns its
// own context error if that has ended, and when the shared scan failed after
// its request ended, one waiter scans again and the others share that scan.
func (p *provider) load(ctx context.Context) error {
	var canceled *reloadCall // the scan this request waited for in vain
	for {
		p.mu.RLock()
		fresh := p.snapshotFresh()
		p.mu.RUnlock()
		if fresh {
			return nil
		}

		p.mu.Lock()
		if p.snapshotFresh() {
			p.mu.Unlock()
			return nil
		}
		call := p.inflight
		if canceled != nil && canceled.next != nil {
			call = canceled.next
		}
		lead := call == nil
		if lead {
			call = &reloadCall{done: make(chan struct{})}
			p.inflight = call
		}
		if canceled != nil {
			canceled.next = call
		}
		p.mu.Unlock()
		if lead {
			return p.leadReload(ctx, call)
		}

		select {
		case <-call.done:
		case <-ctx.Done():
		}
		if err := ctx.Err(); err != nil {
			return errors.WithStack(err)
		}
		if !call.canceled {
			return call.err
		}
		canceled = call
	}
}

// leadReload makes the scan of call and publishes its result to the waiters.
// If the scan panics, the waiters are released with an error and the panic
// continues on the request that made it.
func (p *provider) leadReload(ctx context.Context, call *reloadCall) (err error) {
	panicked := true
	defer func() {
		if panicked {
			err = errScanPanicked
		}
		call.err = err
		call.canceled = err != nil && !panicked && contextEnded(ctx)
		if err != nil {
			// once for each scan, not for each request that waited for it
			logger.ContextKV(ctx, reloadLogLevel(ctx), "reason", "reload", "err", err.Error())
		}
		p.mu.Lock()
		p.inflight = nil
		p.mu.Unlock()
		close(call.done)
	}()
	err = p.reload(ctx)
	panicked = false
	return err
}

// reloadLogLevel returns the level to log a failed scan with. A client that
// went away says nothing about the cache, but a deadline that passed can be a
// cache that hangs, so that one is an error.
func reloadLogLevel(ctx context.Context) xlog.LogLevel {
	if errors.Is(ctx.Err(), context.Canceled) {
		return xlog.DEBUG
	}
	return xlog.ERROR
}

// contextEnded reports whether ctx is done, or its deadline has passed: a
// socket deadline derived from ctx can fail a call before the timer of ctx
// fires.
func contextEnded(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, ok := ctx.Deadline()
	return ok && !time.Now().Before(deadline)
}

func (p *provider) reload(ctx context.Context) error {
	revoked := make(map[string]bool)
	cursor := ""
	for {
		keys, next, err := p.cache.ListKeys(ctx, revokedPrefix+"*", cursor, reloadPageSize)
		if err != nil {
			return err
		}
		// a Redis SCAN may return a key twice; the map keeps it once
		for _, key := range keys {
			idx := strings.LastIndex(key, "/")
			if idx < 0 {
				continue
			}
			revoked[key[idx+1:]] = true
		}
		if next == "" {
			break
		}
		cursor = next
	}

	p.mu.Lock()
	for id := range p.local {
		if revoked[id] {
			// Present in this scan, so a later one will see it too.
			delete(p.local, id)
			continue
		}
		revoked[id] = true
	}
	p.revoked = revoked
	p.loadedAt = TimeNowFn()
	p.mu.Unlock()

	logger.ContextKV(ctx, xlog.DEBUG, "loaded", len(revoked))
	return nil
}

func (p *provider) Validate(ctx context.Context, token string, claims jwt.MapClaims) error {
	if err := p.load(ctx); err != nil {
		// A new error for each caller: the waiters of a scan share err. The
		// Unwrap of httperror skips the outermost error of a cause that wraps
		// another, which must not be the one of the cache: hence WithStack.
		return httperror.NewGrpcFromCtx(ctx, codes.Unavailable, msgUnavailable).WithCause(errors.WithStack(err))
	}

	exp := claims.TimeVal("exp")
	now := TimeNowFn()
	if !exp.IsZero() && exp.Before(now) {
		return errors.Errorf("token expired at: %s, now: %s",
			exp.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
	}

	id := tokenID(token, claims)
	p.mu.RLock()
	revoked := p.revoked[id]
	p.mu.RUnlock()
	if revoked {
		return errors.WithStack(ErrRevoked)
	}

	return nil
}

func (p *provider) Revoke(ctx context.Context, token string, claims jwt.MapClaims) error {
	exp := claims.TimeVal("exp")
	now := TimeNowFn()
	if exp.IsZero() {
		exp = now.Add(24 * time.Hour)
	} else if exp.Before(now) {
		// already expired
		return nil
	}

	id := tokenID(token, claims)
	err := p.cache.Set(ctx, cacheKey(id, claims), exp.Format(time.RFC3339), exp.Sub(now))
	if err != nil {
		return errors.WithMessage(err, "failed to revoke")
	}

	p.remember(id)
	return nil
}

// remember records an ID this pod has stored in Redis.
// The snapshot is swapped for a new map so readers never observe an in-place write.
func (p *provider) remember(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.local == nil {
		p.local = make(map[string]struct{})
	}
	p.local[id] = struct{}{}

	next := make(map[string]bool, len(p.revoked)+1)
	for existing := range p.revoked {
		next[existing] = true
	}
	next[id] = true
	p.revoked = next
}

// tokenID returns the ID of a token in the snapshot, which is also the last
// segment of its cache key.
func tokenID(token string, claims jwt.MapClaims) string {
	id := claims.String("jti")
	if id == "" {
		id = certutil.SHA1Base64([]byte(token))
	}
	return keyPart(id)
}

// cacheKey returns the cache key of a revoked token with the ID that tokenID
// returned. reload reads the ID back from the last segment.
func cacheKey(id string, claims jwt.MapClaims) string {
	key := revokedPrefix
	if sub := claims.String("sub"); sub != "" {
		key += keyPart(sub) + "/"
	}
	return key + id
}

// keyPart returns the value of a claim as one segment of a cache key: the
// value itself, or hashedPrefix and its SHA-256 when cache.JoinKey refuses it.
// An issuer can put a "/" or ".." in a claim, and the cleaning of the key would
// then store the token under another ID, or outside revokedPrefix, where reload
// does not find it. A value that starts with hashedPrefix is hashed too, so
// that no two values share a segment.
func keyPart(value string) string {
	if _, err := cache.JoinKey(value); err != nil || strings.HasPrefix(value, hashedPrefix) {
		return hashedPrefix + certutil.SHA256Hex([]byte(value))
	}
	return value
}
