package cache

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/tlsconfig"
)

// DefaultTTL is the expiry applied by the memory provider when Set is
// called with ttl == 0. It is a package variable and may be changed at startup.
var DefaultTTL = 30 * time.Minute

// KeepTTL is the ttl value for Set that stores the value without expiry
// (Redis KEEPTTL semantics: an existing key keeps its TTL, a new key has none).
var KeepTTL = time.Duration(-1)

// NowFunc is the clock used by the memory provider for expiry; override
// it in tests to simulate time passing.
var NowFunc = time.Now

// Config specifies configuration of the cache. The package does not
// switch on Provider itself; callers choose NewMemoryProvider or
// NewRedisProvider(*Config.Redis, prefix).
type Config struct {
	// Provider specifies the cache provider: redis|memory
	Provider string `json:"provider" yaml:"provider"`
	// Redis holds the Redis connection settings when Provider is "redis".
	Redis *RedisConfig `json:"redis" yaml:"redis"`
}

// RedisConfig specifies the Redis connection used by NewRedisProvider.
type RedisConfig struct {
	// Server is the redis:// or rediss:// URL.
	Server string `json:"server,omitempty" yaml:"server,omitempty"`
	// TTL is the expiry applied when Set is called with ttl == 0; default 1h.
	TTL time.Duration `json:"ttl,omitempty" yaml:"ttl,omitempty"`
	// ClientTLS describes the TLS certs used to connect to the cluster
	ClientTLS *tlsconfig.ClientTLS `json:"client_tls,omitempty" yaml:"client_tls,omitempty"`
	// User is the ACL user name; only applied when Password is set.
	User string `json:"user,omitempty" yaml:"user,omitempty"`
	// Password overrides the credentials embedded in Server.
	Password string `json:"password,omitempty" yaml:"password,omitempty"`
}

// subscriberBufferSize is the number of undelivered messages a Subscription
// buffers for a subscriber that is not currently in ReceiveMessage. It is
// the memory provider's per-subscriber channel size and the go-redis
// message channel size for Redis subscriptions.
const subscriberBufferSize = 100

// defaultListCount is the page size of ListKeys when count <= 0.
const defaultListCount = 100

// Subscription is a channel subscription returned by Provider.Subscribe.
// Delivery is at most once: a subscriber that has fallen more than 100
// messages behind misses messages; see Provider.Publish.
type Subscription interface {
	// Close unregisters the subscription and releases its resources,
	// discarding buffered messages. It is idempotent, and it unblocks a
	// pending ReceiveMessage, which then returns ErrClosed. Closing the
	// provider closes its subscriptions; calling Close on them afterwards
	// is harmless. During an outage Close may wait for an
	// in-flight go-redis redial.
	Close() error
	// ReceiveMessage returns the next buffered message, or blocks until a
	// message arrives, ctx is done (returning ctx.Err()) or the
	// subscription is closed (returning ErrClosed). It returns promptly in
	// the last two cases and may be called from one goroutine at a time.
	// A Subscription that Subscribe could not establish returns the
	// subscribe error from every ReceiveMessage call. A Redis subscription
	// does not report connection loss: go-redis reconnects and resubscribes
	// in the background, and messages published meanwhile are lost.
	ReceiveMessage(ctx context.Context) (string, error)
}

// Provider is the cache interface implemented by the memory, Redis and
// proxy providers. Implementations are safe for concurrent use. A key is
// cleaned as a rooted path and stored under the provider prefix, so ".."
// cannot leave the prefix. Inside the prefix it can still name another entry:
// "code/" followed by "../session/1" is the key "session/1". Build a key with
// a part that comes from a request with JoinKey, which refuses such a part.
type Provider interface {
	// Set stores v (JSON encoded, or raw for string/[]byte on Redis) under
	// key. ttl == 0 applies the provider default, KeepTTL disables expiry.
	Set(ctx context.Context, key string, v any, ttl time.Duration) error
	// SetIfAbsent stores key for ttl when it is absent or expired, and
	// reports whether it did; the value is not specified. Of concurrent
	// calls for the same key, from every process that shares the store,
	// exactly one returns true. ttl must be positive, there is no default,
	// and is rounded up to a millisecond. When the store fails it returns
	// an error and the caller must not assume that the key was absent. The
	// key may be stored then: when the reply of Redis was lost, since the
	// command is not sent again.
	//
	// It makes a Provider a dpop.ReplayStore: pass it to
	// dpop.NewSharedReplayCache to refuse replayed DPoP proofs. A Redis for
	// that purpose must not evict keys (maxmemory-policy noeviction). The
	// memory provider covers one process, and drops the expired keys only
	// on CleanExpired, which its owner has to call.
	SetIfAbsent(ctx context.Context, key string, ttl time.Duration) (bool, error)
	// Get decodes the value stored under key into v, which must be a
	// non-nil pointer. It returns ErrNotFound for a missing or expired key.
	Get(ctx context.Context, key string, v any) error
	// GetAndDelete decodes the value stored under key into v, as Get does,
	// and removes the entry, in one operation: of concurrent calls for an
	// entry, from every process that shares the store, only one gets it and
	// the others return ErrNotFound. Use it for what must be used once, such
	// as a one-time code, and give the key away only after the Set that stored
	// it has returned: a Set may be repeated until then.
	//
	// When v is not a non-nil pointer the entry is kept. On any other error
	// than that and ErrNotFound the entry may be gone: when its value cannot
	// be decoded into v, or when the reply of Redis was lost, since the
	// command is not sent again. The errors do not name the key, which can be
	// a secret. Redis must be 6.2 or later (GETDEL).
	GetAndDelete(ctx context.Context, key string, v any) error
	// Delete removes the keys; missing keys are not an error.
	Delete(ctx context.Context, keys ...string) error
	// CleanExpired removes expired entries from the memory provider;
	// it is a no-op for Redis, which expires keys itself.
	CleanExpired(ctx context.Context)
	// Close closes the client, releasing any open resources. The memory
	// and Redis providers close their live subscriptions first, so a
	// pending ReceiveMessage returns ErrClosed and queued messages are
	// discarded; a Subscribe that runs during or after Close returns a
	// failed subscription that reports ErrClosed.
	// It is rare to Close a Client, as the Client is meant to be long-lived and shared between many goroutines.
	Close() error
	// Keys returns the unexpired keys, relative to the provider, that
	// match the Redis glob pattern ('*' and '?' also match '/'), which is
	// relative to the provider and cleaned like a key; the prefix matches
	// literally. Only keys that Get can read are listed, and the key ""
	// only for an empty pattern. The memory provider matches as Redis KEYS
	// does (ranges with bytes >= 0x80 compare unsigned).
	// It scans the whole keyspace and is meant for tests.
	//
	// Deprecated: Keys runs Redis KEYS, which blocks the server while it
	// walks the whole keyspace, and returns every match at once.
	// Use ListKeys, which pages through the keys with SCAN.
	Keys(ctx context.Context, pattern string) ([]string, error)
	// ListKeys returns one page of the unexpired keys, relative to the
	// provider, that match the Redis glob pattern (matched and listed as
	// by Keys), and the cursor of the next page. Start with an empty
	// cursor and pass the returned one back with the same pattern until it
	// is empty. A cursor is opaque and only valid for the provider that
	// returned it (a proxy passes its parent's cursor through).
	// count <= 0 means 100. The Redis provider runs one SCAN with COUNT
	// count, which bounds the server's work per call, so a page may hold
	// fewer keys than count, none while the cursor is not empty, or more,
	// and a key may be returned more than once. For the memory provider
	// count is the page size: it returns at most count keys, in the byte
	// order of their stored names, each once per iteration, and walks
	// every entry on each call. A key that exists during the whole
	// iteration is returned; a key added or removed meanwhile may or may
	// not be.
	ListKeys(ctx context.Context, pattern, cursor string, count int) (keys []string, next string, err error)

	// IsLocal returns true when the cache lives in this process only.
	IsLocal() bool

	// Publish sends message to every current subscriber of channel. It
	// never waits for a subscriber: a memory subscriber whose buffer of
	// 100 undelivered messages is full misses the message,
	// and a Redis subscriber is subject to the go-redis channel policy
	// (delivery waits up to one minute, then the message is dropped). A
	// Redis Publish also fails when ctx is done or the server is unreachable.
	Publish(ctx context.Context, channel, message string) error
	// Subscribe registers a subscriber for channel; call Close on the result
	// when done. A message published after Subscribe returns is delivered
	// to the new subscriber (Redis confirms the subscription with the
	// server before returning; the wait ends when ctx is done, returning
	// ctx.Err() through ReceiveMessage; otherwise connecting is bounded by
	// the go-redis dial timeout and the confirmation by 10 seconds).
	// Subscribe never returns nil: when the subscription could not be
	// established, or the provider is closed, the returned
	// Subscription reports the error from ReceiveMessage and its Close is
	// a no-op.
	Subscribe(ctx context.Context, channel string) Subscription
}

// checkTarget returns an error when a value cannot be decoded into v, which
// must be a non-nil pointer.
func checkTarget(v any) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return &json.InvalidUnmarshalError{Type: reflect.TypeOf(v)}
	}
	return nil
}

// absentTTL returns ttl for SetIfAbsent rounded up to the millisecond, the
// resolution of Redis, or an error when it is not positive.
func absentTTL(ttl time.Duration) (time.Duration, error) {
	if ttl <= 0 {
		return 0, errors.Errorf("ttl must be positive: %s", ttl)
	}
	if rest := ttl % time.Millisecond; rest > 0 && ttl <= math.MaxInt64-time.Millisecond {
		ttl += time.Millisecond - rest
	}
	return ttl, nil
}

// GetOrSet decodes the cached value for key into value (a non-nil pointer).
// On a miss it calls getter, which must return a pointer, and copies the
// pointed-to result into value. A successful result is also stored with the
// provider's default TTL (Set with ttl 0). A cache write failure is returned
// without changing value. Interface destinations are unsupported on a miss
// because providers cannot reliably restore the getter's concrete type.
// Concurrent misses may call getter more than once.
// Errors other than a miss are returned as-is.
func GetOrSet(ctx context.Context, p Provider, key string, value any, getter func() (any, error)) error {
	rv := reflect.ValueOf(value)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return &json.InvalidUnmarshalError{Type: reflect.TypeOf(value)}
	}

	err := p.Get(ctx, key, value)
	if err == nil || !IsNotFoundError(err) {
		return err
	}
	if rv.Elem().Kind() == reflect.Interface {
		return errors.New("cache miss requires a concrete destination type")
	}
	if getter == nil {
		return errors.New("getter is nil")
	}

	res, err := getter()
	if err != nil {
		return err
	}
	result := reflect.ValueOf(res)
	if result.Kind() != reflect.Pointer || result.IsNil() {
		return &json.InvalidUnmarshalError{Type: reflect.TypeOf(res)}
	}
	result = result.Elem()
	if result.Kind() == reflect.Interface {
		if result.IsNil() {
			return errors.New("getter returned nil value")
		}
		result = result.Elem()
	}
	target := rv.Elem()
	if !result.Type().AssignableTo(target.Type()) {
		return errors.Errorf("getter returned %s, cannot assign to %s", result.Type(), target.Type())
	}
	if !result.CanInterface() {
		return errors.Errorf("getter result of type %s cannot be cached", result.Type())
	}
	if err := p.Set(ctx, key, result.Interface(), 0); err != nil {
		return errors.Wrapf(err, "failed to cache key %s", key)
	}
	target.Set(result)
	return nil
}

// ErrNotFound is returned by Get for a missing or expired key.
var ErrNotFound = errors.New("not found")

// ErrClosed is returned by Subscription.ReceiveMessage after Close or after
// the provider was closed, discarding buffered messages, and by the failed
// subscription that Subscribe returns during or after the provider's Close.
var ErrClosed = errors.New("subscription closed")

// failedSub is returned by Subscribe when the subscription could not be
// established; it holds no resources.
type failedSub struct {
	err error
}

// closedSub is the failed subscription returned by Subscribe during or
// after the provider's Close.
func closedSub(channel string) *failedSub {
	return &failedSub{
		err: errors.Wrapf(ErrClosed, "failed to subscribe to channel %s: provider closed", channel),
	}
}

// Close is a no-op: nothing was established.
func (s *failedSub) Close() error {
	return nil
}

// ReceiveMessage returns the subscribe error.
func (s *failedSub) ReceiveMessage(_ context.Context) (string, error) {
	return "", s.err
}

// IsNotFoundError reports whether err is or wraps ErrNotFound.
func IsNotFoundError(err error) bool {
	return errors.Is(err, ErrNotFound)
}
