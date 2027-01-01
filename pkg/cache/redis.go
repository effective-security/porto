package cache

import (
	"cmp"
	"context"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/internal/redisurl"
	"github.com/effective-security/porto/pkg/tlsconfig"
	"github.com/redis/go-redis/v9"
	"github.com/redis/go-redis/v9/maintnotifications"
)

// subscribeTimeout bounds the wait for the server's subscription
// confirmation in Subscribe when ctx has no earlier deadline.
const subscribeTimeout = 10 * time.Second

// RedisOption customizes NewRedisProvider.
type RedisOption func(*redisOptions)

type redisOptions struct {
	// tlsFileReader reads the files of ClientTLS; nil is os.ReadFile
	tlsFileReader tlsconfig.FileReader
}

// WithTLSFileReader reads the files of RedisConfig.ClientTLS with reader in
// place of os.ReadFile; see tlsconfig.WithFileReader.
func WithTLSFileReader(reader tlsconfig.FileReader) RedisOption {
	return func(o *redisOptions) {
		o.tlsFileReader = reader
	}
}

type redisProv struct {
	ns     namespace
	cfg    RedisConfig
	client *redis.Client
	// once sends each command at most once, where client repeats one whose
	// reply was lost: for GETDEL and SET NX, whose second run would answer
	// for the first. It connects when it is first used.
	once *redis.Client

	// mu guards subs and closed, so that Subscribe cannot register a
	// subscription that a concurrent Close would miss.
	mu sync.Mutex
	// subs holds the live subscriptions so that Close can release them
	// before the client is closed.
	subs   map[*rsub]struct{}
	closed bool
}

// NewRedisProvider returns a Provider backed by Redis. cfg.Server is parsed
// with redis.ParseURL, and the error for an address that is refused repeats
// nothing of it, since it may embed a password; cfg.ClientTLS files (if set)
// configure TLS and cfg.Password overrides the URL credentials. An empty
// prefix becomes "/"; a zero cfg.TTL becomes 1h. Maintenance notifications
// are disabled. The connection is established lazily, so an address where no
// Redis listens only fails later. CheckRedis checks cfg alone.
func NewRedisProvider(cfg RedisConfig, prefix string, opts ...RedisOption) (Provider, error) {
	options, err := clientOptions(cfg, opts)
	if err != nil {
		return nil, err
	}

	if cfg.TTL == 0 {
		cfg.TTL = time.Hour
	}
	prov := &redisProv{
		ns:     newNamespace(cmp.Or(prefix, "/")),
		cfg:    cfg,
		client: redis.NewClient(options),
		subs:   make(map[*rsub]struct{}),
	}
	// NewClient copied the options
	options.MaxRetries = -1
	options.MinIdleConns = 0
	options.PipelinePoolSize = -1 // no pool: it runs no pipelines
	prov.once = redis.NewClient(options)

	return prov, nil
}

// CheckRedis reports whether NewRedisProvider would refuse cfg, with the same
// error, for a dry run of a service: the address with the options of its URL,
// and the files and the version of cfg.ClientTLS. It builds no client, which
// with min_idle_conns connects as soon as it is built, so it does not tell
// whether a Redis is there. Pass the options of NewRedisProvider.
func CheckRedis(cfg RedisConfig, opts ...RedisOption) error {
	_, err := clientOptions(cfg, opts)
	return err
}

// clientOptions returns the options of the client for cfg.
func clientOptions(cfg RedisConfig, opts []RedisOption) (*redis.Options, error) {
	var ro redisOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&ro)
		}
	}
	options, err := redisurl.Parse(cfg.Server)
	if err != nil {
		return nil, err
	}
	if cfg.ClientTLS != nil {
		options.TLSConfig, err = cfg.ClientTLS.Config(tlsconfig.WithFileReader(ro.tlsFileReader))
		if err != nil {
			return nil, errors.WithMessage(err, "client_tls")
		}
	}
	if cfg.Password != "" {
		options.Username = cfg.User
		options.Password = cfg.Password
	}
	options.MaintNotificationsConfig = &maintnotifications.Config{
		Mode: maintnotifications.ModeDisabled,
	}
	return options, nil
}

// Close closes every live subscription, then the client. A pending
// ReceiveMessage returns ErrClosed, buffered messages are discarded and a
// Subscribe during or after Close returns a failed subscription reporting
// ErrClosed.
// It is rare to Close a Client, as the Client is meant to be long-lived and shared between many goroutines.
func (p *redisProv) Close() error {
	p.mu.Lock()
	p.closed = true
	subs := slices.Collect(maps.Keys(p.subs))
	p.subs = nil
	p.mu.Unlock()

	var err error
	for _, s := range subs {
		if cerr := s.Close(); cerr != nil {
			err = errors.CombineErrors(err, cerr)
		}
	}
	for _, client := range []*redis.Client{p.client, p.once} {
		if cerr := client.Close(); cerr != nil {
			err = errors.CombineErrors(err, errors.WithMessage(cerr, "failed to close redis client"))
		}
	}
	return err
}

// isClosed reports whether Close was called.
func (p *redisProv) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}

// register adds s to the live subscriptions; it reports false when the
// provider is closed, in which case the caller releases s.
func (p *redisProv) register(s *rsub) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return false
	}
	p.subs[s] = struct{}{}
	return true
}

// unregister removes s from the live subscriptions.
func (p *redisProv) unregister(s *rsub) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.subs, s)
}

// IsLocal returns true, if cache is local
func (p *redisProv) IsLocal() bool {
	return false
}

// Set data
func (p *redisProv) Set(ctx context.Context, key string, v any, ttl time.Duration) error {
	if ttl == 0 {
		ttl = p.cfg.TTL
	}

	var value any
	switch t := v.(type) {
	case string:
		value = t
	case []byte:
		value = t
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return errors.Wrapf(err, "failed to marshal value: %s", key)
		}
		value = string(b)
	}

	k := p.ns.key(key)
	err := p.client.Set(ctx, k, value, ttl).Err()
	if err != nil {
		return errors.Wrapf(err, "failed to set key: %s", k)
	}
	return nil
}

// SetIfAbsent stores key when it is absent or expired, with SET NX
func (p *redisProv) SetIfAbsent(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	ttl, err := absentTTL(ttl)
	if err != nil {
		return false, err
	}
	k := p.ns.key(key)
	stored, err := p.once.SetNX(ctx, k, presentValue, ttl).Result()
	if err != nil {
		return false, errors.Wrapf(err, "failed to set key: %s", k)
	}
	return stored, nil
}

// Get data
func (p *redisProv) Get(ctx context.Context, key string, v any) error {
	if err := checkTarget(v); err != nil {
		return err
	}
	k := p.ns.key(key)
	val, err := p.client.Get(ctx, k).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return errors.WithStack(ErrNotFound)
		}
		return errors.Wrapf(err, "failed to get key: %s", k)
	}
	if err = decodeValue(val, v); err != nil {
		return errors.Wrapf(err, "failed to unmarshal value: %s", k)
	}
	return nil
}

// GetAndDelete takes the entry of key, with GETDEL
func (p *redisProv) GetAndDelete(ctx context.Context, key string, v any) error {
	// before the entry is removed
	if err := checkTarget(v); err != nil {
		return err
	}
	// the errors do not name the key, which can be the secret: a one-time code
	k := p.ns.key(key)
	val, err := p.once.GetDel(ctx, k).Result()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return errors.WithStack(ErrNotFound)
		}
		return errors.WithMessage(withoutKey(err, k), "failed to get and delete key")
	}
	if err = decodeValue(val, v); err != nil {
		return errors.WithMessage(err, "failed to unmarshal value")
	}
	return nil
}

const (
	// replyArgs starts the part of an unknown command reply that repeats the
	// arguments, which the server may cut or escape.
	replyArgs = ", with args"
	// redactedKey replaces a key in an error reply.
	redactedKey = "[REDACTED]"
)

// withoutKey returns err, or a new error without k, the stored name of the
// key, when err is an error reply of the server that repeats the arguments of
// the command. Other errors are of the connection and do not have it.
func withoutKey(err error, k string) error {
	var reply redis.Error
	if !errors.As(err, &reply) {
		return err
	}
	text := reply.Error()
	msg, _, _ := strings.Cut(text, replyArgs)
	msg = strings.ReplaceAll(msg, k, redactedKey)
	if msg == text {
		return err
	}
	return errors.New(msg)
}

// decodeValue decodes the stored value val into v: as it is into a string or
// a byte slice, which Set stores raw, and from JSON otherwise.
func decodeValue(val string, v any) error {
	switch t := v.(type) {
	case *string:
		*t = val
	case *[]byte:
		*t = []byte(val)
	default:
		return json.Unmarshal([]byte(val), v)
	}
	return nil
}

// Delete data
func (p *redisProv) Delete(ctx context.Context, keys ...string) error {
	if len(keys) == 0 {
		return nil
	}
	pkeys := make([]string, 0, len(keys))
	for _, key := range keys {
		pkeys = append(pkeys, p.ns.key(key))
	}
	err := p.client.Del(ctx, pkeys...).Err()
	if err != nil {
		return errors.Wrapf(err, "failed to delete key")
	}
	return nil
}

// CleanExpired data
func (p *redisProv) CleanExpired(_ context.Context) {
	// redis exires keys
}

// Keys returns the keys, relative to the provider, that Redis KEYS matches
// with the Redis glob pattern.
// This method should be used mostly for testing, as in prod many keys maybe returned
func (p *redisProv) Keys(ctx context.Context, pattern string) ([]string, error) {
	list, err := p.client.Keys(ctx, p.ns.pattern(pattern)).Result()
	if err != nil {
		return nil, errors.Wrapf(err, "failed to list keys: %s", pattern)
	}
	keys := make([]string, 0, len(list))
	for _, name := range list {
		if rel, ok := p.ns.listed(pattern, name); ok {
			keys = append(keys, rel)
		}
	}
	return keys, nil
}

// ListKeys runs one SCAN from cursor with the Redis glob pattern and COUNT
// count, and returns the keys it found, relative to the provider, as Keys
// lists them. The cursor is the decimal SCAN cursor, "" for the first page
// and for the end of the iteration.
func (p *redisProv) ListKeys(ctx context.Context, pattern, cursor string, count int) ([]string, string, error) {
	var start uint64
	if cursor != "" {
		var err error
		start, err = strconv.ParseUint(cursor, 10, 64)
		if err != nil {
			return nil, "", errors.WithMessage(err, "invalid cursor")
		}
	}
	if count <= 0 {
		count = defaultListCount
	}

	list, next, err := p.client.Scan(ctx, start, p.ns.pattern(pattern), int64(count)).Result()
	if err != nil {
		return nil, "", errors.Wrapf(err, "failed to scan keys: %s", pattern)
	}
	keys := make([]string, 0, len(list))
	for _, name := range list {
		if rel, ok := p.ns.listed(pattern, name); ok {
			keys = append(keys, rel)
		}
	}
	nextCursor := ""
	if next != 0 {
		nextCursor = strconv.FormatUint(next, 10)
	}
	return keys, nextCursor, nil
}

// Publish publishes message to channel. Redis never waits for subscribers.
func (p *redisProv) Publish(ctx context.Context, channel, message string) error {
	err := p.client.Publish(ctx, channel, message).Err()
	if err != nil {
		return errors.Wrapf(err, "failed to publish to channel %s", channel)
	}
	return nil
}

// Subscribe subscribes to channel and waits for the server to confirm the
// subscription, so a message published after Subscribe returns is
// delivered. The wait ends when ctx is done; otherwise connecting is
// bounded by the go-redis DialTimeout (attempted at most twice) and the
// confirmation read by subscribeTimeout. On failure the returned
// Subscription reports the error from ReceiveMessage: ErrClosed when the
// provider was closed before or during the wait.
func (p *redisProv) Subscribe(ctx context.Context, channel string) Subscription {
	if p.isClosed() {
		return closedSub(channel)
	}
	// go-redis writes SUBSCRIBE eagerly and records the channel afterwards,
	// even when the write failed. A failed write reconnects at once and
	// resubscribes only the channels recorded so far, so that connection
	// may have nothing subscribed and the confirmation below times out into
	// a failedSub; when that reconnect failed as well, the confirmation
	// read dials again and resubscribes from the recorded set, so it can
	// still succeed.
	ps := p.client.Subscribe(ctx, channel)
	if p.isClosed() {
		// Close may have run while go-redis set up the connection, which the
		// client does not track until it is ready, so Close may not have
		// closed it
		sub := closedSub(channel)
		if cerr := closePubSub(ps); cerr != nil {
			sub.err = errors.CombineErrors(sub.err, cerr)
		}
		return sub
	}
	err := confirmSubscription(ctx, ps)
	if err != nil {
		if cerr := closePubSub(ps); cerr != nil {
			err = errors.CombineErrors(err, cerr)
		}
		if p.isClosed() {
			// Close broke the connection that awaited the confirmation:
			// report the closed provider, keeping the go-redis error
			sub := closedSub(channel)
			sub.err = errors.WithSecondaryError(sub.err, err)
			return sub
		}
		return &failedSub{
			err: errors.Wrapf(err, "failed to subscribe to channel %s", channel),
		}
	}
	s := &rsub{
		prov: p,
		ps:   ps,
		// go-redis reads on its own goroutine, reconnects and resubscribes
		// after connection loss, and drops a message after waiting one
		// minute for a full channel.
		ch:   ps.Channel(redis.WithChannelSize(subscriberBufferSize)),
		done: make(chan struct{}),
	}
	if !p.register(s) {
		// Close ran meanwhile and could not see s: release its goroutines
		sub := closedSub(channel)
		if cerr := s.Close(); cerr != nil {
			sub.err = errors.CombineErrors(sub.err, cerr)
		}
		return sub
	}
	return s
}

// confirmSubscription waits for the server's reply to SUBSCRIBE. go-redis
// bounds the read by the ctx deadline and subscribeTimeout but does not
// watch ctx.Done, so a cancellation closes ps to unblock the read; the
// reader goroutine always exits within that bound.
func confirmSubscription(ctx context.Context, ps *redis.PubSub) error {
	confirmed := make(chan error, 1)
	go func() {
		reply, err := ps.ReceiveTimeout(ctx, subscribeTimeout)
		if err == nil {
			if _, ok := reply.(*redis.Subscription); !ok {
				err = errors.Errorf("unexpected reply %T", reply)
			}
		}
		confirmed <- err
	}()

	select {
	case err := <-confirmed:
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			// keep the go-redis error as a secondary diagnostic
			return errors.WithSecondaryError(errors.WithStack(ctx.Err()), err)
		}
		if deadline, ok := ctx.Deadline(); ok && !time.Now().Before(deadline) {
			// the socket deadline derived from ctx fired before ctx's timer
			return errors.WithSecondaryError(errors.WithStack(context.DeadlineExceeded), err)
		}
		return err
	case <-ctx.Done():
		err := errors.WithStack(ctx.Err())
		if cerr := closePubSub(ps); cerr != nil {
			err = errors.CombineErrors(err, cerr)
		}
		if rerr := <-confirmed; rerr != nil {
			err = errors.WithSecondaryError(err, rerr)
		}
		return err
	}
}

// closePubSub closes ps; a second close is not an error.
func closePubSub(ps *redis.PubSub) error {
	err := ps.Close()
	if err != nil && !errors.Is(err, redis.ErrClosed) {
		return errors.WithMessage(err, "failed to close subscription")
	}
	return nil
}

type rsub struct {
	prov *redisProv
	ps   *redis.PubSub
	// ch is fed by the go-redis reader goroutine, which closes it when the
	// client was closed.
	ch <-chan *redis.Message
	// done is closed by Close to unblock ReceiveMessage; the provider's
	// Close closes it too.
	done      chan struct{}
	closeOnce sync.Once
}

// Close closes the Redis subscription and stops its go-redis goroutines; it
// is idempotent and unblocks a pending ReceiveMessage with ErrClosed.
func (s *rsub) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.done)
		s.prov.unregister(s)
		err = closePubSub(s.ps)
		// The go-redis reader may be blocked sending into the full channel
		// and only watches its one-minute send timeout, not Close. Draining
		// unblocks it; it then observes the closed PubSub and closes ch,
		// which ends this goroutine.
		go func() {
			for range s.ch { // drain until the reader closes ch
			}
		}()
	})
	return err
}

// ReceiveMessage returns the next message, ctx.Err() when ctx is done or
// ErrClosed after Close or after the provider was closed. Connection loss
// is not reported: go-redis reconnects and resubscribes in the background.
func (s *rsub) ReceiveMessage(ctx context.Context) (string, error) {
	select {
	case <-s.done:
		return "", errors.WithStack(ErrClosed)
	default:
	}
	select {
	case msg, ok := <-s.ch:
		if !ok {
			// the reader stopped because the client was closed without the
			// provider's Close (which closes done first): release the
			// health-check goroutine, which only Close stops
			return "", errors.CombineErrors(errors.WithStack(ErrClosed), s.Close())
		}
		select {
		case <-s.done:
			// Close raced the delivery: buffered messages are discarded
			return "", errors.WithStack(ErrClosed)
		default:
			return msg.Payload, nil
		}
	case <-s.done:
		return "", errors.WithStack(ErrClosed)
	case <-ctx.Done():
		return "", errors.WithStack(ctx.Err())
	}
}
