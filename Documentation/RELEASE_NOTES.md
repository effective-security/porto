# RELEASE NOTES (current batch)

## Major fixes

- `gserver` rate limiting covers every protocol on every listener and is
  observable like other responses:
  - A limited REST request (HTTP 429) now goes through correlation, request
    metrics and the request logger, so it carries `X-Correlation-ID` and
    is an access-log line whose `remote` is the client IP the default
    limiter keys on (tollbooth groups an IPv6 client by its /64 prefix).
  - gRPC and gRPC-Web calls are limited by gRPC interceptors that share the
    listener's buckets. A limited call returns `ResourceExhausted` instead
    of HTTP 429, which gRPC clients saw as `Unavailable`. It is logged and
    counted in the gRPC metrics instead of the HTTP metrics, and gRPC-Web
    rejections keep their CORS headers.
  - Plaintext (h2c) gRPC, which cmux routes past the HTTP handler, is now
    rate limited.
  - A unary call draws its token before request validation, so requests
    that fail `Validate` no longer skip the limiter. They are now logged
    and counted in the gRPC metrics (P-099). A panic in `Validate` still
    fails the call with `Internal`, and is now logged and counted too.
  - Callers on a Unix socket have no client IP and are no longer limited
    by the default key; REST callers, and gRPC callers on `unixs://`, used
    to share one bucket. Set `headers_ip_lookups` without `RemoteAddr`
    when a proxy on the socket overwrites the forwarding headers;
    `RemoteAddr` keys every socket caller as `@`.
  - New `rate_limit.log_rejections`: logs one WARNING line per rejection
    with the limiter key, the socket peer, the User-Agent and the
    forwarding headers. Use it to check that a load balancer's client IP,
    and not its internal address, is the key.
- `gserver` gRPC and gRPC-Web log lines now report the caller (P-105). The
  log interceptor runs before identity extraction and read an empty
  request context, so every line had `"remote":""` and the
  `rpc_requests_role` metric labelled every call `guest`. Identity now
  hands its result back to the log interceptor: `remote` is the client IP
  resolved under `trusted_proxy_cidrs` and the metric carries the caller's
  role. A call rejected before or by identity (rate limit, validation, a
  bad credential) is logged with the same client IP and counted as
  `guest`. The gRPC `API_ERROR` and `INTERNAL_ERROR` lines now have
  `remote` too.
- `pkg/revocation` no longer runs Redis `KEYS` when it refreshes its
  snapshot of revoked token IDs (every 5 minutes per process, on the
  first `Validate` after the snapshot is stale). `KEYS` blocks the Redis
  server while it walks the whole keyspace. The reload now pages through
  `/revoked/*` with `cache.Provider.ListKeys`, one `SCAN` with
  `COUNT 1000` per call, until the iteration ends. A failed page fails
  the reload and keeps the previous snapshot, as a failed `KEYS` did.
- `pkg/revocation` finds a revoked token whatever its claims hold (P-112). A
  token with a `/` in its `jti`, a `jti` of `.` or `..`, or a `sub` with `..`
  that leaves `/revoked/` was stored under a key that a reload did not read
  back as its ID, so only the process that revoked the token refused it. Such
  a claim is now stored as `porto-sha256:` and its SHA-256. The keys of other
  tokens do not change, except those with a `/` in `sub`, which are found
  under either key.
  Tokens of the first kind that an earlier version revoked have to be revoked
  again.
- `authz.New`, and so `gserver.Start`, returns an error for a path in
  `allow`, `allow_any` or `allow_any_role` that does not start with `/`
  (P-113). It panicked, except for `allow_any_exact`. The methods of
  `Provider` still panic.
- `gserver.Start` returns an error for a nil `Config`, where it panicked, and
  refuses a listen address without a port, or with one over 65535, before it
  opens any address. It also refuses one that is not of the form
  `scheme://host:port`: with `http:/127.0.0.1:8080` the server listened on
  every interface, on a port that the system chose, and with an empty entry
  too. Use `http://` or `http://:0` to ask for that. The errors name the entry
  by its index in `listen_urls` and do not repeat it, since a URL can have
  credentials; the texts for an `https` address without `server_tls` and for
  an unsupported scheme are new. The error of the system for an address that
  cannot be opened still has its host and port, or the path of its socket.
- `cache.NewRedisProvider` and `redisclient.New` return an error for a pool
  option of the address that does not fit an int32, such as
  `pool_size=9223372036854775807`, for which go-redis panics (P-114).
- The error of both for an address that is refused repeats no part of it
  (P-114). A password that is not escaped as a URL needs is parsed as the
  port, the path or an option, and the error repeated it. The texts change:
  `invalid redis address: it is not a valid URL`, and others that name the
  part or the option.

## Breaking changes (authorization of escaped slashes)

- **An HTTP path with an escaped slash (`%2F`) needs the permission of both
  its readings** (P-107). `restserver/authz` applied `allow`, `allow_any` and
  `allow_any_role` to the decoded path only, so with `allow_any: /docs` a
  guest could send `/docs%2Findex`, which `http.ServeMux` serves as one
  segment with another handler. The rule for the path as segments must now
  allow the request too. Requests are only refused, never newly allowed.
  - Not affected: an escaped slash below the path of a rule, such as
    `/v1/files/a%2Fb` under `/v1/files`, unless a more specific rule covers
    the decoded path, which applies as before.
  - A client that escapes the separators of a path, such as
    `/v1%2Ffiles/a`, now gets 401 or 403 unless the parent path allows it
    too. This includes `restserver` and `gserver`, whose router uses the
    decoded path and was not exposed.

## Breaking changes (tokens that cannot be checked, token parser)

- **A revocation list that cannot be read is HTTP 503, not 401** (P-108).
  `pkg/revocation` returned an error without a type both for a revoked token
  and for a cache that does not answer, so during an outage of the cache
  `gserver` answered good tokens with 401 `invalid identity`, or took their
  callers for guests, and clients signed in again. `Validate` now returns
  `revocation.ErrRevoked` for a revoked token, and an `*httperror.Error` with
  HTTP 503 `unavailable` (gRPC `Unavailable`) when the cache fails. No token
  is accepted in either case.
  - `gserver/roles` returns such a 503 of the token parser with and without
    `strict`, for `jwt`, `jwt_dpop` and the auth cookie, and does not fall back
    to the client certificate or to guest. During the outage a request that
    carries a token gets 503 also on a path that a guest may use; list the
    paths that must keep working in `skip_auth` (HTTP only). Other failures of
    a token are answered as before.
  - The same holds for a DPoP replay store (`WithDPoPReplayCache`) that fails
    to record a proof (P-110): 503 `unable to check DPoP proof`, in place of
    401 or guest. The request has to be sent again with a new proof. A proof
    that was used before is still 401.
  - Requests that wait for a shared scan of the revoked tokens no longer fail
    when the client of the request that started it goes away (P-111): one of
    them scans again. A waiting request now returns when its own context
    ends, and a scan that panics no longer blocks every request after it.
  - Code that compares the text of the error of `Validate` with the one of the
    cache must use `errors.Is`, which finds the cache error as the cause.
- **`gserver.Start` fails when the token parser cannot be built** (P-109).
  With an `identity_map` it asked the container for `jwt.Parser` always, and
  logged an error of its constructor as `jwt.Parser not provided`. It now asks
  only when `jwt` or `jwt_dpop` is enabled, and returns the error as
  `identity_map: unable to get the token parser: ...`, in place of
  `jwt: JWT parser is required`. A listener without a token method no longer
  builds the parser and what the parser depends on.

## Breaking changes (cache, DPoP, conflict errors)

- **`cache.Provider` has two new methods**, `SetIfAbsent(ctx, key, ttl) (bool,
  error)` and `GetAndDelete(ctx, key, v) error`. Other implementations must
  add them and generated mocks must be generated again.
- **`ClientTLS` is `*tlsconfig.ClientTLS`** in `cache.RedisConfig` and
  `redisclient.Config`; it was `*gserver.TLSInfo`, which linked the server
  into every cache user. Replace the type where you build the configuration
  in Go. The YAML keys `cert`, `key`, `trusted_ca` and `min_version` do not
  change. The other keys of a server (`client_ca`, `crl`, `ocsp`,
  `cipher_suites`, `client_cert_auth`) never had an effect there; a strict
  decoder now rejects them. The type is also the one to use for the TLS
  settings of your own clients. Errors of these settings now start with
  `client_tls` (`redis: client_tls` in `redisclient`).
- **A failed precondition stays HTTP 409 over gRPC.** An `*httperror.Error`
  with the code `conflict` and the gRPC code `FailedPrecondition` reached Go
  gRPC clients as 400 `bad_request`; `NewFromPb`, `Wrap` and `Status` now
  restore 409 `conflict`. A `FailedPrecondition` without that code detail is
  still 400. `Wrap` keeps the gRPC code of the error it wraps instead of
  deriving it from the error code, so a service that forwards an error sends
  the code it received. `Wrap` also finds a gRPC status behind wrappers such
  as `errors.WithMessage`: the error keeps the status, code and message it was
  received with, where it became a 500 `unexpected` with the whole error text.
- **DPoP checks the access token before the proof.** A request with an
  invalid token and an invalid proof now reports the token. A token without
  `cnf.jkt` is refused as `dpop: the access token is not bound to a key`, and
  a proof with another key as `dpop: proof key does not match cnf.jkt`.
- A DPoP proof with an `ath` claim that is not the hash of the access token,
  also an empty or null one, is refused without `require_ath` too. It is not
  recorded as used.

## Breaking changes (xpki v2)

porto now depends on `github.com/effective-security/xpki/v2` v2.1.350
(was `github.com/effective-security/xpki` v1.1.322); see xpki's
`Documentation/RELEASE_NOTES_2.0.md`. porto's own API is unchanged apart
from the xpki import path of the types it exposes.

- **Consumers move all their xpki imports to v2 with this release.**
  porto's exported API uses xpki types: `jwt.Parser`, `jwt.Signer`,
  `jwt.MapClaims` and `jwt.Revocation` in `gserver`, `gserver/roles`,
  `xhttp/identity`, `pkg/revocation` and `tests/mockappcontainer`, and
  `dpop.Signer` in `gserver/credentials`. v1 and v2 types are different
  types: code that passes a v1 value does not compile, and `gserver`, which
  resolves `jwt.Parser` from its dig container by type, does not find a v1
  parser an application provided (a runtime error, not a build error).
  Rewrite the imports as xpki's release notes say
  (`s#"github.com/effective-security/xpki/#"github.com/effective-security/xpki/v2/#`),
  then fix the v2 API changes the compiler reports, for example
  `jwt.NewProvider(ctx, cfg, crypto)` and `jwt.LoadProvider(ctx, file, crypto)`.
- **DPoP proofs are signed under the request context.** xpki v2 signs
  through `cryptoprov.SignContext`, which checks the context first.
  `retriable.Client.Do` signs with the request context and
  `gserver/credentials` `GetRequestMetadata` with the RPC context, so a
  canceled or expired context now fails at signing, before the request is
  sent: `Client.Do` returns `failed to sign DPoP: context canceled` (still
  `errors.Is(err, context.Canceled)`) where it returned the transport's
  context error. A KMS or PKCS#11 DPoP key is bounded by the same context.
- **JWKS keys expire.** A `jwt.Parser` an application builds with
  `jwt.NewParser` and a `jwks_uri` fetches the document again when its cache
  lifetime ends (1 hour at most by default) and stops accepting keys the
  issuer removed; when the endpoint cannot be reached it keeps the expired
  keys for 24 hours, then rejects every token until a fetch succeeds. A
  service that cannot reach its `jwks_uri` that often sets
  `jwks_client.max_cache_ttl` and `stale_if_error`, or a static `jwks`.

## Breaking changes (log fields and metric labels)

Log lines now use one name for each value: `remote` for the resolved
client IP, `peer` for the socket address (host:port), `agent` for the
User-Agent. Update log queries and dashboards that use the old names:

- gRPC log lines (`func=logRequest`, including `slow_request`): `ua` is
  now `agent`, and a call without a User-Agent logs `no-agent`, as REST
  does. `logger_skip_paths` still matches gRPC calls against the
  User-Agent as sent, so which calls are skipped (and get no gRPC
  metrics) is unchanged.
- `xhttp/identity` rejection lines: the HTTP `identityMapper` WARNING
  logs `remote` instead of `ip`; the gRPC `access_denied` WARNING now has
  `remote`.
- `gserver` `cors_not_allowed` and `debug_logs` lines: `remote` is now the
  resolved client IP instead of the socket address, which moves to
  `peer`, and `agent` is `no-agent` when the User-Agent is missing. The
  `pkg/transport` `set_keepalive` DEBUG line logs `peer` instead of
  `remote`.
- `rpc_requests_role` (`GRPCReqByRole`) counts calls under the caller's
  role instead of `guest`.

## Breaking changes (client IP type)

- `xhttp/identity.ClientIPFromRequest` and `ClientIPFromGRPC` return
  `netip.Addr` instead of `string`, so callers that need the address (a
  prefix check, a location lookup) no longer parse it back. A caller
  without an IP peer (no `RemoteAddr`, a Unix socket peer, a gRPC call
  without a peer) gets the zero `Addr`. Format the result with the new
  `identity.IPString`, which returns "" for it as before;
  `netip.Addr.String` returns "invalid IP".
- `identity.Context` (implemented by `RequestContext`) has a new
  `ClientAddr() netip.Addr`; `ClientIP()` still returns the string, ""
  when unknown. Other implementations of `Context` must add the method.
- Log field `remote` for a caller on a Unix socket is now empty instead
  of `@` (`"remote":""` in JSON; the text formatter omits it) in the REST
  access line, the gRPC lines, the `cors_not_allowed` and `debug_logs`
  lines and the `xhttp/identity` WARNING lines. `peer` still shows the
  socket address where it is logged.
- `identity.WithTestIdentity` also sets `ClientAddr`, and `FromRequest` no
  longer rewrites a context stored by `NewContextHandler` or the gRPC
  interceptors, so concurrent `FromRequest` calls in a handler are
  race-free for callers without a client IP or User-Agent.

## Breaking changes (cache key listing)

- `cache.Provider` has a new method `ListKeys(ctx, pattern, cursor,
  count) (keys, next, err)`. Implementations of `Provider` outside this
  module must add it; the memory, Redis and proxy providers implement it.
- `cache.Provider.Keys` is deprecated: on Redis it runs `KEYS`, which
  blocks the server for the whole keyspace and returns every match at
  once. It still works unchanged; `golangci-lint` (staticcheck SA1019)
  now reports its callers. Replace `keys, err := p.Keys(ctx, "user:*")`
  with a loop that stops when the returned cursor is empty:

```go
cursor := ""
for {
	keys, next, err := p.ListKeys(ctx, "user:*", cursor, 100)
	if err != nil {
		return err
	}
	for _, key := range keys {
		handle(key) // on Redis a page may be empty or repeat a key
	}
	if next == "" {
		break
	}
	cursor = next
}
```

## New features

- DPoP replay detection: `gserver.WithDPoPReplayCache` (and
  `roles.WithReplayCache`) refuses a proof that was used before, over REST,
  gRPC and gRPC-Web. Off by default. A `cache.Provider` is a
  `dpop.ReplayStore`, so instances that share a Redis refuse each other's
  proofs: pass `dpop.NewSharedReplayCache(provider,
  dpop.SharedReplayCacheConfig{})`. Only proofs bound to a valid access token
  are recorded, and a store that fails refuses the proof with HTTP 503. Go's HTTP transport
  may resend an idempotent request, with the same proof, when a reused
  connection breaks; if the server processed the first copy, the second is
  refused and the caller has to repeat the call.
- `jwt_dpop.require_ath` refuses a DPoP proof without the hash of the access
  token. `pkg/retriable` and `gserver/credentials` now always send it: upgrade
  the clients first, then set it.
- `jwt_dpop.external_url` is the origin DPoP proofs must name, in place of the
  scheme and host of the request, for a server behind a proxy or on plain
  HTTP. Proofs for another host name are refused.
- `cache.Provider.SetIfAbsent` marks a key for one caller until the ttl ends.
- `cache.JoinKey(parts...)` joins the parts of a cache key and returns an
  error for a part that is empty, is `.` or `..`, or has a `/`. Use it for a
  part that comes from a request, with `cache.Provider` and with
  `pkg/redisclient`: `..` cannot leave the prefix of a provider, but inside it
  `code/` followed by the input `../session/1` is the key `session/1`. The
  cleaning of keys does not change.
- `cache.Provider.GetAndDelete` reads and removes an entry in one operation,
  so that only one of concurrent callers gets it, such as a one-time code. It
  needs Redis 6.2 or later (`GETDEL`). The Redis provider does not repeat a
  `GetAndDelete` or a `SetIfAbsent` whose reply was lost, as it does other
  calls: the call fails, where the second one would answer that the entry is
  gone, or that the key is taken. It uses a second connection pool for them,
  which connects on the first call.
- `httperror.FailedPrecondition` builds an HTTP 409 `conflict` with the gRPC
  code `FailedPrecondition`.
- `allow_any_exact` in `restserver/authz` (`Provider.AllowAnyExact`) allows
  anyone one path without its children, over HTTP and gRPC: use it instead of
  `allow_any: /` to serve an index page. The comparison is literal, an
  escaped slash (`%2F`) is not a separator, and it wins over the other rules
  for that path.
- `tlsconfig.ClientTLS` holds the TLS settings of a client configuration and
  builds the `tls.Config`.
- `tlsconfig.WithFileReader` reads the certificate, the key, the CA files and
  the OCSP staple with a reader of the caller in place of `os.ReadFile`, at
  each reload too, so that a service can refuse a pipe, a device or a file
  that is too long as it is opened. Every function of `pkg/tlsconfig` that
  loads files takes it, as does `ClientTLS.Config`. It is the field
  `FileReader` of `transport.TLSInfo`, and the option `WithTLSFileReader` of
  `gserver.Start`, `cache.NewRedisProvider`, `redisclient.New`,
  `redisclient.NewRedisClient` and `retriable.New`. With a reader, a staple
  that cannot be read is an error unless it does not exist; without one
  nothing changes. These functions have a new variadic parameter: calls
  compile as before, and a function value of the old type does not.
- Checks for a dry run, with the code and the errors of the start, that open
  no address, start no goroutine and register nothing: `gserver.Check` (the
  listen addresses, the files of `server_tls`, `identity_map` and `authz`),
  `appinit.CheckMetrics` (the providers) and `cache.CheckRedis` (the address
  with its options, and `client_tls`). `transport.TLSInfo.Check` checks the
  TLS settings alone.

- Server-side request deadline: `limits.Timeouts.Handler` (`timeouts.handler`
  in the `gserver` and `prometheus` YAML blocks; `WithTimeouts` for
  `restserver`) bounds the execution of every REST request and gRPC and
  gRPC-Web call, streams included. The request context expires after it
  unless the client asked for an earlier deadline, which is kept. It is off
  by default; set it above the longest operation the server performs. Until
  now a request ran as long as the client's deadline allowed, and without
  one until the client went away: the listener `timeouts` were read
  deadlines only. For gRPC and gRPC-Web the deadline is the transport
  stream deadline (a tap handle on plaintext listeners, a cap on the
  `grpc-timeout` header on TLS listeners), so a stream handler blocked in
  `RecvMsg` or `SendMsg` behind a client that stopped sending or reading
  is released: with a `DeadlineExceeded` status on plaintext listeners and
  for a receive on TLS listeners; a send blocked on the client's
  flow-control window on a TLS listener is released one second after the
  deadline by a per-stream write deadline that resets the stream (the send
  fails with `Unavailable`, the client sees `Internal`, since no trailers
  can follow an aborted write). On the `prometheus` endpoint the deadline
  is the scrape timeout of `promhttp` (a slower scrape is answered 503),
  because promhttp does not consult the request context. A gRPC handler that returns
  its expired context error, wrapped or not, now fails the call with
  `DeadlineExceeded` (`Canceled` when the client went away) instead of
  `Unknown`, with the handler's error logged as the cause; errors that
  carry a gRPC status are unchanged. Handlers must honor their context
  otherwise: one that ignores it outlives the deadline, as it does a client
  deadline. grpc-go decodes a unary request before the interceptors run, so
  the bound starts after the decode. `xhttp/header` adds `GRPCTimeout`.
- `gserver` `timeout.shutdown` is the new name of `timeout.request`: how
  long `Close` waits for in-flight requests before stopping them. Its
  default is now 10s (previously 3s); set it explicitly to keep a shorter
  shutdown budget. It never bounded a request while the server was
  serving; the name suggested otherwise. `timeout.request` is still read
  when `timeout.shutdown` is zero, `Config.Timeout.Request` is deprecated,
  and `Start` rejects a configuration that sets both.
- `cache.Provider.ListKeys` lists the keys that match a Redis glob
  pattern one page at a time, with the same pattern syntax, namespacing
  and results as `Keys`. Start with an empty cursor and pass the returned
  cursor back until it is empty; `count <= 0` means 100. The Redis
  provider runs one `SCAN ... MATCH ... COUNT count` per call, so each
  call does bounded work on the server; as with `SCAN`, a page may hold
  fewer keys than `count` (even none before the end) or more, and a key
  may be listed twice. The memory provider returns at most `count` keys
  per page in key order, each once per iteration, and returns the
  context error when ctx is already done; each call walks every entry,
  so a full iteration walks the store once per page. A key that exists
  for the whole iteration is always listed. Cursors are opaque and
  belong to the provider that returned them.
- `restserver/telemetry.NoAgent` (`no-agent`): the agent the REST request
  logger logs and matches for a request without a User-Agent. The
  `gserver` gRPC, rate-limit, CORS and debug lines log it too.
- New `pkg/location`: the location (city, region, country) of a client
  IP. `Provider` is the lookup interface; `NewIPWhoIs` implements it with
  the ipwho.is JSON API (bounded timeout, no redirects, 4 KiB answers) and
  `NewCache` wraps any provider with an LRU of a configured size that
  shares one answer per IPv4 /24 or IPv6 /48 network (configurable), keeps
  answers for a TTL (24h by default), retries failed lookups and runs one
  lookup per network at a time. After an HTTP 429 the ipwho.is provider
  skips lookups until `Retry-After` and fails them with
  `ErrQuotaExceeded`. Private, loopback, carrier-grade NAT, IPv6 outside
  `2000::/3` and other special-purpose addresses are never looked up
  (`IsPublic`). `IPLocation` is a one-off lookup that logs and drops
  errors.
