# trustyca requirements: cache dependency, DPoP, conflict errors, exact paths

Status: approved in conversation on 2026-12-24. Covers ROADMAP.md items 15, 16
and 17 and the parts of item 11 that item 15 needs.

## Intent

trustyca runs several instances and needs porto to record used DPoP proofs in
a store the instances share. It also carries
two workarounds (hand-built 409 errors, `allow_any: /`) that porto should make
unnecessary. While here, `pkg/cache` must stop depending on the server.

Non-goals: server nonces (`use_dpop_nonce`), dual certificates, gRPC header
limits. They stay on the roadmap. xpki is already at the latest tag, v2.1.350;
nothing else in its v2.1 release concerns porto.

## 1. pkg must not import gserver

Finding: `pkg/cache` and `pkg/redisclient` import `gserver` for one type,
`gserver.TLSInfo`, as their `client_tls` setting. That links the whole gRPC and
REST server into every cache user, breaks the rule in AGENTS.md, and would
make an import cycle if `gserver` ever used the cache. The type is also wrong:
it describes a listener, so `client_ca`, `crl`, `ocsp`, `cipher_suites` and
`client_cert_auth` were accepted under `client_tls` and ignored. Both packages
carry the same code that turns it into a `tls.Config`.

Approaches:

- **`tlsconfig.ClientTLS` (chosen).** A client-side struct with `cert`, `key`,
  `trusted_ca` and `min_version`, and `Config() (*tls.Config, error)`.
  `pkg/tlsconfig` is a leaf package that both already import, and the copies of
  the building code become one.
- Move `gserver.TLSInfo` to `pkg/tlsconfig` with an alias. Removes the import
  but keeps a listener's settings on a client.
- Let the caller pass a `*tls.Config`. Every caller would build it from YAML
  itself, which is the duplication again.

Consequences: `cache.RedisConfig.ClientTLS` and `redisclient.Config.ClientTLS`
change type (the same type in both, so one can still be passed to the other).
The YAML keys in use do not change. A strict decoder now rejects the ignored
keys. A test keeps `pkg/*` and `xhttp/*` from importing `gserver` or
`restserver`; `gserver/credentials`, which imports nothing from porto, stays
allowed for `pkg/retriable` and `pkg/rpcclient`.

## 2. cache.Provider.SetIfAbsent

`SetIfAbsent(ctx, key, ttl) (bool, error)`, so that a `cache.Provider` is a
`dpop.ReplayStore` as it is. Memory, Redis (`SET NX PX`) and proxy.

- A ttl that is not positive is an error: there is no default, since a wrong
  one would let replays through. A fraction of a millisecond is rounded up.
- Of concurrent calls for a key exactly one gets true. `CleanExpired` of the
  memory provider must not delete an entry that replaced the expired one it saw.
- It breaks other implementations and mocks of `Provider`: release note.

Alternative: an optional interface next to `Provider`. Rejected: a provider
without it would be found out at run time, in a security check.

## 3. DPoP

Server (`gserver/roles`):

- `roles.New(config, parser, ...Option)` with `WithReplayCache(dpop.ReplayCache)`,
  and `gserver.WithDPoPReplayCache`. Off by default. An option, not the dig
  container, where a missing provider is only logged.
- The access token is verified first and its `cnf.jkt` is the expected
  thumbprint of the proof. Only a proof bound to a valid token reaches the
  replay cache, so an anonymous client cannot fill it.
- A replay or a failed store refuses the proof. As for every bad credential,
  that is an error with `strict` and the guest identity without it.
- `jwt_dpop.require_ath`: the proof must carry the access token hash. Without
  it an `ath` that is present must still match, and is checked before the proof
  is recorded.
- `jwt_dpop.external_url`: the origin that replaces the request's scheme and
  host in the expected `htu`, for REST, gRPC and gRPC-Web. One origin: DPoP
  callers that use another host name are refused. Validated by `New`.
- The two settings are errors under `jwt`, where they would do nothing.

Clients (`pkg/retriable`, `gserver/credentials`) always send `ath`. Servers
that do not check it ignore it, so clients are upgraded first and
`require_ath` is set afterwards.

Known limit: Go's HTTP transport may resend an idempotent request, with the
same proof, when a reused connection breaks. If the first copy was processed,
the second is refused as a replay and the caller has to repeat the call.

## 4. Conflict errors over gRPC

`httperror.FailedPrecondition(format, ...)`: HTTP 409 `conflict` with gRPC
`FailedPrecondition`. `NewFromPb`, `Wrap` and `Status` restore 409 when the code
detail is `conflict` and the gRPC code is `FailedPrecondition`; a bare
`FailedPrecondition` stays 400. `Wrap` keeps the gRPC code of the error it
wraps, or the next hop would send `AlreadyExists`.

## 5. Exact paths in authz

`allow_any_exact`: anyone may access exactly this path.

- The comparison is literal: `/foo` does not match `/foo/`. For HTTP it is by
  segment, so `/a%2Fb` does not match `/a/b`: `http.ServeMux` sends the two to
  different handlers. Prefix rules keep the decoded path (FINDINGS P-107).
- It is checked before the tree of prefix rules, so it wins over a rule for the
  same path or a parent, and it adds nothing to the tree: the children of the
  path keep the rules they had.
- It applies to HTTP and to the gRPC interceptors, and is enough by itself to
  turn authorization on. A path without a leading `/` is an error of `New`.

## Callers

Each caller builds against a tagged porto, so it changes when it moves to the
release:

- `&gserver.TLSInfo{...}` as the `ClientTLS` of `cache.RedisConfig` or
  `redisclient.Config` becomes `&tlsconfig.ClientTLS{...}`.
- Generated mocks of `cache.Provider` are generated again.
- trustyca builds as it is. Its test of the old 400 expects 409, its two
  helpers that build the conflict become `httperror.FailedPrecondition`, and
  its repair of forwarded errors goes. `allow_any: /` becomes
  `allow_any_exact`. One replay cache over the Redis cache provider goes to
  `gserver.Start` and to the `dpop.VerifyConfig` of the login endpoint.
  `external_url` can be set at once, `require_ath` after the clients are
  upgraded.

## Done when

A proof used twice is refused by a second `gserver` that shares the store, over
REST, gRPC and gRPC-Web; a store that fails refuses the proof; one request on
any listener verifies its proof once; a conflict keeps status, code, gRPC code
and message over two hops; `/` in `allow_any_exact` serves `/` and denies an
unlisted path; `make lint`, the race tests and the 90% coverage gate pass.
