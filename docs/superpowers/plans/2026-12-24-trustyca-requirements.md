# trustyca requirements Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give trustyca shared DPoP replay detection, 409 errors over gRPC and exact-path rules, and free `pkg/` of the server.

**Architecture:** `pkg/tlsconfig` gets the client TLS settings the caches need. `cache.Provider` becomes a `dpop.ReplayStore`; the application wraps it in a `dpop.SharedReplayCache` and passes it to `gserver.Start`, which hands it to `roles.New`.

**Tech Stack:** Go 1.27, xpki v2.1.350, go-redis v9, grpc-go, testify, testcontainers (Redis).

**Spec:** docs/superpowers/specs/2026-12-24-trustyca-requirements-design.md

## Global Constraints

- `github.com/cockroachdb/errors` for errors; no deprecated calls; exported symbols documented.
- Test first; tests that touch shared state run with `-race`.
- No commits: the work stays in the working tree for review.

## Review Focus

- A Redis that is down while DPoP calls arrive: refused, not let through (Task 3).
- `CleanExpired` running while a key is set again: the new entry survives (Task 2).
- A proof with another token's `ath` while `require_ath` is off: refused (Task 3).
- A server reached under another name than `external_url`: refused (Task 3).
- `allow_any_exact` as the only rule: authorization is on, everything else denied (Task 5).

### Task 1: Client TLS settings, no gserver import in pkg

**Files:** Create `pkg/tlsconfig/client.go`, `pkg/tlsconfig/client_test.go`, `tests/deps_test.go`. Modify `pkg/cache/{cache,redis}.go`, `pkg/redisclient/redisclient.go` and their tests.

**Interfaces:** Produces `tlsconfig.ClientTLS{CertFile, KeyFile, TrustedCAFile, MinVersion string}` and `func (c *ClientTLS) Config() (*tls.Config, error)`.

- [x] `TestPkgDoesNotImportServers` fails naming pkg/cache and pkg/redisclient
- [x] `TestClientTLSConfig`: default 1.3, "1.2", "1.1" is `min_version: unsupported TLS version "1.1": use 1.2 or 1.3`, missing CA is fs.ErrNotExist
- [x] Implement, switch both packages, tests pass

### Task 2: SetIfAbsent

**Files:** Modify `pkg/cache/{cache,memory,redis,proxy}.go` and tests.

**Interfaces:** Produces `Provider.SetIfAbsent(ctx context.Context, key string, ttl time.Duration) (bool, error)`.

- [x] In `provTest` (memory, Redis, proxy): first true, second false, true again after expiry, ttl 0 and -1 are errors
- [x] `TestMemProv_SetIfAbsentRace`: 64 goroutines on an expired key with `CleanExpired` running, exactly one true
- [x] Unreachable Redis returns an error and false
- [x] Implement; `CleanExpired` uses CompareAndDelete

### Task 3: DPoP server policy and clients

**Files:** Modify `gserver/roles/{config,roles,doc}.go`, `gserver/{options,server}.go`, `gserver/credentials/credentials.go`, `pkg/retriable/retriable.go`. Tests: `gserver/roles/dpop_policy_test.go`, `gserver/dpop_replay_test.go`, and the client packages.

**Interfaces:** Consumes Task 2. Produces `roles.Option`, `roles.WithReplayCache(dpop.ReplayCache) Option`, `gserver.WithDPoPReplayCache(dpop.ReplayCache) Option`, `JWTIdentityMap.RequireATH` (`require_ath`), `JWTIdentityMap.ExternalURL` (`external_url`).

- [x] Role tests: replay, failing store, bad token never recorded, ath missing/wrong/right, external URL for HTTP and gRPC, invalid settings
- [x] Client tests: the proof's `ath` is `dpop.AccessTokenHash(token)`
- [x] Two servers over one store: REST, gRPC, gRPC-Web on TLS; REST and h2c gRPC on plaintext; one `Add` per request
- [x] Implement

### Task 4: FailedPrecondition

**Files:** Modify `xhttp/httperror/{errors,rpc}.go` and tests.

**Interfaces:** Produces `httperror.FailedPrecondition(msgFormat string, vals ...any) *Error`.

- [x] Two hops through `GRPCStatus`/`NewFromPb`/`Wrap` keep 409, `conflict`, FailedPrecondition, message; bare code stays 400
- [x] Implement

### Task 5: allow_any_exact

**Files:** Modify `restserver/authz/authz.go`, `gserver/server.go` and tests.

**Interfaces:** Produces `authz.Config.AllowAnyExact []string` and `(*Provider).AllowAnyExact(path string)`.

- [x] Table over HTTP and gRPC: exact match, child, trailing slash, parent and same-path rules, clone, invalid path
- [x] `gserver` with only `allow_any_exact: [/]` serves `/` and denies `/other`
- [x] Implement

### Task 6: Documentation and verification

- [x] doc.go, README.md, codemap.md, AGENTS.md dependency rule, RELEASE_NOTES.md, ROADMAP.md (retire 16, 17, the done parts of 11 and 15), `make docs`
- [x] `make lint`, `go test -race ./...`, coverage above 90% per package
- [x] Build the callers against the working tree through a temporary go.work
