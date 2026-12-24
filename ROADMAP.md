# ROADMAP

Larger changes that go beyond a single defect. Defects are in
[FINDINGS.md](FINDINGS.md); finished work is in
[the release notes](Documentation/RELEASE_NOTES.md) and is removed from here.

| # | Item | Packages | Status |
| --- | --- | --- | --- |
| [4](#4-replace-archived-grpc-middleware) | Replace archived gRPC middleware | `gserver` | Planned |
| [5](#5-race-detector-in-ci) | Race detector in CI | build | Partly done: the code passes `-race`, CI does not run it |
| [12](#12-native-grpc-transport-on-tls-listeners) | Native gRPC transport on TLS listeners | `gserver` | Planned |
| [13](#13-dual-certificates-for-the-post-quantum-transition) | Dual certificates for the post-quantum transition | `pkg/tlsconfig`, `pkg/transport` | On hold until a deployment needs both |
| [14](#14-explicit-grpc-header-list-size-for-ml-dsa-credentials) | Explicit gRPC header list size for ML-DSA credentials | `gserver`, `pkg/rpcclient` | Planned, before grpc-go lowers its default |
| [15](#15-dpop-server-nonces) | DPoP server nonces | `gserver/roles`, `gserver/credentials`, `pkg/retriable` | Planned, clients first |

Status is one of **Planned**, **In progress**, **Partly done** or **On hold**.
Numbers are referenced from code and release notes, so an item keeps its
number and a gap means the item is finished. The next free number is 18.

## 4. Replace archived gRPC middleware

`github.com/grpc-ecosystem/go-grpc-middleware` v1 and
`go-grpc-prometheus` are unmaintained. grpc-go provides
`grpc.ChainUnaryInterceptor` / `ChainStreamInterceptor` natively;
Prometheus metrics move to `go-grpc-middleware/v2/providers/prometheus`.
Metric names may change, so this needs a compatibility note.

## 5. Race detector in CI

`go test -race ./...` passes, `pkg/tasks` included, but CI does not run it,
so a new race is found only by a local `make test RACE=true`. The `covtest`
step cannot take `RACE=true` as it is: `.project/gomod-project.mk` sets
`-covermode=count`, and `go test` accepts only `atomic` with `-race`. Change
the mode, or add a separate `make test RACE=true` step to
`.github/workflows/unittest.yml`, and update the note in `AGENTS.md`.

## 12. Native gRPC transport on TLS listeners

On TLS listeners `gserver` serves native gRPC through `http.Server` and
`grpc.Server.ServeHTTP`. That transport reads request data eagerly into an
unbounded buffer, without HTTP/2 flow control, and ignores the gRPC
keepalive settings. v0.41 therefore clears the per-stream `Timeouts.Read`
deadline for native gRPC but keeps `MaxRequestBody` as a per-stream total,
and a stream over it fails with `Unavailable`. Plaintext listeners are only
limited per message by `MaxRecvMsgSize`. To match them, hand TLS connections
that carry `application/grpc` to `grpc.Server.Serve`, using credentials that
report the TLS state of the connection that is already established. The same
listener also carries REST and gRPC-Web, so the design must handle clients
or proxies that send REST and gRPC over one HTTP/2 connection.

## 13. Dual certificates for the post-quantum transition

`pkg/tlsconfig` and `pkg/transport` serve one certificate pair. An ML-DSA
pair (xpki v1.1) authenticates TLS 1.3 clients only, and `SetMinVersion`
refuses TLS 1.2 for it, so a server cannot serve TLS 1.2 clients with a
classical certificate and TLS 1.3 clients with an ML-DSA one at the same
time. A second `CertFile`/`KeyFile` pair in `transport.TLSInfo`, selected in
`GetCertificate` with `tls.ClientHelloInfo.SupportsCertificate`, would allow
that, with a second `KeypairReloader` and the same expiry rules. Clients
(`pkg/retriable`, `pkg/redisclient`) have the same single pair for mutual
TLS.

## 14. Explicit gRPC header list size for ML-DSA credentials

An ML-DSA DPoP request carries an access token and a proof of about 5.9 KB
each with ML-DSA-44 and 11 KB each with ML-DSA-87 (xpki v1.1.322; see the
1.1 release notes). `gserver` and `pkg/rpcclient` set no
`grpc.MaxHeaderListSize` / `grpc.WithMaxHeaderListSize`, so they rely on
grpc-go's default, 16 MiB today. grpc-go plans to lower it to 8 KB
(`GRPC_GO_EXPERIMENTAL_ENABLE_8KB_DEFAULT_HEADER_LIST_SIZE`). It announced
the change for v1.82.0, but the v1.88.0-dev that porto uses still has it off
by default. Its client already logs a WARNING for a call whose headers exceed
8 KB when the server announces a limit. With the 8 KB default a native
`grpc.Server` (the `gserver` plaintext listeners, or a grpc-go server that
`rpcclient` calls) rejects every ML-DSA DPoP call; TLS listeners serve gRPC
through `http.Server` (item 12), whose limit is
`MaxHeaderBytes` (1 MiB). Set an explicit server limit, configurable in
`gserver.Config`, before grpc-go flips the default, and a matching client
limit in `rpcclient.Config` for large response headers.

## 15. DPoP server nonces

`gserver/roles` verifies DPoP proofs with replay detection, the access token
hash and a trusted origin, but does not ask clients for a server nonce
(RFC 9449 §8), so a proof signed in advance is accepted for as long as its
`iat` is recent. xpki has the server side (`VerifyConfig.NonceSource`). It
requires `pkg/retriable` and `gserver/credentials` to answer
`use_dpop_nonce` by signing the proof again with the `DPoP-Nonce` value; they
call `dpop.ForRequest` without a nonce today. Clients come first, as they did
for `ath`.
