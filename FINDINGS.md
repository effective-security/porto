# FINDINGS

Open bugs, security issues, and correctness problems. Resolved items are
removed; public behavior changes are recorded in
[the 1.0 release notes](Documentation/RELEASE_NOTES_1.0.md).

Use the **ID** when commenting or assigning work. Remove an item only when every
part is resolved. Compatibility decisions are tracked in [PLAN.md](PLAN.md).
IDs are never reused, so a gap in the numbering only means the item was
resolved and removed. An item fixed in the change that found it gets an ID
but no row here; the last ID assigned is **P-111**, so the next free ID is
P-112. Update this line when you assign one.

Type: **security** > **bug** > **race** > **correctness** > **performance** > **docs**.

Severity: **CRITICAL** > **HIGH** > **MEDIUM** > **LOW**.

Line numbers may drift; the symbol name is the stable reference.

## Index

| ID | Type | Severity | Where | Summary |
| --- | --- | --- | --- | --- |
| P-111 | correctness | LOW | `pkg/revocation` `load` | A request that ends during the shared scan fails the requests that wait for it |

### P-111: the context of the shared scan

One scan of the revoked tokens serves every `Validate` that arrives while the
snapshot is stale. It runs with the context of the request that started it, so
when that client goes away the scan fails, and all that wait for it get the 503
of a cache that does not answer. They also wait without watching their own
context. The next `Validate` scans again. `awsCallerIdentity` of
`gserver/roles` has the pattern to use: a waiter returns when its own context
ends, and scans itself when the shared scan ended with its request.

P-107–P-110 are resolved; their behavior changes are in
[the current release notes](Documentation/RELEASE_NOTES.md). P-076 and
P-093–P-104 were resolved in batches B33–B37; public behavior changes and
migration notes are in
[the 1.0 release notes](Documentation/RELEASE_NOTES_1.0.md).
