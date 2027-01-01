# FINDINGS

Open bugs, security issues, and correctness problems. Resolved items are
removed; public behavior changes are recorded in
[the 1.0 release notes](Documentation/RELEASE_NOTES_1.0.md).

Use the **ID** when commenting or assigning work. Remove an item only when every
part is resolved. Compatibility decisions are tracked in [PLAN.md](PLAN.md).
IDs are never reused, so a gap in the numbering only means the item was
resolved and removed. An item fixed in the change that found it gets an ID
but no row here; the last ID assigned is **P-115**, so the next free ID is
P-116. Update this line when you assign one.

Type: **security** > **bug** > **race** > **correctness** > **performance** > **docs**.

Severity: **CRITICAL** > **HIGH** > **MEDIUM** > **LOW**.

Line numbers may drift; the symbol name is the stable reference.

## Index

| ID | Type | Severity | Where | Summary |
| -- | ---- | -------- | ----- | ------- |
| P-115 | bug | LOW | `pkg/internal/redisurl` `outOfRange` | On a 32-bit platform a very large Redis pool size panics in go-redis |

### P-115: a very large Redis pool size panics on a 32-bit platform

`outOfRange` refuses a pool option that does not fit an int32, the limit that
go-redis checks. go-redis also allocates the pool when the client is built
(`make` with `PoolSize`), and with a 32-bit address space that panics for a
value that fits: a `pool_size` of 268435456 does, 1048576 does not.
`cache.CheckRedis` accepts such a value, and `cache.NewRedisProvider` and
`redisclient.New` panic. 64-bit platforms do not have this panic. What can be
allocated depends on the free memory, so there is no exact limit to check; a
fix has to choose one.

P-107–P-114 are resolved; their behavior changes are in
[the current release notes](Documentation/RELEASE_NOTES.md). P-076 and
P-093–P-104 were resolved in batches B33–B37; public behavior changes and
migration notes are in
[the 1.0 release notes](Documentation/RELEASE_NOTES_1.0.md).
