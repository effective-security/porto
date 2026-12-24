# FINDINGS

Open bugs, security issues, and correctness problems. Resolved items are
removed; public behavior changes are recorded in
[the 1.0 release notes](Documentation/RELEASE_NOTES_1.0.md).

Use the **ID** when commenting or assigning work. Remove an item only when every
part is resolved. Compatibility decisions are tracked in [PLAN.md](PLAN.md).
IDs are never reused, so a gap in the numbering only means the item was
resolved and removed. An item fixed in the change that found it gets an ID
but no row here; the last ID assigned is **P-107**, so the next free ID is
P-108. Update this line when you assign one.

Type: **security** > **bug** > **race** > **correctness** > **performance** > **docs**.

Severity: **CRITICAL** > **HIGH** > **MEDIUM** > **LOW**.

Line numbers may drift; the symbol name is the stable reference.

## Index

| ID | Type | Severity | Where | Summary |
| --- | --- | --- | --- | --- |
| P-107 | security | MEDIUM | `restserver/authz` `checkAccess` | Prefix rules match the decoded path, so an escaped slash can select another handler |

### P-107: prefix rules and escaped slashes

`Provider.NewHandler` matches `allow`, `allow_any` and `allow_any_role`
against `r.URL.Path`, which is decoded. A delegate that splits the escaped
path, as `http.ServeMux` does, sees `/docs%2Findex` as one segment and serves
it with the handler of `/{id}`, while the rule of `/docs` decides the access.
`restserver` and `gserver` route on the decoded path (`httprouter`) and are
not affected. `allow_any_exact` compares segments and is not affected either.
Matching prefix rules by segment changes which rule applies to such requests,
so it needs a compatibility decision and a release note.

The other items P-076 and P-093–P-104 were resolved
in batches B33–B37; public behavior changes and migration notes are in
[the 1.0 release notes](Documentation/RELEASE_NOTES_1.0.md).
