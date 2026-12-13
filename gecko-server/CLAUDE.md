# gecko-server

A localhost axum service (127.0.0.1 only, default port 7429) over `gecko-runtime`, every route under `/api/v0`, behind a bearer token and Host/Origin/CORS checks.

**Routes and the OpenAPI document.** Routes are registered through a typed registry (`gecko-server/src/openapi/`) that builds the axum router and the OpenAPI document from the same call, and wraps each handler so its feature gates (`403`) run first and any query key its operation does not document is `400 INVALID_INPUT`. The committed `gecko-server/openapi.json` is checked against both by a drift test and wire-conformance tests (run only with `--features cyber`), and `just openapi` regenerates it — commit it with any route, request-type or response-type change.

**Locks.** `DbLocks` (`gecko-server/src/locks.rs`) holds per-database locks: schema-init and `DELETE` take an exclusive hold, memory/cyber writes and present-state recall a shared one, and a conflict is `409 CONFLICT` listing the holders. The database extractors (`gecko-server/src/db.rs`) check the name, and (all but `TargetDb`, used by schema-init, `DELETE` and `cyber/sync-stix`) existence, before any `rt.database(..)` call, so an unknown `{db}` is `404` and never opens an index lock.

**Jobs.** Long operations (TypeDB up/down, model fetch, syncs, playbook runs) are jobs: the route validates, takes its `DbLocks` holds naming the job id, and answers `202`; an in-memory `JobStore` (`gecko-server/src/jobs/`) keeps a bounded event buffer per job, evicts finished jobs by age, count and result bytes, and serves the buffer over SSE at `/jobs/{id}/events`. Sync routes are gated by `[server] allowed_roots`.
