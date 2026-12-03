# Playbook discovery over MCP (N24)

Short design. Ledger row: N24 in
[`OWED-WORK-LEDGER.md`](../../refactor/OWED-WORK-LEDGER.md).

## Why

An agent over MCP calls `run` with a `concept_id`, but has no way to learn which ids exist:
`query` is off by default, and `status` lists bundles only. It also cannot learn what
`gecko.args` a playbook takes. Every parameterized playbook the repo ships
(`extensions/cyber-gecko/sample-bundle/playbooks/`: `claim_detection`, `record_verdict`,
`withdraw_claim`, `detection_precision`) states its arguments only in its markdown body; its
frontmatter `description` names none of them.

## Goals

- An agent can list what `run` accepts, page by page, and filter by bundle.
- An agent can open one playbook and read its body: the prose and the code fence that reads
  `gecko.args`.
- What the listing shows is what `run` accepts: no runnable concept left out, no refused one
  shown as runnable.

## Non-goals

- A CLI subcommand. This is `gecko-runtime` + `gecko-mcp` only, as N22 was.
- A machine-readable `args:` frontmatter schema (a parser and OKF-format change). Recorded in
  `KNOWN-LIMITATIONS.md`: argument shapes are prose in the body.
- A prefix filter. It needs regex escaping in `like`, and the executable-only filter already
  keeps lists small (ATT&CK's 4,877 concepts are almost all non-executable).
- Concept ids in `status` (would bloat `StatusOutcome`, change the CLI `--json` contract, and
  press on the 1 MiB result cap).

## Anti-goals

- An oversized read surfacing as `INTERNAL`.
- One malformed concept failing a whole page.
- A listing on an older database failing where `run` succeeds.

## Approaches

- **(a) `description` on each listed row only.** Cheap, but the shipped playbooks put no
  argument names in `description`, so an agent still cannot call them.
- **(b) A `playbooks` list plus a `playbook` detail tool returning the body.** Chosen. It
  mirrors N22's `beliefs` + `belief` pair; the body is already stored (`concept owns body`)
  and holds both the prose and the code fence, the ground truth for `gecko.args`.
- **(c) An `args:` frontmatter schema.** Machine-readable, but a parser and format change
  well beyond an S item, and it does nothing for third-party bundles.

## Design

### What counts as a playbook

A concept is listed when it is not retired (no `retired-at`) and has a non-blank
`code-block`: the same test `fetch_playbook` (`gecko-runtime/src/ops/run.rs`) applies. There
is no filter on `concept-type`, so the listing stays 1:1 with `run`. Both tests are
existence guards in the `match` (`not { … }`), never joins, so a concept with several
`code-block`s yields one row.

`fetch_playbook` reads `code.first()`, an arbitrary element when raw-inserted data holds
several. It changes to take the first non-blank one, so a concept the listing shows as
runnable is one `run` runs.

The non-blank `code-block` test is done in TypeQL so `limit N+1` paging stays exact. The
plan's first task checks the chosen `like` pattern against a whitespace-only and a multi-line
block on live TypeDB 3.15 (`.` and newlines in its regex dialect are unverified).

### Schema gating

A database synced before `retired-at`, `timeout-ms` or `okf-status` existed does not define
them, and TypeDB 3.15 raises `INF2`/`INF3` on an unknown label. One shared helper reads the
schema once and returns which of the three are defined; each projection or guard naming one
is left out when it is absent. `run.rs`'s two inline checks move to this helper so `run`,
`playbooks` and `playbook` stay in step.

### `playbooks` (list)

Input (`deny_unknown_fields`):
- `bundle`: optional bundle name; only concepts that bundle contains.
- `limit`: `Option<NonZeroUsize>`, default 50, at most 200; over the maximum is
  `INVALID_INPUT` on `limit`, never clamped.
- `cursor`: the previous page's `next_cursor`.

A blank `bundle` or `cursor` is `INVALID_INPUT` before any I/O.

One read query, all values bound through `given` rows: the guards above, an optional
containment guard for `bundle`, `$cid > $cursor`, `sort $cid asc; limit N+1;`, then `fetch`.
Bundle names come from a fetch list subquery over `containment`, so a concept in no bundle is
still listed and one in several is listed once. Optional fields (`title`, `description`,
`okf-status`, `timeout-ms`, `body`) are fetch projections, never `try` in `match`, so no
optional or multi-valued field can multiply rows.

Outcome: `database`, `playbooks`, `has_more`, `next_cursor` (the last row's `concept_id` when
`has_more`). No `actor`: it reads concepts, never beliefs, so `visible-to` does not apply.

Each row (`PlaybookSummary`):
- `concept_id`, `title?`, `description?`, `okf_status?`;
- `bundles`: sorted, deduped, possibly empty;
- `scopes`: sorted, deduped;
- the timeout, as `PlaybookTimeout`: `Default` (none stored), `Valid(u64)` or
  `Invalid(String)`. It serializes as `timeout_ms` when valid and `timeout_error` (the
  message `run` would give) when invalid, each omitted otherwise. A bad stored timeout is
  listed with its error, never failing the page. The validation is the one `stored_timeout`
  in `run.rs` does, shared. Like every `gecko-runtime` DTO the row is `Serialize` and
  `Deserialize`; the timeout goes through a private record with `serde(try_from)` (as
  `ExecutionOutcome` does), so the wire JSON is exact and deserializing refuses both fields
  set at once or a `timeout_ms` outside `1..=MAX_TIMEOUT_MS`.

Errors map through `db_error`/`stream_error`, so a lost server is `TYPEDB_UNREACHABLE`. The op
never assembles extensions or touches the semantic index.

### `playbook` (detail)

Input (`deny_unknown_fields`): `concept_id`; blank is `INVALID_INPUT` before any I/O.

Outcome (`PlaybookDetail`): `database` (no `actor`), the row above, and
`body: Option<String>` (projected, never required in `match`).
Refuses as `run` does for `NOT_FOUND`, `CONCEPT_RETIRED` and `NOT_EXECUTABLE`; an invalid
stored timeout is not an error here but the row's `timeout_error`, so an agent can see why
`run` refuses it.

`gecko-runtime` returns the full `PlaybookDetail`. The MCP adapter wraps it in
`McpPlaybookResult` (as `McpRetractResult`/`McpBlastResult` do). Over `MAX_RESULT_BYTES`:
- with a non-empty body, the body is cut with `cut_head`, `body_truncated: true` is set and
  a note says so;
- if that still does not fit (even cut to `""`), or the body is absent or empty, the result
  is `INVALID_INPUT` on `concept_id`; `body_truncated` is never set on a missing body.

### MCP wiring

- Both tools are listed always (no policy flag), with
  `read_only_hint = true, idempotent_hint = true, destructive_hint = false`; added to
  `offered_tools`'s base list and its tests.
- `playbooks` goes through `bounded(outcome, "playbook list", "limit", "lower limit")`.
- `GeckoMcp::instructions()` says: list with `playbooks`, read a playbook's arguments with
  `playbook`, execute with `run`.
- The runtime types are re-exported from `gecko-runtime/src/lib.rs`.

### Code placement

`gecko-runtime/src/ops/playbooks.rs` holds both ops, the DTOs and the schema-gating helper
(or the helper lives beside `defines_attribute` if the plan finds that cleaner). Serialized
shapes are pinned with `assert_shape` snapshot tests, as `status.rs` does.

## Tests (planned)

- Tier 1: input validation before I/O; `PlaybookTimeout` serialization and its refused
  deserializations; DTO shape snapshots; the MCP truncation/fallback rules; `offered_tools`;
  `server_and_read_ops_never_assemble_extensions` extended to `playbooks` and `playbook`.
- Tier 2 (live TypeDB, throwaway DB): a listing over the sample bundles matches what `run`
  accepts; a retired, a code-less and a whitespace-only-code concept are absent; a concept in
  no bundle and one in two bundles appear once; paging with `limit` 1 walks every row with no
  repeat; `bundle` filters; a bad stored timeout is listed with `timeout_error` and opens in
  `playbook`; a database lacking the three attributes lists without error; `playbook` returns
  the body and refuses retired/non-executable/unknown ids; a raw-inserted concept with both a
  blank and a non-blank `code-block` is listed and runs in `run_playbook`; MCP stdio lists
  and opens one.

## Left to the builder

- The exact non-blank `like` pattern, after the live check.
- Whether the gating helper sits in `ops/playbooks.rs` or `gecko_engine::db::required`.
- Note wording and `instructions()` text.
