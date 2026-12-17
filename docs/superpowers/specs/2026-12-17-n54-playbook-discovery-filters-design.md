# N54: playbook discovery filters and OKF lifecycle awareness

Ledger row: **N54** in `docs/refactor/OWED-WORK-LEDGER.md`. Size S. It extends the
playbook discovery design (`2026-12-02-playbook-discovery-design.md`), which this design
supersedes only where it names a deferred filter.

## Why

Agents over MCP (`playbooks`) and Studio over HTTP (`GET /api/v0/db/{db}/playbooks`) can
narrow the playbook list by bundle only. A playbook's `okf_status` is listed but nothing
acts on it, and its `superseded_by` and `stale_after` are never shown, so an agent can pick
a deprecated playbook without learning its replacement, and `run` says nothing about it
(`KNOWN-LIMITATIONS.md` §Playbook discovery over MCP, §OKF frontmatter). Stage 4 Studio
needs a search box and lifecycle badges over the same list.

## Goals

- The playbook list filters by id prefix, by text, by OKF status and by staleness, as well
  as by bundle. The filters combine with AND.
- Every playbook read shows its lifecycle: status, the playbooks that replace it, and
  staleness.
- A run of a playbook that is not stable, is superseded or is stale says so in its outcome,
  on every surface (runtime, CLI `--json` and human output, HTTP job result, MCP).

## Non-goals

- Hiding or refusing playbooks by lifecycle. The list still equals what `run` accepts
  (only retired concepts are left out and refused), and `run` gains no opt-in flag.
- Regex search, relevance ranking, or searching the body, tags or code. The list stays in
  `concept_id` order.
- A CLI `playbooks` command. None exists today.
- Showing an external-URL `superseded_by`. It stays in `metadata-json` (OKF frontmatter
  rules, `KNOWN-LIMITATIONS.md` §OKF frontmatter), and the playbook reads do not return
  metadata.

## Approaches

- **A. Match the concept list, warn on run (chosen by the user).** The playbook filters
  take the concept list's names and meanings (`okf_status`, `stale`) plus `prefix` and
  `q`. `PlaybookSummary` gains the lifecycle fields, and `RunOutcome` gains a lifecycle
  block. Nothing is hidden or refused.
- **B. Hide and block by default.** The default list leaves out deprecated and
  superseded playbooks unless `include_deprecated` is set, and `run` refuses them without
  an opt-in flag. Rejected: it breaks the list-equals-runnable rule of the discovery
  design, puts a new flag on `run` on four surfaces, and makes this an M item.
- **C. Show only.** Add the summary fields and `prefix`, nothing else. Rejected: it does
  not meet the row's "filtering beyond `bundle`" and "surfaced consistently" goals.

The user also ruled that `q` and `prefix` both ship now: `prefix` scopes a namespace
(`playbooks/cyber/`), and `q` is the search box Studio and agents need when they do not
know the bundle's layout.

## Design

### 1. Filters (`PlaybookListOpts`)

`PlaybookListOpts` (`gecko-runtime/src/ops/playbooks.rs:130`) gains four fields, named as
`ConceptListOpts` names them (`gecko-runtime/src/ops/knowledge/concepts.rs:53`):

| Field | Meaning | Guard |
|---|---|---|
| `prefix: Option<String>` | `concept_id` starts with it, case-sensitive (ids are exact paths) | `$cid >= $prefix;` and, when a successor exists, `$cid < $prefix_end;` |
| `q: Option<String>` | `concept_id`, `title` or `description` contains it, ignoring case | `not { not { { $cid contains $q; } or { $c has title $qt; $qt contains $q; } or { $c has description $qd; $qd contains $q; }; }; };` |
| `okf_status: Option<String>` | exactly this status; `stable` also matches none | the concept list's guard |
| `stale: Option<bool>` | `true`: `stale-after <= now`; `false`: the others | the concept list's guard, `$now` bound to the request's instant |

- **All values are bound through `given`**, never written into the query. TypeQL's `like`
  takes only a string literal (`[REP50] Expected a string literal as regex`, observed on
  3.15), so it cannot serve `q` or `prefix`. `contains` takes a bound variable.
- **`contains` ignores case.** On 3.15, `contains "hello"` matches `Hello.JS`, and
  `contains "é"` matches `É`. `q` relies on that, and a live test pins it (§4).
- **The `q` disjunction sits in an existence guard,** so a playbook matching on two or
  three fields is one row, and the `limit + 1` page read stays exact. Observed on 3.15: a
  concept matching all three fields yields one document.
- **`prefix_end`** is the smallest string greater than every string with the prefix. Drop
  trailing `char::MAX`, then replace the last char with its successor, stepping over the
  surrogate gap (U+D7FF → U+E000). A prefix of only `char::MAX` has no successor, and only
  the lower bound applies. A unit test pins `prefix_end`; a live test pins that TypeDB's
  string order agrees on a non-ASCII prefix.
- **Validation before I/O,** as the existing fields do: `prefix`, `q` and `okf_status` are
  refused when blank (`non_blank`), and `prefix` and `q` when longer than
  `MAX_PLAYBOOK_FILTER_LEN` (256 chars; my call, since `contains` scans every candidate).
- **One guard implementation.** The `okf_status` and `stale` guards are extracted from
  `concepts.rs::list_filter` into shared helpers that both lists call, so the two lists
  cannot drift.

### 2. Summary fields (`PlaybookSummary`)

`PlaybookSummary` (`playbooks.rs:144`), and through `#[serde(flatten)]` `PlaybookDetail`,
gains:

- `superseded_by: Vec<String>`, the concepts a `concept-supersession` names as replacing
  it, sorted and deduplicated, always serialized: the shape of `ConceptDetail.superseded_by`
  (`knowledge/concept.rs:180`), which does not assume `@card(0..1)`.
- `stale_after: Option<DateTime<Utc>>`, omitted when absent, as `ConceptRow` serializes it.
- `is_stale: bool`, `stale_after <= now` for the request's now.

`summary_fetch` projects the supersession list as `concept.rs:302` does, and
`stale-after`. `summary` takes `now`.

### 3. Run lifecycle (`RunOutcome.lifecycle`)

`RunOutcome` (`gecko-runtime/src/ops/run.rs:191`) gains
`lifecycle: Option<PlaybookLifecycle>`, omitted when `None`:

```rust
pub struct PlaybookLifecycle {
    pub okf_status: Option<String>,
    pub superseded_by: Vec<String>,
    pub stale_after: Option<DateTime<Utc>>,
    pub is_stale: bool,
}
```

- **Wire shape.** `RunOutcome.lifecycle`, `PlaybookLifecycle.okf_status` and
  `PlaybookLifecycle.stale_after` are `#[serde(default, skip_serializing_if =
  "Option::is_none")]`; `superseded_by` and `is_stale` are always serialized, as on
  `PlaybookSummary`. `PlaybookLifecycle` derives `schemars::JsonSchema` under the `schema`
  feature, is re-exported from `gecko-runtime/src/lib.rs`, and joins the
  `required_fields_match_the_wire` coverage in `gecko-server/src/openapi/contract_tests.rs`
  with a `RunOutcome` both with and without the block.
- It is `Some` when the status is present and not `stable` (`draft`, `deprecated`, or any
  other value, which OKF reads as not stable), when `superseded_by` is non-empty, or when
  `is_stale`. A stable, current playbook's outcome is unchanged on the wire.
- `fetch_playbook` (`run.rs:347`) projects `okf-status`, `stale-after` and the
  supersession list in its existing single query, and `is_stale` is judged at the run's
  start.
- The run is never refused for its lifecycle. A failed run's outcome carries the block too.
- Because it lives on `RunOutcome`, the CLI `--json` output, the HTTP
  `JobResult::PlaybookRun` and the MCP `run` result (which flattens the outcome) all carry it
  with no per-surface code. The CLI's human output prints one `warning:` line to stderr
  whose clauses each appear only when they triggered: the status when present and not
  `stable`, the replacements when non-empty, and the stale instant only when `is_stale`.
  The status and every replacement id come from the bundle, so each passes through
  `terminal_safe` (`gecko-bin/src/render.rs`). Unit tests in `render.rs` pin the clause
  gating and the escaping. The MCP `run` and `playbooks`
  tool descriptions mention the new fields. No new `RuntimeEvent`.

### 4. Surfaces and tests

- **HTTP:** `PlaybookListQuery` gains `prefix`, `q`, `okf_status`, `stale`; `just openapi`
  regenerates `openapi.json` (the query parameters, `PlaybookSummary`, `RunOutcome`).
- **MCP:** `PlaybooksInput` gains the same four fields, documented in its schema.
- **Live tests** (`gecko-runtime/tests/playbooks_test.rs`, one throwaway database):
  - each filter alone, and all combined with `bundle` and paging, with a playbook matching
    `q` on all three fields listed once across a page boundary;
  - `q` ignores case (ASCII and `é`/`É`) and binds text holding regex metacharacters
    (`a.b`, `(`) literally;
  - `prefix` is case-sensitive, and a non-ASCII prefix agrees with `prefix_end`;
  - `okf_status: stable` lists a playbook with no status; `stale` splits on now;
  - summaries carry `superseded_by`, `stale_after`, `is_stale`;
  - a run of a deprecated, superseded, stale playbook carries `lifecycle`, and a stable
    one carries none, on the runtime and through the CLI `--json`.
- **Surface forwarding:** `gecko-server/tests/read_routes_test.rs` lists through
  `GET /api/v0/db/{db}/playbooks` with each of the four filters and checks the page
  narrows, and refuses `prefix=`, `q=`, `okf_status=`, `stale=maybe` and an overlong
  `prefix`/`q` with `INVALID_INPUT`. `gecko-mcp` (`tests/stdio_test.rs` or the server's
  tests) does the same for the `playbooks` tool, and asserts `lifecycle` on a `run` of a
  deprecated playbook. A field left unwired on either surface fails these tests.
- **Unit tests:** validation refuses blank and overlong values before I/O; `prefix_end`
  covers ASCII, the surrogate gap and `char::MAX`; the shared guards produce the
  concept list's text.
- **Contract:** the HTTP and MCP contract snapshots and `assert_shape` tests gain the
  fields.

### 5. Docs

- `KNOWN-LIMITATIONS.md` §Playbook discovery over MCP: the bundle-only bullet goes, and the
  deprecated/draft bullet says the run reports `lifecycle` and is not gated.
  §OKF frontmatter: "nothing acts on it, nor on `status`" becomes "the playbook reads and
  `run` report them; nothing gates on them".
- `TYPEDB-NOTES.md`: `like` refuses a bound pattern; `contains` takes one and ignores
  case.
- The ledger row moves to Landed in the item's PR.

## Left to the builder

- Where the shared guard helpers live (a module both lists import).
- The exact `warning:` wording on the CLI.
