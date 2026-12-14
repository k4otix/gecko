# N48: cap the inbound lists of a concept detail

Ledger row: **N48** in `docs/refactor/OWED-WORK-LEDGER.md`. Spec review:
`.superpowers/sdd/N48/` (r1 Changes needed; both findings folded in below).

## Problem

`GET /api/v0/db/{db}/concept?id=` returns a `ConceptDetail`, and a cyber detection detail
returns its rule as a `ConceptDoc`. Both are read by one `match … fetch`
(`detail_fetch`, `gecko-runtime/src/ops/knowledge/concept.rs:262-315`) whose list
sub-queries have no `limit`. Four of those lists grow with *other* concepts' files, so a
hub concept (an index directory, an ATT&CK technique) returns every edge:

| List | Who writes an entry | Bound |
|---|---|---|
| `links_in` | any concept linking to it | none |
| `cited_by` | any concept citing it, once per `source-id` (`bundle.rs:1497-1565`) | none |
| `children` | one per concept id beneath it (`parser.rs:131-145`) | none |
| `supersedes` | any deprecated concept naming it as replacement (`parser.rs:946-980`) | none |

The other lists are written by the concept's own file: `links_out`, `citations`,
`verifications`, `code_blocks`, `scopes`, `superseded_by` (at most one) and `parents` (one).
They and `body` are bounded by that file and stay whole.

## Decisions

- **Capped lists:** `links_in`, `cited_by`, `children`, `supersedes`.
- **Cap:** `pub const MAX_CONCEPT_EDGES: usize = 100;` beside `MAX_LINKED_BELIEFS`, exported
  from `gecko_runtime` like it, with a private `NonZeroUsize` form for the reads.
- **Truncation flags only, no totals** (user ruling, 2026-12-13). `ConceptDoc` and
  `ConceptDetail` each gain four required booleans: `links_in_truncated`,
  `cited_by_truncated`, `children_truncated`, `supersedes_truncated`. A flag is true exactly
  when an entry exists that the list leaves out.
- **No paging routes** for the rest of a list (user ruling, 2026-12-13); a ledger row is
  added if Studio needs drill-down.

## Reads

The four lists leave `detail_fetch` and are read on the same `TransactionReader` as the
document (one snapshot, as today), each sorted ascending by the other end's concept id. The
sort key must be unique per row, or `limit` cuts ties in no fixed order and counts
duplicate edges as entries (r1-F1, r1-F2), so ids are made distinct before the limit with
`reduce … groupby`, the pattern `linked_ids` uses (`core/mem-gecko/src/reads/linked.rs:118-124`).

**`cited_by`, `children`, `supersedes`** (`Vec<String>`): one query each.

```text
given $id: string;
match $c isa concept, has concept-id $cid; $cid == $id;
      $cb isa citation, links (citing-concept: $cs, cited-resource: $c);
      $cs has concept-id $csid;
reduce $n = count groupby $csid;
sort $csid asc; limit 101;
fetch { "id": $csid };
```

`truncated = ids.len() > cap`, then `ids.truncate(cap)`.

**`links_in`** (`Vec<ConceptLink>`, an entry per distinct `{ concept_id, link_text }`): two
steps.

1. The distinct source ids, as above: `groupby $lisid; sort $lisid asc; limit 101`. Empty
   → `(vec![], false)` and no second query. Else `more = ids.len() > cap`; keep the first
   `cap`, and call the last kept id `$last`.
2. The links from those sources: the same match plus `$lisid <= $last`, fetching
   `{ "id": $lisid, "text": $li.link-text }`. The kept ids are exactly the sources whose id
   is at most `$last`, so this reads no other source's edges. `links()` sorts by
   `(concept_id, link_text)` and collapses equal entries as today.

`truncated = more || entries.len() > cap`, then `entries.truncate(cap)`. Since
`concept_id` leads the sort and every kept source gives at least one entry, the first `cap`
entries in that order come from the first `cap` sources, so the cut is deterministic even
when one source has several link texts. A sync writes at most one `concept-link` per
pair (`bundle.rs:1425-1456`); several texts or duplicate edges come only from graphs
written by other means, which the schema allows.

`limit` takes the cap inline as an integer, as `linked_ids` does, never interpolating a
value; `$id` and `$last` go through `given` parameters.

## Wire and docs

- `ConceptDoc` / `ConceptDetail`: the four flags; doc comments on the four lists say "at
  most [`MAX_CONCEPT_EDGES`], first by concept id". `ConceptDetail::from_doc` carries them.
- The detection detail's `rule` inherits the caps through `concept_doc_on`.
- `just openapi`; commit `gecko-server/openapi.json`; update both contract fixtures
  (`gecko-server/src/openapi/contract_tests.rs:332`, `:936`).
- `KNOWN-LIMITATIONS.md` §Knowledge reads: the four inbound lists are capped at 100 with a
  flag and no total, with no way to page past it; `body` and the lists the concept's own
  file writes are whole.

## Tests

Integration tests in `gecko-runtime/tests/knowledge_test.rs`, the graph written by one
batched write or one sync rig, at the real cap:

- `cap + 1` concepts linking to, citing, nested under, and superseded into one hub: each
  list holds the first `cap` ids and its flag is true. With exactly `cap`: whole, flags false.
- **r1-F1:** one concept citing the hub under two `source-id`s plus `cap - 1` other citing
  concepts: `cited_by.len() == cap`, `cited_by_truncated == false`.
- **r1-F2:** a duplicate `{ concept_id, link_text }` edge at `cap` distinct entries:
  `links_in_truncated == false`. The boundary source with three link texts written out of
  order, among exactly `cap` sources (`cap - 1` single-link sources, so step 1 finds no
  extra source and only `entries.len() > cap` sets the flag): the kept entries are its
  lexicographically earliest, run to run, and the flag is true.
- **Query shape, serviceless** (`concept.rs` `mod tests`, beside
  `detail_fetch_names_every_section`). The Rust `truncate(cap)` gives the same detail
  whether or not TypeDB applied the `limit`, so the integration tests cannot see a dropped
  `limit` or `$lisid <= $last` (r2-F1). These tests assert that `detail_fetch()` no longer
  names the four lists; that each fan-in id query carries `reduce … groupby`,
  `sort … asc;` and `limit {MAX_CONCEPT_EDGES + 1};`; and that `links_in` step 2 carries
  `$lisid <= $last`.
- Mutation-check each: drop the `groupby`, drop the `limit`, drop `$lisid <= $last`, drop
  `|| entries.len() > cap`, and confirm a test goes red (the query-shape tests for the
  first three, the boundary-source test for the last).
- The OpenAPI drift and contract checks through `just pre-review`.

## Not in scope

Totals, paging routes, capping `body` or the authored lists, and the MCP surface (no MCP
tool or CLI command reads a concept detail).
