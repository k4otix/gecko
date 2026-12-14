# N48: Cap the Inbound Concept Lists Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A concept detail returns at most 100 entries in each of `links_in`, `cited_by`, `children` and `supersedes`, with a truthful `*_truncated` flag for each.

**Architecture:** The four lists leave the single `detail_fetch` and are read by their own bounded queries on the same `TransactionReader`, ids made distinct with `reduce … groupby` before `sort … asc; limit cap + 1`. `links_in` reads its distinct sources first, then those sources' links bounded by `$lisid <= $last`. `ConceptDoc` and `ConceptDetail` gain four flags.

**Tech Stack:** Rust, TypeDB 3.15 TypeQL, `gecko-runtime`, `gecko-server` (OpenAPI via `schemars`).

**Spec:** `docs/superpowers/specs/2026-12-13-n48-cap-inbound-concept-lists-design.md`

## Global Constraints

- `pub const MAX_CONCEPT_EDGES: usize = 100;` beside `MAX_LINKED_BELIEFS` in `gecko-runtime/src/ops/knowledge/concept.rs`, exported from `gecko_runtime`; a private `NonZeroUsize` form like `LINKED_BELIEF_CAP`.
- Capped lists: `links_in`, `cited_by`, `children`, `supersedes`. Nothing else is capped (`links_out`, `citations`, `verifications`, `code_blocks`, `scopes`, `superseded_by`, `parents`, `body` stay whole).
- Flags, required booleans on both `ConceptDoc` and `ConceptDetail`: `links_in_truncated`, `cited_by_truncated`, `children_truncated`, `supersedes_truncated`. True exactly when an entry exists that the list leaves out. No totals, no paging routes.
- Order: ascending by the other end's concept id (`links_in` then by `link_text`), matching Rust `Ord`.
- All values through `given` parameters; the `limit` is the only inlined integer, `MAX_CONCEPT_EDGES + 1`, as `linked_ids` does (`core/mem-gecko/src/reads/linked.rs:118-128`).
- The four reads run on the document's `TransactionReader` (one snapshot) and only when the concept exists.
- Comments are greenfield (CLAUDE.md): no `N48`/`r1-F2` tags in code.
- Any wire change: `just openapi` and commit `gecko-server/openapi.json`.

## Review Focus

1. **A hub with exactly `cap` inbound entries** — whole list, flag false (an off-by-one in `> cap` would lie). Pinned in Task 2's `inbound_lists_at_the_cap_are_whole`.
2. **A concept with no inbound edges** — empty lists, flags false, and `links_in` step 2 not run. The result is pinned by the extended `concept_returns_every_section` (Task 2); the skip is decided by the pure `last_kept`, pinned by `last_kept_is_none_without_sources` (Task 1).
3. **One citing concept with several `source-id`s** — counts once (r1-F1). Task 2 `one_concept_citing_twice_counts_once`.
4. **Ids whose byte order differs from naive expectation** (uppercase vs lowercase, `kb/a` vs `kb/a/b`) — the kept page is the first `cap` of the Rust-sorted full set. Task 2's hub rig mixes such ids and asserts against a Rust `sort()` of every id written.
5. **Retired source concepts** — still listed and counted, as today (no retired filter is added). Task 2 retires one source in the at-cap test and asserts it is still listed.

---

### Task 1: Bounded inbound queries and their pure helpers

**Files:**
- Modify: `gecko-runtime/src/ops/knowledge/concept.rs` (new items beside `detail_fetch` `:261-314`; `mod tests`)

**Interfaces:**
- Produces (private to `concept.rs` except the `pub const`):
  - `pub const MAX_CONCEPT_EDGES: usize = 100;` and `const CONCEPT_EDGE_CAP: NonZeroUsize`.
  - `enum Inbound { CitedBy, Children, Supersedes }`.
  - `fn inbound_ids_query(list: Inbound) -> &'static str` — `given $id: string;` query returning `{ "id": … }` docs, distinct, ascending, `limit MAX_CONCEPT_EDGES + 1`.
  - `fn links_in_sources_query() -> &'static str` — step 1 for `links_in`, same shape, var `$lisid`.
  - `fn links_in_query() -> &'static str` — step 2, `given $id: string, $last: string;`, `$lisid <= $last`, fetching `{ "id": $lisid, "text": $li.link-text }`.
  - `struct Capped<T> { items: Vec<T>, truncated: bool }`.
  - `fn capped_ids(ids: Vec<String>, cap: NonZeroUsize) -> Capped<String>` — `truncated = len > cap`, then truncate.
  - `fn capped_links(more_sources: bool, entries: Vec<ConceptLink>, cap: NonZeroUsize) -> Capped<ConceptLink>` — `entries` already sorted and collapsed by `links()`; `truncated = more_sources || entries.len() > cap`, then truncate.
  - `fn last_kept(ids: &[String], cap: NonZeroUsize) -> Option<(&str, bool)>` — `None` for no ids (so step 2 is skipped); else the last id kept under the cap, and whether more ids than the cap were read.
  - `#[derive(Default)]` on `Capped<T>` (Task 2 uses it).

- [ ] **Step 1: Write the failing tests** in `concept.rs` `mod tests`:

```rust
#[test]
fn inbound_queries_are_distinct_sorted_and_limited() {
    let limit = format!("limit {};", MAX_CONCEPT_EDGES + 1);
    // `squash` collapses runs of whitespace to one space; define it in `mod tests`.
    // the distinct id is what is grouped, sorted and fetched
    for (q, var) in [
        (inbound_ids_query(Inbound::CitedBy), "$csid"),
        (inbound_ids_query(Inbound::Children), "$hcid"),
        (inbound_ids_query(Inbound::Supersedes), "$sdid"),
        (links_in_sources_query(), "$lisid"),
    ] {
        let line = format!("groupby {var};\nsort {var} asc; {limit}");
        assert!(squash(q).contains(&squash(&line)), "{q}");
        assert!(q.contains(&format!("\"id\": {var}")), "{q}");
    }
}

#[test]
fn links_in_step_two_reads_only_the_kept_sources() {
    let q = links_in_query();
    assert!(q.contains("$lisid <= $last"), "{q}");
    assert!(q.contains("$last: string"), "{q}");
    assert!(!q.contains("limit"), "{q}");
}

#[test]
fn capped_ids_flags_only_past_the_cap() {
    /* cap 2: [a,b] → whole,false; [a,b,c] → [a,b],true; [] → [],false;
       and at CONCEPT_EDGE_CAP: 100 ids → whole,false; 101 → first 100,true */
}

#[test]
fn last_kept_is_none_without_sources() {
    // cap 2: [] → None; [a] → Some((a,false)); [a,b] → Some((b,false)); [a,b,c] → Some((b,true))
}

#[test]
fn capped_links_flags_extra_entries_from_kept_sources() {
    // cap 2, more_sources false, entries [(a,x),(b,x),(b,y)] → [(a,x),(b,x)], true
    // cap 2, more_sources false, entries [(a,x),(b,x)] → whole, false
    // cap 2, more_sources true,  entries [(a,x),(b,x)] → whole, true
}
```

Also assert, in `inbound_ids_query`'s test, the role pairs per list: `CitedBy` → `citing-concept`/`cited-resource: $c`; `Children` → `hierarchy, links (parent: $c`; `Supersedes` → `concept-supersession, links (superseded-concept:` with `replacing-concept: $c`.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p gecko-runtime --lib --no-default-features knowledge::concept::tests`
Expected: compile errors for the missing items.

- [ ] **Step 3: Implement.** Write the three query builders with `LazyLock<String>` like `detail_fetch`, shaped as design §Reads; the role patterns are the ones `detail_fetch`'s `cited_by`/`links_in`/`children`/`supersedes` sub-queries use today. `detail_fetch` is unchanged in this task, so the detail keeps working between commits. Nothing outside the tests calls the new items yet: put `#[cfg_attr(not(test), allow(dead_code))]` on each (clippy runs `--all-targets`, so every item must also be used by a test — `CONCEPT_EDGE_CAP` is, through `capped_ids_flags_only_past_the_cap`), and Task 2 removes every one of those attributes.

- [ ] **Step 4: Run the tests to see them pass**

Run: `cargo test -p gecko-runtime --lib --no-default-features knowledge::concept::tests`
Expected: PASS.

- [ ] **Step 5: Mutation-check.** One at a time: delete the whole `reduce … groupby …;` line from one builder, delete the `limit`, delete `$lisid <= $last`, delete `|| entries.len() > cap` in `capped_links`. Each must turn a test red; restore.

- [ ] **Step 6: Commit**

```bash
git add gecko-runtime/src/ops/knowledge/concept.rs
git commit -m "feat(runtime): bounded queries for a concept's inbound lists"
```

---

### Task 2: Read the capped lists into the detail, on the wire

**Files:**
- Modify: `gecko-runtime/src/ops/knowledge/concept.rs` (`ConceptDetail` `:140-199`, `ConceptDoc` `:205-256`, `concept_doc` `:405-452`, `from_doc` `:456-511`, `concept_doc_on` `:517-546`; the unit tests that call `concept_doc(&json, now)`: `detail_sorts_every_list` `:677` and `citations_tie_break_on_link_text_and_entry_errors_name_the_entry`)
- Modify: `gecko-runtime/src/ops/knowledge/mod.rs:9`, `gecko-runtime/src/lib.rs:101-103` (export `MAX_CONCEPT_EDGES`)
- Modify: `gecko-server/src/openapi/contract_tests.rs` (`concept_detail` `:332`, the `raw`/`bare` literals `:371-379`, `concept_doc` `:936`)
- Regenerate: `gecko-server/openapi.json`
- Test: `gecko-runtime/tests/knowledge_test.rs` (add `MAX_CONCEPT_EDGES` to its `use gecko_runtime::{…}` at `:14`), `gecko-server/tests/knowledge_routes_test.rs` (`:275`)

**Interfaces:**
- Consumes: Task 1's builders, `Capped`, `capped_ids`, `capped_links`, `CONCEPT_EDGE_CAP`.
- Produces: `ConceptDoc` / `ConceptDetail` fields `links_in_truncated: bool`, `cited_by_truncated: bool`, `children_truncated: bool`, `supersedes_truncated: bool`, each placed directly after its list; `gecko_runtime::MAX_CONCEPT_EDGES`.
  - `async fn inbound(&self, reader: &TransactionReader, id: &str) -> Result<InboundLists, RuntimeError>` on `Database`, where `#[derive(Default)] struct InboundLists { cited_by, children, supersedes: Capped<String>, links_in: Capped<ConceptLink> }`; errors mapped with `self.read_error(e, "reading a concept")`.
  - `concept_doc(doc: &Json, inbound: InboundLists, now) -> Result<ConceptDoc, RuntimeError>`.

- [ ] **Step 1: Write the failing tests.** In `concept.rs` `mod tests`, add `detail_fetch_reads_no_inbound_list`: `detail_fetch()` contains none of `"cited_by"`, `"links_in"`, `"children"`, `"supersedes"` (quoted keys) and still contains `"links_out"`, `"parents"`, `"citations"`, `"superseded_by"`; drop `"cited_by"` from `detail_fetch_names_every_section`'s list. Then the integration tests in `knowledge_test.rs`, on a new `hub_rig(prefix, n: usize) -> (String, Cleanup, Database, Vec<String>)` built on `raw_rig`. It inserts concept `hub` and `n` source concepts whose ids mix case and nesting (e.g. `format!("s/{:03}", i)` for most, plus `"S/upper"`, `"s/a"`, `"s/a/b"`), and for every source writes, in **one** `run_graph_writes` call with one multi-row `GraphWrite` op per kind, in the `$r isa T, links (…), has …` form sync uses (`core/gecko-engine/src/syncer/bundle.rs:1414,1452`): a `concept-link (source: $s, target: $hub)` with `link-text "t"`, a `citation (citing-concept: $s, cited-resource: $hub)`, a `hierarchy (parent: $hub, child: $s)`, and a `concept-supersession (superseded-concept: $s, replacing-concept: $hub)`. It returns the source ids sorted with Rust `sort()`.

```rust
#[tokio::test(flavor = "multi_thread")]
async fn inbound_lists_past_the_cap_keep_the_first_by_id() {
    let (_n, _c, db, ids) = hub_rig("gecko_kn_hub_over", MAX_CONCEPT_EDGES + 1).await;
    let d = db.concept("hub").await.unwrap();
    let first = ids[..MAX_CONCEPT_EDGES].to_vec();
    assert_eq!((d.cited_by.clone(), d.cited_by_truncated), (first.clone(), true));
    assert_eq!((d.children.clone(), d.children_truncated), (first.clone(), true));
    assert_eq!((d.supersedes.clone(), d.supersedes_truncated), (first.clone(), true));
    assert_eq!(d.links_in.iter().map(|l| l.concept_id.clone()).collect::<Vec<_>>(), first);
    assert!(d.links_in_truncated);
}

#[tokio::test(flavor = "multi_thread")]
async fn inbound_lists_at_the_cap_are_whole() {
    // hub_rig(.., MAX_CONCEPT_EDGES); retire one source first (retire helper);
    // all four lists == ids (retired one included), all four flags false.
}

#[tokio::test(flavor = "multi_thread")]
async fn one_concept_citing_twice_counts_once() {
    // hub_rig(.., MAX_CONCEPT_EDGES); add a second citation from ids[0] to hub
    // with `has source-id "s2"` (and give the first `source-id "s1"`):
    // cited_by == ids, cited_by_truncated == false.
}

#[tokio::test(flavor = "multi_thread")]
async fn a_duplicate_link_is_one_entry() {
    // hub_rig(.., MAX_CONCEPT_EDGES); add a second concept-link ids[0] → hub, link-text "t":
    // links_in.len() == MAX_CONCEPT_EDGES, links_in_truncated == false.
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_kept_source_is_cut_by_link_text_in_order() {
    // hub_rig(.., MAX_CONCEPT_EDGES) (exactly cap sources: no extra source);
    // add links from the last id in `ids` to hub with texts "gamma", "alpha", "beta"
    // (written in that order; its original "t" link stays). Entries = cap + 3.
    // Expect links_in_truncated == true, links_in.len() == cap, the last kept entry is
    // (last id, Some("alpha")); run the read twice and assert both details are equal.
}
```

Extend `concept_returns_every_section` to assert all four flags are `false` on each of the four details it reads. The existing `concept_doc(&json, now)` unit callers pass `InboundLists::default()`; extend `detail_sorts_every_list` to pass an `InboundLists` with `cited_by: Capped { items: vec!["kb/z".into()], truncated: true }` and assert `d.cited_by == ["kb/z"]` and `d.cited_by_truncated`. In `knowledge_routes_test.rs` beside `:275`, assert `body["links_in_truncated"] == false` (one flag on the wire is enough; the shape is pinned by the OpenAPI contract).

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p gecko-runtime --test knowledge_test --no-default-features -- --test-threads=1 inbound one_concept a_duplicate the_last_kept concept_returns_every_section`
Expected: compile errors on the new fields, then (with fields stubbed `false`) assertion failures on truncation.

- [ ] **Step 3: Implement.** Remove the four sub-queries from `detail_fetch` and the `cfg_attr(…dead_code)` attributes Task 1 added. Add the fields and doc comments ("at most [`MAX_CONCEPT_EDGES`], first by concept id"; the flag: "Whether more … exist than are listed."). `concept_doc_on` reads the document; on `None` returns `Ok(None)` without the four reads; else calls `inbound` on the same reader and passes it to `concept_doc`. `inbound` runs the three `inbound_ids_query` reads, then `links_in_sources_query`; when empty it returns an empty `Capped` without step 2; else `more = ids.len() > cap`, keeps `cap`, runs `links_in_query` with `$last` = last kept id, passes the docs through the existing `links()` collapse, then `capped_links`. `ids()` / `links()` read from each query's docs (wrap them as `{ "<field>": [...] }` or give `links()`/`ids()` a slice form — pick one, keep one parser). `from_doc` carries the flags. Export `MAX_CONCEPT_EDGES`. Update the three contract fixtures (flags `false`, except set one `true` in `concept_detail()` so the schema shows a `true` example). Run `just openapi`.

- [ ] **Step 4: Run the tests to see them pass**

Run: `cargo test -p gecko-runtime --lib --no-default-features knowledge::concept::tests`, the Step 2 command, then `cargo test -p gecko-runtime --test knowledge_test --no-default-features -- --test-threads=1` (whole file) `cargo test -p gecko-server --no-default-features openapi`, and `cargo test -p gecko-server --no-default-features --test knowledge_routes_test -- --test-threads=1`.
Expected: PASS; `git diff --stat gecko-server/openapi.json` shows the four new properties on `ConceptDetail` and `ConceptDoc`.

- [ ] **Step 5: Mutation-check.** Temporarily: replace `> cap` with `>= cap` in `capped_ids` and confirm `inbound_lists_at_the_cap_are_whole` goes red; drop the `reduce … groupby …;` line from the `cited_by` query and confirm `one_concept_citing_twice_counts_once` goes red; drop `|| entries.len() > cap` and confirm `the_last_kept_source_is_cut_by_link_text_in_order` goes red. Restore each.

- [ ] **Step 6: Commit**

```bash
git add gecko-runtime/src/ops/knowledge/concept.rs gecko-runtime/src/ops/knowledge/mod.rs \
        gecko-runtime/src/lib.rs gecko-runtime/tests/knowledge_test.rs \
        gecko-server/src/openapi/contract_tests.rs gecko-server/openapi.json \
        gecko-server/tests/knowledge_routes_test.rs
git commit -m "feat(runtime): cap a concept's inbound lists at 100 with truncation flags"
```

---

### Task 3: Docs and closing the item

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` §Knowledge reads (`:896-898`)
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (N48 row → Landed; reconciliation line at `:6-8`)
- Check: `gecko-server/CLAUDE.md` for any statement about the concept detail that the caps make wrong.

- [ ] **Step 1: Rewrite the bullet** "The other lists on a concept are returned whole." to: the four inbound lists (`links_in`, `cited_by`, `children`, `supersedes`) are capped at 100, first by concept id, each with a `*_truncated` flag and no total, and nothing pages past the cap; `body` and the lists the concept's own file writes are returned whole. The cap bounds the response, not the server's work: each capped read still matches every inbound edge to sort it. Nothing lists the children of a directory with more than 100 of them, since `GET /concepts` has no parent or prefix filter.
- [ ] **Step 2: Move the N48 row** to Landed since the review, naming the design doc and the pinning tests (Task 1's unit tests, Task 2's integration tests). Quote test counts only from `just test-counts -p gecko-runtime` and `-p gecko-server`.
- [ ] **Step 3: Gates.** `just pre-review` passes; `just pre-review-it` passes against the TypeDB on `localhost:1729` if one is up (never start/stop one you did not start).
- [ ] **Step 4: Commit**

```bash
git add docs/refactor/KNOWN-LIMITATIONS.md docs/refactor/OWED-WORK-LEDGER.md
git commit -m "docs: close N48, capped inbound concept lists"
```
