# N34 — OKF parser, syncer & schema-planner correctness

> **For agentic workers:** REQUIRED SUB-SKILL: superpowers:executing-plans (or subagent-driven-development).
> Steps are TDD: failing test, fix, green, commit.

Ledger row: `docs/refactor/OWED-WORK-LEDGER.md` **N34** (size S). Branch `n34-okf-parser-syncer-correctness`
(from `origin/main` 7254433). Surgical: no new dependencies (`pulldown-cmark` 0.13.6 is already a
`gecko-engine` dependency, unused until now).

**Goal:** fix the five confirmed bug groups of N34 and replace the hand-rolled Markdown regexes
with `pulldown-cmark`.

## Global constraints

- Comments greenfield; `@doc` unchanged; all TQL parameterized; `just test` stays serviceless.
- `OKF_READ_VERSION` (`okf/parser.rs`) goes `"3"` → `"4"`: link and fence extraction change what an
  unchanged file stores, so every concept re-syncs once.
- OKF v0.3 §4.2: the body is CommonMark + GFM tables and `[^label]` footnotes. §6.1: only
  `[text](target)` and reference-style links are links (autolinks, `[[wikilinks]]` are not).

## Decisions

- **D1 — one Markdown walker.** `linker.rs` drops `regex`. A private
  `fn events(body: &str) -> impl Iterator<Item = Event<'_>>` builds
  `TextMergeStream::new(Parser::new_ext(body, OKF_MARKDOWN))` with
  `OKF_MARKDOWN = ENABLE_TABLES | ENABLE_OLD_FOOTNOTES`. `ENABLE_OLD_FOOTNOTES`, not GFM
  `ENABLE_FOOTNOTES`: measured on 0.13.6, GFM mode emits `FootnoteReference` only for a label
  that has a definition and leaves `[^typo]` as text, which would silence the
  "matches no sources id" warning. Old mode emits every reference, inside definitions too,
  and still yields the definition as `Start(FootnoteDefinition)` (its label is not a reference).
  `extract_links`, `extract_code_fences` and `footnote_labels` keep their signatures and each
  walk `events(body)`:
  - **Links:** `Start(Tag::Link { link_type: Inline | Reference | Collapsed | Shortcut, dest_url, .. })`
    through its `End`; the link text is the trimmed concatenation of nested `Text`/`Code`
    (an image's alt text included). `Autolink`/`Email` are skipped (§6.1). `Tag::Image` is not
    a link. `dest_url` then goes through the existing citation / `.md` / `resolve_relative_path`
    classification unchanged. Code spans and code blocks never yield a link.
  - **Fences:** `Start(Tag::CodeBlock(CodeBlockKind::Fenced(info)))`; `lang` is the first
    whitespace-separated word of `info` (`"js{1} extra"` → `"js{1}"`, which no longer matches
    `js` — documented, CommonMark's "first word"); `code` is the concatenated `Text`, trimmed.
    Tilde fences count; indented code blocks do not.
  - **Footnotes:** each `FootnoteReference(label)`, first-seen order, deduplicated.
- **D2 — concept IDs are exact.** `file_to_concept_id(file_path, bundle_root) -> Result<String, ParseError>`:
  every component of the relative path must be `Component::Normal`, valid UTF-8 and free of `\`;
  components join with `/` and the last loses its `.md`. New
  `ParseError::InvalidConceptPath { path: String, reason: &'static str }`
  (reasons: `"is not under the bundle root"`, `"is not valid UTF-8"`, `"contains a backslash"`).
  Computed only once the file is known to be a concept (as today), so a non-concept file with an
  odd name is still skipped quietly. `source_path` becomes `format!("{concept_id}.md")` and
  the hierarchy edges in `parse_bundle` derive from the concept ID's `/`-prefixes, deleting
  `to_posix_string` and its lossy conversion.
- **D3 — duplicate IDs are refused twice.** `parse_bundle` returns
  `ParseError::DuplicateConceptId { id: String, paths: (String, String) }` (cannot happen once D2
  holds, but the parser must not hand the syncer a bad manifest). `sync_in_one_transaction`
  refuses a manifest with a repeated `concept_id` **before** `begin_write` with new
  `DbError::DuplicateConceptId { ids: Vec<String> }` (sorted, deduplicated): `OkfBundle` is
  public and the cyber STIX/sensor builders construct it directly. That removes the
  `retyped.len() - retyped_updates.len()` underflow at its cause; the subtraction stays.
- **D4 — frontmatter is bounded.** serde_yaml 0.9.34 already refuses an alias bomb ("repetition
  limit exceeded", ~100 ms, measured) and caps recursion at 128. `parse_concept` adds
  `MAX_FRONTMATTER_BYTES = 1 MiB` checked on the `yaml` slice before `serde_yaml::from_str` →
  `ParseError::FrontmatterTooLarge { path: String, bytes: usize, max: usize }`; `read_root_index`
  applies the same cap as a warning (its contract is warn-never-fail). Tests pin both the cap and
  the alias-bomb refusal so a serde_yaml swap cannot regress silently. Whole-file size caps stay
  with N36.
- **D5 — `schema_apply` reads TypeQL code, not lines.** One private
  `fn code(text: &str, keep_strings: bool) -> String` scans once: a `#` outside a string drops the
  rest of its line; a `"…"` or `'…'` string (backslash escapes) is kept or, with
  `keep_strings == false`, replaced by `""`. Line structure is preserved. Uses:
  - `split`: state transitions (`starts_with("return")`, `ends_with(';')`, ignorable lines) read
    `code(line, false)`, so `return check; # done` closes the function. A second function with
    the same name in one fragment is `Err("function '<name>' is defined twice")`.
  - `calls`: scans `code(&self.text, false)` (no false SCC edges from comments or strings).
  - `normalized`: per-line `code(line, true)`, trimmed, blank dropped (trailing comments no longer
    make an unchanged function look changed).
  - `signature`: the header is `code(&self.text, false)` up to the first `:` after the first `->`
    (multi-line headers whole); then the existing ` @` cut and whitespace removal.
- **D6 — sync takes the write gate.** `TypeDbRouter::begin_write(&mut self) -> Result<WriteTransaction, DbError>`
  is `self.graph_handle().await?.begin_write().await`, so a sync and belief writes onto one
  database share the single-writer lane. `WriteTransaction` gains `impl Deref<Target = Transaction>`
  (guard ergonomics; `&tx` keeps coercing to `&Transaction` at every helper and test call site).
  The sync's commit becomes `tx.commit().await?` (`WriteTransaction::commit` already observes a lost
  server). **Open-question ruling:** holding the gate for a full STIX sync is acceptable — in
  `gecko-server` `DbLocks` already answers `409` to a memory/cyber write during a sync job, and
  in-process the belief write would otherwise race the sync at commit; a waiting writer is the
  correct outcome. Recorded in `KNOWN-LIMITATIONS.md` (a belief write waits up to the length of a
  sync, ~155 s for an initial ATT&CK 20.1 sync).
- **D7 — the guarded surface covers mem's whole tier.** `belief_tier_surface(tx, roots: &[&str])`
  unions the reflexive `sub` closures of every root (each validated; an unknown root is the
  existing `Schema` error naming it). `mem_gecko::BELIEF_TIER_ROOT` is replaced by
  `BELIEF_TIER_ROOTS: &[&str] = &["memory-item", "agent", "doc-run"]`; `sync_bundle`,
  `sync_bundle_with` and the runtime callers take `&[&str]`. The relation set is unchanged in
  practice (every relation `agent`/`doc-run` plays already has a `memory-item` role) — a test pins
  that `agent` and `doc-run` are in `entities` and that deleting an orphan `agent` inside a sync
  hook is refused with `BeliefTierWrite`.

## Tasks

1. **Markdown via pulldown-cmark (D1)** — `core/gecko-engine/src/okf/linker.rs`, bump
   `OKF_READ_VERSION`. Keep every existing linker test; adjust only where CommonMark disagrees
   with the old hand rule, noting why in the test name. New tests:
   `a_fence_line_with_trailing_text_does_not_close_a_fence` (```` ```js\nfoo\n```bar\nbaz\n``` ````
   → one fence, code `"foo\n```bar\nbaz"`), `links_in_code_are_not_links` (code span and fenced
   block), `a_link_with_a_title_resolves`, `reference_style_links_are_links`,
   `autolinks_are_not_citations`, `an_image_inside_a_link_keeps_the_link`,
   `tilde_fences_are_fences`, `an_undefined_footnote_reference_is_still_read`.
2. **Concept IDs and duplicates (D2, D3)** — `okf/parser.rs`, `syncer/bundle.rs`,
   `db/router.rs` (`DbError`). Tests (`#[cfg(unix)]` where the file name needs it):
   `a_backslash_in_a_concept_file_name_is_refused`, `a_non_utf8_concept_file_name_is_refused`
   (`OsStr::from_bytes(b"\xff.md")`), `a_non_concept_file_with_an_odd_name_is_skipped`,
   `file_to_concept_id_outside_the_root_is_an_error`, `hierarchy_edges_follow_the_concept_id`
   (existing hierarchy tests unchanged), `parse_bundle_refuses_a_duplicate_concept_id` (unit-test
   the private dedup helper), and syncer unit test `duplicate_concept_ids_are_found` for the
   pre-transaction check (the pure helper `duplicate_ids(&[OkfConcept]) -> Vec<String>`).
3. **Bounded frontmatter (D4)** — `okf/parser.rs`. Tests: `oversized_frontmatter_is_refused`,
   `an_oversized_root_index_is_warned_and_ignored`, `a_yaml_alias_bomb_is_a_yaml_error`
   (asserts `ParseError::Yaml` and completes; no timing assertion).
4. **schema_apply (D5)** — `db/schema_apply.rs`. Tests: `a_trailing_comment_after_return_closes_the_function`,
   `calls_ignore_comments_and_strings` (a `# see other()` comment and a `"other("` string add no
   edge; a mutual-recursion false positive no longer refuses a signature change),
   `a_multi_line_signature_is_compared_whole`, `a_duplicate_function_is_refused`,
   `a_trailing_comment_does_not_make_a_function_changed`, `a_hash_inside_a_string_is_not_a_comment`.
5. **Write gate + surface (D6, D7)** — `db/router.rs`, `syncer/bundle.rs`, `db/surface.rs`,
   `core/mem-gecko/src/lib.rs`, `gecko-runtime` callers, every test using `BELIEF_TIER_ROOT`
   (mechanical rename). Tests: Tier-1 `router` unit test is impossible (needs a server), so Tier 2:
   `gecko-bin/tests/bundle_sync_test.rs::a_sync_waits_for_an_open_belief_write` (hold a
   `GraphHandle::begin_write` on the router's shared lane, start `sync_bundle` on a router from the
   same `SharedConnection`, assert it has not finished after 300 ms, drop the write, assert it
   completes); `belief_tier_surface_test.rs::the_surface_holds_agent_and_doc_run`;
   `belief_tier_reconciliation_test.rs::a_sync_hook_deleting_an_agent_is_refused`.
   Watch for hangs: any test that holds a router write transaction while writing beliefs on the
   same database now deadlocks — run Tier 2 with a timeout and restructure such a test to commit
   first.
6. **Docs** — ledger: N34 moves to landed with the open-question rulings (flags, STIX gate);
   `KNOWN-LIMITATIONS.md` line (D6); CLAUDE.md lifecycle sentence on `sync_bundle(…, belief_tier_root)`
   → roots.

Verification: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber`,
`cargo nextest run -p gecko-mcp --no-default-features --features stdio,cyber`, both clippy lines,
`cargo fmt --all -- --check`, `just test-it` exits 0.

## Review focus

- A real bundle (`examples/`, openwiki-generated bundles) re-syncs with the same link/citation
  counts except where CommonMark disagrees with the old regex — compare before/after link counts.
- A playbook whose fence info string carries attributes (`js title=x`) still runs (first word `js`).
- A footnote reference inside a table cell or list item is still read.
- STIX and sensor syncs (constructed `OkfBundle`s) are unaffected by D3's refusal.
- No test holds a write transaction across a belief write on the same database (D6 deadlock).
- A link, footnote or fence inside a raw HTML block (`<details>`) is no longer read (CommonMark).

## Fable plan review — folded in

- **D3:** `gecko-runtime/src/error.rs` `RuntimeError::from_db` gains an arm mapping
  `DbError::DuplicateConceptId` to `InvalidInput` (as a `ParseError` maps). STIX `to_okf` does not
  dedupe ids, but a duplicate already fails at insert on `concept-id @key`, so no working sync
  becomes a refusal.
- **D7 tests are not mechanical:** `belief_tier_surface_test.rs` (the agent/doc-run insert's exact
  change set), `belief_tier_reconciliation_test.rs` (`guard_labels`, `hostile_writes`, the rig
  accounting, `memwriter_is_the_sole_belief_tier_writer`) and `tests/common/surface.rs` are updated
  to the widened surface. `surface.rs`'s "plays roles but no relation" error names every root.
- **D1 rulings:** the body is CommonMark (§4.2), so a link, footnote or fence inside a raw HTML
  block (`<details>` with no blank line) is not read — tested and in Review focus. `SoftBreak`/
  `HardBreak` inside link text become a space. `[](e.md)` is a link with empty text (CommonMark).
  `[a](my file.md)` is not a link (§6 requires percent-encoding) — tested. An **unclosed** fence
  runs to the end of the body in CommonMark; `CodeFence` gains `closed: bool` (the block's source
  range ends with a closing fence line) and `extract_program` skips an unclosed fence, so a
  truncated playbook is `MissingProgram`, never trailing prose executed.
  `indented_lines_are_code_and_skipped` changes (`\tx[^tab]` after a list item is a paragraph),
  and the `OKF_READ_VERSION` test asserts `"4"`.
- **D2:** a root-level concept keeps its `("", id)` edge; a top-level directory gets no `("", dir)`
  edge (as today). The doctest and unit test of `file_to_concept_id` `.unwrap()`.
- **D5:** an unterminated string ends at the end of its line.
- **D6 test:** `TestDb::router()` is a `TypeDbRouter::new` with its own gate, so the test takes
  `db.graph_handle()` from the same router, holds its `begin_write`, polls a pinned
  `sync_bundle(&mut db, …)` future with `select!` against a 300 ms sleep, then drops the write and
  awaits the sync. No deadlocking test path was found (every test `begin_write` commits first).
  The `WriteTransaction` doc mentions `Deref`.

## Fable branch review — folded in

- **Closed fences:** a fence is closed only when its source ends with a line of the opening
  character at least as long as the opening run *and* the parser did not emit that line as
  content (a shorter, over-indented, `>`-prefixed or tab-trailed candidate is unclosed).
- **Language tag:** the leading word characters of the info string, as the old regex read it
  (```` ```js{1} ```` and ```` ```js,ignore ```` are `js`).
- A link inside image alt text is not a link; `@doc(` is not a call.

## External review — folded in

- **Closed fences by offset:** the check reads only the source the parser did not emit as
  content (past the last `Text` of the block), so a closed fence whose last content line looks
  like a closer stays closed. A bare `\r` ends no fence opener in pulldown-cmark 0.13.6 (the
  opener is paragraph text), so such a body has no fence; a test pins that.
- `split` enters a `return` only on the whole word (`return-code` is not one); the image depth
  counter saturates; `file_to_concept_id`'s non-UTF-8 refusal is tested in memory; tests pin an
  empty and an unknown later root and the `DuplicateConceptId` → `InvalidInput` mapping;
  KNOWN-LIMITATIONS' reader version, footnote rules and guard read count are current.
