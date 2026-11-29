# O3: OKF v0.3 `sources` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Frontmatter `sources` becomes `citation` edges carrying each entry's signals, to an
`external-resource` or to a concept of the bundle. Footnote labels are checked against
`sources[].id`, body http(s) links stay citations only without `sources`, and links and path
fields share one percent-decoding resolver with the v0.2 root fallback for path fields.

**Architecture:** One path resolver in `okf/linker.rs` serves links, `superseded_by` and
`sources[].resource`. A new `okf/sources.rs` reads `sources` per file, following the
`okf/provenance.rs` pattern. `parse_bundle` resolves targets once every concept id is known,
salts each concept's hash with its outcomes, and checks footnotes. The syncer writes the
citations with their signals; the schema gains seven attributes and lets `concept` play
`cited-resource`.

**Tech Stack:** Rust, `serde_yaml`, `sha2`, TypeDB 3.15 (TypeQL), `cargo nextest`.

**Spec:** `docs/superpowers/specs/2026-11-28-okf-v03-sources-design.md`

## Global Constraints

- Gates before every commit, each checked by its own exit code:
  - `cargo fmt --all -- --check`;
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`;
  - the same with `--features cyber`.
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`
  against TypeDB 3.15 on `127.0.0.1:1729`. Never touch the database `gecko`.
- Stage named paths only. The user's untracked
  `docs/superpowers/specs/2026-11-28-gecko-ui-architecture-and-ux-design.md` and
  `docs/superpowers/specs/2026-11-28-gecko-studio-cyber-wireframe-spec.md` are never staged.
- Never edit frozen fixtures under `*/tests/fixtures/`, `openwiki/`, or landed design docs.
- Every new schema type has a one-sentence greenfield `@doc`. `citing-concept`'s `@doc` is
  not changed (it triggers `core/citation-required-roles`, `db/mod.rs:58`).
- All TQL is parameterized (`run_rows` with `given`); labels never come from input.
- Comments are greenfield: no item tags (`O3`), no changelog phrasing.
- Each test is watched failing before its code is written. A test that cannot fail first is
  labelled a regression test in its doc comment.
- `citations_attempted` stays an attempted count.

## Review Focus

1. **A populated database on the pre-tightening schema, re-synced, with body http links and no
   `sources`.** The nested `not { $cit has source-id $x; }` would fail to parse there. Pinned
   by the existing `tightened_schema_applies_to_a_populated_database` (Task 5 runs it) and a
   new older-schema test in Task 5.
2. **Resync idempotency with mixed keys:** a concept with an `id`-less entry and an `id`'d
   entry naming the same `https://x`, synced twice, keeps exactly two edges. Task 5.
3. **The repo's own `openwiki/` bundle** (75 `repo://` entries, `okf_version: "0.2"`) syncs,
   and its `sources` leaves `metadata-json`. Task 5.
4. **Hostile paths:** `%2F`, `%00`, `%zz`, `%` at the end, and `..%2F..` never panic, never
   climb out of the root, and resolve to nothing. Task 1.
5. **Cross-file drift:** a cited concept deleted (or added later) without touching the citing
   file switches the edge between the concept and an `external-resource`, with no stale edge
   left. Task 3 (hash) and Task 5 (sync).

---

### Task 1: One path resolver, with percent-decoding and the v0.2 fallback

**Files:**
- Modify: `core/gecko-engine/src/okf/linker.rs` (`extract_links` at `:27`,
  `resolve_relative_path` at `:116`)
- Modify: `core/gecko-engine/src/okf/parser.rs` (`concept_target` at `:826`,
  `resolve_supersessions` at `:770`, its call in `parse_bundle` at `:431`)
- Test: the `linker` tests; `parser::supersession_tests`

**Interfaces:**
- Produces, in `linker.rs`:
  - `pub fn resolve_path(value: &str, source_concept_id: &str) -> Option<String>`: the
    bundle-relative path the value names, decoded and normalized, still with its extension.
    It returns `None` for a URI scheme, an invalid escape, a segment decoding to `/` or NUL,
    or a climb above the root. It strips `#…` then `?…` first.
  - `pub fn resolve_relative_path` keeps its signature and behaviour for `.md` link targets,
    now through `resolve_path`, so it decodes too.
  - `pub(crate) fn has_uri_scheme(value: &str) -> bool`, moved here from `parser.rs:815`
    unchanged.
- Produces, in `parser.rs`:
  - `fn path_fallback(okf_version: Option<&str>) -> bool`: true for `None`, or exactly
    `<u32>.<u32>` with `(major, minor) <= (0, 2)`.
  - `concept_target(value, source_id, ids, fallback: bool)`: when the value has no leading
    `/` and names no concept from the file's directory, and `fallback` is set, it retries the
    value from the root.

- [ ] **Step 1: Write the failing tests** in `linker.rs`:
  - `percent_encoded_segments_decode`: `resolve_relative_path("my%20concept.md", "a/b")` is
    `Some("a/my concept")`.
  - `an_encoded_slash_or_nul_resolves_to_nothing`: `%2F`, `%2f` and `%00` give `None`.
  - `a_bad_escape_resolves_to_nothing`: `a%zz.md`, `a%.md` and `a%2.md` give `None`.
  - `a_truncated_or_non_ascii_escape_resolves_to_nothing`, through `resolve_path` directly:
    `x.md%`, `x.md%2`, `a%é.md` and `%FF.md` (invalid UTF-8) give `None`.
  - `a_link_with_a_uri_scheme_is_not_a_concept_link`: `[x](v2:new.md)` gives no link.
  - `an_encoded_climb_cannot_leave_the_root`: `..%2F..%2Fx.md` gives `None`, and
    `%2E%2E/x.md` from `"a/b"` gives `Some("x")`. A decoded `..` is a path segment, as RFC
    3986 normalizes it.
  - `extract_links_decodes_targets`: `[x](my%20concept.md)` from `"c"` links to `"my concept"`.
- [ ] **Step 2: Write the failing tests** in `parser::supersession_tests`:
  - `path_fallback_reads_the_declared_version`: `None`, `"0.2"`, `"0.1"` and `"0.0"` are true;
    `"0.3"`, `"0.10"`, `"1"`, `"0.2.0"`, `"v0.2"` and `"latest"` are false.
  - `superseded_by_falls_back_to_the_root_in_an_old_bundle`: in `sub/old.md`,
    `superseded_by: new.md` with `new.md` at the root gives the edge with no `index.md`, and
    with `okf_version: "0.2"`; with `"0.3"` it warns "names no concept".
  - `a_root_absolute_value_never_falls_back`: `/sub/new.md` with only a root `new.md` warns.
  - `superseded_by_decodes_its_path`: `superseded_by: my%20new.md` resolves to `"my new"`.
  - `a_link_never_falls_back_to_the_root`: `[x](new.md)` in `sub/a.md` of an unversioned
    bundle with only a root `new.md` gives a link to `sub/new`, which is not created at sync.
- [ ] **Step 3: Run them.** `cargo nextest run -p gecko-engine --no-default-features -j 1 linker supersession_tests`.
  Expected: FAIL. The decode tests get the raw text, and `path_fallback` doesn't exist.
- [ ] **Step 4: Implement** `resolve_path` (split on `/`, decode each segment's `%XX` as bytes,
  then require valid UTF-8 without `/` or NUL; then the existing `.`/`..` normalization), and
  route `resolve_relative_path` and `concept_target` through it. Add `path_fallback`. Pass
  `path_fallback(root_index.okf_version.as_deref())` from `parse_bundle` into
  `resolve_supersessions`. Links keep calling `resolve_relative_path` with no fallback.
- [ ] **Step 5: Run** the Step 3 command, then `cargo nextest run -p gecko-engine --no-default-features -j 1`.
  Expected: PASS.
- [ ] **Step 6: Commit.** Run the gates, then
  `git add core/gecko-engine/src/okf/linker.rs core/gecko-engine/src/okf/parser.rs`,
  with the message "Links and path fields share one percent-decoding resolver".

---

### Task 2: Reading `sources`

**Files:**
- Create: `core/gecko-engine/src/okf/sources.rs` (register in `okf/mod.rs`)
- Modify: `core/gecko-extension-api/src/okf.rs` (`OkfCitation` at `:193`)
- Modify: `core/gecko-engine/src/okf/parser.rs` (`OKF_KEYS` at `:127`, `parse_concept` at `:210`,
  `ParsedFile::Concept`, its three match sites at `:388`, `:964`, `:988`)
- Modify: `core/gecko-engine/src/okf/linker.rs:40` (the body-link `OkfCitation`)
- Modify: `core/gecko-engine/src/syncer/bundle.rs:1440` (`create_citations` compiles against
  the new type; it is rewritten in Task 5)
- Modify: `linker.rs:251-252`, the test asserting `target_url` and `link_text`
- Test: the `sources` tests module

**Interfaces:**
- Produces, in `gecko-extension-api/src/okf.rs`:
  ```rust
  pub enum CitationTarget { Concept(String), External(String) }
  pub enum CitationOrigin { BodyLink { link_text: String }, Source(OkfSourceSignals) }
  pub struct OkfSourceSignals {
      pub id: Option<String>, pub title: Option<String>, pub author: Option<String>,
      pub usage_count: Option<i64>, pub last_modified: Option<DateTime<Utc>>,
      pub usage_window: Option<(DateTime<Utc>, DateTime<Utc>)>,
  }
  pub struct OkfCitation { pub source_id: String, pub target: CitationTarget, pub origin: CitationOrigin }
  ```
  Each derives `Debug, Clone, PartialEq, Eq`, and each field has a one-line doc. A body link
  is `External(url)` with `BodyLink`.
- `sources` is a private module (`mod sources;` in `okf/mod.rs`), so its items are `pub`
  inside it without leaving the crate; `ParsedFile` and `parse_concept` become `pub(crate)`
  (no caller outside `parser.rs`). The fields read only from Task 3 on carry
  `#[cfg_attr(not(test), expect(dead_code))]` until then, removed in Task 3.
- Produces, in `sources.rs`:
  - `pub struct SourceEntry { pub resource: String, pub signals: OkfSourceSignals }`.
  - `pub struct ConceptSources { pub entries: Vec<SourceEntry>, pub raw: serde_yaml::Value, pub keep_raw: bool }`.
    `entries` are the valid entries, in order, after the duplicate-`id` rule (the
    duplicate-target rule needs resolved targets and runs in Task 3). The window is
    already resolved onto each entry: its own, else the sibling's, and only with a
    `usage_count`.
  - `pub fn take_sources(map: &mut HashMap<String, Value>, path: &str, warnings: &mut Vec<String>) -> Option<ConceptSources>`.
    It is `None` when `sources` is absent after the `OKF_KEYS` pass, and then it leaves a
    sibling `usage_window` in `map`, so it lands in `metadata-json`. Otherwise it removes
    `sources` and `usage_window` from `map`. It reinserts the sibling `usage_window` when that is malformed
    or carries an unknown key. `raw` goes back into `map` only in Task 3, after resolution,
    when `keep_raw` is set or an outcome requires it.
- Produces: `ParsedFile::Concept` becomes a struct variant
  `Concept { concept: Box<OkfConcept>, warnings: Vec<String>, superseded_by: Option<String>, sources: Option<ConceptSources> }`.

- [ ] **Step 1: Write the failing tests** in `sources.rs`. Each runs `take_sources` on a YAML
  map and checks the entries, `keep_raw`, and the warnings:
  - `a_list_of_entries_is_read_in_order`: two entries with every signal typed. `keep_raw` is
    false, and there are no warnings.
  - `a_single_mapping_is_one_entry`.
  - `a_bad_entry_is_skipped_with_a_warning`: a string entry, a missing `resource`, and a blank
    `resource`. Each warns with the file, `sources[i]` and the value as written, and sets
    `keep_raw`.
  - `a_bad_signal_is_untyped_and_warned`, one case each:
    - `usage_count: -1`, `1.5`, `"lots"` and `9223372036854775808` (above `i64::MAX`:
      TypeDB `integer` is `i64`, so `usage_count` is read as `0..=i64::MAX`);
    - `last_modified: 2026-13-01`;
    - `usage_window` with only `from`, and with `from > to`;
    - `title: [a]`.
    The entry is kept without that signal, and `keep_raw` is set.
  - `a_scalar_signal_is_its_string_form`: `id: 1` gives `"1"` and `id: true` gives `"true"`.
  - `empty_signals_are_absent`: `id: ""`, `author: null` and `usage_window: []` give no
    warning and leave `keep_raw` clear.
  - `an_unknown_entry_key_keeps_the_raw_value_quietly`: `x-weight: 3` sets `keep_raw` with no
    warning.
  - `a_non_list_sources_is_present_and_empty`: `sources: 5` gives `Some` with no entries,
    `keep_raw` set, and a warning.
  - `the_entry_window_wins_over_the_sibling`, `the_sibling_window_applies_to_counted_entries_only`.
  - `a_bad_sibling_window_stays_in_metadata`, `a_sibling_window_with_an_unknown_key_stays_quietly`.
  - `a_duplicate_id_skips_the_later_entry`: the same `id` with two different resources. The
    second is dropped with a warning, and `keep_raw` is set.
  - `two_ids_on_one_target_are_two_entries`.
  - `a_window_without_sources_stays_in_metadata`.
  - In `parser.rs`: `sources_empty_forms_are_absent`. `sources: []`, `sources: ""` and
    `sources:` each parse to `sources: None`.
- [ ] **Step 2: Run them.** `cargo nextest run -p gecko-engine --no-default-features -j 1 sources`.
  Expected: FAIL to compile, because the module doesn't exist yet.
- [ ] **Step 3: Implement** the types, `take_sources` (reuse `provenance::parse_time`,
  `is_empty_value`, `parser::scalar_string` and `yaml_as_written`, made `pub(crate)` where
  needed), the `OKF_KEYS` additions, and the `ParsedFile` change. `extract_links` builds the
  new `OkfCitation` shape. In this task `create_citations` writes only `External` +
  `BodyLink` citations with today's query; Task 3 is the first to produce any other shape,
  and Task 5 writes them. Warnings use `"Concept file '{path}' has an invalid '{key}' ({value}); it is kept in metadata-json and not typed"`,
  the provenance wording, with `key` such as `sources[1].usage_count`.
- [ ] **Step 4: Run** the Step 2 command, then the gecko-engine suite. Expected: PASS.
- [ ] **Step 5: Commit** with the message "A concept's sources are read from its frontmatter".
  Stage `core/gecko-engine/src/okf/{sources.rs,mod.rs,parser.rs,linker.rs}`,
  `core/gecko-engine/src/syncer/bundle.rs` and `core/gecko-extension-api/src/okf.rs`.

---

### Task 3: Resolving sources, the body fallback, and the outcome hash

**Files:**
- Modify: `core/gecko-engine/src/okf/parser.rs` (`parse_bundle`, `salt_with_outcome` at `:836`,
  `OKF_READ_VERSION` at `:109`, `the_read_version_salts_the_file_hash`)
- Modify: `core/gecko-extension-api/src/okf.rs` (the `OkfBundle.citations` and `warnings` docs)
- Test: `parser::sources_resolution_tests` (new)

**Interfaces:**
- Consumes: `ConceptSources` (Task 2); `resolve_path`, `has_uri_scheme`, `concept_target`
  with its fallback flag (Task 1).
- Produces: `fn resolve_sources(bundle_root, concepts: &mut [OkfConcept], sources: Vec<Option<ConceptSources>>, ids: &HashSet<String>, fallback: bool, warnings) -> SourceResolution`,
  where `struct SourceResolution { citations: Vec<OkfCitation>, outcomes: Vec<Vec<Outcome>>, declared_ids: Vec<Vec<String>> }`
  is indexed by concept. It applies the duplicate-target rule on the resolved target: a
  later `id`-less entry whose target matches an earlier `id`-less one is skipped, warned
  unless identical, and keeps the raw `sources`.
- `resolve_supersessions` returns `(Vec<OkfSupersession>, Vec<Option<Outcome>>)`.
- Produces: `enum Outcome { Supersession(Option<String>), Source(SourceOutcome) }` with
  `enum SourceOutcome { Concept(String), External(String), SelfCitation }`. It also produces
  `fn salt_with_outcomes(file_hash: &str, outcomes: &[Outcome]) -> String`, which replaces
  `salt_with_outcome`. The hash is SHA-256 over the file hash, then for each outcome its tag
  and value, each preceded by its byte length as a `u64` in big-endian.
  `resolve_supersessions` stops salting and returns its outcomes. `parse_bundle` salts once
  per concept that has any outcome.
- `OKF_READ_VERSION` is `"3"`.

- [ ] **Step 1: Write the failing tests:**
  - `each_resource_form_cites_its_target`, one bundle with:
    - `https://x` → `External("https://x")`;
    - `repo://a/b.rs` → `External` as written;
    - `v2:new.md` → `External`;
    - `/b.md` and `b.md` (the same directory) → `Concept("b")`;
    - `b.md#part` → `Concept("b")`;
    - `all queries in project X` → `External`, with no warning;
    - `missing.md`, `data.csv` and `../../out.md` → `External` as written, with no warning.
  - In the same test, `a%zz.md` and `a%2Fb.md` → `External` as written, with no warning.
  - `a_repeated_target_without_id_is_skipped`: `b.md` and `/b.md`, both without `id` and with
    differing `title`s, give one citation, a warning, and the raw `sources` kept. An
    identical repeat gives no warning and also keeps the raw value.
  - `a_self_citation_gives_no_edge_and_keeps_the_raw_value`. It warns, and `sources` is back
    in `extra_metadata`. Its `id` is in the declared ids.
  - `a_valid_sources_leaves_metadata_json`, and `a_kept_raw_sources_is_written_as_written`.
  - `sources_suppress_body_link_citations`: a body `[x](https://y)` with valid `sources`, with
    `sources: 5`, and with all entries bad gives no `BodyLink` citation. With `sources: []` or
    no `sources`, it gives one.
  - `a_source_falls_back_to_the_root_in_an_old_bundle`: the Task 1 fallback, applied to
    `sources[].resource`.
  - `the_source_outcome_salts_the_hash`: the hash changes when `b.md` is added, when it loses
    its `type`, and when `index.md` switches to `okf_version: "0.3"` (so the fallback stops).
    A concept with neither `sources` nor `superseded_by` keeps `concept_file_hash` of its
    bytes.
  - `outcomes_cannot_run_together`: `[External("ab"), External("c")]` and
    `[External("a"), External("bc")]` salt to different hashes.
  - `the_read_version_salts_the_file_hash` also asserts `OKF_READ_VERSION == "3"`, so it fails
    before the bump.
- [ ] **Step 2: Run them.** `cargo nextest run -p gecko-engine --no-default-features -j 1 sources_resolution_tests read_version`.
  Expected: FAIL.
- [ ] **Step 3: Implement** `resolve_sources` with the design's table, in row order: a URI
  scheme, then the concept itself, then another concept, then `External` as written. Add
  `salt_with_outcomes` and the body-fallback rule in `parse_bundle`: drop a concept's
  `BodyLink` citations when its `sources` is `Some`. Reinsert the raw `sources` into
  `extra_metadata` (`kept_as_written`) when `keep_raw` is set or there is a self-citation.
  Bump `OKF_READ_VERSION`.
- [ ] **Step 4: Run** the Step 2 command and the gecko-engine suite. Expected: PASS. Then run
  the O7b test `the_resolution_outcome_salts_the_hash`, which must still pass through the new
  salt.
- [ ] **Step 5: Commit** with the message "A source resolves to a concept or an external resource, and salts the hash".
  Stage `core/gecko-engine/src/okf/{parser.rs,sources.rs}` and
  `core/gecko-extension-api/src/okf.rs`.

---

### Task 4: Footnote labels are checked against `sources[].id`

**Files:**
- Modify: `core/gecko-engine/src/okf/linker.rs` (new `footnote_labels`)
- Modify: `core/gecko-engine/src/okf/parser.rs` (`parse_bundle`, after `resolve_sources`)
- Test: the `linker` tests; `parser::sources_resolution_tests`

**Interfaces:**
- Consumes: the declared ids per concept (Task 3).
- Produces: `pub fn footnote_labels(body: &str) -> Vec<String>`: each distinct
  `[^label]` reference label in first-seen order. It skips fenced code (```` ``` ```` and
  `~~~` fences, three or more of the same character, closed by a matching fence), inline code
  spans (backtick runs of equal length), and lines that start, after up to three spaces, with
  a `[^label]:` definition.
- The warning reads `"Concept file '{path}' cites footnote '[^{label}]', which matches no sources id"`.

- [ ] **Step 1: Write the failing tests** in `linker.rs`:
  - `footnote_labels_are_read_in_order_once`;
  - `labels_in_code_are_skipped`, covering a ```` ``` ```` fence, a `~~~` fence, and a
    `` `[^x]` `` code span with single and double backticks;
  - `definition_lines_are_skipped`, while a reference inside a definition's text is still read;
  - `an_unclosed_fence_hides_the_rest`, which matches CommonMark.
- [ ] **Step 2: Write the failing tests** in `parser::sources_resolution_tests`:
  - `an_unmatched_footnote_warns_once`: `[^typo]` used twice gives one warning, and `[^a]`
    matching `id: a` gives none;
  - `labels_match_ids_exactly`: `[^A]` against `id: a` warns;
  - `footnotes_without_ids_are_plain_gfm`: a concept with no `sources`, and one whose sources
    have no `id`, never warn;
  - `a_self_citation_id_matches_its_footnote`.
- [ ] **Step 3: Run them.** `cargo nextest run -p gecko-engine --no-default-features -j 1 -E 'test(/okf::linker::/) | test(footnote) | test(labels_match) | test(self_citation_id)'`.
  Expected: FAIL.
- [ ] **Step 4: Implement** `footnote_labels` as a line scanner, not a regex over the body: it
  tracks the open fence and strips code spans per line. Call it in `parse_bundle` only for
  concepts with a declared id.
- [ ] **Step 5: Run** the Step 3 command and the gecko-engine suite. Expected: PASS.
- [ ] **Step 6: Commit** with the message "A footnote label that matches no source id is warned about".
  Stage `core/gecko-engine/src/okf/{linker.rs,parser.rs}`.

---

### Task 5: Schema and sync

**Files:**
- Modify: `core/gecko-engine/schema/core_schema.tql` (`:17`, `:45-48`, the concept `plays` at
  `:112`, `:114-116`)
- Modify: `core/gecko-engine/src/db/mod.rs` (`CORE_MIGRATIONS`)
- Modify, if the probe needs it: `core/gecko-extension-api/src/migration.rs` (a migration form
  for a role's `@doc`, with its `check_migrations` tests)
- Modify: `core/gecko-engine/src/syncer/bundle.rs` (`create_citations` at `:1440`, its caller
  at `:395`)
- Test: `gecko-bin/tests/bundle_sync_test.rs`, `gecko-bin/tests/schema_init_test.rs`

**Interfaces:**
- Consumes: `OkfCitation` (Task 2), as produced by Task 3.
- Produces, in the schema:
  - `concept plays citation:cited-resource`;
  - `citation` owns, each `@card(0..1)`, `source-id`, `source-title`, `source-author`
    (string), `usage-count` (integer, `@range(0..)`), `source-last-modified`,
    `usage-window-from` and `usage-window-to` (datetime).
  - Each new attribute gets a one-sentence `@doc` saying which `sources` key it holds.
- Produces, in `CORE_MIGRATIONS`, one migration per changed `@doc`, with the design's wording:
  - `citation`: `undefine @doc from citation sub okf-link;`. Its `@doc` sits on a `sub`
    declaration, which `redefine` cannot reach (`mem-gecko/src/tql.rs:68`). The shipped
    `define` installs the new text.
  - `external-resource`: `redefine entity external-resource @doc("…");`.
  - `cited-resource` (a specialized role): the form the Step 1 probe finds. No form
    `check_migrations` accepts today reaches a role line, so `migration.rs` gains one, with
    tests, for exactly that form.
  - `target-url`: none if the probe shows a plain `define` adds a `@doc`, else a `redefine`.
  - Each `applies_when` is the old `@doc(...)` text alone, so it matches with or without a
    role `@card`.
  - Add the four pairs to `schema_init_test.rs`'s `OKF_DOCS` list, or to a sibling list
    covering roles and relations.

- [ ] **Step 1: Probe the engine** with a throwaway database (not `gecko`):
  - Does `define attribute target-url @doc("…");` add a `@doc` to an attribute that has
    none, or is a `redefine` needed?
  - What text does the database print for `relates cited-resource as target` (with
    `@card(1)` and `@doc`) and for `entity external-resource`?
  - What form changes a specialized role's `@doc` (`redefine relation citation relates
    cited-resource as target @doc(…)`, or `undefine @doc from …` then `define`)?
  - Does `undefine @doc from citation sub okf-link;` followed by the shipped `define` work?
  - Does re-inserting an identical `has` on a `@card(0..1)` ownership that already holds it
    succeed as a no-op? This governs the resync in Step 5.
  - Does each chosen form pass `check_migrations`?

  Record the answers as a ledger ruling. Choose each migration's form from them, and drop
  the `target-url` migration if a plain `define` in `core_schema.tql` is enough.
- [ ] **Step 2: Write the failing tests** in `bundle_sync_test.rs`:
  - `an_external_source_round_trips_with_its_signals`: one entry with all six signals. Read
    back each attribute on the `citation`, and the `external-resource`'s `target-url`. Sync
    again unchanged: it succeeds, one citation remains, and each signal attribute count is 1.
  - `a_source_to_a_concept_cites_the_concept`.
  - `a_cited_concept_that_comes_and_goes_switches_the_edge`:
    1. `a.md` cites `/b.md` while `b.md` is missing, giving an `external-resource`;
    2. add `b.md`, and the edge goes to concept `b` with no external edge left;
    3. delete `b.md`, and the edge goes back to the `external-resource`.
  - `mixed_keys_on_one_target_stay_two_edges` (Review Focus 2): one entry with `id: a` and
    one without, on `https://x`, both with a `title`. Sync twice and expect exactly 2
    citations, one with `source-id "a"`, and 2 `source-title` ownerships.
  - `a_concept_that_gains_sources_loses_its_body_citations`: it also asserts the new
    source's edge, so it fails before Step 5.
  - `the_openwiki_bundle_syncs_its_sources`: parse `../openwiki` and sync it. Expect as
    many citations as the parsed bundle's citations after the edge-key dedup (75 entries
    today), and no `metadata-json` containing `"sources"`.
- [ ] **Step 3: Write the failing tests** in `schema_init_test.rs`. Following
  `SUPERSESSION_SCHEMA` and `without`, add `SOURCES_SCHEMA`, the shipped text of the seven
  `owns`, the new attributes and the new `plays`. In `core_schema.tql` the new `owns` lines
  go before `owns link-text @card(0..1);` and the new `plays` before
  `plays citation:citing-concept;`, so cutting them with `without()` leaves valid TQL.
  - `sources_against_an_older_schema_fail_the_sync`: a bundle with `sources` on
    `without(CORE_SCHEMA, &SOURCES_SCHEMA)` makes `sync_okf` return `Err`.
  - `body_link_citations_sync_against_an_older_schema` (Review Focus 1): a bundle without
    `sources`, with a body `https://` link, syncs on that schema twice, the second time after
    an edit, and has 1 citation. It writes its file directly, since `write_okf` fixes the
    body. It is a regression test: today's query already passes it, and it fails only if
    Step 5 drops the guard.
  - Extend `previous_core_schema_upgrades_to_the_shipped_schema` with the new `@doc` pairs.
- [ ] **Step 4: Run them.** `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1 -E 'test(an_external_source_round_trips_with_its_signals) | test(a_source_to_a_concept_cites_the_concept) | test(a_cited_concept_that_comes_and_goes_switches_the_edge) | test(mixed_keys_on_one_target_stay_two_edges) | test(a_concept_that_gains_sources_loses_its_body_citations) | test(the_openwiki_bundle_syncs_its_sources) | test(sources_against_an_older_schema_fail_the_sync) | test(body_link_citations_sync_against_an_older_schema) | test(previous_core_schema_upgrades_to_the_shipped_schema)'`.
  Expected: FAIL, except the labelled regression test.
- [ ] **Step 5: Implement the schema and the migrations.** Then rewrite `create_citations`:
  - `put` each distinct `External` value.
  - Dedup rows on the edge key (citing concept, target, `id`), first occurrence kept.
  - Insert the concept-target and external-target edges with two queries, each with a
    `source-id` and a no-`source-id` variant.
  - The no-`source-id` guard carries the nested `not { $cit has source-id $x; }` only when
    `defines_attribute(&schema, "source-id")`; thread that flag from `sync_bundle`'s schema
    read at `:235`.
  - Then attach each other present signal with its own `run_rows`, matching the edge by its
    key.
  - Body-link rows keep `has link-text == $txt`.
  - Return the number of deduped rows. The parser already applies the edge-key rules, so
    this dedup is a backstop that never fires for parser output.
- [ ] **Step 6: Run** the Step 4 command, then
  `cargo nextest run -p gecko-bin --no-default-features --features cyber -j 1 -E 'test(tightened_schema_applies_to_a_populated_database) | test(a_database_holding_a_one_player_core_relation_upgrades)'`
  (Review Focus 1 and the `citation-required-roles` cleanup),
  `cargo nextest run -p gecko-engine --no-default-features core_migrations`, and the full
  suite with `-j 1`. Expected: PASS.
- [ ] **Step 7: Commit** with the message "Sources sync as citations with their signals".
  Stage `core/gecko-engine/schema/core_schema.tql`, `core/gecko-engine/src/db/mod.rs`,
  `core/gecko-engine/src/syncer/bundle.rs`, `gecko-bin/tests/bundle_sync_test.rs`,
  `gecko-bin/tests/schema_init_test.rs`, and `core/gecko-extension-api/src/migration.rs` if
  changed. The probe's ruling goes in the SDD ledger, which git ignores.

---

### Task 6: Close the item

**Files:**
- Modify: `docs/refactor/KNOWN-LIMITATIONS.md` ("OKF frontmatter" section)
- Modify: `docs/refactor/OWED-WORK-LEDGER.md` (the O3 row to Landed; the reconciliation line)

- [ ] **Step 1: Update `KNOWN-LIMITATIONS.md`.** Add bullets for:
  - the `sources` rules, including the "present means no body fallback" boundary;
  - footnotes, which give warnings only;
  - the shared path rule, with decoding and the path-field-only v0.2 fallback;
  - the shared `external-resource` node for a relative value written from two directories;
  - `external-resource` nodes, which are never collected.

  Update the `superseded_by` bullet for decoding and the fallback.
- [ ] **Step 2: Update the ledger.** Move O3 to Landed, naming the design and the pinning
  tests. Set the reconciliation line to the `main` commit of the merge base.
- [ ] **Step 3: Run the gates and the full suite.** Expected: PASS.
- [ ] **Step 4: Commit** with the message "docs: close O3", staging the two named files.
