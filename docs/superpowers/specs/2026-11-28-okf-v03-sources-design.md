# O3: OKF v0.3 `sources`, keyed footnotes, and the shared path rule

Ledger item **O3** (`docs/refactor/OWED-WORK-LEDGER.md`). Spec: OKF v0.3
(<https://github.com/open-knowledge-format/open-knowledge-format/blob/main/SPEC.md>) §4.2, §5.1,
§6, §6.2, §6.4, §11.2, §12.1, Appendix B. Size M.

## Intent

v0.3 records what a concept derives from in frontmatter `sources` (§5.1) and attributes a
single claim with a footnote whose label is a `sources[].id` (§4.2). It says "Do not use a list
of citations in the body". GECKO reads neither: `sources` lands whole in `metadata-json`, and
every http(s) link in the body becomes a `citation` (`okf/linker.rs:38`). The trigger fired:
`openwiki/` has 75 `sources` entries across 15 pages, all `repo://…`, all with an `id`, and no
footnotes or http links in its bodies.

After O3, an agent reading the graph sees each source a concept states as a `citation` edge,
carrying the entry's own signals, to an `external-resource` or, for a source inside the bundle,
to the cited concept itself (§6.4: a path field that resolves to a concept is a graph edge).

O3 also settles the path rule that `superseded_by` (O7b) shares: percent-decoding, the v0.2
root fallback, and the colon-in-first-segment case.

## Goals

- Every valid `sources` entry gives one `citation` from the concept, with its `id`, `title`,
  `author`, `usage_count`, `last_modified` and `usage_window` on the edge.
- A `resource` that resolves to a concept of the bundle cites that concept; anything else cites
  an `external-resource`.
- A footnote label that matches no `sources[].id` is warned about.
- Body http(s) links stay citations only for a concept without `sources`.
- Links and path fields are percent-decoded; path fields get the v0.2 root fallback.

## Non-goals

- Garbage-collecting `external-resource` nodes no concept cites. mem links beliefs to them
  (`source-link:origin`, `mem_types.tql:226`), so a GC needs belief-tier protection. Separate
  item.
- Storing anything from a footnote on the edge, or the footnote's text.
- A credibility score, or propagating credibility through concept-to-concept citations (§5.1
  leaves both to the consumer).
- The top-level `resource` field. It stays stored as written in `resource-uri`.
- Parsing a v0.1 `# Citations` section (Appendix B). The body-link fallback below covers it.

## Approaches

**What a source inside the bundle becomes.**
- **(A, chosen)** `concept` also plays `citation:cited-resource`. Every source is one relation
  type with its signals in one place, and "what does X cite?" is one query. It mirrors mem's
  `source-link:origin`, which both `concept` and `external-resource` play.
- (B) A separate edge type for in-bundle sources and `citation` for external ones. The signals
  split across two relation types.
- (C) An `external-resource` keyed by the resolved path. Simplest, but it breaks §6.4.

**`sources: []`.**
- **(a, chosen)** It is absent (§11.2 rule 1), as every other key in `OKF_KEYS` is, so the body
  fallback applies.
- (b) It means "no citations". A GECKO-only opt-out that other v0.3 tools would not honour.

The user picked (A) and (a) on 2026-11-28, and approved the calls below.

## Design

### Reading `sources`

`"sources"` and `"usage_window"` join `OKF_KEYS`, so null, `""` and `[]` are absent. A single
mapping is a one-item list (§11.2 rule 2). It follows the provenance pattern of
`okf/provenance.rs` (O2/O4):

- A valid entry is a mapping with a non-blank string `resource`. An entry that is not a mapping,
  or has no usable `resource`, is skipped with a warning (§11.2 rule 3).
- A null, `""` or `[]` signal is absent (§11.2 rule 1), as `generated.at` is.
- A signal with a bad value is not typed and is warned about; the entry still gives its edge.
  - `id`, `title`, `author`: a non-blank scalar, kept as its string form, as the top-level
    `title` is read. So `id: 1` is `"1"` and joins `[^1]`. A list or mapping is bad.
    *(Settled at the builder check.)*
  - `usage_count`: a YAML integer from 0 to `i64::MAX` (TypeDB `integer` is 64-bit signed).
  - `last_modified`: a timestamp, read by `provenance::parse_time` (date-only is midnight UTC).
  - `usage_window`: a mapping with both `from` and `to` timestamps, `from <= to`.
- The whole raw `sources` stays in `metadata-json` when any entry or signal is malformed, or any
  entry carries a key §5.1 does not define. Unknown keys get no warning (§4.1). Otherwise
  `sources` leaves `metadata-json`.
- `sources` that is present but is not a list or mapping (`sources: 5`), or whose entries are all
  invalid, is **present**: warned about, kept in `metadata-json`, zero citations, and no body
  fallback.

**The window.** An entry's own `usage_window` wins over the sibling `usage_window`. A window is
stored only on an edge whose entry has a `usage_count`, because it is the range of that count
(§5.1). The sibling is validated like an entry's. It stays in `metadata-json` when malformed
(with a warning) or when it carries a key other than `from` and `to` (quietly, §4.1), and
leaves it otherwise.

**Duplicates, in entry order.**
- The edge key is (concept, target, `id`), where a missing `id` is its own value.
- A later entry with an `id` already used by this concept is skipped with a warning, whatever
  its target, so a footnote label has one meaning.
- A later entry with no `id` and the same target as an earlier one is skipped. It is warned
  about unless it is identical to that earlier entry.
- Each skip keeps the raw `sources` in `metadata-json`.
- A self-citation (table row 2 below) also keeps the raw `sources`, since no edge carries its
  signals. Its `id` still counts for the duplicate rule and the footnote check.
  *(Settled at the builder check.)*

### Resolving a `resource`

The value is read in this order:

| # | The value | Cites |
|---|---|---|
| 1 | has a URI scheme (`has_uri_scheme`, §6 rule 1), such as `https://…` or `repo://…` | `external-resource`, as written |
| 2 | resolves by the path rule below to the concept itself | nothing, with a warning |
| 3 | resolves to another concept of the bundle | that concept |
| 4 | anything else: a scope descriptor ("all queries in project X"), a missing file, an asset, a non-`.md` path, a climb out of the root, an undecodable escape | `external-resource`, as written, no warning |

Row 4 warns about nothing, because a scope descriptor has no shape to tell it from a missing
path. `v2:new.md` is a URI by RFC 3986 and lands in row 1. Two concepts that write the same
value share one `external-resource`; every per-concept signal is on the edge, so that is
harmless. The same relative value written from two directories names two different files but
shares a node; this is recorded in KNOWN-LIMITATIONS.

### The shared path rule

It applies to links and to every path field GECKO resolves (`superseded_by`,
`sources[].resource`), through one resolver shared by `extract_links` and the path-field
readers:

1. A URI scheme is an absolute URL; nothing below runs.
2. Strip `#fragment`, then `?query`.
3. Split on `/` and percent-decode each segment. An invalid escape, or a segment that decodes
   to `/` or NUL, resolves to nothing. Decoding never panics.
4. A leading `/` resolves from the bundle root, anything else from the file's directory; `.`
   and `..` are normalized, and a climb above the root resolves to nothing.
5. **v0.2 fallback (path fields only, §6.2, §12.1).** When a value without a leading `/`
   names no concept from its file's directory, and the bundle declares `okf_version` 0.2 or
   earlier or declares none, it is tried from the bundle root. "Declares none" means no
   version was recorded (absent, or unreadable and so not recorded by `read_root_index`). A
   recorded version gets the fallback only when it is exactly `<major>.<minor>`, both unsigned
   integers, and `(major, minor) <= (0, 2)` compared as integers (so `0.10` is above `0.2`).
   Anything else recorded (`0.3`, `1`, `0.2.0`, `"v0.2"`, `"latest"`) gets none, since the bundle
   declared a version GECKO does not know to be old. *(Settled at the builder check.)* Links get no fallback:
   §6.2 grants it to path fields.

`superseded_by` (O7b) gains steps 3 and 5. Its table and warnings are otherwise unchanged.

### Footnotes

After `sources` is read, the body is scanned for footnote references `[^label]`, skipping
fenced code (```` ``` ```` and `~~~`), inline code spans, and `[^label]:` definition lines. The
check runs only when the concept has at least one declared `id`: the `id` of an entry with a
usable `resource`, whether it gave an edge or was a self-citation. A concept without `sources`,
or whose sources declare no `id`, uses ordinary GFM footnotes and is never warned. A reference
whose label matches no declared `id`, compared exactly (the label is a key, §5.1, though GFM
matches labels case-insensitively), is warned about once per label per concept.
*(Settled at the builder check.)*
Footnotes change nothing in the graph.

### Body links

A concept with no `sources` (absent or empty) keeps today's rule: each http(s) body link is a
`citation` to an `external-resource`, with its `link-text`. A concept whose `sources` is present,
valid or not, gets no citations from its body; its http links are ordinary links, which GECKO
does not store.

### Schema (`core_schema.tql`)

- `concept plays citation:cited-resource`.
- New attributes, each with its own `@doc`, owned by `citation @card(0..1)`: `source-id`,
  `source-title`, `source-author` (string), `usage-count` (integer, `@range(0..)`),
  `source-last-modified`, `usage-window-from`, `usage-window-to` (datetime). They are prefixed so
  they don't collide with `title` or an extension's names.
- `link-text` stays, for body-link citations only.
- Through `CORE_MIGRATIONS`, in whatever form the live engine and `check_migrations` accept
  (`citation`'s `@doc` is on a `sub` declaration, so it is `undefine @doc from … sub …` then
  the shipped `define`, as mem does): `citation`'s `@doc` (a concept's citation of a source it
  derives from: an external resource or another concept), `cited-resource`'s (the source being
  cited), `external-resource`'s (a source outside the bundle, as written: a URL, an unfollowable
  locator, or a scope descriptor), and `target-url`'s (the source as written). `target-url` has
  no `@doc` today (`core_schema.tql:17`); whether adding one is a `define` or a `redefine` is
  verified on the live engine.
- **`citing-concept`'s `@doc` is not changed:** `core/citation-required-roles`
  (`db/mod.rs:58`) is triggered by that exact text. A test pins that the cleanup still runs on
  the pre-tightening schema.
- The `target-url @key` stays: mem's `source-link:origin` depends on it.

### Parse output

`OkfCitation` gains the target kind (concept id or `external-resource` value) and an
`Option<OkfSourceSignals>` with the typed signals. A body-link citation has no signals and
carries its link text. Extension-built bundles keep using an empty `citations` list.

### Hash

A concept's citation targets depend on other files (whether a target is a concept) and on the
root `index.md` (the v0.2 fallback). The O7b salt generalizes: a concept with any `sources` entry
or a string `superseded_by` gets `file_hash` = SHA-256 over its file hash and a tagged list of
outcomes, in order: each `superseded_by` outcome as today, then each source's
`concept`, `external` or `self` tag with its id or value. Each outcome is length-prefixed
(tag and value each preceded by its byte length as a fixed-width integer), so adjacent outcomes
cannot run together, even for a YAML value holding a NUL. When an outcome changes, the concept is
rewritten, which removes its stale outgoing citations. A concept with neither keeps its file
hash. `OKF_READ_VERSION` goes from `"2"` to `"3"`, so every Markdown concept is re-read once and
`openwiki/`'s `sources` moves out of `metadata-json`.

### Sync (`syncer/bundle.rs`)

- `clear_concept_content` already deletes an updated concept's outgoing citations and nothing
  else. Incoming citations to a GC'd or retired concept go through the generic
  played-relations deletes (`bundle.rs:730`, `:895`). Nothing new is needed.
- `create_citations` inserts each edge against a concept target (matched by `concept-id`) or an
  `external-resource` (`put` by `target-url`), with its signals.
  - Idempotency: the `not { … }` guard matches the edge key. For an entry with a `source-id`, it
    matches an edge with that `source-id`. For one without, it matches an edge with no
    `source-id`, through a nested `not { $cit has source-id $x; }`, so a sibling edge with an
    `id` to the same target does not suppress it.
  - One write carries at most one row per edge key, as `create_links` dedups today.
- The count stays `citations_attempted` (CLAUDE.md, "Observability tells the truth").
- **One guard.** The nested `not { $cit has source-id $x; }` names `source-id`, and a query
  naming an undefined type fails to parse. So that clause is included only when
  `defines_attribute(&schema, "source-id")`. Without it the guard is today's
  `not { $cit isa citation, links (…); }`, which is exact there because no citation can hold a
  `source-id`. This keeps a bundle without `sources` but with a body http(s) link syncing
  against a pre-O3 schema.
- No other guard is added. The inserts are never guarded: against a schema without the new
  attributes, or where `concept` does not play `cited-resource`, a bundle with `sources` fails
  loudly.

## Tests, at least

- Parser, `sources`:
  - each entry shape: a mapping, a single mapping as a list, a non-mapping, a missing or blank
    `resource`;
  - each signal valid and invalid, with the raw `sources` kept or dropped from `metadata-json`;
  - an unknown subkey keeps it with no warning;
  - `sources: 5` and all-invalid entries give no citations and no body fallback;
  - `sources: []` gives the body fallback;
  - the window rules (the entry's own wins, the sibling's applies, no `usage_count` means no window);
  - a duplicate `id`, a duplicate target without `id`, and an identical repeat.
- Parser, resolution: each table row; a relative and a root-absolute concept path; `#fragment`;
  `repo://…`; `v2:new.md`; a scope descriptor; self-citation.
- Path rule:
  - `my%20concept.md` resolves for a link and a path field;
  - `%2F` and an invalid escape resolve to nothing;
  - the v0.2 fallback for a 0.2 bundle and an unversioned one, but not a 0.3 one, and never for a link;
  - `superseded_by` with an encoded path.
- Footnotes: an unmatched label warns once; a matched one doesn't; labels in fences, `~~~`,
  inline code and definition lines are skipped; a concept without `sources`, or whose sources
  have no `id`, never warns.
- Hash: a source target that becomes a concept, or stops being one, changes the hash; a
  concept with neither key keeps its file hash; `the_read_version_salts_the_file_hash` follows
  the bump.
- Sync (`bundle_sync_test.rs`):
  - an external source round-trips with every signal;
  - a source to a concept cites the concept;
  - the target is added later or removed: the edge switches between the concept and the
    `external-resource`;
  - two entries naming one resource with different `id`s give two edges, idempotently on resync;
  - a concept that gains `sources` loses its body-link citations;
  - the `openwiki/` bundle syncs and its `sources` leaves `metadata-json`.
- Schema:
  - a bundle with `sources` against a schema without the new attributes fails the sync;
  - a bundle without `sources`, with a body http(s) link, syncs against that schema and gets its
    citation;
  - the pre-tightening schema upgrades, with `citation-required-roles` still running;
  - `previous_core_schema_upgrades_to_the_shipped_schema`.

## On close

- **KNOWN-LIMITATIONS, "OKF frontmatter":**
  - `sources`'s rules, the body fallback and its boundary, and footnotes as warnings only;
  - the shared path rule;
  - the shared-node case for a relative value written from two directories;
  - `external-resource` nodes are never collected;
  - update the `superseded_by` bullet for decoding and the fallback.
- **Ledger:** move O3 to Landed.

## Left to the builder

- Function and type names, the exact warning wording, and test names.
- How `create_citations` writes optional signals: one query per shape, or attaching each present
  signal in its own step after the edge exists.
