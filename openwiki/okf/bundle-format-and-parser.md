---
type: subsystem
title: OKF Bundles and the Parser
description: How GECKO reads an OKF bundle by the v0.3 consumer rules — which Markdown files are concepts, the frontmatter keys it types or refuses, the shared path resolver, links and sources-to-citation resolution, footnote checks, root index metadata, warnings, and the salted change hash.
tags: [okf, parser, bundles, frontmatter, playbooks]
verified:
  - by: openwiki/0.9.0
    at: 2026-11-29T03:35:00.790Z
sources:
  - id: openwiki-source-5ef877dd43feaca6e2d26d7e
    resource: repo://core/gecko-engine/src/okf/linker.rs
  - id: openwiki-source-9478224a11f0f3ba15b4145c
    resource: repo://core/gecko-engine/src/okf/parser.rs
  - id: openwiki-source-6735c2c734ddc5a879acc1c6
    resource: repo://core/gecko-engine/src/okf/sources.rs
generated: { by: "claude-code", at: "2026-11-29T03:35:00.790Z" }
---

# OKF Bundles and the Parser

An OKF bundle is a directory tree of Markdown documents with YAML frontmatter. The parser (`core/gecko-engine/src/okf/parser.rs`, with `linker.rs`, `provenance.rs` and `sources.rs`) turns it into an `OkfBundle`, whose types live in `core/gecko-extension-api/src/okf.rs` so importing extensions (such as cyber's STIX adapter) can build bundles directly. GECKO reads OKF by the v0.3 consumer rules whatever `okf_version` a bundle declares; the load-bearing caveats are in `docs/refactor/KNOWN-LIMITATIONS.md`, "OKF frontmatter".

## Bundle layout

```
sample-bundle/
├── bundle.json            # optional: {"name": "...", "description": "..."}
├── index.md               # optional root index: okf_version, title, description, license
├── concepts/gecko_engine.md
└── playbooks/hello_js.md
```

- **Name.** `bundle.json`'s non-empty `name`, else the directory name. A missing or invalid manifest silently falls back. The name keys the `bundle` entity and, by default, the target database; it does **not** namespace concept ids.
- **Walk.** Every `*.md` file found recursively, sorted for deterministic output. Dot-paths are skipped, and no symlink is followed (a skipped link that looks meant is warned about). `index.md` and `log.md` are reserved and are not concepts.
- **Concept id.** The bundle-relative path without `.md`, POSIX separators, no prefix (`playbooks/hello_js`). Ids must not collide across bundles sharing a database; the syncer refuses a collision.
- **Root index.** The bundle-root `index.md`'s frontmatter gives `okf_version`, `title`, `description` and `license` (§8.1). Its `description` wins over `bundle.json`'s, which is the fallback.

## Which files are concepts

`parse_concept` returns `ParsedFile::Concept` or `NotAConcept`. A file is a concept only when it is UTF-8, opens with an exact `---` frontmatter block that closes, and has a non-empty `type` (§3.2). A file without frontmatter (a `README.md`) is skipped quietly; one that is not UTF-8, has no `type`, never closes its block, or has a near-miss opener is skipped with a warning. Delimiter lines tolerate trailing whitespace and a leading BOM.

## Frontmatter

A null, `""` or `[]` value of an OKF key is the same as no key (§11.2). A malformed OKF value is never refused: it gets no typed field, stays in `metadata-json` as written, and adds a warning naming the file, key and value. Only the execution keys are strict.

| Key | Field | Rule |
| --- | --- | --- |
| `type` | `concept_type` | Required, non-empty after trim; otherwise not a concept. |
| `title`, `description`, `resource` | standard fields | A scalar is kept as written; a list or mapping warns. |
| `tags` | `tags` | A list, or a scalar as one tag (never split at commas). |
| `generated`, `timestamp`, `verified`, `status`, `stale_after` | `provenance`, `timestamp` | Typed provenance, trust and lifecycle (`provenance.rs`). The trust tier counts only current verification events; an unreadable `stale_after` is the stale sentinel. |
| `superseded_by` | resolved in `parse_bundle` | A deprecated concept's replacement, below. |
| `sources`, `usage_window` | resolved in `parse_bundle` | What the concept derives from, below. |
| `engine` | `engine: Option<ScriptEngine>` | `js` / `javascript` / `quickjs`; any other value fails the parse (`InvalidEngine`), and a declared engine with no matching fence fails with `MissingProgram`. |
| `scopes` | `scopes: Vec<String>` | Absent, `[]`, or a list of non-blank strings without surrounding whitespace; anything else, `null` included, fails with `InvalidScopes`. |
| `timeout-ms` | `timeout_ms` | Integer in `1..=MAX_TIMEOUT_MS`, else `InvalidTimeout`. |
| anything else | `extra_metadata` | Kept as written (non-strings JSON-encoded); synced as `metadata-json`. |

## One program per concept

`extract_program(body, engine)` collects the fenced code blocks whose language tag resolves to the declared engine and joins them in document order with blank lines. Fences in other languages (`python`, `sql`, `mermaid`, untagged) stay documentation. The join happens at parse time because TypeDB attribute sets are unordered. A concept with no engine has `program: None`.

```markdown
---
type: playbook
engine: quickjs
scopes: [mem:recall, mem:derive]
---
```

The final evaluated expression of the program becomes the run's structured output; see [JavaScript Guest and Playbook API](../sandbox/js-guest.md).

## The shared path rule

Links and path fields resolve through one resolver, `linker::resolve_path` (§6):

1. A value with a URI scheme (`https:`, `repo:`, and also `v2:new.md` by RFC 3986) is an absolute URL.
2. A `#fragment` and then a `?query` are stripped, and each `/` segment is percent-decoded; an invalid escape, or a segment decoding to `/`, NUL or invalid UTF-8, resolves to nothing.
3. A leading `/` resolves from the bundle root, anything else from the file's directory; a climb above the root resolves to nothing.

Path fields (`superseded_by`, `sources[].resource`) also get the v0.2 root fallback (§6.2, §12.1): in a bundle declaring no version, or exactly `<major>.<minor>` at or below `0.2`, a value without a leading `/` that names no concept from its directory is tried from the root. Links never fall back.

## Links, citations and hierarchy

`extract_links` scans `[text](target)`, skipping image links. A `.md` target becomes an `OkfLink` to the concept id it resolves to; one that resolves to nothing is a tolerated broken link (§6.1). An `http://` / `https://` target is a body-link citation, kept only for a concept with no `sources`.

**`sources` (§5.1).** `sources.rs` reads each entry: a mapping with a non-blank `resource` (trimmed), plus the signals `id`, `title`, `author`, `usage_count`, `last_modified` and `usage_window`. In `parse_bundle`, each entry resolves to a `CitationTarget`:

- a URI scheme → `External(value)`, as written;
- another concept of the bundle → `Concept(id)`;
- the concept itself → no citation, with a warning;
- anything else (a scope descriptor, a missing file, an asset) → `External(value)`, without a warning.

One `id` names one entry, and a later `id`-less entry citing the same target is skipped. When anything was skipped, left untyped or unknown, the whole `sources` stays in `metadata-json`. A present `sources`, even an unreadable one, suppresses the body-link citations.

**Footnotes.** In a concept whose sources declare an `id`, `linker::footnote_labels` reads each `[^label]` outside fenced code, indented lines, code spans and definition labels, and a label matching no declared `id` is warned about. Footnotes change nothing in the graph.

**`superseded_by` (§5.4).** A concept whose `status` is exactly `deprecated` and whose value resolves to another concept gets an `OkfSupersession`; otherwise the value stays in `metadata-json`, warned about unless it is an external URL on a deprecated concept.

**Hierarchy.** `parse_bundle` emits `HierarchyEdge`s from each file's directory up through every ancestor, with `""` as the root parent, then de-duplicates them.

## The change hash

`file_hash` drives the syncer's change detection. It is SHA-256 over `OKF_READ_VERSION` (currently `3`) and the raw bytes, so a reader change rewrites every Markdown concept once. A concept with `sources` or a string `superseded_by` has its hash salted with the resolution outcomes, each length-prefixed, because they depend on other files: a cited or replacing concept that appears or leaves rewrites the citing concept on the next sync.

## Warnings

`OkfBundle.warnings` lists, in order, the root index's problems, skipped symlinks, files that are not concepts and unreadable values, then the `superseded_by` and `sources` resolution warnings and unmatched footnotes. `gecko sync` prints each as a `warning:` line.

## Extension-built concepts

Importers fill fields the Markdown parser leaves empty: `type_hint` (insert as a `concept` subtype) and `typed_attributes` (real typed `owns`, written through `given` rows after the label passes `validate_schema_label`). They build an `OkfBundle` with empty `citations` and `supersessions`. See [cyber-gecko](../extensions/cyber-gecko.md).

## Tests

- `parser.rs` unit tests (frontmatter rules, concepts vs. non-concepts, `supersession_tests`, `sources_resolution_tests`), `sources.rs` tests (entry shapes, signals, windows, duplicates), and `linker.rs` tests (path decoding, hostile escapes, the footnote scanner).
- `core/gecko-engine/tests/okf_v02_test.rs` parses fixtures and the repo's own `openwiki/` bundle with no warnings.
- `core/gecko-engine/tests/pipeline_tests.rs` parses and runs concepts end to end; `sample-bundle/` is the canonical fixture.

Next: [Bundle Sync into TypeDB](graph-sync.md).
