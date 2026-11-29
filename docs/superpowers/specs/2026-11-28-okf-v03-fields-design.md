# O7b: OKF v0.3 `superseded_by`, bundle metadata, and a strict `scopes`

Ledger item **O7b** (`docs/refactor/OWED-WORK-LEDGER.md`), split from O7
(`2026-11-28-okf-v03-reads-design.md`). Spec: OKF v0.3
(<https://github.com/open-knowledge-format/open-knowledge-format/blob/main/SPEC.md>) §5.4, §6,
§6.4, §8.1, §11.2. Size S.

## Intent

The last three reads O7 left open.

1. **`scopes` fails loudly.** `scopes: mem:recall` is dropped silently today
   (`extract_string_list`, `parser.rs:789`): the playbook syncs, then its first host call fails
   the S3 gate, far from the typo. `scopes` grants capabilities, so it follows GECKO's strict
   rule for execution fields (`engine`, `timeout-ms`), not OKF's lenient `tags` rule.
2. **`superseded_by` becomes a graph edge** from a deprecated concept to its replacement
   (§5.4, and §6.4: a path field that resolves to a concept is a bundle-graph edge), so an
   agent reading the graph follows it in one hop.
3. **The bundle-root `index.md`'s `title`, `description` and `license` (§8.1) are read,** and
   bundle metadata follows the source on every sync. This also fixes a bug: the bundle
   `description` is written once (`upsert_bundle`'s `not { … }` guard), so a later edit never
   reaches the database.

## Goals

- `scopes` is accepted only as absent, `[]`, or a YAML list of non-blank strings. Anything
  else fails the parse with a new `ParseError::InvalidScopes { path, value }`, which names the
  file and the value as written (`yaml_as_written`), matching `InvalidEngine` and
  `InvalidTimeout`. Refused: a scalar (`scopes: mem:recall, mem:derive`), a mapping, `null`
  (a bare `scopes:`), and a list holding a non-string, a blank string, or a string with
  leading or trailing whitespace. `scopes` stays out of `OKF_KEYS`, so `null` is not absent,
  matching `engine:` and `timeout-ms:`.
- A deprecated concept whose `superseded_by` resolves to another concept of the same bundle
  gets a `concept-supersession` edge to it.
- The bundle's `title`, `description` and `license` follow the root `index.md` on every sync.
  The `description` from `bundle.json` is the fallback.

## Non-goals

- Acting on `superseded_by` or `status` anywhere. Nothing in GECKO filters by `okf-status`
  today; the edge is stored for graph readers.
- The v0.2 root-fallback for path fields (§6.2, a MAY). It is shared with O3, which decides it.
- Percent-decoding path values (§6, "Identifiers"). Links don't decode today either; O3 owns
  the shared path rule.
- Resolving a `license` path to a file, or validating SPDX. It is stored as written.
- A bundle name in `index.md`. §8.1 has none. `bundle.json`'s `name` (falling back to the
  directory name) stays the bundle key and the default database.

## Approaches

**`superseded_by`.**
- **(A, chosen)** A relation `concept-supersession sub okf-link`, written only when the value
  resolves to a concept of the bundle. It matches §6.4, gives a one-hop read, and the edge
  can't point at nothing.
- (B) A string attribute as written. Simpler, but every reader resolves the path itself.
- (C) Both. It duplicates one fact.

**Bundle metadata.**
- **(A, chosen)** `index.md` wins for `title`, `description` and `license`, refreshed on every
  sync, and `bundle.json` gives the fallback `description`. The OKF standard comes first, and
  GECKO's own file stays for the name.
- (B) `bundle.json` wins. This keeps today's behaviour but ranks the standard below GECKO's own
  file.
- (C) Both stored separately. Readers get two descriptions.

The user picked A for both on 2026-11-28.

## Design

### `scopes`

`extract_string_list` is replaced by a strict reader at `parser.rs:285`. Its rules are under
Goals. `a_scalar_scopes_is_unchanged` (`parser.rs:1857`) is replaced by tests that pin each
refusal and the accepted forms. A bundle whose concept has a bad `scopes` fails `gecko sync`
before anything is written, like `engine`.

### `superseded_by`

**Schema** (`core_schema.tql`). The name `supersession` is taken by the belief tier
(`mem_types.tql:112`).

```
relation concept-supersession sub okf-link @doc("A deprecated concept's OKF superseded_by: the concept that replaces it."),
  relates superseded-concept as source @card(1) @doc("The deprecated concept."),
  relates replacing-concept as target @card(1) @doc("The concept that replaces it.");
```

`concept` plays both roles. Each type and renamed role carries its own `@doc`. The schema
change is additive, and `tightened_schema_applies_to_a_populated_database` (the
pre-tightening schema upgraded to the shipped one) covers it.

**Parse.** `"superseded_by"` joins `OKF_KEYS`, so `null`, `""` and `[]` are absent (§11.2).
`parse_concept` takes the value when it is a string. A non-string value stays in
`extra_metadata` with a warning, as `take_scalar` does. The rest is decided in `parse_bundle`,
once every concept id is known. The rows are checked in order, and the first that matches
decides:

| # | The value | Result |
|---|---|---|
| 1 | the concept's `status` is not exactly `deprecated` (§5.4: the key has meaning only then), whatever the value | kept in `metadata-json`, with a warning |
| 2 | has a URI scheme (§6, rule 1) | kept in `metadata-json`, no edge, no warning: a replacement outside the bundle is valid |
| 3 | resolves to the concept itself | kept, with a warning |
| 4 | resolves to no concept of the bundle (climbs out of the root, no such file, not a concept, no `.md`) | kept, with a warning |
| 5 | resolves (shared resolver, below) to another concept of this bundle | an edge; the key leaves `metadata-json` |

Resolution uses `linker::resolve_relative_path`: a leading `/` resolves from the bundle root,
anything else from the file's directory, and a `#fragment` is stripped. The value must name a
`.md` file, because concepts are `.md` files (§3.2). Each warning names the file, the key and
the value, like the O2/O4 warnings.

**The outcome is part of the concept's hash.** Whether the key stays in `metadata-json`
depends on another file, and the sync rewrites only a concept whose hash changed. So in
`parse_bundle` a concept with a string `superseded_by` gets `file_hash` = SHA-256 over its
file hash and its tagged outcome: `"edge\0"` and the target id, or `"kept"`. When the outcome
changes, that concept is rewritten; this covers a replacement that leaves the bundle, one
added later, and one that stays on disk but stops being a concept. A concept with no string
`superseded_by` keeps the hash it has now. The user chose this on 2026-11-28 over always
keeping the raw value in `metadata-json`, which would duplicate the edge.

**Carrying it.** `OkfBundle` gains a `supersessions` list (source id, target id), built like
`links`, so the cyber importers' `OkfConcept` literals are untouched. Their `OkfBundle`
literals gain an empty list.

**Sync** (`syncer/bundle.rs`). Only the delete is guarded by the schema, as for
`verification` and `okf-version`. A delete naming an undefined type fails to parse, and it
runs for every updated concept. The insert is never guarded: it sends nothing when the bundle
has no supersessions, so a bundle without `superseded_by` still syncs against a schema from
before `concept-supersession`, and one that has it fails loudly there instead of silently
dropping the edge.
- `clear_concept_content` deletes an updated concept's outgoing `concept-supersession`, as it
  does `concept-link`. The delete runs only when `defines_relation(&schema,
  "concept-supersession")`, a new check beside `defines_attribute`.
- A `create_supersessions` step after `create_links` inserts each edge with a `not { … }`
  guard. It returns an attempted count (CLAUDE.md, "Observability tells the truth").
- GC deletes a concept with every relation it plays. `retire_concepts` deletes every relation
  a retired concept plays except containment and the belief tier's (`bundle.rs:875`), so a
  retired concept loses its `concept-supersession` edges in both directions, as it does its
  links. Nothing new is needed for either.

### Bundle metadata

**Reader.** `read_okf_version` becomes one root-index frontmatter reader, returning
`okf_version`, `title`, `description` and `license`. It keeps today's rules: the same file
choice (`pick_root_index`), symlinks refused with a warning, the same delimiter handling, and
empty or null values treated as absent. A frontmatter problem gives one warning naming what is
not recorded. `title`, `description` and `license` are read by `take_scalar`'s rule: a scalar
is kept as a string, and a list or mapping gets a warning and is not recorded. A value that
is blank after trimming is absent. `okf_version` keeps its current rule.

**Precedence.** `title` and `license` come from `index.md` only. `description` comes from
`index.md` when it is present and valid, otherwise from `bundle.json`. `OkfBundle` gains
`bundle_title` and `bundle_license`, and `bundle_description` holds the resolved value.

**Schema.** A new `attribute okf-license @doc("The license of a bundle's content as its root
index declares it (OKF §8.1): an SPDX expression or a path, as written."), value string;`,
owned by `bundle @card(0..1)`. It is named with the `okf-` prefix, like `okf-version`, so it
can't collide with an extension's `license`.

**Sync.** `upsert_bundle` replaces `title`, `description` and `okf-license` on every sync, as
it does `okf-version`: delete the stored value, then insert the new one if there is one.
- So a bundle that drops its description loses it.
- `title` and `description` are already in the pre-tightening core schema. Only the
  `okf-license` delete is guarded, by `defines_attribute(&schema, "okf-license")`, as the
  `okf-version` delete is. The insert runs only when a license is declared, so the `PRE_CORE`
  syncs keep passing, and a bundle that declares a license against an un-upgraded schema fails
  loudly instead of dropping it.
- Bundles sharing a database each have their own `bundle` entity, keyed by name, so a refresh
  touches only this bundle's values.

### Rewrite on upgrade

`OKF_READ_VERSION` goes from `"1"` to `"2"`. Edges are inserted from the whole bundle on every
sync, but an unchanged concept's `metadata-json` would otherwise keep `superseded_by` forever.
The salt makes the first sync after upgrading re-read every Markdown concept once, as
KNOWN-LIMITATIONS already says of a reader change.

## Tests, at least

- Parser (`scopes`): each refused form (a scalar, a mapping, null, a non-string item, a blank
  item, a padded item) gives `InvalidScopes` with the file and the value as written; absent
  and `[]` give no scopes; a list gives its scopes in order.
- Parser (`superseded_by`): each row of the table, including a non-deprecated concept with an
  `https://` value (row 1 wins over row 2), including the root-absolute and relative
  forms, a `#fragment`, a self-reference, a climb out of the root, `null`/`""`, and a
  non-string value.
- Parser (bundle metadata): `index.md` title, description and license read; `index.md`
  description wins over `bundle.json`'s; `bundle.json`'s is the fallback; a list `title`
  warns; a symlinked index records nothing.
- Sync (`bundle_sync_test.rs`): a supersession round-trips; retiring the replacement removes
  the edge; editing a concept so it is no
  longer deprecated removes its edge; GC of the replacement removes the edge; editing the
  bundle description in `bundle.json` (no `index.md` description) updates it, and dropping it
  clears it; `index.md` metadata round-trips; a sync against `PRE_CORE` still passes.
- `the_read_version_salts_the_file_hash` follows the bump.
- A bundle with a bad `scopes` fails `gecko sync`.

## On close

- **KNOWN-LIMITATIONS, "OKF frontmatter":** add `superseded_by`'s rules and the bundle
  metadata precedence.
- **Ledger:** move the O7b row to Landed.
- **O3:** its row should note that `superseded_by` resolves without the v0.2 root fallback and
  without percent-decoding. Whatever O3 decides for path fields applies to both.

## Left to the builder

- Function names, the exact warning wording, and the test names.
- How `defines_relation` parses the schema: mirror `defines_attribute`.
- Whether the strict `scopes` reader also sorts or dedupes. It should not. Today's order is
  kept, and duplicate ownership of one value is a no-op in TypeDB.
