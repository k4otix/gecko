# Known limitations (gecko-core-substrate-refactor)

Short, load-bearing caveats so nothing in this branch is described as shipped
end-to-end when it is not.

## `mem.*` sandbox namespace — RESOLVED (recall proven end-to-end)

**Status: shipped end-to-end.** The guest binding landed, so the full `mem.*`
surface (`recall`/`remember`/`derive`/`supersede`/`contest`/`retract`/`restsOn`) is now callable from
exec-doc JS in a live `gecko run`, and A5.7 retrieval-provenance correlation is
proven through the real sandbox against live TypeDB.

- `EpistemicReader::recall` (present-state, vector-seeded, and as-of-T paths) and the
  A5.7 retrieval-provenance write path (`retrieval-event` stamping +
  `informs-synthesis` correlation on a later `assert_belief`) are implemented in
  `core/mem-gecko` and covered by that crate's tests (`writer_reader_integration`).
- The host reader bridge (`core/gecko-engine/src/sandbox/mem_host.rs`):
  `dispatch_mem_recall` binds the host `RunContext`, parses the payload into a
  `RecallQuery`/`ContextBudget`, calls the injected `EpistemicReader`, and serializes
  the chunks; `epistemic_extension_callback` routes `MemHostFn::Recall` to it through
  the same async→sync bridge and the SAME per-run scratch as the writer. `MemWriter`
  is handed over as the reader via `EpistemicWriter::as_epistemic_reader`.
- **The guest binding now exists** (`core/js-sandbox/src/main.rs`, compiled into the
  committed `core/gecko-engine/src/sandbox/quickjs.wasm`): a `mem` global exposes the
  functions, each marshalling the exact payload the host parses and (for
  `recall`) unwrapping the `{ chunks }` envelope to hand JS the array directly. Every
  call is S3 default-deny gated on the concept's granted `mem:<fn>` scope.
- **Proven live:** `gecko-bin/tests/mem_recall_e2e_test.rs` drives a real guest
  program (`mem.recall(...)` → `mem.derive(..., chunks.map(c => c.id))`) through
  `WasmExecutor` against live TypeDB and asserts the synthesized belief carries
  `retrieval-provenance = "semantic"`, an `informs-synthesis` edge, and a `surfaced`
  link with `was-used = true` — the first end-to-end demonstration of A5.7. A
  negative test proves an un-scoped `mem.recall` is S3-denied before any host
  dispatch. A worked example ships at `sample-bundle/playbooks/mem_recall_demo.md`.

**Residual caveats (not blocking):**
- A host call runs its extension callback once and the guest reads the reply into a
  buffer sized to fit, up to 16 MiB. A reply over 16 MiB is refused with "host response
  exceeded 16 MiB" after the callback has run, so an effectful call (a write, or a
  `mem.recall` that mints a `retrieval-event`) has taken effect even though the guest sees
  an error.
- The guest is a prebuilt binary CI never rebuilds (it only clippy-checks the source for
  `wasm32-wasip1`); after editing the guest you must `just build-guest` and re-commit the
  wasm with its stamp (see `docs/guest-wasm.md`). The `guest-stamp` check in
  `just lint`, `just pre-review` and CI fails when the guest's sources, its `Cargo.toml` or
  the wasm differ from the stamp. It does not see a `Cargo.lock`-only bump of a guest
  dependency, a root `Cargo.toml` workspace-dependency or profile change, or a
  `rust-toolchain.toml` bump: after one of those the committed guest stays on the old build
  until the next `just build-guest`.
- A playbook fails only by throwing. Whatever it returns, `{"success": false}` included, is
  its output: the guest wraps it as `{"ok": …}`.

## Sync guard

- **Same-count residual.** `sync_bundle` fingerprints the belief tier (instance,
  attribute-ownership and role-player counts per belief-tier label) at the start
  and end of its transaction and refuses any difference. A change that keeps
  every count is not seen: a belief-tier attribute value replaced in place, or one
  instance deleted and an identical-shape one inserted.
- **Retired concepts.** A sync that drops a concept a belief-tier relation
  references retires it instead of deleting it: the concept keeps its ID and the
  attributes its type requires, loses its other attributes and every relation
  except containment and belief-tier relations, and gains `retired-at`.
  `gecko run` refuses a retired concept. Restoring its file revives it, and it is
  deleted once nothing references it. A reader learns of a retirement only from
  the concept itself; recall does not flag beliefs about it. A retired ID stays
  contained by its bundle, so another bundle syncing that ID is refused as a
  collision while the belief exists. A later sync keeps the first `retired-at`,
  and the CLI reports `Concepts retired: <n>` for the concepts that sync newly
  retired. The CLI's `sync` applies the schemas itself; a library caller of
  `sync_bundle` must apply the current schema first.
- **Guarded types.** The guard counts mem's whole tier: the subtypes of
  `memory-item`, `agent` and `doc-run` (`mem_gecko::BELIEF_TIER_ROOTS`), and every
  relation one of whose roles only they play.
- **One writer.** A sync holds the database's single-writer gate for its whole
  transaction, so an in-process belief write on that database waits for it: up to
  about 155 s while an initial Enterprise ATT&CK 20.1 STIX sync runs (about 2.5 s for
  a re-sync). In `gecko-server`, `DbLocks` already refuses such a write with `409`
  while a sync job runs.
- **Another process's belief write fails a sync with `[STC2]`.** The gate is
  in-process. A belief write from another process that links a memory item to a
  concept the sync deletes conflicts at commit in either order: whichever commits
  second fails with TypeDB's raw `[STC2]` isolation conflict, so the sync (or the
  belief write) must be retried, and no edge is left on a deleted concept
  (`a_concept_delete_committed_before_a_racing_source_link`,
  `a_source_link_committed_before_a_racing_concept_delete`;
  `verification/quint/sync_vs_beliefs.qnt`).
- **Cost.** Every sync reads the surface (one closure read per root, then its role
  players and attribute owners) and takes two fingerprints: eleven reads in all with
  mem's three roots, since each fingerprint is one grouped count per measure. With mem
  and cyber composed, in a debug build on near-empty databases, the guard took a
  median of about 4.3 ms per sync (23 syncs, measured when it read one root). The cost grows with the belief
  tier, because each read scans its instances.

## Schema constraints and rebuilds

- **A signature change that another fragment's stored function depends on cannot reach an
  existing database in place.** Each schema fragment applies in its own transaction, and
  cyber's functions call mem's `holds-at`. If a fragment changes a function's signature
  incompatibly while a stored function it does not rewrite still calls the old form,
  TypeDB refuses the commit and nothing changes; the error names the stored callers
  (TypeDB's own message names only the changed function), and the remedy is to drop and
  re-initialize the database. A compatible change, such as a parameter widened to a supertype, applies.
- **TypeDB runs a release candidate.** GECKO pins server `3.16.0-rc1` and driver
  `3.16.0-rc0` (`PINNED_TYPEDB`, `Cargo.toml`, CI and `docker-compose.yml`), accepted under
  D-ALPHA ahead of TypeDB 3.16's general release; the move to GA is a deliberate paired bump
  (Dependabot ignores every `typedb-driver` update). A driver refuses a server whose
  protocol version differs from its own, and `gecko doctor` reports a newer server of the
  same major as a warning. The pinned version has its own data directory, so after a pin
  change `gecko up` starts with no databases, and `gecko down` stops only the pinned version's server: stop the old one
  with the old binary first (README, "Upgrading the pinned TypeDB").
- **No schema migrations during alpha (D-ALPHA).** Nothing in the schema or database
  layout is locked yet. GECKO carries no migration framework and no read-time
  compatibility shims: when a schema changes, drop the database (`gecko drop <db>`), run
  `gecko schema-init --database <db>` (or a sync, which applies the schema first) and
  repopulate it. `gecko drop` refuses the reserved `gecko` database; delete that one with a
  TypeDB client such as TypeDB Console.
  Every read and sync assumes the database holds the current core and mem schemas. A
  graph read or memory write that names a type the database lacks answers `409
  SCHEMA_MISSING`, naming the database, the label and `gecko schema-init --database <db>`;
  the runtime's own `DbError` paths (playbook reads, the bundle and concept lists, the
  schema read, sync and `schema-init`) still fail with TypeDB's own error naming the
  unknown or changed label.
- **The rebuild hint is best-effort.** When the embedded schemas fail to apply over a
  database that already held GECKO's core types, and TypeDB refuses a schema statement
  or the schema commit, `schema-init` and `sync` add "database `<db>` may hold an earlier
  alpha schema … drop it (`gecko drop <db>`) and run `gecko schema-init --database <db>`"
  to the error, naming a TypeDB client in place of `gecko drop` for the reserved `gecko`
  database (`an_earlier_alpha_schema_fails_with_the_rebuild_hint`,
  `a_refused_extension_schema_over_an_earlier_alpha_gets_the_hint`). A failure to open
  the schema transaction or to plan the fragment gets no hint
  (`only_a_refused_schema_gets_the_rebuild_hint`), nor does a refusal on a database that
  held no schema (`a_refused_extension_on_a_fresh_database_has_no_rebuild_hint`). `define` is additive,
  so many stale databases apply cleanly and keep cut types, ownerships and functions as
  inert leftovers; only a change `define` refuses (a changed annotation, a tightened
  card over violating rows) fails and gets the hint. `doctor` does not compare schemas.
- **A custom core schema must be a superset of the embedded one.** `gecko schema-init
  --schema <file>` applies the file in place of the embedded core schema, and every read
  names the embedded schema's labels. A refused custom core gets no rebuild hint
  (`a_custom_schema_failure_has_no_rebuild_hint`); a refused mem or extension schema
  applied after it still does
  (`a_refused_extension_schema_under_a_custom_core_gets_the_hint`).
- **The schema enforces required roles, ownership and recall fields.** Every relation
  role the design lists is required (the bare roles of `pivot` and
  `prediction-resolution` stay optional), a memory item needs one ownership and a
  source-link, a belief needs a `belief-validity` row, `salience`, `base-activation` and
  `last-access`, a contradiction needs exactly one `created-at`, and confidence,
  predicted probability and similarity scores are ranged.
- **Garbage collection deletes every relation a concept plays.** A sync that deletes a
  concept first deletes each relation the concept plays in, of any extension, so a
  relation linking it to a concept another bundle owns is deleted with it rather than
  left without a required player
  (`garbage_collecting_a_concept_deletes_every_non_surface_relation_it_plays`). A
  concept a belief edge references is retired instead.

## Playbook frontmatter

- **A bad `timeout-ms` fails the whole sync.** The parser refuses any value that isn't an
  integer from 1 to 600000 (`MAX_TIMEOUT_MS`), including `0`, `"5s"`, `null` and a blank
  value, and names the file.
- **A bad `engine`, or an `engine` with no program, fails the whole sync.** A present
  `engine` must be `js`, `javascript` or `quickjs` (any case); anything else, including a
  number, `null` and a blank value, is refused naming the file and the value. A concept
  that declares a supported engine must have non-blank code in a fence in one of those
  languages. A concept with no `engine` key is documentation.

## OKF frontmatter

GECKO reads OKF by the v0.3 consumer rules
(<https://github.com/open-knowledge-format/open-knowledge-format/blob/main/SPEC.md>),
whatever `okf_version` a bundle declares. Designs:
`2026-11-28-okf-v03-reads-design.md`,
`2026-11-28-okf-v03-fields-design.md` and
`2026-11-28-okf-v03-sources-design.md`.

- **The body is CommonMark.** A concept body is read as CommonMark with GFM tables and
  `[^label]` footnotes (OKF §4.2). Links are `[text](target)` and reference-style links;
  autolinks (`<https://…>`), images, and anything in code or a raw HTML block (such as
  `<details>` with no blank line inside) are not. A fence's language is the leading
  word characters of its info string (```` ```js{1} ```` is `js`). A fence with no closing
  line runs to the end of the body and is never part of a program. A footnote reference is read
  whether or not it has a definition, so a typo still warns.
- **Frontmatter is capped at 1 MiB.** A concept's larger frontmatter fails the parse
  (`FrontmatterTooLarge`); the bundle index's is warned about and not recorded.
- **Concept file names must make exact IDs.** A concept file whose bundle-relative path is
  not valid UTF-8 or holds a `\` fails the parse (`InvalidConceptPath`), and two concepts
  with one ID fail it too (`DuplicateConceptId`); a sync refuses a manifest with a repeated
  ID before writing anything.
- **A malformed value is warned about, not refused.** `title`, `description`, `resource`,
  `generated`, `timestamp`, `verified`, `status`, `stale_after`, `tags`, `sources` and
  `usage_window` follow OKF §11.2: a value the parser can't
  read (`stale_after: next tuesday`, `verified: 5`) gets no typed attribute, stays in
  `metadata-json` as written, and `gecko sync` prints a `warning:` line naming the file, key
  and value. `engine`, `timeout-ms` and `scopes` still fail the sync.
- **`scopes` is strict.** It grants S3 capabilities, so it is absent, `[]`, or a YAML list of
  `ext:func` strings: exactly one `:`, each half non-empty with no `:` or whitespace.
  Anything else fails the parse with `InvalidScopes`, naming the file and the value as
  written: a scalar (`scopes: mem:recall, mem:derive`), a mapping, a bare `scopes:` (null), or
  a list holding a non-string, a blank, a padded item, or a malformed scope (`mem`,
  `a:b:c`, `mem: recall`). A run given a malformed scope by any other path is refused as a
  `setup` failure before the guest starts, and an extension or host import whose name
  could not be a scope half is refused at assembly.
- **An unreadable `stale_after` is stored as stale.** Its `stale-after` is the sentinel
  `1970-01-01T00:00:00Z`, so a `stale-after <= now` reader never takes it as fresh (§5.5); the
  raw value stays in `metadata-json`. A bundle that writes that very instant reads the same.
- **The trust tier counts only current verification events** (§5.3): those at or after the
  concept's stored `timestamp` (`generated.at`, else the legacy v0.1 `timestamp`), or every
  event when it has none. So a concept whose `generated` has no readable `at` counts every
  event. No current event means no `trust-tier`, which reads as unverified; every valid event
  is still stored as a `verification`.
- **The first sync after a reader change rewrites every Markdown concept once.** The
  change-detection hash is salted with `OKF_READ_VERSION`, so that sync reports each concept
  as updated, at the cost of one full sync per bundle. Cyber's STIX and sensor imports hash
  their own way and are not rewritten. The reader version is `4`.
- **Which `.md` files are concepts.** A file needs frontmatter with a non-empty `type` (§3.2).
  - One without frontmatter (a `README.md`) is skipped quietly.
  - One that is not valid UTF-8, has no `type`, or has an unclosed `---`, is skipped with a
    warning. So is a near-miss opener: `---` after blank lines, or a first line such as
    `--- # x`, `----` or ` ---` that a later dash line closes. If such a file was synced
    before, the next sync garbage-collects it, or retires it when a belief edge references it.
  - Delimiter lines tolerate trailing spaces and tabs, and a leading UTF-8 BOM is ignored.
    Both go beyond §4's "exactly `---`".
- **Dot-paths and symlinks are not read** (§3.2). A file or directory under the bundle root
  whose name starts with `.` is skipped quietly, so a concept moved under one is
  garbage-collected (or retired) with no warning. A symlink is never followed. One named
  `*.md` or pointing at a directory gets a warning naming why (outside the root, broken, or
  inside it); a link to an asset is skipped quietly. A symlinked root `index.md` is not read.
- **Timestamps are RFC 3339.** A `date-time` needs seconds and an offset; a `full-date`
  (`2026-06-30`) means midnight UTC. chrono's RFC 3339 variants are accepted: lowercase
  `t`/`z`, fractional seconds, and a space between date and time. `2026-06-30T14:00Z` and a
  `+09` offset are malformed.
- **Empty is absent.** A null, `""` or `[]` value of an OKF key is the same as no key (§11.2):
  not typed, not kept, not warned about. A whitespace-only string is still malformed.
- **A scalar `tags` is one tag,** never split at commas. An empty tag is dropped and a blank
  one is warned about.
- **`status` is trimmed.** `status: " draft "` is stored as `draft`; otherwise it is stored as
  written.
- **Quote `okf_version`.** YAML reads an unquoted `okf_version: 0.10` as the number `0.1`,
  and that is what is stored.
- **Absence is not stored.** A concept with no current verification has no `trust-tier`
  (unverified), and one with no `status` has no `okf-status` (stable; any value other than
  draft, stable or deprecated is not stable, §5.4). Staleness is `stale-after <= now`,
  computed by the reader. The playbook reads and `run` report both; nothing gates on them.
- **`superseded_by` is an edge only when it can be one** (§5.4, §6.4). A deprecated concept
  (`status` exactly `deprecated`) whose value resolves to another concept of the bundle gets a
  `concept-supersession` to it, and the key leaves `metadata-json`.
  - Otherwise the value stays in `metadata-json` as written, with a warning: on a concept that
    is not deprecated, a value naming the concept itself, or one naming no concept of the
    bundle (no such file, not a concept, above the root, or not a `.md` path).
  - An external URL on a deprecated concept stays there quietly.
  - The path resolves by the shared path rule below, with the v0.2 root fallback.
  - A value whose first segment holds a colon (`v2:new.md`) has a URI scheme (§6, rule 1;
    RFC 3986), so on a deprecated concept it is kept quietly as an external replacement.
    Write such a path as `./v2:new.md`.
  - The concept's change hash covers the outcome, so when another file changes it (the
    replacement appears, leaves, or loses its `type`), the next sync rewrites the concept.
    Nothing acts on the edge yet.
  - A concept contained by two bundles of one database resolves against whichever bundle
    syncs. If its replacement is in only one of them, each bundle's sync rewrites the concept,
    adding or removing the edge.
- **`sources` becomes citations** (§5.1). Each readable entry is a `citation` from the
  concept, carrying its `id`, `title`, `author`, `usage_count`, `last_modified` and window as
  `source-id`, `source-title`, `source-author`, `usage-count`, `source-last-modified`,
  `usage-window-from` and `usage-window-to`.
  - A `resource` is trimmed. One with a URI scheme (`https://…`, `repo://…`, `v2:new.md`)
    cites an `external-resource`, as written. One that resolves to another concept of the bundle
    cites that concept. Anything else (a scope descriptor, a missing file, an asset, a path
    above the root) cites an `external-resource` as written, without a warning, since a scope
    descriptor has no shape to tell it from a missing path.
  - A `resource` naming the concept itself cites nothing, with a warning.
  - An entry that is not a mapping or has no usable `resource` is skipped with a warning
    (§11.2 rule 3). A signal that can't be read is left off the edge with a warning:
    `usage_count` is an integer from 0 to `i64::MAX`, and a window needs both `from` and `to`,
    with `from <= to`. A number or boolean `id`, `title` or `author` is kept as its string
    form, so `id: 1` matches `[^1]`.
  - A window is stored only with a `usage_count`. An entry's own `usage_window` wins over the
    sibling one; when it can't be read, the edge gets no window rather than the sibling's.
  - One footnote label has one meaning, so a later entry reusing an `id` is skipped with a
    warning. A later entry without an `id` that cites the same target as an earlier one is
    skipped too, with a warning unless it is identical.
  - When anything was skipped, left off or unknown, the whole `sources` stays in
    `metadata-json` as written; otherwise it leaves. An unknown entry key keeps it there
    quietly (§4.1).
  - The concept's change hash covers each source's target, so a cited concept that appears or
    leaves switches the edge between the concept and the `external-resource` on the next sync.
- **Body links are citations only without `sources`.** A concept with no `sources` (absent,
  null, `""` or `[]`) keeps each http(s) body link as a citation with its `link-text`. A
  concept whose `sources` is present gets none from its body, even when `sources` can't be
  read (`sources: 5`) or every entry is skipped.
- **Footnotes are checked, not stored.** In a concept whose sources declare an `id`, a
  `[^label]` that matches none, compared exactly, is warned about once, whether or not it has
  a definition. References are read as CommonMark reads them: one in code (fenced, indented or
  a span, across lines too) or in a raw HTML block is not checked, nor is the label opening a
  `[^label]:` definition, while one in a list item's paragraph is. A concept whose sources declare no `id` uses plain GFM footnotes and is
  never warned.
- **One path rule for links and path fields** (§6). A value with a URI scheme is a URL. Else a
  `#fragment` and then a `?query` are stripped, and each `/` segment is percent-decoded; an
  invalid escape, or a segment decoding to `/`, NUL or invalid UTF-8, resolves to nothing. A
  leading `/` resolves from the bundle root, anything else from the file's directory, and a
  climb above the root resolves to nothing.
  - **The v0.2 fallback** (§6.2, §12.1) applies to path fields (`superseded_by`,
    `sources[].resource`), never to links: a value without a leading `/` that names no concept
    from its directory is tried from the root, in a bundle declaring no version or exactly
    `<major>.<minor>` at or below `0.2`. Any other declared version (`0.3`, `0.2.0`,
    `"v0.2"`) gets no fallback.
- **An external source is keyed by its value as written.** Two concepts writing the same value
  share one `external-resource`, which is harmless because each concept's signals sit on its
  own edge. The same relative value written from two directories names two files but shares
  a node.
- **An `external-resource` nothing links is collected.** At the end of every sync, inside its
  transaction, each `external-resource` that plays no relation is deleted: one no concept of
  any bundle in the database cites any more. A node that plays any relation stays, a mem
  `source-link` included, so a belief that names one keeps it and the belief tier is never
  touched.
- **Bundle metadata follows its sources on every sync.** `okf_version`, `title`,
  `description` and `license` (stored as `okf-version` and `okf-license`, as written) come
  from the root `index.md` (§8.1), and `description` falls back to `bundle.json`'s. All four
  are replaced on every sync, so a bundle that drops one loses it, and bundles sharing a
  database each keep their own. A list or mapping value is warned about and not recorded, and a
  blank one is absent. `bundle.json` still names the bundle, and the name keys it.

## Native semantic recall

Present-state recall with `[semantic_index] enabled` runs in TypeDB's vector search. A
belief's embedding is a `belief-embedding` and `embedding-model` pair on the belief,
written in the belief's own transaction, so a healthy write is searchable in every
process the moment it commits. There is no index file, lock or watermark. The pair is
derived data that `gecko index rebuild` restores (invariant 8). A `gecko.toml` that
still sets `[semantic_index] dir`, `backend` or `path` fails every command, `databases`,
`drop` and `status` included, with guidance to remove the key. A leftover
`cache_dir/index/` directory is inert and can be deleted by hand.

- **The floor is per embedder.** Recall returns only beliefs at or above
  `recall_floor`, which defaults to `0.55` for `candle` and `-1.0` for `stub`; the stub's
  similarities for a matching short query sit near 0.3, so a higher stub floor drops real
  matches. A recall with fewer than `k` beliefs above the floor returns fewer than `k`.
- **Similarity decides the order.** Recall orders beliefs by the key
  `similarity + 0.05 * clamp(act / 2, 0, 1)`, then by similarity, then by id, and cuts to
  `max_chunks` in that order; `act` is salience plus base activation, decayed by age. A
  belief at least 0.05 closer is never ranked below another. `score` is the raw
  similarity, so scores can run out of order, by less than 0.05. The weight was checked
  with `bge-large` only. A belief with no confidence counts as salience 0.5, so a
  standing one loses close calls to newer, more confident beliefs: it sits 0.047 below a
  new belief of confidence 0.95 at 30 days old, and at most 0.04875 below.
- **The ladder costs reads on stock rc1.** The default `recall_mode = "ladder"` asks the
  search at thresholds 0.80 down to the floor in steps of 0.05, in one read transaction,
  and stops at the first rung with `k` distinct gated beliefs. An off-topic `candle`
  query walks every rung down to the floor, and each rung gates what it finds. `topk`
  asks once with `sort`/`limit` over the floor, which is exact for the `k` most similar
  beliefs, not for the final order, and gates every match above the floor; it stays opt-in
  until TypeDB ships a banded top-k. In both modes the boost is added only to the beliefs
  the search returned, so an omitted belief's key can exceed the last returned one's, by
  at most 0.05.
- **After an embedder or revision change recall returns fewer or no results** until
  `gecko index rebuild`. Recall skips a belief whose `embedding-model` differs from the
  configured one, and a pinned-revision bump changes the model id. `doctor` warns
  with the missing and other-model counts per database (prunable embeddings of beliefs
  no longer live are noted, not warned), and `gecko index rebuild --dry-run` prints it. `doctor`
  warns, never fails, when a database's status cannot be read.
- **A belief written while the model is not staged has no embedding** until a rebuild:
  the write commits without the pair and logs a warning. A write never downloads the
  model, and `auto_fetch` applies only to recall, `gecko model fetch` and rebuild.
- **The first write in a process pays the one-time load of a staged model** from disk,
  on the blocking pool and before the write transaction opens.
- **An embedder failure never fails a write.** The belief commits without the pair and
  logs a warning, and a rebuild fills it in. Recall never falls back to recency or
  salience for the missing ones.
- **A refusal decided inside the transaction still pays for one embed.** Prechecks
  refuse before embedding, but a supersede's visibility or currency check and a missing
  piece of evidence are decided in the transaction, after the vector is computed.
- **An embedding is kept until it is pruned.** A retract and an immediate supersede
  delete the old belief's pair in their own transaction. A world change effective in the
  future keeps the old belief's pair until it takes effect, and a belief whose window
  ends keeps its pair; `gate` keeps both out of every recall, and `gecko index rebuild`
  prunes them.
- **Rebuild is one database at a time.** `gecko index rebuild` resolves one database
  like other single-database commands (`gecko` unless `--database` names another), in
  batches, each in its own transaction, so a failure part-way keeps the finished batches
  and a rerun does only what is left. It refuses when `[semantic_index]` is disabled, and
  fails before writing when the configured model is not usable. Its counts are attempted.
  There is no server or MCP route for it.
- **Existing databases gain the pair by re-applying the schema.** A database written
  before native recall has no `belief-embedding`: run `gecko schema-init`, then
  `gecko index rebuild`. The re-apply is required even with `[semantic_index] enabled =
  false`: retract and supersede always delete the (possibly absent) pair and reference
  `belief-embedding`, so an un-reapplied database answers them with `SCHEMA_MISSING`.
- **The stub ladder is long.** With the stub embedder (floor `-1.0`) the ladder walks
  every rung down to `-1.0`, 37 gated queries, whenever fewer than `k` beliefs are
  visible. That is dev and test only; `candle` has 6 rungs.
- **`doctor` reads every database that has the belief schema,** `gecko` included,
  read-only, and writes nothing.

## Sync's bundle-directory check

`sync` checks the bundle directory before the parse and again after it, before anything is
written: it must still be a directory and not a symlink, still canonical and under its
root, and (on Unix) the same directory by device and inode as when the path was
accepted. A swap that lands during the parse and is undone before the second check is
not caught, and the parse reads the bundle by path, so for that window a swapped
intermediate directory can still redirect it. A single file (a STIX bundle or a sensor
file synced through `gecko-server`) is opened on Unix by walking down from its root
without following any symlink, so no swap redirects it; on other platforms it is checked
and then opened by path. `bundle.json` is not read when it is a symlink or larger than
1 MiB; the bundle then takes its directory's name, with a warning.

## The sandbox guest's compile cache

The host loads the compiled guest from `<cache root>/wasmtime/` (or
`GECKO_WASMTIME_CACHE_DIR`) without re-checking it, so anyone who can change that
directory, or any directory or symlink on the way to it, can run native code as the
user. On Unix the host walks the path from `/` and uses it only when every directory on
the way is owned by root or the effective user and not writable by group or others
unless it is sticky, every symlink on the way is owned by root or the effective user (at
most 40 are followed), and the cache directory itself is a real directory owned by the
effective user and writable by no one else. Anything else is refused with a warning
naming the failing part, and the guest compiles in memory, a few seconds per process.

- **Root can replace any part of the path.** The check defends against other users only.
- **A parent owned by another non-root user is refused,** even when it grants no write
  bits (its owner could `chmod` it): an admin's `/opt/shared`, another user's volume.
- **A group-writable parent is refused.** Under a `002` umask (Ubuntu and Fedora
  user-private groups) `~/.cache` or a cache root an older gecko created can be `775`;
  `chmod g-w <dir>` fixes it. gecko creates its own cache root without group write.
- **A symlink planted in a sticky parent between the check and the creation** can
  redirect the creation of a missing directory before the recheck refuses the path:
  nothing is created below a verified directory, but something may be created where that
  symlink points.
- **Outside Unix only the cache directory itself is checked** (absolute, no `..`, not a
  symlink, a directory).

## A long-lived host's async workers

A process that keeps a `GeckoRuntime` across runs shares one Tokio runtime between
them. No run holds an async worker for long:

- A playbook guest yields its worker at every 10 ms epoch tick, through
  `tokio::task::yield_now`, and is stopped once the wall clock passes its `timeout-ms`.
  The timeout is measured from the start of the run, so the guest's setup (linking
  and instantiation), time spent queued behind other tasks and time inside host calls
  all count toward it.
- A playbook's log lines reach the observer while it runs, on the worker that runs its
  guest, so time an observer spends blocked counts toward the timeout too. `gecko run`
  writes each line to stderr: a reader that stops reading (a pager behind `2>&1 |`) for
  longer than the pipe buffer stalls the guest, and a stall past `timeout-ms` fails the
  run as a timeout, keeping what it committed. `gecko-server` and MCP never block there.
- Every embed runs on the blocking pool, before the write transaction opens, so a
  caller's future dropped mid-embed commits nothing.

Nothing caps the number of concurrent runs or the CPU the sandbox uses in total. A
spinning guest keeps its share of the workers until its `timeout-ms`: with 50 spinning
guests on 4 workers, another task waits about 125 ms to be scheduled. A host that needs
a bound adds one, for example a semaphore around `run_playbook`.

A server lost inside a run's graph operation ends the run at that host call, even when
the script catches the error, and the run is `TYPEDB_UNREACHABLE` with the concept and
run id in its message. What the run committed before the loss stays, as after a
timeout. A run cannot recover, because its graph handle keeps the lost driver, so the
client retries the run. A credential or configuration failure inside a graph operation
is still a storage error.

The first embeds after startup wait, on blocking-pool threads, while the model loads,
or downloads when `auto_fetch` is on. If that download fails while runs are waiting,
each waiting run retries it in turn.

## Bitemporal recall

Recall returns only beliefs visible to the caller; an actor with no agent node yet sees
team and shared beliefs (`as_of_recall_for_a_fresh_actor_sees_shared_beliefs`,
`present_recall_for_a_fresh_actor_sees_shared_beliefs`). A belief's validity is a set of
`belief-validity` rows on two axes: world time `[valid-from, valid-to)` and system time
`[recorded-from, recorded-to)`. A committed `valid-from`/`valid-to` is never rewritten; an
ending only closes `recorded-to` (`a_world_change_never_rewrites_a_committed_valid_to`).

- **Four questions, four reads.**

  | # | Question | Read |
  |---|---|---|
  | Q1 | What do we now believe held at world time T? | `believed-at(T)` (`mem.recall` `asOf`) |
  | Q2 | What did we believe at system time S about world time T? | `believed-as-of(T, S)` (`asOf` with `knownAt`) |
  | Q3 | What did we believe at T about T? | `believed-as-of(T, T)` (`knownAt` alone) |
  | Q4 | What has our knowledge about T changed since S? | `knowledge-diff(T, S)` |

  They are pinned by `payroll_q1_believed_at_reads_current_knowledge`,
  `payroll_q2_believed_as_of_reads_a_past_recording`, `payroll_q3_as_known_then_audit`
  and `payroll_q4_knowledge_diff_reports_dropped_and_added`. `believed-at` and
  `believed-as-of` inline the window rather than call `holds-at`/`held-as-of` (a check
  call in a scan costs more, see TYPEDB-NOTES); they agree with them
  (`believed_at_agrees_with_holds_at`, `believed_as_of_agrees_with_held_as_of`).
  `knowledge-diff` is scoped to the caller's visibility
  (`knowledge_diff_is_scoped_to_the_callers_visibility`). A read at a time before any
  record is empty, not an error (`an_as_of_read_before_any_record_is_empty_not_an_error`).
- **`asOf` leaves out retracted beliefs.** `asOf` is current knowledge about world time,
  so a retracted belief is not returned for times before its retraction. `knownAt`
  returns it, as recorded
  (`a_retracted_belief_leaves_believed_at_and_stays_in_believed_as_of`).
- **World change versus correction.** `supersede` defaults to `world-change`: the old
  belief held until the effective time `eff`, and its row is truncated there while its
  recorded history is kept (`a_late_world_change_keeps_the_as_of_record`,
  `a_world_change_on_a_multi_interval_belief_truncates_only_the_containing_row`). A
  `correction` says the old belief was never true: it leaves current knowledge and stays in
  `knownAt` reads (`a_correction_removes_the_old_belief_from_current_knowledge_only`). A
  world change outside every current row is refused and commits nothing
  (`a_world_change_outside_the_old_window_is_refused_and_commits_nothing`). That includes a
  default world change from a long-running run whose `occurred_at` is before the old
  belief's row starts, as when another run asserted it later: it is refused with "use mode
  correction", and the caller passes `mode: "correction"` or an explicit `validFrom`. A
  world change at the containing row's own start, including a same-run
  assert-then-supersede, is applied as a correction and reported as `mode: "correction"`
  when no earlier current row remains
  (`a_same_instant_world_change_is_applied_as_a_correction`,
  `supersede_reports_correction_for_a_same_instant_world_change`); when an earlier row
  stays current, it is a world change and the old belief keeps its embedding while
  that row holds
  (`a_world_change_at_a_later_rows_start_is_a_world_change_that_keeps_earlier_rows`). An empty or inverted
  draft window, and a `validTo` alone at or before the default start, are refused
  (`an_inverted_or_empty_draft_window_is_refused`,
  `a_valid_to_at_or_before_the_default_start_is_refused`).
- **`supersede` with `same_claim`** takes the caller's word that the new belief makes the
  same claim: the texts are not compared. Only `POST /memory/supersede`,
  `MemSession::supersede` and `promote_claim` can say so; `mem.supersede` and the MCP
  `supersede` tool replace a belief without its links, and what rested on the old one is
  not in the new one's blast radius. A supersession without the mark is never crossed.
- **`same_claim` keeps assumptions, not evidence.** The body takes no evidence, so a belief
  promoted with `POST /memory/supersede` has no derivation of its own, and
  `/memory/provenance` does not cross to the one it replaced. An assumption the caller
  cannot see is left out without a notice; retracting it still reports the new belief, as a
  later version of the old one.
- **A database whose schema lacks the `same-claim` mark needs `gecko schema-init`.** Until
  then a `same_claim` supersede and every `promote_claim` answer `409 SCHEMA_MISSING` and
  write nothing, and the `blast-radius` stored in that database nests a call per link, so a
  preview or retract over a chain of about 32 links can end the TypeDB server.
- **The effect of a supersede is stored, not inferred.** The `supersession` records its
  mode (`world-change` or `correction`) and effective time, and `timeline` reads them, so a
  same-stamp correction of a bounded belief reports as a correction
  (`same_stamp_correction_of_a_bounded_belief_is_a_correction`). A world change over a
  belief with several open rows commits once
  (`world_change_over_two_open_rows_commits_once`). A world-change supersede
  whose pre-read of the old belief's rows went stale before its write is refused as a
  concurrent change, not as a missing or invisible belief
  (`stale_pre_read_is_refused_as_concurrent_change`); a retract and a requested correction
  make no such pre-read.
- **Native recall reads one snapshot.** The search, the gate and the retrieval score run in
  one read transaction, so no candidate sees a different supersede state from another;
  equal keys order by similarity, then id,
  only the returned chunks get a `retrieval-event`, and a zero-chunk budget reads and
  writes nothing (`ladder_recall_is_the_gated_ranked_pool`,
  `recall_orders_by_similarity_then_confidence_then_id`,
  `recall_records_only_returned_chunks`, `zero_chunk_recall_reads_and_writes_nothing`).
- **Entity resolution reads the world at now.** `MemWriter::canonical_entity` follows
  `canonical-entity-at` at the current time, so a resolution whose world change is not yet
  effective still holds
  (`canonical_entity_keeps_a_resolution_until_its_world_change_takes_effect`).
- **Future-effective beliefs and `gate`.** `gate` reads intervals, never `belief-state`. A
  belief whose window starts later is not returned until it holds
  (`a_future_effective_belief_is_excluded_from_gate_until_it_holds`), a world change
  effective later keeps the old belief gated in until `eff`
  (`a_future_effective_world_change_keeps_the_old_belief_gated_in_until_eff`), and a
  belief leaves `gate` at its `valid-to` (`an_expiring_belief_leaves_gate_at_its_valid_to`).
  A run whose `occurred_at` is before `eff` therefore still recalls, and may derive from,
  the old belief.
- **A future-effective world change blocks `retract` and `supersede` of the old belief.**
  The old belief is already superseded, so the write is refused and names its latest
  successor the caller can see; act on that belief
  (`a_future_effective_world_change_refuses_retract_of_the_old_belief`). A successor the
  caller cannot see is never named
  (`a_refusal_never_names_a_successor_the_caller_cannot_see`).
- **The write clock.** Every recorded time and every `created-at` on `supersession`,
  `retraction`, `contradiction` and `rests-on` is one stamp per batch from the host's
  per-database clock, taken under the writer gate: `max(clock.now(), last + 1µs)`, so
  stamps strictly increase in commit order
  (`stamps_strictly_increase_per_database_in_commit_order`,
  `edges_and_intervals_share_the_write_stamp`). A guest cannot supply them
  (`a_guest_recorded_from_or_recorded_to_is_refused_naming_the_field`).
  - **The last stamp is in memory only.** Monotonicity holds per process per database: the
    runtime's one connection keeps each database's stamper for its life, until the
    database is deleted, so a run started after every earlier run on that database has
    ended continues from the last stamp
    (`stamps_keep_increasing_after_every_router_onto_the_database_is_dropped`). A
    database deleted and recreated under the same name starts a fresh stamper that reads
    the clock (`a_recreated_database_starts_a_fresh_stamper`). Any of the five stamped
    writes (`assert_belief`, `contest`, `rests_on`, `supersede`, `retract`) can be
    recorded before an instant already stored, each shape a witness of
    `verification/quint/stamps.qnt` (`S2_noStampBeforeStoredInstant` fails there by
    design): after a restart whose wall clock went backwards; across two processes whose
    clocks are skewed; and across two processes with one clock, since a write takes its
    stamp when it begins and lands when it commits and no gate spans processes, so
    process B can stamp later and commit before process A commits its earlier stamp.
    The skew guard on `supersede` and `retract` checks only the closed belief's own open
    rows: a close stamped before one of them is refused and commits nothing, rather than
    writing an inverted window
    (`a_close_stamped_before_an_open_row_is_refused_and_commits_nothing`; the model's
    `S1_noInvertedWindow` holds and fails without the guard), but a close that passes it
    can still be recorded before an instant stored on another belief. Two runs in one
    process never trip it (`two_runs_in_one_process_never_trip_the_skew_guard`). Equal
    stamps pass the guard. A write recorded at an earlier stamp is recorded from that
    stamp, so an earlier `believed-as-of` read at or after it can change. The memory
    oracle generates clock steps and counts each history read they change as excused
    rather than failing on it (`memory_matches_the_reference_model`). A write-path fix
    is ledger row **N42**.
  - **A refusal for both skew and the world-change window reports the window.** The reason
    is inferred in the order not visible, then window, then concurrent change, then skew,
    so a write that fails both guards is worded as a window refusal. The wording never
    reveals a belief the caller cannot see
    (`the_skew_refusal_does_not_reveal_an_invisible_belief`).
- **`knownAt = occurred_at` does not see the run's own writes.** A run's writes are stamped
  after `occurred_at`, so a recall in the same run with `knownAt` equal to it misses them
  (`known_at_occurred_at_does_not_see_the_runs_own_writes`).
- **One ending per belief.** `belief plays supersession:superseded @card(0..1)`, and
  `belief plays retraction:retracted @card(0..1)`. TypeDB 3.16 conflicts overlapping
  writes to a checked cardinality at commit (`[STC2]`), so two processes racing a supersede,
  or a supersede and a retract, commit exactly one; the loser fails with an isolation
  conflict and nothing is written (`two_racing_supersedes_commit_one`,
  `a_racing_supersede_and_retract_commit_one`). The structural backstop is
  `a_second_supersession_of_one_belief_is_refused_at_commit` (and
  `a_belief_with_two_retractions_is_refused_at_commit` for retract).
- **`belief-state` is a label, not read.** No read function consults it, so a belief
  raw-written as `retracted` or `superseded` with only closed rows is in no read. The
  writer keeps the label in step with the intervals
  (`belief_state_tracks_intervals`).
- **A contradiction has exactly one `created-at`.** `contest` stamps it
  (`contest_stamps_created_at_and_contested_as_of_reads_it`), and the schema refuses a
  contradiction without one (`a_contradiction_has_exactly_one_created_at`).

`assert` writes the entrenchment tier the caller requests, capped by the ceiling of its
derivation method: a tier above it is refused, not lowered, and `HumanAssertion` may claim
`axiom` (`assert_refuses_a_tier_above_the_method_ceiling`,
`human_assertion_may_assert_an_axiom`).

A supersede or a retract requires a currently asserted belief; superseding or retracting a
retracted or already superseded belief is refused (`superseding_a_retracted_belief_is_refused`,
`retracting_a_superseded_belief_is_refused`, `retracting_twice_is_refused`).

## Graph datetimes are UTC

Every graph `datetime` is a UTC instant. A bound a guest passes with an offset
(`2026-03-01T01:00:00+01:00`) is stored as the same instant, and a value read back is UTC;
a source's offset is not kept
(`a_valid_from_with_an_offset_is_stored_as_the_same_utc_instant`).

## Writes act only on what the caller can see

A caller may only act on beliefs visible to it (team or shared visibility, or owned by the
caller; one rule, `gecko_extension_api::visibility::visible_to_actor`, inlined in the
writes and the as-of reads; the schema's `visible-to` expresses it for `gate` and
`select-for-context`, and so for gated present-state recall). It never needs the caller's
`agent` node, so a caller that has never written reads team and shared items, and a
refused write is worded by its real cause
(`fresh_actor_supersede_of_a_superseded_shared_belief_names_its_successor`,
`fresh_actor_retract_of_a_superseded_shared_belief_names_its_successor`). The rule binds
every `MemWriter` caller, not only the guest: the caller is the `RunContext` actor, which
the host stamps and the sandbox cannot forge, and it covers cyber's belief-edge seam
(`assert_belief_with_edges`), whose evidence ids come from the guest. Each write enforces
it inside its own write, so a refused write commits nothing:

- **`supersede`** requires the old belief to be asserted and visible to the caller; another
  agent's private belief is refused like a missing one, and the entrenchment guard reads only
  a visible belief, so the refusal does not reveal its tier
  (`superseding_another_agents_private_belief_is_refused_and_commits_nothing`,
  `superseding_a_team_belief_of_another_agent_is_allowed`).
- **`retract`** requires the belief to be asserted and visible to the caller; another
  agent's private belief is refused with the same message as a missing one
  (`retracting_another_agents_private_belief_is_refused_and_commits_nothing`,
  `retracting_a_team_belief_of_another_agent_is_allowed`). It has no entrenchment guard:
  there is no replacement to compare tiers against, so visibility and the `mem:retract`
  scope are the gate. Its reply lists the blast radius only as the beliefs that rested on the
  retracted one, or on a belief it was promoted from, that the caller can see and that are
  still current, read after the retraction commits, so a refused retract reveals nothing
  (`retract_reports_the_visible_current_beliefs_that_rested_on_it`). Dependents are
  reported, not retracted.
- **`contest`** requires every claim to be visible to the caller
  (`contesting_another_agents_private_belief_is_refused`).
- **`rests_on`** requires the resting item and every assumption to be visible to the
  caller, by the same rule as `derive`'s evidence; a refused item gets the same message as
  a missing one, in either position. The edge records the declaring agent, the run and the
  time. A repeated assumption, a self-dependency and an empty list are refused
  (`rests_on_another_agents_private_belief_is_refused_and_commits_nothing`,
  `rests_on_gates_the_resting_item_and_every_assumption_in_one_call`,
  `rests_on_stamps_the_declarer_the_run_and_the_time`).
- **`derive`** (`assert_belief` with evidence) requires every evidence belief to be visible to
  the caller. Evidence that is not a belief (an episode, an anomaly) is held to the same rule
  through its `ownership`; those items are written without a visibility, which the substrate
  treats as private, so only their owners may cite them
  (`deriving_from_another_agents_private_belief_is_refused`,
  `deriving_from_another_agents_episode_is_refused`).

A refusal names the input at fault. An id that is missing, hidden from the caller or of the
wrong kind is `NOT_FOUND` on that input, with every such id in `details.ids` and the same
answer for all three, so it never tells the caller that a hidden item exists
(`an_unusable_id_is_named`, `the_cap_tells_absent_from_untiered`). Only a belief the caller
can see is told how it ended: superseding or retracting one is `INVALID_INPUT`, with its
`state` in `details` and the latest successor the caller can see, if any
(`a_refusal_never_names_a_successor_the_caller_cannot_see`). A supersede whose old belief
the caller cannot see is refused for that before its evidence is looked at; otherwise bad
evidence is named first (`bad_evidence_and_a_bad_old_belief`). A write refused because
another write changed the belief meanwhile, or because of clock skew, is `STORAGE_ERROR`.
Inside a playbook the same refusals reach the guest as an error message.

`record_prediction` and `resolve_prediction` are not reachable from the guest and do not
check visibility.

Another agent may supersede or retract a team or shared belief. A supersede keeps the
replaced belief's visibility unless it names one (design:
`2026-12-13-n46-belief-write-visibility-design.md`),
so the successor stays in the original owner's recall
(`supersede_of_a_team_belief_without_visibility_inherits_team`). A supersede never narrows:
a private successor to a team or shared belief is refused for every caller, the owner
included, with `INVALID_INPUT` and nothing written; `retract` is how to withdraw a shared
belief, and it removes the belief from every reader's recall
(`narrowing_a_team_belief_is_refused_and_commits_nothing`). The narrowing check runs after
the invariant-7 guard, so an agent barred by tier is told so first
(`an_agent_barred_by_invariant_7_gets_entrenchment_not_narrowing`). `derive` without a
visibility is private. Both take an optional `visibility` on every surface: the `mem.*`
options bag, `DeriveOpts`/`SupersedeOpts`, the MCP `derive` and `supersede` tools, and the
`POST /memory/beliefs` and `POST /memory/supersede` bodies. Over HTTP and MCP the refusal
carries `field: "input"`; a value that is not
`private`, `team` or `shared` is refused when the request is read.

## MCP memory writes

`gecko-mcp` offers `remember`, `derive`, `supersede`, `contest`, `retract` and `rests_on`
only when `[mcp] allow_writes = true`; an absent `[mcp]` table leaves them off. The switch
does not affect `run` (gated per playbook by its `scopes`), `sync` (gated by
`sync_roots`) or `recall`: `run` stays listed without it, and the beliefs a run writes
are held to the agent policy below.

- **One MCP session is one run.** `recall` and the writes share one `MemSession`: one
  `run_id`, one retrieval scratch, and each call stamped at its own time. The run has no
  explicit end; it ends when the server process exits. One `GeckoMcp` value is one
  session and its clones share it, so a host serving several clients builds one per
  client.
- **Linking needs semantic recall.** A `derive` citing a belief this session recalled
  is linked to that recall (`informs-synthesis`, `surfaced was-used`) only when the
  recall ranked by similarity with retrieval recording on, which needs
  `[semantic_index] enabled`. Without it, evidence is still recorded, but no
  retrieval is.
- **The scratch keeps the 64 most recent retrievals.** A derive links to every retrieval
  still held that surfaced one of its evidence ids, and not to older ones.
- **An agent may publish to the team.** `derive` and `supersede` take `visibility`, and
  the agent write policy does not restrict it: an MCP agent, or any playbook granted
  `mem:derive`/`mem:supersede`, may write a `team` or `shared` belief that every actor
  then recalls. Its `llm` or `tool-derived` entrenchment tells it apart from a human's.
- **An agent cannot claim or override a human's belief.** `gecko-mcp` scopes its
  database handle to the agent write policy (`WritePolicy::Agent`), which mem's writer
  enforces on every belief its tools and its `run`s write. A belief may claim only
  `llm-synthesis` (the default) and `external-tool`. Any other method is refused with the
  same policy message on every path: the MCP tools answer `ENTRENCHMENT_VIOLATION` before
  connecting, and `mem.*` inside an agent-policy run throws an `entrenchment violation`
  error before any graph I/O for that write. A name that is no method at all is
  `INVALID_INPUT` on `method`. A supersede gives the new belief the tier of its method
  (`llm` when it names none) instead of inheriting the old one's, and refuses an explicit
  tier above what the method may claim, so
  replacing a `user-stated` or `axiom` belief is refused with `ENTRENCHMENT_VIOLATION`,
  and so is replacing a `tool-derived` belief with the default method, or a visible belief
  that has no readable tier. `retract` refuses a belief above `tool-derived`, and a visible
  one that has no readable tier, with the same code. A belief that is missing or that the
  actor cannot see is `NOT_FOUND`, on `old` for `supersede` and `id` for `retract`
  (`an_unknown_belief_is_not_found_by_the_tools_own_name`). `contest` is the agent's way to
  dispute such a belief. Inside a run a refused write fails that call: the playbook sees
  an `entrenchment violation` error, and the run fails unless it catches it. The CLI and
  any other unscoped handle keep the general rules: any method, and a supersede that
  names neither a method nor a tier inherits the old tier.
- **Timing differs from a playbook.** A playbook's calls share one timestamp, so a
  `supersede` right after a `derive` in `world-change` mode becomes a correction. Over
  MCP each call has its own time, so the old belief stays valid until the supersede;
  pass `mode: "correction"` to replace it from its start.
- **Closing stdin ends the session.** If the client closes stdin while a `run` is in
  flight, `gecko-mcp` waits up to five seconds for its reply and then shuts down without
  waiting for the run to finish: writes the run already committed stay in TypeDB, and the
  beliefs they wrote carry their embeddings.

## Belief read views

`Database::belief_list`, `belief_card`, `provenance` and `blast_radius_preview`, and the
MCP tools `beliefs`, `belief`, `provenance` and `blast_radius`, answer as one actor from
one read transaction and write nothing, not even an `agent` node. A missing id, a belief
the actor cannot see and an id that is not a belief return the same `NOT_FOUND`.

- **"View as" is not offered over MCP.** The MCP tools answer as `[identity] actor`. A
  host embedding `gecko-runtime` gets another actor's view with `Database::with_actor`,
  for read-only inspection.
- **`contested` needs a visible peer.** A belief is contested, in the list and on the
  card, only when a contradiction over it has another claim the actor can see. A
  contradiction against another actor's private belief is not shown, so the belief
  reads as uncontested to everyone but that actor. Under `known_at` a contradiction
  counts only if it was recorded by then
  (`as_of_contested_ignores_later_contradictions`).
- **Hidden derivation sources are left out.** A derivation whose sources the actor
  cannot see is shown with `sources: []`, which is common for a team belief derived from
  a private episode. The provenance walk stops at a hidden node, so a visible ancestor
  reached only through it is not shown.
- **Another actor's recall shows trimmed.** A recall that informed a belief the actor
  can see is shown with only the surfaced items the actor can see. Its candidate count
  is shown only to the actor who ran it, and the retrieval event's own id is never shown.
- **The blast-radius preview can reveal a hidden link.** It reports what `retract` would:
  beliefs the actor can see that still hold and depend on the target through
  `rests-on` or `derivation`, through any memory item. With R ← P (hidden) ← D it lists
  D, so the actor learns that some hidden item links R and D, though not which
  (`a_dependent_through_a_hidden_belief_is_reported`). It crosses a promotion the same
  way: retracting a belief also reports what depends on an earlier version of it, and the
  later versions of each dependent, whether or not the actor can see the versions between.
- **The list has no total count.** It pages newest first by id with `has_more` and
  `next_cursor`, at most 100 rows a page.
- **Domain edges show identifying fields only.** A card's domain edges carry each
  relation's own attributes, and for each other player its type, `concept-id`, `title`
  and `retired-at` when its type owns them, plus the key a known belief-edge
  declaration names (cyber's, and those of extensions registered on the builder). An
  edge whose other player is a memory item the actor cannot see is left out whole.

## Playbook discovery over MCP

`playbooks` lists the concepts `run` accepts and `playbook` opens one with its body
(designs: `2026-12-02-playbook-discovery-design.md`,
`2026-12-17-n54-playbook-discovery-filters-design.md`).

- **A playbook's arguments are prose.** There is no machine-readable argument schema in
  OKF frontmatter: what a playbook reads from `gecko.args` is described in its markdown
  body and visible in its code, which `playbook` returns. An agent reads it; nothing
  checks `args` against it before `run`.
- **The list filters by id, title and description, not by body.** `prefix` matches the
  start of the concept id, case-sensitively; `q` matches a substring of the id, title or
  description, ignoring case (TypeDB's `contains`). Both are at most 256 chars. Nothing
  searches the body, tags or code, there is no relevance order (the list stays in
  `concept_id` order), and a database with many playbooks is paged (`limit` at most 200).
- **A listed playbook can still be refused.** One whose stored `timeout-ms` `run` refuses
  is listed with `timeout_error`, and `run` refuses it until its file is edited and its
  bundle re-synced (a re-sync skips an unchanged file).
- **A deprecated, draft, superseded or stale playbook is listed and runs.** Each listed
  playbook carries `okf_status`, `superseded_by` and `is_stale`, and `okf_status`/`stale`
  filter on them. `run` reports a `lifecycle` block (and the CLI a `warning:` line, printed
  once the run ends) but never refuses on it. A `superseded_by` concept may itself be
  retired or have no program. `okf_status` is compared as written: `Stable` is not
  `stable`, as on the concept list. An unreadable `stale_after` is stored as
  `1970-01-01T00:00:00Z`, which the CLI warning names as unreadable.
- **An external-URL `superseded_by` is not shown.** Only a replacement that resolves to a
  concept of the bundle becomes `superseded_by`; a URL stays in `metadata-json`, which the
  playbook reads do not return.

## Cyber claim and verdict visibility

The cyber detect reads count only the claims and verdicts the reading actor may see, the
rule the memory reads use: `team` or `shared` visibility, or owned by the actor (design:
`2026-12-05-n29-pre-cyber-visibility-design.md`).
A playbook reads as its run's actor, MCP as the configured actor, and the server as the
configured actor or `view_as`.

- **Writes default to `private`.** `claim` and `disposition` take an optional
  `visibility` on every surface (playbook arguments, `ClaimOpts`/`DispositionOpts`, the
  HTTP bodies, the MCP tools); without one the belief is private. An MCP agent may write
  `team` or `shared`, and its claims then count in every actor's coverage and
  precision; their `llm` or `tool-derived` entrenchment tells them apart.
- **Plain `supersede` refuses a belief that carries a domain edge.** A claim or verdict is
  a belief with a `technique-detection` or `alert-disposition` edge, and a plain
  `supersede` would write the successor without it, reopening the coverage gap or taking
  the verdict out of `precision`. On every surface (`mem.supersede`, `MemSession::supersede`,
  `POST /memory/supersede`, MCP `supersede`) it answers `INVALID_INPUT` naming the edge
  and writes nothing. The edge is found from the graph, not from the extensions that are
  enabled, so the refusal holds with cyber disabled or compiled out.
- **Promote a claim and revise a claim or verdict with the cyber operations.**
  `promote_claim` and `revise_disposition` (playbook scopes `cyber-gecko:promote_claim`
  and `cyber-gecko:revise_disposition`; `MemSession`; `POST /cyber/claim/promote` and
  `POST /cyber/disposition/revise`; MCP `cyber_promote_claim` and
  `cyber_revise_disposition`) each supersede in `Correction` mode, keep `held-since`,
  re-supply the edge and record the lineage in one transaction. `reason` is required;
  an absent `visibility` inherits the old belief's. Any current claim or verdict the
  caller can see, and whose tier is no higher than the caller's method may write, can be
  revised, and the lineage records the reviser. Over MCP the method is `llm-synthesis` or
  `external-tool`.
- **A revised verdict keeps only the assumptions its reviser can see.** `revise_disposition`
  copies the old verdict's `rests-on` assumptions to the successor, retracted ones included,
  so the verdict stays in their blast radius. An assumption the reviser cannot see is left
  out without a notice.
- **A promoted claim keeps its links, but its dependents still name the old claim.**
  `promote_claim` copies the claim's visible assumptions as a revision does, and marks the
  supersession as the same claim, so retracting the promoted claim flags the verdicts that
  rest on the old one (`retracting_a_promoted_claim_flags_its_verdict`). The verdict's own
  `rests_on` keeps the old claim's id, after a revision too, and `/memory/provenance` does
  not cross a promotion.
- **No product surface ends a claim or verdict at a world time.** `retract` withdraws in
  recorded time only, and the two operations replace a belief with one that still holds.
  Only the primitive `BeliefEdgeWriter::supersede_belief_with_edges`, through its
  `dropped` argument, ends an edge with its belief, and no route, tool or playbook
  function reaches it.
- **Provenance across actors.** A `team` claim citing its writer's private evidence is
  written; another actor reading its provenance sees no sources. A private verdict by B
  that rests on A's `team` claim is not in A's retract blast radius.
- **The stored functions stay actor-free.** `undetected-techniques($now)` and
  `claim-platforms($now)` remain in the schema for `gecko query` and playbooks, and count
  every claim. The detect reads do not call them: blindness is evaluated host-side
  over the visible claims (`detect/telemetry.rs`), pinned equal to `claim-platforms` by
  `the_evaluator_matches_claim_platforms`.

## Cyber detection over MCP

When `[extensions] enabled` lists `"cyber"` (and the build has the `cyber` feature),
`gecko-mcp` lists `cyber_coverage_gaps`, `cyber_blinded`, `cyber_recommend_sources` and
`cyber_precision`, and with `[mcp] allow_writes` also `cyber_claim`,
`cyber_promote_claim`, `cyber_disposition` and `cyber_revise_disposition`. They run cyber-gecko's detect operations directly, on the server's
`MemSession` for the writes, so a claim or verdict citing evidence the session recalled is linked to
that recall (with semantic recall on, as for `derive`). Over MCP the four writes accept
only `llm-synthesis` and `external-tool`, so an agent's claim or verdict lands in the
`llm` or `tool-derived` tier. `cyber_claim` and `cyber_disposition` default `method` to
`llm-synthesis`; `cyber_promote_claim` and `cyber_revise_disposition` require it.

- **`precision`'s totals count every visible verdict that holds now, whatever its tier.**
  An agent's `llm`-tier `team` verdict moves the totals exactly as an analyst's
  `user-stated` one does. Every precision payload (`cyber_precision`, the playbook import,
  and the Detection Rules list and detail) also splits the counts. `human_verified` counts
  `user-stated` and `axiom` verdicts, and `not_human_verified` every other one.
  `by_entrenchment` has one row per tier. No read filters by tier.
- **A rule's detail lists at most 100 verdicts, newest first.** More than 100 agent
  verdicts in the window can push the human ones off the `dispositions` list, though never
  out of the precision counts.
- **The detect reads follow the visibility rule** in
  [Cyber claim and verdict visibility](#cyber-claim-and-verdict-visibility).
- **The three large reports take no filter.** Over the 1 MiB result limit,
  `cyber_coverage_gaps`, `cyber_blinded` and `cyber_recommend_sources` keep the leading
  entries of their main list (`undetected_techniques`, `blinded_detections`, `steps`)
  that fit, with `<list>_truncated`, `<list>_total` and a note, and cut the second list
  the same way if that is not enough. When the second list alone is over the limit it is
  cut first, so a short main list stays whole. Enterprise ATT&CK fits well under the
  limit.
- **The sample verdict playbook needs a `method` over MCP.** `record_verdict` records
  `human-assertion` unless it is given `method`, and a run an MCP agent starts may not
  write that tier, so over MCP it is run with `"method": "llm-synthesis"` or
  `"external-tool"`; without one the run fails with an entrenchment violation and records
  nothing. `claim_detection` and `withdraw_claim` are held to the same policy.
- **Cyber enabled on a database without the cyber schema.** Every cyber read and write
  answers `409 SCHEMA_MISSING`, whose message names the database and `gecko schema-init
  --database <db>` (run it with cyber enabled) and whose `details` carry the database and,
  when known, the missing label. Two answers come first: `cyber_disposition`,
  `cyber_detection` and `cyber_neighborhood` read the core concept before any cyber type,
  so a nonexistent id answers `404 NOT_FOUND`; and `cyber_neighborhood` on a plain concept
  with `edges` that leave out `technique-detection` (e.g. `?edges=uses`) reads no cyber type
  and answers `200` with the seed alone, since a plain concept plays no STIX edge
  (`every_cyber_op_without_the_cyber_schema_answers_by_the_table`). A failed check is not
  remembered: after `schema-init` the same call succeeds
  (`schema_init_clears_schema_missing`). A sensor sync is the exception: its ATT&CK check
  reads any schema mismatch as "no ATT&CK detection strategies; sync the ATT&CK bundle
  first", which is the remedy for a database without the cyber schema, but misleads for one
  that holds ATT&CK under a stale cyber schema, where the remedy is to drop and re-sync.
- **A typo elsewhere in `[extensions] enabled`** does not stop the server listing the
  cyber tools; the first cyber call reports it as `CONFIG_ERROR` on
  `extensions.enabled`, as `run` does.

## `gecko-server` jobs are in memory; only some can be cancelled

- **Jobs live in the server process.** The `JobStore` keeps each job's record and its last
  1,000 events in memory. A restart loses every job, and a client that held a job id gets
  `404`.
- **Finished jobs are kept for one hour, bounded by count and size.** A finished job older
  than an hour is removed by the next read of the job store, or by the sweep the server
  runs every 60 s. When a job is created or finishes, the oldest finished jobs beyond 128,
  or beyond 256 MiB of results and errors in all (each measured as its serialized JSON
  size), are removed, so large results can evict older finished jobs sooner than an hour.
  The job that just finished is never removed by its own finish: a single outcome larger
  than the budget stays until it expires or another job is created or finishes. Active
  jobs are never
  evicted. The size bound counts results and errors, not the up to 1,000 buffered progress
  frames per job.
- **Only queued jobs and running playbook runs can be cancelled.**
  `POST /api/v0/jobs/{id}/cancel` ends a queued job of any kind at once, releasing its
  holds before its `cancelled` frame. A running playbook run stops at its next checkpoint:
  within one 10 ms tick once its guest runs, or after the host call it is in returns. A
  run still fetching its playbook, building its host bridge or compiling the guest stops
  only when that step ends, and a run whose work returns before any checkpoint keeps its
  outcome (`succeeded` or `failed`), never `cancelled`. What a cancelled run committed
  before it stopped stays, and its logs so far reach the stream before the `cancelled`
  frame. A running sync, model fetch, `up` or `down` cannot be cancelled
  (`409 NOT_CANCELLABLE`): its blocking work could not be stopped, and a sync may already
  have committed some of its transactions.
- **A burst of log lines can outrun a live stream.** A running playbook's lines reach its
  stream as the guest writes them, and the cut notice as soon as a byte or line is dropped
  at the 1 MiB or 10,000-line cap. A job buffers at most 1,000 frames and a live subscriber's channel holds 256,
  so a playbook that logs thousands of lines at once can leave a lagged subscriber, which
  resubscribes from the buffer, missing frames the buffer already evicted. The job's
  result keeps every kept line.
- **Shutdown abandons what is still running.** The server waits 10 s for running jobs,
  then ends every stream and exits; a job still running at the deadline is abandoned, and
  its work may be left half done (a sync commits per transaction, as it does on a failure).
- **A job that cannot be cancelled keeps its holds while it hangs.** A running sync, model
  fetch, `up` or `down` releases its `DbLocks` holds only when its work returns, or when
  the server restarts.
- **Abandoned work is aborted only at exit.** A job still running when the shutdown grace
  period ends is dropped with the runtime, cancellable or not. Its work is
  then aborted asynchronously, and work already inside `spawn_blocking` cannot be
  aborted: it runs on while the process exits. Its `DbLocks` holds are released then,
  when no request can take them.
- **A resume can start later than asked.** `Last-Event-ID` pointing at events already
  trimmed from the 1,000-event buffer resumes at the oldest event kept; the stream does not
  say how many were lost.
- **Shutdown cancels the queued jobs.** As the server starts to drain, every job still
  queued ends `cancelled` and its holds are released; no queued job starts during the
  grace period.

## Knowledge reads

- **`GET /schema` is unparsed TypeQL text.** It carries the `@doc` notes inline; there is no
  structured form of types, attributes, roles or functions.
- **A concept's linked beliefs are capped at 100 and list beliefs only.** Episodes and
  anomalies linked to a concept are not listed there.
- **A concept's inbound lists stop at 100.** `links_in`, `cited_by`, `children` and
  `supersedes` list at most 100 entries, first by concept id, each with a `*_truncated` flag
  and no total, and no route pages past the cap. The cap bounds the response, not the
  server's work: each capped read still matches every inbound edge to sort it. Nothing lists
  the children of a directory with more than 100 of them, since `GET /concepts` has no parent
  or prefix filter. `body` and the lists the concept's own file writes (`links_out`,
  `citations`, `parents`, `superseded_by`, …) are returned whole.
- **A playbook's derived beliefs are not among its linked beliefs.** mem links a belief
  derived by a playbook run to its `doc-run`, not to the playbook concept, so it is not in
  `linked_beliefs`. Today only extension belief edges (cyber's detection claims and
  dispositions) put beliefs there; on a database without such an extension the list is empty
  for every concept. A playbook's runs, and the beliefs they wrote, are listed by
  `GET /runs?concept_id=<id>`.
## Run reads

- **A run with no recorded facts shows none.** Its `actor`, `kind` and `concept_id` are
  `null` and their `tools` empty, nothing is inferred from their items, and no `actor`,
  `kind` or `concept_id` filter matches them
  (`filtered_paging_is_complete_and_skips_unrecorded_runs`).
- **Only runs that wrote memory have a page.** A `doc-run` is created by a run's first memory
  write, so a read-only or failed-before-writing playbook run, a read-only MCP session and a
  temporal recall have none, and `GET /runs/{run_id}` answers `404` for them.
- **Run outcomes are not stored.** Duration, args, `console.log` output, the result and the
  error of a playbook run live only in the server's job record, for about an hour.
- **`started_at` is the run id's mint time.** It is read from the ULID: for an MCP session
  that is when the session opened, which can be long before its writes.
- **Run ids that are not ULIDs sort first.** The list orders by id, newest first; a
  lowercase fixture id such as `legacy-run` sorts above every ULID and has no `started_at`
  (`a_non_ulid_run_id_lists_first_with_no_started_at`).
- **A `/runs` page reads at most 1,000 runs.** The list scans run ids newest first, 100 at a
  time, keeping the runs with an item the reader can see; after ten batches it stops and
  returns what it found, which can be a short or empty page with `has_more: true` and a
  `next_cursor` that resumes below the last run it read. A reader who sees few runs
  (another actor's `view_as`, where every HTTP recall leaves a private run) pages through
  hidden runs this way: on local TypeDB 3.15, release build, each such page took about
  1.2 s (`a_scan_stops_after_its_batches_with_a_cursor_past_them`). An empty page with
  `has_more: true` still tells the reader that at least 1,000 runs they cannot see lie
  there, and with an `actor`, `kind` or `concept_id` filter, that at least 1,000 such runs
  match it, though never any run's id or time.
- **`/runs` cursors are sealed and expire on restart.** Every `next_cursor` is the resume
  position encrypted with a key the runtime draws on first use, under a random nonce, and
  bound to the database, the reader and the list's filters, so it names no run and
  carries no count. A cursor from before a restart, from another database, `view_as` or
  set of filters, or altered, is a `400` on `cursor`; page again from the first page
  (`a_cursor_replayed_elsewhere_is_refused`, `a_cursor_is_bound_to_its_filters`,
  `a_tampered_or_raw_cursor_is_refused`).
- **A run page section holds 100 items.** Each section says `has_more` past that; the counts
  on a `/runs` row are not capped. There is no paging within a section.
- **`record_prediction` records no run.** It is on no production path (ledger M2), so it
  writes no `doc-run` and no run facts.

## Audit reads

`GET /memory/timeline`, `GET /memory/diff` and `GET /memory/anomalies` (design
`2026-12-04-epistemic-audit-reads-design.md`).

- **The timeline's axis is recorded time.** Each event is placed at its `created_at`, when
  the system recorded the supersede or retract; a world-change supersede also carries the
  world time it took effect as `effect.effective_at`. The 2026-11-28 UI design specs call
  it a validity-time axis; they predate bitemporality, where a retraction or a correction
  moves nothing on the world-time axis, so stepping the timeline means stepping `known_at`.
  Stepping to an event's `created_at` shows the state after it (recorded windows are
  half-open); any earlier time shows the state before it.
- **A supersede whose successor the reader cannot see is not shown.** A supersede is listed
  only when both beliefs are visible, a retract when the retracted belief is. The writer
  never gives a team or shared belief a private successor, so this arises only in a graph
  written by hand or before that rule: there a reader can see a team belief leave a diff
  as `superseded` while the timeline shows no event for it
  (`a_supersede_with_a_private_successor_is_hidden`).
- **A supersede's `run_id` is the superseding belief's run.** A supersession edge records
  no run, so the timeline names the run the successor is sourced from, and `null` when it
  has none (`a_supersede_names_its_successors_run`). A retract's `run_id` is its own.
- **Diff and anomaly claim rows are present state.** A diff entry's and an anomaly claim's
  `state` and `holds_now` describe now, not `from`, `to` or `known_at`; a diff row's
  `contested` is read as of `to`. An anomaly `active` at a past `known_at` can list claims
  with `holds_now: false` or `state: "retracted"`.
- **A diff `to` after now projects world time forward.** Nothing is recorded after now, so
  such a `to` sees current knowledge; without `as_of` its world time is `to` too, so a
  belief whose `valid-to` falls between now and `to` is `expired` and one whose
  `valid-from` does is `became-effective`. With `as_of` both sides are read at that world
  time and neither cause occurs. Each list holds at most 100 beliefs, id descending;
  `added_total` and `removed_total` are the exact counts, and `truncated` says a list was
  cut (`caps_and_exact_totals`).
- **A diff reads every visible belief id twice.** Exact totals need both full sides, so
  each request runs two id-only `believed-as-of` scans over the whole belief tier before
  the 100-row cap; only the kept rows are loaded in full. A scan over 10,000 beliefs takes
  about 0.16 s (TYPEDB-NOTES). Capping a side would report a false empty diff when an
  older belief changed, so the bound, when the tier needs one, is a pre-filter to beliefs
  with a row recorded or closed inside `(from, to]` (ledger **BT-diff**).
- **Anomaly status is read from intervals, and only `known_at` is accepted.** An anomaly is
  listed when at least two of its claims are visible, and is `active` when at least two
  visible claims hold now, or, with `known_at`, held as recorded then; otherwise it is
  `resolved` (`status_comes_from_intervals`). A future-effective supersede of a claim
  keeps it `active` until it takes effect. `known_at` counts only contradictions recorded
  at or before it (`known_at_excludes_later_contradictions`). There is no world-time `as_of`
  on the queue.
- **A hub with several contradictions pools them by the run page's rule.** Only a
  hand-written graph has one (`contest` mints one hub per contradiction). A contradiction
  with a single visible claim still contributes that claim and its date, so an anomaly can
  show an earlier `created_at` and `contested: true` claims that the belief list reports
  uncontested.
- **Timeline and anomaly cursors are sealed and expire on restart,** as `/runs` cursors
  are. Each is bound to its route, database, reader and, for anomalies, `status` and
  `known_at`; one used anywhere else is a `400` on `cursor`
  (`a_timeline_cursor_is_refused_on_anomalies`, `an_anomaly_cursor_is_bound_to_its_filters`).

## Checks

`[check.<name>]` tables name commands the owner allows to be run as checks, and
`gecko_runtime::check::run_check` runs one and returns its receipt.

- **No command, tool or route runs a check.** It is a library call.
- **A process that leaves the check's process group is not stopped.** A daemon, or a
  background job of a shell with job control on, outlives the check. The check does not
  wait for it.
- **A check is stopped by the host.** A host that is killed leaves the command running.
- **Unix only.** Elsewhere every check is refused.

## Changing `[identity] actor` hides the previous actor's private beliefs

Every run is stamped with the `[identity] actor` of `gecko.toml` (`system` when it is
absent), unless a program embedding `gecko-runtime` scopes its database handle to another
actor with `Database::with_actor`; a belief written with no wider visibility is owned by
the run's actor. Because
`visible-to` admits a private belief only to its owner, changing the actor makes the private
beliefs written under the earlier one invisible to recall, and to `supersede`, `retract`,
`contest`, `rests_on` and `derive` evidence, for runs under the new actor. The beliefs are
not lost: switching the actor back makes them visible again. Team and shared beliefs are
unaffected. Keep the actor stable for a database whose private beliefs still matter.

## A registered extension cannot read its own `gecko.toml` table

An extension registered on `GeckoRuntime::builder` is activated by its key in
`[extensions] enabled`, but `GeckoConfig` keeps only the tables GECKO itself defines and
drops the rest, and an extension factory takes no arguments. An extension that needs
settings parses `gecko.toml`, or its own file, itself.

## cyber-gecko `blinded`: ATT&CK's current detection model

- **Needs current ATT&CK and a synced sensor file.** `blinded` reads detection
  strategies, analytics and their log-source requirements from the ATT&CK 18+ detection
  model, and the platforms and sensors from a sensor file synced with
  `gecko sync-sensors`. A database without detection strategies, or without a synced
  sensor file, makes `blinded` return an error that says which is missing.
- **Name matching is trimmed and case-insensitive, otherwise exact.** A sensor's log
  source or data component matches a requirement on its trimmed, lowercased name; there
  are no aliases, so `WinEventLog:Sysmon` and `Microsoft-Windows-Sysmon/Operational` are
  different sources.
- **Platforms match exactly.** A declared platform is compared with ATT&CK's analytic
  platforms as spelled; `gecko sync-sensors` refuses one that matches only ignoring case
  (`windows` for `Windows`), and reports one that no live analytic runs on in any case as
  a notice.
- **Claims count only while they hold at the run's `occurred_at`.** A future-effective
  claim is not coverage, an expired one reopens its gap, and a corrected disposition leaves
  `precision` (`a_future_effective_claim_is_not_coverage`, `an_expired_claim_reopens_the_gap`,
  `a_corrected_disposition_leaves_precision`,
  `claim_platforms_ignores_a_claim_that_does_not_hold_now`).
- **No population-scoped coverage.** A platform is blind or covered for the whole
  database; coverage is not narrowed to a population of hosts.
- **A platform with several analytics counts as covered if any can run.** ATT&CK ships
  one analytic per platform per strategy, so this does not occur on v20.1, but a future
  bundle with several could hide a blind analytic behind a covered one.
- **`recommend_sources` is greedy, not optimal.** Each step takes the analytic gap set
  with the most (claim, platform) pairs unblinded per new log source. Where each
  technique has one analytic per platform, as on ATT&CK v20.1, the full list's total is
  the fewest sources that fix every pair, and only the order is heuristic: the best k
  sources for a budget of k may differ. Where a platform has several analytics, the total
  can also exceed the fewest. Every log source costs the
  same, and the list names log sources only, never a fallback data component. Its
  `no-analytic` reason also covers a claim on a retired, revoked or deprecated technique,
  which `blinded` reports as unassessed on every platform.
- **A type-changed concept loses its incoming extension relations until the post-sync
  writes recreate them.** A sync that retypes a concept (a changed `type_hint`) deletes
  and re-inserts it, which drops the relations other concepts held to it. The STIX
  post-sync writes recreate the ones they own within the same transaction; a relation
  another extension wrote by hand is not recreated. A retype of a concept referenced by a
  belief edge, or contained by another bundle, is refused.
- **`cyber-object`'s `@doc` does not mention `deprecated`.** Redefining it would modify
  the core `concept` type, which the schema registry refuses.
- **One ATT&CK domain per database.** Enterprise, Mobile and ICS ATT&CK ship some of
  the same STIX objects (the MITRE identity and marking, and shared groups, software,
  campaigns and data components), so a second domain synced into a database that holds
  the first is refused, and `sync-stix` says to import it into its own database with
  `--database`. Under the first domain's `--bundle-name` the second would replace it
  instead. The detection reports never cross domains, so nothing is lost for them; a
  query or belief spanning domains needs two databases.
- **Validated against Enterprise ATT&CK 20.1** (`stix_full_bundle_resync_is_stable`,
  opt-in); other releases are untested.
- **Checked against a reference evaluator on random graphs.** The persisted
  `claim-platforms` and `undetected-techniques` functions and the host reads
  `claim_platform_statuses`, `coverage_gaps`, `blinded` and `recommend_sources` agree with
  an independent evaluator on random detection graphs, liveness, claim histories and
  visibility (`cyber_matches_the_reference_evaluator`); `recommend_sources` is checked by
  the properties of a greedy plan, not its tie-break order. The listing's one analytic
  per attack-id never drops one, because `attack-id` is unique across the graph.

## cyber-gecko matrix and Navigator

`GET /cyber/matrix`, `GET /cyber/matrix/navigator` and `GET /cyber/sensors`
(`Database::cyber_matrix`, `cyber_navigator`, `cyber_sensors`).

- **Only the claims move in time.** ATT&CK objects and sensors are overwritten by each
  sync, so `?as_of=` and `?known_at=` read past claims judged against the current ATT&CK
  and the current sensors. Every matrix and layer says so in `basis`
  (`{ claims: current | as-of | as-recorded, attack: current, sensors: current }`); an
  explicit `as_of` equal to now is still `as-of`. `known_at` alone reads the world as it
  was then (`as_of = known_at`). A visible claim on a technique that is no longer live has
  no cell; it is counted in `totals.claims_on_retired_techniques` and listed in
  `retired_claims`.
- **The overlay has two scopes.** `?overlay=` (a STIX id, or an ATT&CK id such as
  `G0016`) marks the cells its adversary uses directly and, for an intrusion set,
  campaign or threat actor, through live malware or tools it uses; a cell may carry both,
  and the summary counts `direct` and `any` apart. `direct` counts only the adversary's
  own `uses` links: techniques of a campaign attributed to a group are not followed
  (there is no `attributed-to` hop). The overlay marks cells and filters none.
- **No sensor file is not an error.** `/cyber/sensors` answers `200` with empty lists, and
  the matrix answers `200` with every claimed technique `unassessed` and a note. Without
  the cyber schema both are `409 SCHEMA_MISSING`; run `schema-init`.
- **`?platform=` narrows the technique list, not only the status.** Only techniques whose
  ATT&CK platforms include it are cells, as Navigator's platform filter does. A platform
  ATT&CK knows but no sensor file declares is accepted, with claimed cells `unassessed`
  and a note; one that matches a known spelling only ignoring case is refused, naming the
  spelling.
- **The Navigator layer has no score or gradient.** Colors carry status (covered
  `#2ECC81`, blind `#E89B25`, unassessed `#8A94A6`, undetected and used by the overlay
  `#5B6270`). Undetected cells are left out unless the overlay uses them, cells without a
  valid ATT&CK technique id (`T####` or `T####.###`) are skipped and counted in the layer's
  metadata, and an unclaimed parent of a listed sub-technique gets a bare entry so
  Navigator opens it. `versions.attack` is the major version (`20` for 20.1), as Navigator
  keys its datasets; the full version is in the layer's `attack_version` metadata and the
  matrix's `attack_version`. The layer is written for Navigator 5.3.2 and layer format 4.5,
  checked against MITRE's prose spec in tests; MITRE publishes no JSON Schema for it.
- **A re-sync removes dropped `uses`, `mitigates`, `indicates` and `attributed-to`
  links.** STIX ingest skips relationships marked `revoked` or `x_mitre_deprecated`, and a
  re-sync deletes every link of those four relations whose source is in the bundle but
  whose pair the bundle no longer asserts. `targets` is never cleaned, since a STIX sync
  never writes it. The generic concept-links survive a re-sync, and no cyber read uses
  them.
- **Measured on Enterprise ATT&CK 20.1** (local TypeDB, opt-in
  `matrix_latency_on_a_full_bundle` and `stix_full_bundle_resync_is_stable`): the matrix
  over 706 cells reads in 91 ms with no claims, 97 ms with 50, and 101–110 ms with an
  overlay; the collection read behind `versions.attack` takes 4 ms. An unchanged re-sync
  takes 2.48 s with the `uses` diff alone and 2.51 s with the four-relation diff, against
  2.24 s without any, a re-sync that drops 1000 `uses` relationships takes 2.32 s
  (`stix_full_bundle_resync_drops_many_uses_links`), and the first sync about 160 s either
  way. 20.1's matrix lists 15 tactics. The STIX catalog (`stix_reads_latency_on_a_full_bundle`,
  50 techniques claimed) reads a 200-row page of its 1842 objects in 56 ms and `q=power`
  (19 matches) in 46 ms. A 2-hop neighborhood (`neighborhood_latency_on_a_full_bundle`)
  around G0016 reads in 122 ms and around T1059 in 62 ms, each cut at the 150-node cap.

## cyber-gecko STIX catalog and neighborhood

`GET /cyber/stix` and `GET /cyber/stix/neighborhood` (`Database::cyber_stix`,
`cyber_neighborhood`).

- **A malformed STIX id can stop the catalog cursor from sealing.** The cursor holds the last
  row's sort key and concept id within 2048 bytes. A STIX id over about 1.6 KB that falls
  on a page boundary makes sealing fail with `500`. Conformant ids (`type--UUID`) cannot;
  the bundle is not checked for it.
- **A neighborhood's omitted counts are lower bounds.** `omitted_nodes` counts neighbors
  found and cut by `max_nodes`, and is 0 with `nodes: true` when a requested hop was
  skipped because the cap was full. `omitted_edges` counts only edges among the returned
  nodes cut by `max_edges`, not edges to nodes cut by `max_nodes`.

## cyber-gecko Detection Rules workbench

`GET /cyber/detections` and `GET /cyber/detection?id=` (`Database::cyber_detections`,
`cyber_detection`).

- **Which concepts are rules.** The list holds every plain concept (not a STIX object or
  other subtype) tagged `detection` that is not a playbook (`type: playbook`, or one with
  an `engine`), plus every concept, of any type, with a claim or verdict the actor can see
  that existed at the point. A playbook someone claimed against is listed; one only tagged
  is not. A retired rule keeps only its id, containment and `retired-at`, so its row has
  no title or tags.
- **Claims and verdicts move in time; documents, ATT&CK and sensors do not.** `basis` says
  so (`{ claims, verdicts, documents: current, attack: current, sensors: current }`). Under
  `?known_at=` nothing recorded later shows: not a claim, a verdict, a retraction or a
  `rests-on` link. A belief with only zero-width intervals is in no list.
- **A verdict's time is when it was recorded,** the `valid-from` the host stamps; there is
  no alert timestamp. The trailing window ends at the point's world time.
- **The verdict list holds only verdicts holding in the window,** newest first, at most
  100 (`MAX_DISPOSITIONS`) with an exact `dispositions_total`; precision is computed over
  all of them. A retracted or corrected verdict leaves both the list and precision, so a
  concept whose only link is a retracted verdict stays listed with no verdicts and
  `precision.precision: null`. Older verdicts need a wider `?window=`.
- **Ended claims** are capped at 100 (`MAX_ENDED_CLAIMS`) with an exact total. Their
  `reason` follows `GET /memory/diff`: the earliest retraction or supersession recorded by
  the point (a supersession on a tie), else `expired`.
- **`/cyber/detections` is unpaged;** its response is bounded by the number of rules in
  the database, and Studio filters it client-side. Its membership reads still evaluate
  every claim and verdict that existed at the point (deduplicated to one row per rule in
  the database), and its precision read every verdict holding in the window, so the cost
  of a list read grows with the verdict history.

## The run ledger is not in use

`core/gecko-ledger` is a memory store that no command, route, tool or playbook reaches:
every surface uses `mem-gecko`. A database holds one of the two schemas, not both.
`gecko-ledger-import` moves the memory of a `mem-gecko` database into a new run-ledger one
(`cargo run -p gecko-ledger-import -- --help`); nothing moves it back.

- **`Ledger::init` has to run once the schema is applied.** Without it the first write that
  changes what is believed fails with a schema error that says so.
- **An import guesses who a run's writer was.** `mem-gecko` does not record whether a human or
  an agent ran it. A manual run, and one that wrote or ended a belief above `tool-derived`,
  is imported as a human's, and any other as an agent's.
- **An import stops at a link to a concept that the new database lacks,** one the old
  database keeps as retired included.
- **Blank text is accepted.** `observe` and `assert` leave that check to their caller.
- **A replaced belief whose successor carries an extension's edge cannot be brought back.**
  The withdrawal would have to end that successor, and its edge with it.
- **A retraction does not stop the same text being asserted again,** by an agent either.
- **A recall over embeddings compares its text with every embedded belief.** The vector index
  leaves out matches when there are many and does not say so, so the ledger does not ask it to
  choose. The cost grows with the number of beliefs; `spikes/ledger-probe/README.md` has the
  times. A recall reads every match, and not only the most similar ones, when those cannot
  settle the answer, for example because most of them are hidden from the reader.
- **The watermark counts writes the reader cannot see.** Who polls it learns that something
  changed, not what.
- **A blast radius preview lists at most 500 beliefs,** with the total and a flag beside them.
