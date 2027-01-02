# Known limitations

Short, load-bearing caveats, so that nothing is taken as doing more than it does.

## The sandbox and `mem.*`

- **A reply over 16 MiB fails after the call ran.** A host call runs its extension callback
  once and the guest reads the reply into a buffer sized to fit. A larger reply is refused
  with "host response exceeded 16 MiB" after the callback has run, so an effectful call (a
  write, or a `mem.recall`, which is recorded) has taken effect although the guest sees an
  error.
- **The guest is a prebuilt binary CI never rebuilds** (it only clippy-checks the source for
  `wasm32-wasip1`); after editing the guest you must `just build-guest` and re-commit the
  wasm with its stamp (see `docs/guest-wasm.md`). The `guest-stamp` check in `just lint`,
  `just pre-review` and CI fails when the guest's sources, its `Cargo.toml` or the wasm
  differ from the stamp. It does not see a `Cargo.lock`-only bump of a guest dependency, a
  root `Cargo.toml` workspace-dependency or profile change, or a `rust-toolchain.toml` bump:
  after one of those the committed guest stays on the old build until the next
  `just build-guest`.
- **A playbook fails only by throwing.** Whatever it returns, `{"success": false}` included,
  is its output: the guest wraps it as `{"ok": …}`.

## Connections

- **Keys are plain text to every program running as you.** `credentials.toml` is only
  readable by its owner, but any program that runs as the same user can read it.
- **Behind an HTTP proxy the proxy resolves the names.** When the environment sets a proxy, the
  proxy looks up the target, so the address rule never sees the target's addresses, and a
  name can lead to an address on the proxy's own network.
- **Only Mozilla's certificate roots.** TLS trusts the root set compiled into GECKO, not the
  operating system's store. A server whose certificate a company CA signed is refused, and so
  is one behind a TLS-inspecting proxy.
- **Windows has no owner or mode check on the private files.** The owner and permission checks
  run on Unix only. On Windows the credentials and approvals files are used if they are regular
  files, and the config directory if it is a directory and not a symlink, whoever else can read
  or write them.
- **A run as human uses no connection** (`gecko run --as-human`, `"as_human": true` over HTTP),
  approved or not: an answer that nobody has read would be written with that person's authority.
  Run the playbook without it, and promote what you agree with.
- **An approval is per computer.** `approvals.json` is in this computer's config directory, not
  in the database. A person must approve a connection or a folder on each computer where its
  playbook runs.

## Folders for playbooks

- **Read only, on macOS and Linux only.** A playbook cannot write a file, and on Windows no folder
  is ready.
- **Text of at most 4 MiB.** A longer file, or one that is not UTF-8, is refused, and no part of it
  can be read.
- **A hard link looks like any file.** An account that can write to a folder can link another file
  into it, which a playbook with that folder can then read.
- **Another process's directories are not known.** A folder is refused when it holds this process's
  config directory or cache, not when it holds those that another process was given by its
  environment.
- **A run as human uses no folder**, for the same reason that it uses no connection.
- **A drive that does not answer** leaves one thread behind for each call that was waiting for it,
  until the system ends the call.

## Editing playbook files

- **A save gives the file a different inode.** It renames a temporary file over the old one, so a
  hard link to the old file keeps the old text. The mode bits are carried over. The owner, the
  group, extended attributes and ACLs are not: the file is then the server's user's.
- **Another program can lose its text.** The check of the `revision` and the rename are separate
  steps. A program that saves the file between them has its text replaced. The lock a save holds
  covers only the saves of this process.
- **A preview is a forecast.** It reads the whole bundle and every concept of the database, as a
  sync does. The files and the database can change before the sync. Neither an extension that
  fails inside the sync's transaction nor a schema that TypeDB refuses is in it. With ATT&CK in
  the database, a preview took 0.2 s for a bundle of 30 files and 0.7 s for one of 4,882 (a
  release build on a laptop).
- **A sync moves the bundle's path.** A sync from any copy of a bundle, an agent's over MCP
  included, sets the path that the database has for the bundle to that copy. The editor then reads
  and writes that copy, if it lies in an editable root, and refuses the bundle if it does not.
- **Files are not edited on Windows.** A save of a file that does not
  exist yet needs a disk with hard links.
- **The MCP server has no editing tool.**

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
- **Guarded types.** The guard counts the ledger's whole tier: the subtypes of
  `memory-item`, `agent`, `doc-run`, `ledger-head` and `edge-scope`
  (`gecko_ledger::TIER_ROOTS`), and every relation one of whose roles only they play.
- **One writer.** A sync holds the database's single-writer gate for its whole
  transaction, so an in-process belief write on that database waits for it: up to
  about 7 s while an initial Enterprise ATT&CK 20.1 STIX sync runs (about 2.2 s for
  a re-sync). In `gecko-server`, `DbLocks` already refuses such a write with `409`
  while a sync job runs.
- **Another process's belief write can fail a sync with `[STC2]`.** The gate is
  in-process. A belief write from another process that links to a concept the sync deletes
  conflicts at commit: a sync that commits second fails with TypeDB's raw `[STC2]`
  isolation conflict and must be retried. A ledger write that loses runs again against
  the new state (`verification/quint/sync_vs_beliefs.qnt`).
- **Cost.** Every sync reads the surface (one closure read per root, then its role players
  and attribute owners) and takes two fingerprints. The cost grows with the belief tier,
  because each fingerprint reads its instances: with 10,000 beliefs a sync that changes one
  document takes 0.34 s.

## Schema constraints and rebuilds

- **A signature change that another fragment's stored function depends on cannot reach an
  existing database in place.** Each schema fragment applies in its own transaction. If a
  fragment changes a function's signature incompatibly while a stored function it does not
  rewrite still calls the old form, TypeDB refuses the commit and nothing changes; the error
  names the stored callers (TypeDB's own message names only the changed function), and the
  remedy is to drop and re-initialize the database. A compatible change, such as a parameter
  widened to a supertype, applies.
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
  Every read and sync assumes the database holds the current core and ledger schemas. A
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
  (`a_custom_schema_failure_has_no_rebuild_hint`); a refused ledger or extension schema
  applied after it still does
  (`a_refused_extension_schema_under_a_custom_core_gets_the_hint`).
- **The schema does not enforce every rule of the ledger.** It requires a memory item's one
  owner and its link to a run, a belief's method and `valid-from`, two or more claims of a
  contradiction, and ranged confidence and similarity scores. That an ending ends a belief
  at most once in force, that tiers never fall and that visibility never narrows are checks
  of the writer, so a write made with a TypeDB client can break them.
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
  written: a scalar (`scopes: mem:recall, mem:assert`), a mapping, a bare `scopes:` (null), or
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
  A `*.md` entry that is no regular file, such as a FIFO, is not read either, with a warning; a
  concept whose file becomes one is garbage-collected (or retired).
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

## Semantic recall

With `[semantic_index]` enabled, a belief's embedding is a `belief-embedding` and
`embedding-model` pair on the belief, written in the belief's own transaction, so a healthy
write is searchable in every process the moment it commits. The pair is derived data that
`gecko index rebuild` restores (invariant 8). A `gecko.toml` that sets `[semantic_index]`
`dir`, `backend`, `path`, `recall_mode` or `record_retrieval_provenance` fails every
command, `databases`, `drop` and `status` included, with guidance to remove the key.

- **A recall compares its text with every embedded belief,** and reads the text of every
  belief that holds into memory; its cost grows with the number of beliefs (see
  [The run ledger](#the-run-ledger)).
- **The floor is per embedder.** Recall returns only beliefs at or above `recall_floor`, and
  those that contain an identifier of its text. The floor defaults to `0.55` for `candle` and `-1.0` for `stub`; the stub's similarities for a
  matching short query sit near 0.3, so a higher stub floor drops real matches. A recall with
  fewer beliefs above the floor than it asks for returns fewer.
- **Shared words and identifiers lift a match, and confidence and age decide between close
  ones.** Recall orders by the similarity plus up to 0.1 for the share of the text's words
  that the belief contains, up to 0.1 for the share of its identifiers, and a boost of at most
  0.05, from the belief's confidence (0.5 when it has none) halving every week of age; then by
  similarity, then by id. `score` is the raw similarity, so scores can run out of order, by up
  to 0.25, and by more beside a belief without an embedding, whose score is 0. The two weights
  were chosen on `bge-large-en-v1.5`; another embedder may need others, and they cannot be
  configured.
- **An identifier is recognised by its form:** a digit in it, one of `_ / # : . @ \` inside
  it, or a capital after a lowercase letter, such as `CVE-2031-1234`, `10.0.0.1`,
  `src/main.rs` or `adoptNext`. A plain word (`mimikatz`), a hyphenated one without a digit
  (`cobalt-strike`), a number of one or two digits and a year from 1900 to 2099 count as
  words only, and a word alone does not bring back a belief below the floor. A comma ends a
  name, so `10,000` is read as `10` and the identifier `000`, which finds every belief with a
  number in round thousands; write `10000` or leave the number out.
- **An identifier matches as it is spelled,** in any case. `CVE_2031_1234` does not
  find `CVE-2031-1234`, nor `hxxp://bad.test` `http://bad.test`. It does match at the start or
  the end of a longer name that goes on with punctuation: `T1059` finds `T1059.001`, and
  `10.0.0[.]1`, which is read as `10.0.0` and `1`, finds every address in `10.0.0.0/24`.
- **An identifier that many beliefs contain brings all of them in,** up to `max_chunks`, those
  below the floor included.
- **After an embedder or revision change recall returns fewer or no results** until
  `gecko index rebuild`. Recall has no similarity for a belief whose `embedding-model` differs
  from the configured one, and returns it only for an identifier, and a pinned-revision bump changes the model id. `doctor` warns with the
  missing and other-model counts per database (stale embeddings, on beliefs that have ended,
  are noted, not warned), and `gecko index rebuild --dry-run` prints them. `doctor` warns,
  never fails, when a database's status cannot be read.
- **A belief written while the model is not staged has no embedding** until a rebuild: the
  write commits without the pair and logs a warning, and recall returns it only for an
  identifier in the recall's text, with a score of 0. A write
  never downloads the model, and `auto_fetch` applies only to recall, `gecko model fetch`
  and rebuild.
- **The first text recall or belief write in a process pays for loading a staged model** from
  disk, on the blocking pool and before the write transaction opens, and so does the first after
  10 minutes without one, when an idle process has dropped the model. Measured on a Mac, that
  took about 0.25 s with the file in the system's cache and 2 to 3 s without.
- **On macOS a process keeps about 540 MB after it drops the model,** of 1.3 GB, because the
  system's allocator caches freed blocks. Started with `MallocLargeCache=0` in its environment
  it keeps about 20 MB. Linux was not measured.
- **Removing the staged files affects a running process** once it has dropped the model: a write
  commits without an embedding, and a text recall fails, or downloads the model again when
  `auto_fetch` is on, while writes wait for the download. A write that begins at the moment of
  the drop can start that download itself.
- **An embedder failure never fails a write.** The belief commits without the pair and logs
  a warning, and a rebuild fills it in.
- **A refusal decided inside the transaction still pays for one embed,** since the text is
  embedded before the transaction opens.
- **An ending with an effective time keeps the embedding,** as does a belief whose window
  closes. Neither is recalled once it has stopped holding, but a run that began before then
  still recalls it, until `gecko index rebuild` prunes the pair; each one left adds to the
  cost of a recall. An ending without an effective time removes the pair at once if an
  agent wrote it or it only rewords the claim, and withdrawing it computes the pair again.
- **A belief that a person retracted or corrected keeps its embedding for good,** unless the
  correction only rewords it, so that an agent that says it again can be told. A rebuild makes one that is missing. Recall never returns it, but
  compares with it.
- **Rebuild is one database at a time.** `gecko index rebuild` resolves one database like
  other single-database commands (`gecko` unless `--database` names another), in batches of
  64, each in its own transaction, so a failure part-way keeps the finished batches and a
  rerun does only what is left. It refuses when `[semantic_index]` is disabled, and fails
  before writing when the configured model is not usable. Its counts are attempted. There is
  no server or MCP route for it.
- **`doctor` reads every database that has the belief schema,** `gecko` included, read-only,
  and writes nothing.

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

The first embeds after startup, or after 10 idle minutes, wait on blocking-pool threads
while the model loads, or downloads when `auto_fetch` is on. If that download fails while runs are waiting,
each waiting run retries it in turn.

## What holds, and time

A belief is written once, with one world window `[valid-from, valid-to)`. It stops holding
when an ending ends it, and a withdrawal of the ending brings it back.
[`verification/ledger/SPEC.md`](../verification/ledger/SPEC.md) defines every read.

- **`asOf` leaves out retracted beliefs.** `asOf` is current knowledge about world time, so
  a retracted belief is not returned for times before its retraction. `knownAt` returns what
  was recorded by then. A recall at a past time does not rank by its text.
- **One ending in force per belief.** A scheduled ending counts at once, so a belief whose
  world change lies ahead cannot be ended again: the refusal names the ending's edge id, and
  withdrawing it comes first.
- **A long run's `occurred_at` can be before what it reads.** A run judges what holds at
  its own time and sees its own writes, but `knownAt` equal to `occurred_at` does not see
  them, since they are stamped later.
- **Stamps follow the database, clocks do not.** A batch is stamped after the ledger head, so
  stamps strictly increase in commit order across processes; a process whose clock is ahead
  moves them ahead for every other. `valid-from` defaults to the run's own time, which is
  its process's clock.
- **A write can lose and give up.** A batch that finds the head moved runs again; after 8
  attempts it is refused as `LEDGER_CONTENDED`, having written nothing.
- **`same_claim` takes the caller's word** that the successor makes the same claim: the
  texts are not compared. It carries the old belief's assumptions that the caller can see,
  not its evidence, so `/memory/provenance` does not cross to the replaced belief. An
  assumption the caller cannot see is left out without a notice.
- **A successor without `same_claim` starts without the old links.** What rested on the old
  belief is not in the new one's blast radius.

## Graph datetimes are UTC

Every graph `datetime` is a UTC instant. A bound a caller passes with an offset
(`2026-03-01T01:00:00+01:00`) is stored as the same instant, and a value read back is UTC; a
source's offset is not kept.

## Writes act only on what the caller can see

A caller sees a `team` memory item and its own. It never needs an `agent` node for that, so
a caller that has never written reads team items. A refused write writes nothing.

- **A missing id and a hidden one get the same answer,** `NOT_FOUND` on the input that named
  it, so a refusal never tells that a hidden item exists. Only a belief the caller can see
  is told how it ended.
- **Authority follows tier, not owner.** A human may end any belief it sees. An agent may
  end any visible belief up to `tool-derived`, another actor's `team` belief included, and
  can contest the rest. An ending's `undermined` reply lists only visible beliefs that
  directly cite or rest on the ended one, at most 100; dependents are reported, not ended.
- **A successor's visibility is the old belief's unless it names one,** and a `team` belief
  is never replaced by a `private` one. A belief written without `visibility` is private. An
  end without a successor is how to withdraw a shared belief.
- **An agent may publish to the team.** Its `llm` or `tool-derived` tier tells its beliefs
  apart from a human's.
- **Every playbook is an agent's run unless its human opts in** (`gecko run --as-human`,
  `"as_human": true` over HTTP), so a playbook that needs a person's authority fails without
  it, unless it catches the error.
- **What a human wrote, an agent does not withdraw.** An agent also withdraws only the
  `rests-on` its actor declared and the contradictions its actor filed.

## MCP memory writes

`gecko-mcp` offers `observe`, `ingest`, `assert`, `end`, `withdraw`, `contest`, `rests_on` and, with a
`[check.<name>]` table, `check` only when `[mcp] allow_writes = true`; an absent `[mcp]`
table leaves them off. The switch does not affect `run` (gated per playbook by its
`scopes`), `sync` (gated by `sync_roots`) or `recall`.

- **One MCP session is one run.** `recall`, the writes and the checks share one
  `MemSession`: one `run_id`, one retrieval scratch, and each call stamped at its own time.
  The run has no explicit end; it ends when the server process exits. One `GeckoMcp` value
  is one session and its clones share it, so a host serving several clients builds one per
  client.
- **The scratch keeps the 64 most recent retrievals.** An `assert` is linked to every
  retrieval still held that surfaced one of its evidence ids, and not to older ones.
- **Near duplicates are refused only with `candle`.** The stub embedder's vectors carry no
  meaning, so `assert` writes beside a copy.
- **`ingest` can take a contradiction for a repetition.** An embedding says how alike two texts
  are, not whether they agree. Of ten opposites with `bge-large-en-v1.5`, one was over the
  near-duplicate threshold, so nothing was written, and the other nine were among the five
  beliefs in `related`; of ten rewordings, four and six. That was among 30 texts: in a large
  memory other beliefs can crowd out the one that matters. GECKO opens no contradiction by
  itself, so the caller has to read what the reply lists.
- **Without `candle`, `ingest` compares nothing,** and says so with a `related` of `null`.
  Sending the same call again then writes everything twice.
- **Messages cannot be deleted.** `ingest` stores a message that a written belief cites word for
  word, for everyone the call's `visibility` names, and ending the belief leaves it. Do not
  cite one that holds a secret.
- **Sending the rest of an `ingest` that failed can store a message twice.** A message that a
  written candidate cites too is stored again with the candidates sent anew. So is a `failed`
  candidate, with its messages, when only the answer to its write was lost; with `candle` the
  belief itself is then found to be `similar`.
- **A large `ingest` takes seconds.** Each candidate is compared with every embedded belief, five
  candidates at a time: 20 candidates of 5 messages took 2.5 s in a memory of 10,000 beliefs,
  without the model's own time.
- **An index rebuild can hide a near duplicate for a moment.** `assert` and `ingest` compare a
  belief just before they write it. A rebuild does not hold up writes, so an older belief that
  gets its missing embedding between that comparison and the write is not noticed.
- **The schema's note on `episode` says that it is always private.** That is so of one written
  by `observe`; one written by `ingest` can be shared. TypeDB refuses to change the note of a
  type that exists.
- **A claim in entirely other words is no near duplicate.** With `bge-large-en-v1.5` such
  pairs score below pairs of beliefs that say different things, so no threshold finds them.
  The threshold, 0.92, was chosen on some 40 beliefs of one database.
- **Closing stdin ends the session.** If the client closes stdin while a `run` is in flight,
  `gecko-mcp` waits up to five seconds for its reply and then shuts down without waiting for
  the run to finish: writes the run already committed stay in TypeDB.

## Extracting beliefs with a playbook

`sample-bundle/playbooks/extract_beliefs.md` writes its candidates with `mem.ingest`.

- **A planted instruction can produce a false candidate.** The prompt tells the model that
  messages are data. That makes it less likely, not impossible, so read the message beside the
  candidate before promoting it.
- **A candidate's text can itself be an instruction** to an agent that recalls it. `private`
  limits who reads it, not what it says.
- **`private` hides a candidate only from other actors.** Where an agent has the server's
  `[identity] actor`, it recalls the candidate at once.
- **A run that timed out or was cancelled may have written candidates.** The run in
  GECKO Studio's Activity Log lists what was written.
- **Beliefs that others write while the model answers are not compared.** A run judges by the
  beliefs held when it started.

## Belief read views

`Database::belief_list`, `belief_card`, `provenance` and `blast_radius_preview`, and the MCP
tools `beliefs`, `belief`, `provenance` and `blast_radius`, answer as one actor from one
read transaction and write nothing, not even an `agent` node. A missing id, a belief the
actor cannot see and an id that is not a belief return the same `NOT_FOUND`.

- **"View as" is not offered over MCP.** The MCP tools answer as `[identity] actor`. A host
  embedding `gecko-runtime` gets another actor's view with `Database::with_actor`, for
  read-only inspection.
- **`contested` needs a visible peer.** A belief is contested, in the list and on the card,
  only when a contradiction in force over it has another claim the actor can see. Under
  `known_at` a contradiction counts only if it was recorded by then.
- **Hidden derivation sources are left out.** A derivation whose sources the actor cannot
  see is shown with `sources: []`, which is common for a team belief derived from a private
  episode. The provenance walk stops at a hidden node, so a visible ancestor reached only
  through it is not shown.
- **A list says less of a belief whose messages are hidden.** `cites` keeps a belief only for
  a message the actor can see, and a row's `messages` and `other_sources` cover what its
  provenance names to them, so a belief drawn only from another actor's private messages is
  left out and nothing says so. `messages` is offered over HTTP only: a message has no cap on
  its length, and an MCP result has.
- **A list page reads the whole memory.** Its time grows with the number of beliefs: a page of
  25 among 10,000 took 0.4 to 0.6 s in a debug build, and 0.2 to 0.3 s with `cites`. The
  messages add little to it.
- **Another actor's recall shows trimmed.** A recall that informed a belief the actor can
  see is shown with only the surfaced items the actor can see.
- **The blast radius can reveal a hidden link.** It lists beliefs the actor can see that
  still hold and depend on the target, through any belief, visible or not: with R ← P
  (hidden) ← D it lists D, so the actor learns that some hidden item links R and D, though
  not which. It crosses same-claim replacements the same way.
- **The preview reaches further than an `end` reply.** The preview follows dependents at any
  distance and lists at most 500, with the total and a flag; `end` replies only with the
  direct ones it undermined.
- **The list has no total count.** It pages newest first by id with `has_more` and
  `next_cursor`, at most 100 rows a page.
- **Domain edges show identifying fields only.** A card's domain edges carry each relation's
  own attributes, and for each other player its type, `concept-id`, `title` and `retired-at`
  when its type owns them, plus the key a known belief-edge declaration names (cyber's, and
  those of extensions registered on the builder). An edge whose other player is a memory item
  the actor cannot see is left out whole.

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
- **A scope switch is stored in the database.** `gecko drop` forgets the switches. A
  switch goes by the playbook's id in one database: another playbook that takes the id has it
  too, and the same program under another id, or in another database, starts with every scope
  on. A `gecko-mcp` or `gecko-server` process started by an older
  version ignores switches until it is restarted.
- **A scope switch covers the calls of that scope and no more.** An extension's function that
  the playbook also declares can do the same thing by itself: `cyber-gecko:claim` writes a
  belief with `mem:assert` off. So can an agent's own MCP tools.

## Cyber claim and verdict visibility

The cyber detect reads count only the claims and verdicts the reading actor may see, the
rule the memory reads use: `team` visibility, or owned by the actor. A playbook reads as its
run's actor, MCP as the configured actor, and the server as the configured actor or
`view_as`.

- **Writes default to `private`.** `claim` and `disposition` take an optional `visibility` on
  every surface (playbook arguments, HTTP bodies, MCP tools); without one the belief is
  private. An agent may write `team`, and its claims then count in every actor's coverage
  and precision; their `llm` or `tool-derived` tier tells them apart.
- **A plain `end` with a successor refuses a belief that carries a domain edge.** A claim or
  verdict is a belief with a `technique-detection` or `alert-disposition` edge, and a plain
  successor would be written without it, reopening the coverage gap or taking the verdict out
  of `precision`. On every surface it is refused, naming the edge, and writes nothing. The
  edge is found from the graph, so the refusal holds with cyber disabled or compiled out.
  An end without a successor is allowed within the caller's authority, and can be withdrawn.
- **Promote a claim and revise a claim or verdict with the cyber operations.**
  `promote_claim` and `revise_disposition` (playbook scopes `cyber-gecko:promote_claim` and
  `cyber-gecko:revise_disposition`; `MemSession`; `POST /cyber/claim/promote` and
  `POST /cyber/disposition/revise`; MCP `cyber_promote_claim` and `cyber_revise_disposition`)
  each replace the belief, re-supply the edge and record the lineage in one transaction.
  `reason` is required; an absent `visibility` inherits the old belief's. **The ending they
  write can never be withdrawn,** since its successor carries an edge. A claim or verdict
  with an ending in force, also one still to come, is refused, naming the ending.
- A promotion that adds a procedure is not the same claim: what rested on the old one is
  reported as undermined.
- **A revision keeps only the assumptions its reviser can see.** One it cannot see is left
  out without a notice.
- **A promoted claim keeps its links, but its dependents still name the old claim.**
  `promote_claim` marks the replacement as the same claim, so retracting the promoted claim
  flags the verdicts that rest on the old one (`retracting_a_promoted_claim_flags_its_verdict`).
  The verdict's own `rests_on` keeps the old claim's id, and `/memory/provenance` does not
  cross a promotion.
- **Provenance across actors.** A `team` claim citing its writer's private evidence is
  written; another actor reading its provenance sees no sources. A private verdict by B that
  rests on A's `team` claim is not in A's blast radius.
- **The stored functions stay actor-free.** `undetected-techniques($now)` and
  `claim-platforms($now)` remain in the schema for `gecko query` and playbooks, and count
  every claim. The detect reads do not call them: blindness is evaluated host-side over the
  visible claims (`detect/telemetry.rs`), pinned equal to `claim-platforms` by
  `the_evaluator_matches_claim_platforms`.

## Cyber detection over MCP

When `[extensions] enabled` lists `"cyber"` (and the build has the `cyber` feature),
`gecko-mcp` lists `cyber_coverage_gaps`, `cyber_blinded`, `cyber_recommend_sources`,
`cyber_precision`, `cyber_procedures`, `cyber_findings`, `cyber_threats`, `cyber_threat`,
`cyber_reports`, `cyber_report` and `cyber_flow`, and
with `[mcp] allow_writes` also
`cyber_claim`, `cyber_promote_claim`, `cyber_disposition`, `cyber_revise_disposition`,
`cyber_record_finding` and `cyber_revise_finding`. They run cyber-gecko's detect operations directly, on the server's
`MemSession` for the writes, so a claim or verdict citing evidence the session recalled is
linked to that recall. None takes a `method`: an agent's claim or verdict is `tool-derived`
when its evidence cites a successful observation and `llm` otherwise.

- **`precision`'s totals count every visible verdict that holds now, whatever its tier.** An
  agent's `llm`-tier `team` verdict moves the totals exactly as an analyst's `user-stated`
  one does. Every precision payload (`cyber_precision`, the playbook import, and the
  Detection Rules list and detail) also splits the counts. `human_verified` counts
  `user-stated` verdicts, and `not_human_verified` every other one. `by_entrenchment` has one
  row per tier. No read filters by tier.
- **A rule's detail lists at most 100 verdicts, newest first.** More than 100 agent
  verdicts in the window can push the human ones off the `dispositions` list, though never
  out of the precision counts.
- **The detect reads follow the visibility rule** in
  [Cyber claim and verdict visibility](#cyber-claim-and-verdict-visibility).
- **The large reports take no filter.** Over the 1 MiB result limit,
  `cyber_coverage_gaps`, `cyber_blinded` and `cyber_recommend_sources` keep the leading
  entries of their main list (`undetected_techniques`, `blinded_detections`, `steps`)
  that fit, with `<list>_truncated`, `<list>_total` and a note, and cut the second list
  the same way if that is not enough. When the second list alone is over the limit it is
  cut first, so a short main list stays whole. `cyber_procedures` is cut the same way,
  along both its lists, `procedures` and `unspecified_claims`. `cyber_findings` is cut along
  `findings` and `without_findings`. `cyber_threat` loses `procedures` first, since
  `cyber_procedures` can give them again, then its longest lists. It keeps every source with its
  marking, and drops the sources' own names and descriptions of the threat only when the reply
  is too long without the lists. `cyber_report` is cut the same way. Both leave
  `related_techniques` out of every technique before they cut a list, with
  `related_techniques_truncated` and a note. `cyber_threats` cuts `threats_by_related_technique`
  before `threats`, and `cyber_flow` cuts `steps` last, so after a cut a number or a `technique`
  can point to a row that is not shown. Enterprise ATT&CK fits well under the limit.
- **The sample playbooks run over MCP are an agent's.** They name no `method`; a playbook
  that does fails in an agent's run. An agent cannot withdraw a claim or verdict above
  `tool-derived`.
- **Cyber enabled on a database without the cyber schema.** Every cyber read and write
  answers `409 SCHEMA_MISSING`, whose message names the database and `gecko schema-init
  --database <db>` (run it with cyber enabled) and whose `details` carry the database and,
  when known, the missing label. Two answers come first: `cyber_disposition`,
  `cyber_detection` and `cyber_neighborhood` read the core concept before any cyber type,
  so a nonexistent id answers `404 NOT_FOUND`; and `cyber_neighborhood` on a plain concept
  with `edges` that leave out `technique-detection` (e.g. `?edges=uses`) reads no cyber type
  and answers `200` with the seed alone, since a plain concept plays no STIX edge.
  `cyber_reports` lists no source, and `cyber_report` and `cyber_flow` answer `404 NOT_FOUND`, as on any database
  without the types for sources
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
- **Only queued jobs, running playbook runs and running checks can be cancelled.**
  `POST /api/v1/jobs/{id}/cancel` ends a queued job of any kind at once, releasing its holds
  before its `cancelled` frame. A running playbook run stops at its next checkpoint: within
  one 10 ms tick once its guest runs, or after the host call it is in returns. A run still
  fetching its playbook, building its host bridge or compiling the guest stops only when
  that step ends, and a run whose work returns before any checkpoint keeps its outcome
  (`succeeded` or `failed`), never `cancelled`. What a cancelled run committed before it
  stopped stays, and its logs so far reach the stream before the `cancelled` frame. A running
  sync, model fetch, `up` or `down` cannot be cancelled (`409 NOT_CANCELLABLE`): its blocking
  work could not be stopped, and a sync may already have committed some of its
  transactions.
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
- **A concept search reads every concept.** `GET /concepts?q=` matches a substring of the
  id, title or description, ignoring case, in at most 256 chars. It searches no body, tag or
  code, and has no relevance order. Measured on Enterprise ATT&CK 20.1 (local TypeDB, test
  build, opt-in `concept_search_latency_on_a_full_bundle`): 0.06 to 0.09 s a page, and
  0.4 s for the first.
- **A concept's inbound lists stop at 100.** `links_in`, `cited_by`, `children` and
  `supersedes` list at most 100 entries, first by concept id, each with a `*_truncated` flag
  and no total, and no route pages past the cap. The cap bounds the response, not the
  server's work: each capped read still matches every inbound edge to sort it. Nothing lists
  the children of a directory with more than 100 of them, since `GET /concepts` has no parent
  or prefix filter. `body` and the lists the concept's own file writes (`links_out`,
  `citations`, `parents`, `superseded_by`, …) are returned whole.
- **A playbook's derived beliefs are not among its linked beliefs.** The ledger links a
  belief a playbook writes to its `doc-run`, not to the playbook concept, so it is not in
  `linked_beliefs`. Today only extension belief edges (cyber's detection claims and
  dispositions) put beliefs there; on a database without such an extension the list is empty
  for every concept. A playbook's runs, and the beliefs they wrote, are listed by
  `GET /runs?concept_id=<id>`.
## Run reads

- **Only runs that recorded something have a page.** A `doc-run` is created by a run's first
  memory write, recorded recall or cited observation, so a playbook run that did none of
  these has none, and `GET /runs/{run_id}` answers `404` for it. A call to a scope that is off
  stops a playbook that does not catch the error, so a run that stored nothing because
  `mem:assert` was off has no page to say so. A run that only recalled has a page for its own
  actor alone.
- **A page without `revoked_scopes` does not say that every scope was on.** The run may be older
  than the record, be no playbook run, or have run on a database whose schema lacks
  `run-scope-off`; there it runs as usual, with a warning in the log, and `gecko schema-init`
  adds the attribute for later runs. The page never says why a scope was off.
- **Run outcomes are not stored.** Duration, args, `console.log` output, the result and the
  error of a playbook run live only in the server's job record, for about an hour.
- **`started_at` is the run id's mint time.** It is read from the ULID: for an MCP session
  that is when the session opened, which can be long before its writes.
- **Run ids that are not ULIDs sort first.** The list orders by id, newest first; a
  lowercase id such as `legacy-run` sorts above every ULID and has no `started_at`.
- **A `/runs` page reads at most 1,000 runs.** The list scans run ids newest first, 100 at a
  time, keeping the runs with something the reader can see; after ten batches it stops and
  returns what it found, which can be a short or empty page with `has_more: true` and a
  `next_cursor` that resumes below the last run it read. An empty page with `has_more: true`
  still tells the reader that at least 1,000 runs they cannot see lie there, and with an
  `actor`, `kind` or `concept_id` filter, that at least 1,000 such runs match it, though
  never any run's id or time.
- **`/runs` cursors are sealed and expire on restart.** Every `next_cursor` is the resume
  position encrypted with a key the runtime draws on first use, under a random nonce, and
  bound to the database, the reader and the list's filters, so it names no run and carries no
  count. A cursor from before a restart, from another database, `view_as` or set of filters,
  or altered, is a `400` on `cursor`; page again from the first page
  (`a_cursor_replayed_elsewhere_is_refused`, `a_cursor_is_bound_to_its_filters`,
  `a_tampered_or_raw_cursor_is_refused`).
- **A run page section holds 100 items.** Each section says `has_more` past that; the counts
  on a `/runs` row are not capped. There is no paging within a section.

## Audit reads

`GET /memory/timeline`, `GET /memory/diff` and `GET /memory/anomalies`.

- **The timeline's axis is recorded time.** It has one event per ending and one per
  withdrawal, each placed at the stamp of its batch; a world change also carries the world
  time it takes effect, `effective_at`. Stepping the timeline means stepping `known_at`. An
  ending that was withdrawn stays listed.
- **An ending whose successor the reader cannot see is not shown.** A reader can then see a
  belief leave a diff while the timeline shows no event for it.
- **Diff and anomaly claim rows are present state.** A diff entry's and an anomaly claim's
  state describe now, not `from`, `to` or `known_at`; a row's `contested` is as of `to` or
  `known_at`. An anomaly `active` at a past `known_at` can list claims that hold no more.
- **A diff `to` after now projects world time forward.** Nothing is recorded after now, so
  such a `to` sees current knowledge; without `as_of` its world time is `to` too, so a
  belief whose `valid-to` falls between now and `to` is `expired` and one whose `valid-from`
  does is `became-effective`. With `as_of` both sides are read at that world time and neither
  cause occurs. Each list holds at most 100 beliefs, id descending; `added_total` and
  `removed_total` are the exact counts, and `truncated` says a list was cut.
- **An anomaly's status** is `dismissed` when its contradiction is withdrawn, `active` when
  at least two visible claims hold (now, or as recorded at `known_at`), and `resolved`
  otherwise. An anomaly is listed only when at least two of its claims are visible. There is
  no world-time `as_of` on the queue.
- **Timeline and anomaly cursors are sealed and expire on restart,** as `/runs` cursors are.
  Each is bound to its route, database, reader and, for anomalies, `status` and `known_at`;
  one used anywhere else is a `400` on `cursor` (`a_timeline_cursor_is_refused_on_anomalies`,
  `an_anomaly_cursor_is_bound_to_its_filters`).

## Checks

`[check.<name>]` tables name commands the owner allows to be run as checks, and
`gecko_runtime::check::run_check` runs one and returns its receipt.

- **There is no CLI command for checks.** They run through the MCP `check` tool and
  `POST /api/v1/db/{db}/check`; nothing runs one on its own.
- **A process that leaves the check's process group is not stopped.** A daemon, or a
  background job of a shell with job control on, outlives the check. The check does not
  wait for it.
- **A check is stopped by the host.** A host that is killed leaves the command running.
- **Unix only.** Elsewhere every check is refused.

## Changing `[identity] actor` hides the previous actor's private beliefs

Every run is stamped with the `[identity] actor` of `gecko.toml` (`system` when it is
absent), unless a program embedding `gecko-runtime` scopes its database handle to another
actor with `Database::with_actor`; a belief written with no wider visibility is owned by the
run's actor. Because a private belief is visible only to its owner, changing the actor makes
the private beliefs written under the earlier one invisible to recall, and to `end`,
`contest`, `rests_on` and `assert` evidence, for runs under the new actor. The beliefs are
not lost: switching the actor back makes them visible again. Team beliefs are unaffected.
Keep the actor stable for a database whose private beliefs still matter.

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

## cyber-gecko intelligence sources

- **What withholding a restricted source does not cover.** A source marked red, amber+strict or
  with a marking that cannot be read is kept from `threats`, `threat`, `reports`, `report` and `flow` for agents, unless
  `[intel] agents_read_restricted` is true. But:
  - MCP's `query`, off by default, reads the whole graph.
  - A person can hand text on: a playbook run with a person's authority can save what it read in
    a belief. Every agent reads a team belief, and an agent with the person's
    `[identity] actor` also reads a private one.
  - A receipt gives the digest and size of a call's result. An agent that sees a belief citing a
    person's `threat` call can make the same call, and learn from another size that something
    withheld bears on it, but not what.
- **An earlier `sync-stix` of a restricted file stays readable.** `sync-stix` refuses such a file.
  One that an earlier version loaded counts as ATT&CK's own, without its marking, until
  the database is built again without it.
- **A source's name is not secret.** MCP's `status` shows it to agents, as it does every
  bundle's. An agent that asks for that source's `report` or `flow` learns from `NOT_FOUND` that it is
  withheld or removed, but not which, nor what it says. HTTP shows the name and the path of
  the file. Choose a name that does not give away what is restricted.
- **One marking for a file.** A file that mixes a red report with others is red as a whole.
  Split it to keep them apart.
- **Some fields are not kept,** such as a report's `confidence`, an indicator's
  `valid_from` and the file's own JSON. Nothing says which fields those are, only which
  objects, references and values of observables were left out. Load the file again if a later version keeps more.
- **A report, not a feed.** A file is refused above 5,000 objects, held or named, or 20,000
  mentions.
- **A feed that `sync-stix` loaded earlier stays as it is.** If it holds a report, it can
  not be synced again; its techniques count as coverage gaps until the database is built
  again without it.
- **Two sources are never joined by name.** The same actor under one name and no id is a
  record in each.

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

## cyber-gecko procedures

- A procedure loses its link when an ATT&CK import drops the technique. While the technique is
  missing, a sync of the procedures is refused; the link returns with the first sync after
  ATT&CK holds it again.
- A sync without cyber enabled turns the bundle's procedures into plain documents without a
  warning; the next sync with cyber enabled types and links them again. A document that a
  belief refers to cannot change its type, so a sync that would is refused. A procedure first
  synced without cyber and then used in a claim therefore cannot become an `attack-procedure`,
  even after the claim is ended, unless its file is renamed.
- `procedures` lists what the team has written down. It cannot say how many other ways there
  are.
- `definition_changed` compares the whole definition, so a corrected typo in the body sets it.
  It says that the definition changed since the claim was made, not that the claim is wrong.
  Promoting the claim with its own `procedure_id` records the present definition and clears
  it; promoting without one keeps it.
- Coverage is judged by technique. A claim through one procedure covers its technique in the
  matrix and the gaps as any claim does.
- A database last synced by an earlier version lacks `claim-procedure`: a rule's detail, the
  procedures and promoting a claim answer `SCHEMA_MISSING` until `gecko schema-init` or a sync.

## cyber-gecko hunts and findings

- The sensor file is the present one. A finding of a past period is judged by today's sensors,
  not by the sensors that were in place then.
- One sensor that declares a data component lifts the refusal of a `not-observed` finding for
  its whole platform. The finding is accepted and its text says it was not checked against
  sensors.
- A sync that retypes the procedures of one bundle drops the links to them from the hunts of
  another bundle, until the hunts' bundle is synced again. Meanwhile those hunts take no
  `not-observed` or `inconclusive` finding on them.
- A procedure whose file moved is another procedure. Its findings stay with the old id, and a
  read by technique lists them under the technique's ATT&CK id.
- A database last synced by an earlier version answers `SCHEMA_MISSING` for the procedures, the
  findings and recording one, until `gecko schema-init` or a sync.
- "Today" is today in UTC, for the end of a period and for `age_days`. East of UTC, a period
  that ends on the local date is refused until that date starts in UTC.

## cyber-gecko drafts from a report

- No person has judged the drafts of the skill `draft-hunts`. Models did, for a made-up company.
- The judge of the drafts compares them with the report and not with the truth. What the report has
  wrong, a draft can repeat, beside its quote.
- What the sheet lists as doubted is another model's memory. Nobody has measured how often it is
  right, and nothing is changed by it.
- The pictures of a web page are not looked at, and a marking that only a picture shows is not seen.
- A draft is checked against the bundle and the database as they were when `draft` ran. The sync
  that follows decides.

## cyber-gecko telemetry map

`GET /cyber/telemetry-map` (`Database::cyber_telemetry_map`): the techniques a start
reaches on one platform, with the rules that claim them and the log sources and sensors
their analytics need.

- **Only claims and verdicts move in time.** As for the matrix, `?as_of=` and
  `?known_at=` read past beliefs against the current ATT&CK, documents and sensors, and
  `basis` says so. A rule's `precision` is over the 7 days ending at the point; there is no
  window to choose.
- **A technique is on a platform when its own ATT&CK platforms list it.** An analytic can
  name a platform that its technique does not list. Such a pair is judged by
  `/cyber/blinded`, and is not in this map.
- **An undeclared platform is `unassessed` throughout.** Its analytics and requirements are
  listed, each `unassessed`, never `blind` or `missing`, since no sensor file says what is
  collected there.
- **`parent` may name a technique that is not in the answer,** when the parent is not
  reached or does not list the platform.
- **`retired_claims` follow the start.** Without a start they are every visible claim on a
  technique that is no longer live; from a document, that document's own; from an
  adversary, software or a technique, none.
- **A start shows whether a removed concept is still referenced.** A sync keeps a removed
  document or technique only while a claim or verdict references it, so a start on one that
  is not `404` shows that some belief does, whoever may see it. `GET /concepts?retired=true`
  shows the same.
- **There is no cap on techniques.** Measured on Enterprise ATT&CK 20.2 (local TypeDB,
  release build, load average about 3.5, opt-in `telemetry_map_latency_on_a_full_bundle`),
  on Windows, the platform with the most techniques, with every technique claimed by one of
  20 rules and 500 verdicts: all 479 techniques read in 185 ms (644 KB of JSON), and the 205
  that the largest group reaches in 172 ms (283 KB); each the median of five calls.

## cyber-gecko threats

`GET /cyber/threats` and `GET /cyber/threat?id=` (`Database::cyber_threats`, `cyber_threat`).

- **`/cyber/threats` has no cursor.** It lists at most 1,000 rows, and `total` says how many
  match. A narrower `q`, `technique` or `kinds` finds the rest.
- **At most 50 other names are shown, each cut to 200 characters.** A search sees them all, whole. A
  name that is not text is skipped, with a warning in the log.
- **The cost grows with all that the sources hold.** Each call reads every record, statement and
  mention of the sources that the reader may see, whatever was asked.
- **At most 10 statements are shown for a link,** ATT&CK's first, and each quote is cut to 500
  characters. `more` counts the rest.
- **A group with campaigns has two totals.** `/cyber/threat` counts the techniques of the
  campaigns attributed to a group, and the matrix overlay does not follow them. The reply
  notes this.
- **At most 10 rules and 10 procedures are shown for a related technique,** in `/cyber/threat` and
  `/cyber/report`. `rules_more` and `procedures_more` count the rest.
- **A parent technique can have many related users.** In the measurement below, 46 threats use
  T1059 itself, and another 608 only one of its sub-techniques. `related_total` counts them all,
  and `limit` cuts the list.
- **`/cyber/threats` takes no `view_as`,** since it reads no belief. `/cyber/threat` does.
- **Measured on Enterprise ATT&CK 20.1** (local TypeDB, release build, the runtime's reads
  without HTTP, no claims or sensors, the median of five calls):

  | | ATT&CK alone | With 34 sources (3,537 records, 3,983 statements) |
  |---|---|---|
  | `threats`, the users of T1059.001 | 55 ms | 166 ms, 30 KB |
  | `threat` G0016 with its campaigns' techniques | 61 ms, 89 KB | 196 ms, 500 KB |
  | the same with every switch | 61 ms, 157 KB | 197 ms, 586 KB |

- **Related techniques cost little beside that.** Measured in the same way on a busy machine, with 31
  made-up sources, sensors, 200 rules with a claim each and 50 procedures, against a build
  without them:

  | | Without | With |
  |---|---|---|
  | `threats`, the users of T1059 | 174 ms, 24 KB | 216 ms, 79 KB |
  | the same, `limit` 1,000 and named together | 175 ms, 24 KB | 244 ms, 555 KB |
  | `threats`, the users of T1059.001 | 177 ms, 30 KB | 208 ms, 47 KB |
  | `threat` G0016 with every switch | 320 ms, 630 KB | 328 ms, 670 KB |
  | `report` of a source with 150 techniques | 226 ms, 131 KB | 237 ms, 159 KB |

## cyber-gecko reports

`GET /cyber/reports` and `GET /cyber/report?source=` (`Database::cyber_reports`, `cyber_report`).

- **`/cyber/reports` has no cursor.** It lists at most 1,000 rows, and `total` says how many match.
- **At most 200 indicators are listed,** each `indicator` before any observable. `reports` still
  searches them all.
- **An observable `file` is found by one of its hashes:** SHA-256, else SHA-1, else MD5.
  The others are found only when an indicator's pattern has them.
- **A value is searched whole.** A domain does not find a URL on it.
- **No indicator is compared with your telemetry.**
- **The cost grows with all that the sources hold,** as for `threats`. A search by `q` also reads
  the value and the pattern of every indicator.
- **Measured beside Enterprise ATT&CK 20.1** (as for threats above, on a busy machine), with 35
  sources, 5 of them MISP events: `reports` 253 ms; a search by a hash 321 ms; `report` of the
  largest event, with 83 techniques and 86 indicators, 256 ms and 93 KB.

## cyber-gecko Attack Flow

`GET /cyber/flow?source=` (`Database::cyber_flow`).

- **A flow does not say on which platform a step was done.** `visible_on` is where the technique
  could be seen here, which may be a platform that the step never touched.
- **`AND` is read as any other step.** It needs every branch that leads to it, so an end in
  `unseen_ends` may follow a step that is visible in another branch. A note says so.
- **A step without a technique cannot be judged,** and is never visible.
- **An ATLAS technique (`AML.T…`) matches nothing.** It is in `other_techniques`, and no claim can
  name it.
- **One flow in a file.** A file with two is refused.
- **Only the STIX form is read,** not the `.afb` file of the Attack Flow Builder, which exports STIX.
- **A source loaded by an earlier version has no flow.** `flow` answers `404 NOT_FOUND` until the
  file is loaded again. The reply of that load counted the flow among what it left out.
- **A load near the limits takes about a second** (release build, `just bench --only flows`): a chain of
  4,990 steps 0.8 s, and 19,900 arrows 0.8 s. The first `flow` after it takes under 0.2 s.
- **Measured beside Enterprise ATT&CK 20.1,** median of 5 over MCP, with the 41 flows that MITRE
  publishes loaded as 41 sources (1,217 steps): `flow` of the largest, 289 ms and 57 KB; `reports`
  229 ms; `threats` by T1190 324 ms, and 81 ms before any was loaded.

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
  `?known_at=` nothing recorded later shows: not a claim, a verdict, an ending or a
  `rests-on` link.
- **A claim or verdict that holds may already have an ending.** `ending` gives the ending's
  edge and when it takes effect, at a past point too, as recorded by `known_at`. The belief
  card says what replaces it, if anything.
- **A verdict's time is when it was recorded,** the `valid-from` the host stamps; there is
  no alert timestamp. The trailing window ends at the point's world time.
- **The verdict list holds only verdicts holding in the window,** newest first, at most 100
  (`MAX_DISPOSITIONS`) with an exact `dispositions_total`; precision is computed over all of
  them. A retracted or corrected verdict leaves both the list and precision, so a concept
  whose only link is a retracted verdict stays listed with no verdicts and
  `precision.precision: null`. Older verdicts need a wider `?window=`.
- **Ended claims** are capped at 100 (`MAX_ENDED_CLAIMS`) with an exact total. Their
  `reason` is `superseded` or `retracted` by the ending recorded by the point, else
  `expired`.
- **`/cyber/detections` is unpaged;** its response is bounded by the number of rules in
  the database, and Studio filters it client-side. Its membership reads still evaluate
  every claim and verdict that existed at the point (deduplicated to one row per rule in
  the database), and its precision read every verdict holding in the window, so the cost
  of a list read grows with the verdict history.

## The run ledger

The memory store (`core/gecko-ledger`). A database made by an earlier version, which holds
the schema of the earlier store, is refused with `SCHEMA_MISSING`; `gecko-ledger-import`
moves its memory into a new database (README, "Moving from an earlier version"), and nothing
moves it back. Only what applies the schema tells such a database from a new one
(`details.earlier_memory`); a memory read or write on either names both ways on.

- **An import guesses who a run's writer was.** The earlier store does not record whether a
  human or an agent ran it. A manual run, and one that wrote or ended a belief above
  `tool-derived`, is imported as a human's, and any other as an agent's.
- **An import stops at a link to a concept that the new database lacks,** one the old
  database keeps as retired included.
- **An import is one transaction.** A large memory can exceed the server's transaction
  timeout, and nothing is then written.
- **The store itself accepts blank text.** `observe` and `assert` of the library leave that
  check to their caller; `mem.*`, the MCP tools, the CLI and the server make it.
- **A replaced belief whose successor carries an extension's edge cannot be brought back.**
  The withdrawal would have to end that successor, and its edge with it.
- **A retraction does not stop the same text being asserted again.** An agent that asserts what
  a person retracted is shown the retraction and writes nothing unless it sends `proceed`. It
  is not told without `candle`, by `end` with a successor, or by an extension's own writes.
- **A recall over embeddings compares its text with every embedded belief.** The vector index
  leaves out matches when there are many and does not say so, so the ledger does not ask it to
  choose. The cost grows with the number of beliefs; `spikes/ledger-probe/README.md` has the
  times. A recall by text also reads every belief that holds, hidden ones included, to look
  for its words and identifiers; none of what it reads of a hidden one is returned.
- **The watermark counts writes the reader cannot see.** Who polls it learns that something
  changed, not what.
- **A reader can tell that something hidden exists.** Provenance shows a derivation with no
  sources when every source is hidden from the reader, so it tells that the belief cites
  something. A belief whose successor is hidden is still shown as "superseded".
- **A blast radius preview lists at most 500 beliefs,** with the total and a flag beside them.
