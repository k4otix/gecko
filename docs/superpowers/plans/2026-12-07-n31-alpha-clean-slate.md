# N31: alpha clean slate — plan

> Ledger item **N31** under **D-ALPHA** (`docs/refactor/OWED-WORK-LEDGER.md`): nothing in the
> schema or database layout is locked during alpha. A schema change is met by
> `gecko drop <db>` + `gecko schema-init` (or a sync) and repopulating, never by an in-place
> migration or a read-time compatibility shim.

## Goal

`schema-init` applies the current schemas with no migration framework; reads and syncs assume
the current core and mem schema with no per-call `database_schema()` RPC; the
`openwiki-update.yml` cron is gone; `KNOWN-LIMITATIONS.md` states the rebuild rule.

## Decision on the open question (stale-schema hint)

No pre-flight detection anywhere (that would re-add the per-call RPC this item removes).
Instead, `TypeDbRouter::apply_schema` already reads the database's schema to plan function
redefinitions; when its schema transaction then fails with a non-connection error **and** that
schema was not empty (the database already held a GECKO schema), the error message gains one
sentence: *"this database may hold an earlier alpha schema; GECKO does not migrate schemas
during alpha: drop it (`gecko drop <db>`) and run `gecko schema-init`"*. Zero cost on the
success path. `doctor` is unchanged. Reads against a stale database fail with TypeDB's own
error (documented in KNOWN-LIMITATIONS); the fix is the same drop + schema-init.

Optional-extension presence stays config-based (`require_cyber(&extensions)`); no schema
sniff is added for cyber.

## Tasks (one commit each; `just test` + clippy green after each)

### 1. `openwiki-update.yml` → `workflow_dispatch` only
Drop the `schedule:` block. Leave provider/model as is; add a one-line comment that the
workflow needs an `OPENAI_API_KEY` secret (or a switch of `OPENWIKI_PROVIDER`/`MODEL_ID` to
Claude with `ANTHROPIC_API_KEY`) to run.

### 2. Remove the migration framework
- `gecko-extension-api`: delete `migration.rs` (incl. `check_migrations`,
  `deleted_labels_present`), `SchemaMigration`, `MigrationPhase`, `before`, `after`, and
  `GeckoExtension::schema_migrations` (default method). Re-exports in `lib.rs`.
- `gecko-engine`: delete `CORE_MIGRATIONS` and its test; fold `apply_schema_with_migrations`
  into `apply_schema` (same planning, one schema tx, no migration phases); fix its doc.
- `mem-gecko`: delete `MEM_MIGRATIONS` (L1–L5 backfill etc.), the `schema_migrations` impl,
  the migration tests in `lib.rs` (`mem_migrations_pass_check_migrations`, …) and the
  cut-label guard `shipped_mem_schema_has_no_population_labels`.
- `cyber-gecko`: delete `migrations.rs`, the `schema_migrations` impl, the cut-label guard
  and `migrations.rs` from `shipped_queries_use_current_relation_syntax`.
- `belief_edge/registry.rs`: the registry scans only `schema()` (drop `migrations` field,
  the migration loop and `build_with_migration` tests; keep the schema-side refusal tests).
- `gecko-runtime`: `apply_all_schemas` drops the core-migration branch; delete the
  test-only extension in `config.rs` whose migration undefines `belief` (keep the schema
  variant of that refusal test).
- Tests/fixtures deleted: `core/mem-gecko/tests/schema_migration_test.rs`,
  `gecko-bin/tests/schema_probe_bitemporal.rs`, `gecko-bin/tests/common/legacy_beliefs.rs`,
  `gecko-bin/tests/fixtures/schemas_pre_*`, the upgrade tests in `schema_init_test.rs`
  (`previous_core_schema_upgrades_to_the_shipped_schema`,
  `old_cyber_detection_types_migrate_away`; the two "changed function reaches an existing
  database" tests stay, rewritten onto `apply_schema`), and
  `schema_acceptance_test.rs::a_database_holding_a_one_player_row_upgrades`.
  `seed_legacy_provenance` goes if nothing else uses it.
- Add the stale-schema hint (above) with a unit test on the message builder and one
  integration test (apply an incompatible change over an existing schema → hint present).

### 3. Remove read-side schema sniffing (`gecko-runtime`)
- Delete `ConceptAttrs`, `read_schema`, `PRE_BITEMPORAL_NOTE`, `RUN_FACTS_NOTE`,
  `RunMode`/`run_mode`, `audit_mode`, `LinkedBeliefMode`; every query builder in
  `knowledge/{bundles,concepts,concept}.rs`, `playbooks.rs`, `run.rs`, `runs.rs`,
  `audit.rs`, `cyber.rs` emits the current-schema query unconditionally.
- The `note` fields those modes filled: keep the wire field only where something else still
  fills it; otherwise remove it from the outcome type, the server response type and
  `openapi.json` (`just openapi`).
- Delete `core_schema_pre_o2.tql` and the `mem_*_pre_*` fixtures and the tests over them
  (`bundles_on_a_pre_o2_schema`, `bundles_without_retired_at`,
  `a_pre_run_facts_schema_reads_with_the_note`, `a_pre_bitemporal_schema_gives_the_note*`,
  `no_memory_schema_gives_empty_*` → become "an unknown database is not found" or go, since
  every GECKO database carries mem).
- `required.rs`: delete helpers left unused (`defines_*`, `type_owns`, `type_plays`) unless a
  test still needs them.

### 4. Sync without the schema sniff (`syncer/bundle.rs`)
Drop `has_verification`/`has_okf_version`/`has_supersession`/`has_okf_license`/
`has_source_id` and their conditional query branches. `database_schema()` is read only on
the retirement path (`!retire_ids.is_empty()`), for `required_attributes`.

### 5. Schema baggage (`mem-gecko`)
- `belief-state @values` loses `"contested"`; `BeliefState::Contested` goes from
  `gecko-extension-api/src/semantic.rs` (and the contract test); regenerate `openapi.json`.
- `contradiction owns created-at @card(1)`; reads drop the undated branches: `anomalies.rs`
  (`claim_clause`, the earliest-`created-at` `Option`), `list.rs::contested_clause`,
  `card.rs`, `mem_functions.tql` (`contested-as-of` doc and body); `@doc`s updated.
  Tests over undated contradictions (`known_at_excludes_later_and_undated_…`,
  `as_of_contested_ignores_later_and_undated_…`, `contradiction_created_at_is_optional`)
  become "a contradiction without created-at is refused at commit" + dated-only checks.
- The tql.rs cleanup statements that existed only for migrations go with `MEM_MIGRATIONS`.

### 6. Docs
- `KNOWN-LIMITATIONS.md`: add the alpha rebuild rule (D-ALPHA) and the stale-schema hint;
  delete every paragraph describing a migration, an upgrade, a legacy class, or an
  "unmigrated schema" note.
- `extensions/README.md`: drop `schema_migrations()` from the trait table and "or
  migration" from the registry rules; state the rebuild rule.
- `CLAUDE.md`: no mention of migrations today beyond none — check and leave.
- Ledger: close N31 (move to LEDGER-HISTORY per the ledger's convention) and record the
  open-question decision.

## Verification
`just test`; `just test-it` (live TypeDB, `--test-threads=1`); the CI commands from
CLAUDE.md (nextest with `--features cyber`, gecko-mcp stdio, both clippy runs, fmt);
`just openapi` drift test; `git grep -n -i "migrat"` over code shows nothing but the
alpha rule's prose.

## Amendments after review

- **Hint placement.** Not in the router (each extension apply already sees a non-empty
  schema, so it would false-positive). `apply_all_schemas` reads the schema once before the
  core apply (schema-init/sync path only); when it was non-empty, `custom_schema` is `None`,
  and an apply then fails with a non-connection error, the `RuntimeError` gains the hint.
  The hint is best-effort: `define` is additive, so many stale databases apply cleanly and
  keep cut types; KNOWN-LIMITATIONS says so.
- **Custom core schema** (`schema-init --schema`): documented as "must be a superset of the
  embedded core"; reads assume it. The `ops/mod.rs` comment about custom schemas and
  migrations goes.
- **Keep `read_schema`** for `schema_text` (`/schema`).
- **`run` failure point.** The schema read was where `run` first met a missing database or a
  lost server (`run_missing_database_test.rs`, `run.rs`
  `run_playbook_announces_the_run_then_reports_the_schema_read_failure`); re-prove both at
  `begin_read` (missing DB not created; `TypeDbUnreachable` keeps its hint).
- **Fuller deletion list (Task 2):** `schema_acceptance_test.rs` pre-tightening upgrade;
  `cyber_stix_sync_test.rs` upgrade suite; `schema_init_test.rs` `tightening_forms_*`,
  `a_database_holding_a_one_player_core_relation_upgrades`,
  `tightened_schema_applies_to_a_populated_database`, `an_unstamped_rests_on_fails_the_upgrade`,
  `after_define_migrations_run_after…`, its test extension and the `cyber_schema_1cd621d.tql`
  fixture; `mem_schema_95ebac1.tql` if orphaned; all four `deleted_labels_present` callers;
  `seed_legacy_provenance` inlined into `seed_provenance`.
- **Tasks 3–4:** reduced-schema tests (`schema_init_test.rs` syncs against older schemas,
  `belief_tier_reconciliation_test.rs`, `run_args_cli_test.rs`, `playbooks_test.rs`,
  `knowledge_test.rs` `legacy_schema()`), core-only rigs turned into `schema_init` rigs where
  they test something else (retired/unknown concepts), and the `ConceptAttrs::from_schema`
  unit tests.
- **`contested` (Task 5):** also `gecko-mcp/src/server.rs` schemars enum + test,
  `belief_edge_integration.rs` raw write, `mem-gecko/src/lib.rs` `@values` assertion.
- **Gate per task:** also run the touched `tests/` files against live TypeDB with
  `--test-threads=1`. Tasks 2 and 3 may land as one commit if the note text in between
  would be wrong.
