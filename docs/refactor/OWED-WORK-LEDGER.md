# Owed work

> **Working surface, not a spec.** It tracks and sequences; the owning document of each item
> decides. An item is listed only if something that ships today would use it: a CLI command,
> the `mem.*` sandbox surface, a production code path, or the cyber detection flow.
> Last reconciled 2026-11-28 against `main` @ `7869046` (after PR #107), with the OpenWiki refresh on its branch.
>
> - Landed and closed work, with its test inventories and measurements:
>   [`LEDGER-HISTORY.md`](./LEDGER-HISTORY.md) up to the review, and
>   [Landed since the review](#landed-since-the-review) after it.
> - TypeDB behaviour observed on the live engine: [`TYPEDB-NOTES.md`](./TYPEDB-NOTES.md).
> - **OKF spec:** the canonical spec is
>   <https://github.com/open-knowledge-format/open-knowledge-format/blob/main/SPEC.md>, version
>   0.3, released 2026-11-18. The copy under `GoogleCloudPlatform/knowledge-catalog/okf/` is a
>   frozen v0.2 snapshot. Track O in the history file and the O2 + O4 design cite that copy,
>   which matches what they implemented. GECKO reads OKF by the v0.3 consumer rules since
>   **O7**, whatever version a bundle declares.
> - Ratification provenance: SPEC-W2-W3 decisions @`11d7ab1`; SPEC-W5 as-design @`95f0d6e`;
>   CONTRACT-W8 as-contract (`fdd1dc6`); INVARIANTS ratified @`0227c2d`. Ratified documents
>   are never edited; a design doc supersedes them, and this ledger points to it.

## Starting an item from a clear context

This ledger is meant to be enough to resume work with no conversation history. Read it in
this order, then start.

1. **Pick the item.** It is the first row of [Next up](#next-up), unless the user names
   another. The row names its owning documents, what is decided, and what is still open.
2. **Read the row's owning documents,** and the
   [`KNOWN-LIMITATIONS.md`](./KNOWN-LIMITATIONS.md) section it names. `CLAUDE.md` loads by
   itself and holds the code conventions.
3. **Check the row's `file:line` anchors against current `main`** before relying on them.
   Rows age, and the code wins.
4. **Branch from a fresh `main`.** One item per branch and per PR.

### The workflow for each item

The user's working process, in order. Each step waits for the one before.

1. **Design.**
   - Use the brainstorming skill. Lay out the approaches in their own message, and the user
     picks one.
   - Write `docs/superpowers/specs/<date>-<topic>-design.md`. It is short for a small item,
     and full for an M item, which also gets a builder check by a fresh subagent.
   - Wait for the user's approval of the doc. When the user pastes another reviewer's
     findings, verify each one against the code before folding it in.
2. **Plan.**
   - Use the writing-plans skill to write `docs/superpowers/plans/<date>-<topic>.md`.
   - Fable reviews the plan, and its findings are folded in.
   - The plan is committed with the design on the item's branch.
3. **Execute.**
   - The default is inline (the executing-plans skill), one task at a time, with TDD.
   - Each test is watched failing before its code is written. A test that cannot fail first
     is labelled a regression or smoke test.
   - The SDD ledger lives at `.superpowers/sdd/<plan-basename>/progress.md`, which git
     ignores. It records each task's completion and every `Ruling:`.
4. **Final review.**
   - Fable reviews the whole branch from the review package.
   - Re-grade each finding by what a person using the software would get. Critical and
     Important findings get one fix pass, each fix tested failing first, then the full suite.
   - Minors are deferred and listed in the PR body. The user may later ask to "do the
     minors".
5. **PR.**
   - Open it against `main`. The body lists the rulings, the deferred minors and the tests,
     and ends with the session's attribution line.
   - Merge only when the user says so, or by the auto-merge they set.
   - The merge gate is the required checks: "Build + test (Tier 1+2, candle-free,
     cyber-on)" and "Model revision bump gate". Don't wait for CodeQL.
6. **Close the item here.**
   - Move the row to [Landed since the review](#landed-since-the-review), naming its design
     doc and its pinning tests.
   - Update `KNOWN-LIMITATIONS.md`.
   - Do this in the item's own PR.

### Standing rules not in `CLAUDE.md`

- **Gates before every commit.** Check each by its own exit code, never through a pipe:
  - `cargo fmt --all -- --check`;
  - `cargo clippy --workspace --exclude js-sandbox --no-default-features --all-targets -- -D warnings`;
  - the same with `--features cyber`;
  - the js-sandbox wasm clippy when the guest changes.
- **The suite runs one test at a time:**
  `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.
  TypeDB 3.15 runs on `127.0.0.1:1729`. Never touch the database named `gecko`, and never
  stop a TypeDB this session did not start.
- **Stage named paths only. Never run `git add -A <dir>`:** the user keeps untracked work
  of their own under `docs/`.
- **Commit and push only within the item's workflow.** The user's email is private.
- **After editing `core/js-sandbox/src/main.rs`,** run `just build-guest` and commit
  `quickjs.wasm` in the same commit.
- **Never edit these:**
  - ratified documents;
  - historical documents (`LEDGER-HISTORY.md`, landed design docs);
  - frozen fixtures under `*/tests/fixtures/`.
  A new design doc supersedes; it does not edit.
- **Never loosen the belief-edge registry.** Don't edit `CLAUDE.md` because a subagent
  suggested it.
- **OpenWiki pages under `openwiki/` are regenerated** through OpenWiki's own lifecycle,
  never hand-edited.
- **zsh:** an unquoted `$VAR` doesn't word-split. Use functions or inline commands.

**IDs.** Rows that survive the 2026-11-24 review keep their old IDs (A, B, C, M, O, S tracks),
so references in specs and commit messages still resolve in the history file. New rows are
`N1`… and the cut pass is `X1`.

## Next up

The only place priority is stated. Sizes: S (a day or less), M (a few days).

Nothing is queued in this repo. The Stage 2 MCP server of
[`2026-11-29-gecko-runtime-and-cli-json-design.md`](../superpowers/specs/2026-11-29-gecko-runtime-and-cli-json-design.md)
Part I has what it was waiting on (N12–N15); starting it is the user's call.

**Outside this repo,** with no ledger ID, done when the user asks:
- **Upstream OpenWiki issues.** Two are already open:
  - the Claude Code integration lacks the relative-link rule;
  - `producerActor: "claude-code"` breaks OKF §7's `<producer>/<version>`.

  One is left to draft, for the user to read before anything is filed, because the text goes public: there is no OKF v0.3 support.
  - `src/okf/index-sync.ts:288` hard-codes `okf_version: "0.2"`, and so do the writer prompts (`src/agent/prompts/code.ts:66`, `personal.ts`).
  - Regenerating the bundle-root `index.md` rewrites it from scratch. v0.3 §8.1 says a producer "MUST keep" its frontmatter (`title`, `description`, `license`).

## Open work

None.

## Landed since the review

| ID | What landed | Pinned by |
|---|---|---|
| **N1** | The first-run docs say what the code accepts (PR #81) | `documented_config_snippets_are_accepted` |
| **N3** | One semantic index file per database, `<[semantic_index] dir>/<encoded database>.hnsw` (the old `path` key is refused), reconciled with the graph at startup: stale ids are removed and missing ones embedded, so another database's file, a recreated database, items written while the index was off and failed index writes all heal on the next run. The in-memory dirty set is cut. Design: `docs/superpowers/specs/2026-11-24-index-per-database-design.md` | `semantic_index_integration.rs` (`an_index_built_for_another_database_does_not_hide_this_ones_beliefs`, `reconcile_with_an_empty_graph_empties_the_file`, `items_written_while_the_index_was_off_are_recalled`, `a_warm_start_with_matching_ids_embeds_nothing`, `a_failed_persist_during_reconcile_keeps_episode_vectors`, `a_failed_live_upsert_is_repaired_by_the_next_reconcile`); `index_per_database_cli_test.rs`; the `index_dir`/`index_file` unit tests in `config/paths.rs` |
| **X1** | The second cut pass: the divergence mechanism and host disposition ranker (U1), the consolidation daemon and tombstone state (U2), and the fourteen belief-tier types nothing wrote with their attributes and cleanup migrations (U3). `memory-item`'s `@doc` now names what it holds, through `mem/memory-item-doc`. Design: `docs/superpowers/specs/2026-11-24-second-cut-design.md` | the guards `shipped_mem_schema_declares_no_{consolidation,divergence,diet}_labels` and `shipped_cyber_schema_declares_no_cut_labels`; `a_database_holding_the_old_memory_item_doc_upgrades`; the re-derived rig in `belief_tier_reconciliation_test.rs` |
| **B1** | A belief's validity window ends at its supersede: `supersede` closes the old belief's `valid-to` through `tql::close_valid_to_op` (never extending an earlier end), and `believed-at` reads `[valid-from, valid-to)` with no `belief-state` gate, also excluding beliefs a supersession at or before T replaced, so older databases answer correctly. Absorbs B2. Design: `docs/superpowers/specs/2026-11-25-belief-validity-window-design.md` | `believed_at_reads_across_a_supersede`, `a_supersede_chain_gives_the_middle_belief_its_window`, `as_of_recall_reads_across_a_supersede`, `a_same_instant_supersede_leaves_the_old_belief_an_empty_window`, `a_legacy_superseded_belief_without_valid_to_ends_at_its_supersession`, `a_supersede_keeps_an_earlier_valid_to`, `a_supersede_shortens_a_later_valid_to`, `a_refused_supersede_leaves_valid_to_untouched`, `a_backdated_supersede_is_returned_by_no_as_of_read`, `supersession_ops_closes_the_old_window_in_the_same_batch` |
| **N2** | The guest boundary refuses bad input. A host call runs its callback once and stashes the outcome; the guest reads it with `host_read_reply` into a buffer of exactly its size, so an oversized `mem.recall` mints one `retrieval-event`. The S3 gate runs before the args are read. The guest checks shape only: options bags are objects with known keys, and a function, a non-finite number or an unconvertible value throws; values are forwarded unconverted. The host refuses a non-object payload, an unknown field and every malformed value (`event_time`, `method`, `confidence`, `reason`, `evidence`, `claims`, `max_chunks`, `as_of`), and `claims` is required. `ContextBudget.max_tokens` and `maxTokens` were cut, not validated, because nothing enforced them. Design: `docs/superpowers/specs/2026-11-25-guest-boundary-refuses-bad-input-design.md` | the `mem_host.rs` validation tests (`an_unknown_key_is_refused_for_each_mem_function`, `recall_max_chunks_must_be_a_positive_integer`, `contest_requires_claims`, …); `wasm_tests.rs` (`a_reply_over_one_mib_arrives_intact_and_runs_once`, `ungranted_call_with_oversized_args_reports_not_granted`, `mem_values_must_be_json`, …); `an_oversized_recall_mints_one_retrieval_event` |
| **N4** | `mem.retract(id, reason?)` withdraws a belief with no replacement. One `visible-to`-gated batch records a `retraction` (the belief, the retracting agent, the run, an optional `retraction-reason`, `created-at`), flips the state to `"retracted"` and closes `valid-to` through `tql::close_valid_to_op`; the vector is removed. The reply is `{ id, blast_radius }`: the beliefs that rested on it that the caller can see and that are still current, read after the commit. No entrenchment guard and no cascade. A retracted claim leaves `blinded`, and its technique returns to `coverage_gaps`. Design: `docs/superpowers/specs/2026-11-25-mem-retract-design.md` | `writer_reader_integration/` (`retract_flips_state_closes_the_window_and_records_who_and_why`, `retracting_another_agents_private_belief_is_refused_and_commits_nothing`, `retract_reports_the_visible_current_beliefs_that_rested_on_it`, `as_of_recall_ends_a_retracted_belief_at_its_retraction`, …); `retract_removes_the_vector_from_the_index`; `retracting_a_claim_removes_it_from_blinded_and_reopens_its_gap`; the `mem_retract_*` guest tests; `a_playbook_retracts_a_root_and_learns_what_rested_on_it`; the rig's `mem.retract` step in `memwriter_is_the_sole_belief_tier_writer` |
| **S6** | `coverage_gaps` groups its gaps by tactic: each gap row carries its live `tactics`, and `by_tactic` gives each live tactic its `live` technique count, `undetected` count and gap `techniques`, sorted by ATT&CK id. Dead techniques and dead tactics are excluded from the `technique-tactic` read (retired techniques keep their edges). The parent roll-up of `blinded` was cut: it changes presentation only. Design: `docs/superpowers/specs/2026-11-25-coverage-gaps-by-tactic-design.md` | `coverage_gaps_groups_gaps_by_tactic`, `a_fully_covered_tactic_stays_with_no_gaps`, `a_retired_technique_counts_in_no_tactic`, `a_dead_tactic_is_not_grouped`; the `group_by_tactic_*` unit tests |
| **N6** | A cyber worked example. `extensions/cyber-gecko/sample-bundle/` holds two detections (`T1059.001`, `T1053.005`) and five playbooks that read their inputs from `gecko.args`: claim, verdict, coverage report, precision and withdraw. `sample-sensors.yaml` is written from ATT&CK 20.1's analytics, so one claim is blind and `WinEventLog:Security` is recommended. The cyber README gains the walkthrough, with outputs from a real Enterprise 20.1 run, and `claim`, `disposition` and `precision` reference sections. **N6a:** `gecko run <id> --args <json>` gives a playbook a deep-frozen, non-writable `gecko.args`, delivered as the WASI variable `GECKO_ARGS` and capped at 1 MiB on the host and in the executor. Design: `docs/superpowers/specs/2026-11-25-cyber-worked-example-design.md` | `the_readme_walkthrough_runs` (runs the README's own `gecko run` commands); `run_args_reach_the_playbook`, `non_object_args_fail_before_connecting`; the `run_args_*` guest and `parse_run_args` unit tests |
| **N5** | A playbook's `timeout-ms` bounds its run. `MAX_TIMEOUT_MS` (600000 ms) is enforced by the parser (refusing `0`, negatives, floats, strings, `null` and a blank value, naming the file), by `sync_bundle`, by `gecko run`'s read of the stored value, and by the executor before the guest starts. The core schema's `timeout-ms` attribute (`value integer @range(1..)`) is written by sync and read by `gecko run` only where the schema defines it, so an older database still runs. A timed-out run reports `execution timed out after <ms> ms`. `consumes` and `produces` are no longer special fields; they land in `metadata-json`. Design: `docs/superpowers/specs/2026-11-26-timeout-ms-design.md` | `a_playbook_times_out_at_its_timeout_ms`, `a_stored_timeout_out_of_range_fails_the_run`, `a_playbook_runs_on_a_schema_without_timeout_ms`, `timeout_ms_round_trips`, `an_out_of_range_timeout_is_refused_before_writing`; the `timeout_ms_*` parser tests; `a_zero_timeout_is_refused`, `a_timeout_over_the_ceiling_is_refused`, `the_ceiling_itself_is_accepted` |
| **N8, N9** | `precision` reads `window` through the bridges' shared whole-number rule (`gecko_extension_api::whole_number`: a JSON integer, or a whole float up to `Number.MAX_SAFE_INTEGER`), so `5.0` is read as 5. It refuses anything outside `1..=MAX_WINDOW_SECONDS` (3155760000 s, 100 Julian years) with an error naming the limit, and computes its cutoff with checked chrono math, so a huge window is an error, not a panic. Design: `docs/superpowers/specs/2026-11-27-precision-window-design.md` | `precision_reads_a_whole_float_window_and_refuses_one_past_the_ceiling`; `a_whole_float_window_is_read_as_an_integer`, `a_window_outside_the_range_is_refused_naming_the_limit`, `a_refused_window_is_shown_without_echoing_a_large_value`, `window_cutoff_at_the_ceiling_is_100_julian_years_earlier`, `window_cutoff_chrono_cannot_represent_is_an_error`; the `guest_value` tests |
| **N7** | A run fails, never reports a fabricated success. The executor reads guest stdout through `read_guest_output`: empty output fails with `guest wrote no output`, non-JSON output with `guest output is not JSON: <text>` (at most 1 KiB quoted), and a top-level `"success": false` always carries a message. A failed `gecko run` exits non-zero with the same stdout, and the pipeline logs the failure at `warn`, not `error`. Design: `docs/superpowers/specs/2026-11-27-guest-output-fails-run-design.md` | `a_failed_playbook_exits_non_zero`, `a_playbook_times_out_at_its_timeout_ms`, `a_guest_failure_without_a_message_is_reported`; the `read_guest_output` unit tests (`empty_stdout_is_no_output`, `non_json_stdout_fails_with_a_quote`, `a_long_non_json_quote_is_cut_on_a_char_boundary`, `a_quote_of_exactly_the_limit_is_not_marked_cut`, `a_failure_without_a_message_gets_one`, `a_failure_keeps_its_message_and_output`, `json_that_is_not_a_failure_succeeds`) |
| **M1 (`rests-on`)** | `mem.restsOn(resting, assumptions)` declares that a belief rests on others, behind `mem:rests_on`. The edge is stamped with its declarer, run and `created-at` (invariant 2), and every id must be visible to the caller in either position; a refusal looks like a missing id. A repeated assumption, a self-dependency and an empty list are refused. A `rests-on` written before the stamp fails the upgrade (no migration invents provenance). In the cyber worked example, `record_verdict`'s `assumes` makes the verdict rest on its claim, and withdrawing the claim lists the verdict. The other `mem.*` functions still accept an empty-string id; `rests_on` refuses one. Design: `docs/superpowers/specs/2026-11-27-mem-rests-on-design.md` | `rests_on_stamps_the_declarer_the_run_and_the_time`, `rests_on_another_agents_private_belief_is_refused_and_commits_nothing`, `rests_on_gates_the_resting_item_and_every_assumption_in_one_call`, `rests_on_a_team_belief_of_another_agent_is_allowed`, `rests_on_accepts_the_callers_own_episode_and_refuses_another_agents`, `rests_on_twice_lists_the_dependent_once_in_the_blast_radius`; `an_unstamped_rests_on_is_refused_at_commit`, `an_unstamped_rests_on_fails_the_upgrade`; `rests_on_refuses_bad_fields`; the `mem_rests_on_*` guest tests; `a_playbook_declares_an_assumption_and_learns_what_rested_on_it`; the rig's `mem.restsOn` step; `the_readme_walkthrough_runs` step 9, `record_verdict_refuses_a_bad_assumes_before_recording`, `record_verdict_with_a_missing_assumption_keeps_the_verdict` |
| **N10** | A concept whose `engine` is present but unsupported fails to parse with `InvalidEngine`, naming the file and the value as written; a declared engine with no non-blank code in a `js`/`javascript`/`quickjs` fence fails with `MissingProgram`. The accepted spellings are one constant (`SCRIPT_ENGINE_LANGS`) shared by `from_lang` and both messages. A zero-line fence is its own empty fence instead of matching across into the next. Design: `docs/superpowers/specs/2026-11-28-engine-refused-at-parse-design.md` | `an_unsupported_engine_is_refused_as_written`, `engine_spellings_from_lang_accepts_parse`, `a_declared_engine_without_a_program_is_refused`, `a_blank_fence_beside_a_real_one_is_skipped`, `a_fence_language_is_matched_like_engine`, `a_fence_without_an_engine_stays_documentation`; `a_zero_line_fence_does_not_swallow_the_next`, `a_lone_zero_line_fence_is_an_empty_fence`, `extract_program_skips_a_blank_matching_fence`; `a_bundle_with_an_unsupported_engine_fails_to_sync` |
| **O2, O4** | OKF v0.2 provenance, trust and lifecycle are typed facts on the concept, not beliefs. `generated.at` fills `timestamp` (the v0.1 `timestamp` is the fallback), and `generated.by` → `generated-by`; each `verified` event is a unary `verification` relation (`verified-by`, `verified-at`), and the concept's derived `trust-tier` is `unverified` (`verified: []`), `machine-confirmed` or `human-reviewed` (a `human:<id>` actor), absent when `verified` is; `status` → `okf-status` as written; `stale_after` → `stale-after`; the bundle-root `index.md`'s `okf_version` → `okf-version` on `bundle`. A malformed value is never refused or invented: it stays in `metadata-json` and `gecko sync` prints a warning. The deletes naming the new types are guarded by the schema, so `sync_bundle` still syncs against an older schema. Design: `docs/superpowers/specs/2026-11-28-okf-v02-provenance-and-trust-design.md` | the `okf::parser` provenance tests (`trust_tiers_follow_the_verifiers`, `a_malformed_verified_writes_no_tier`, `a_bad_verified_entry_is_skipped`, `generated_wins_over_a_legacy_timestamp`, `a_malformed_timestamp_warns_and_is_kept`, `an_invalid_okf_version_warns`, …); `bundle_sync_test.rs` (`provenance_attributes_round_trip`, `verification_events_round_trip`, `gc_and_retirement_leave_no_verification`, `okf_version_follows_the_root_index`, `a_v01_bundle_gains_no_provenance_attributes`); the edited re-sync in `tightened_schema_applies_to_a_populated_database`; `sync_prints_provenance_warnings`; `okf_v02_test.rs` (`the_v02_fixture_bundle_reads_as_written`, `the_repos_own_openwiki_bundle_parses`) |
| **O7** | OKF v0.3 reads, whatever `okf_version` a bundle declares. The trust tier counts only current verification events, those at or after the concept's stored `timestamp` (every event when it has none), and no current event writes no `trust-tier`; every valid event is still stored. An unreadable `stale_after` is stored as the sentinel `1970-01-01T00:00:00Z`, so `stale-after <= now` reads it as stale. A `.md` file is a concept only with frontmatter and a non-empty `type`: one without frontmatter is skipped quietly; one that is not UTF-8, lacks `type`, leaves `---` unclosed or has a near-miss opener is skipped with a warning. Delimiters tolerate trailing whitespace and a leading BOM. Dot-paths are not read, and no symlink is followed (each warned). Date-only timestamps mean midnight UTC; null, `""` and `[]` are absent; a scalar `tags` is one tag. `trust-tier`, `okf-status` and `stale-after` `@doc`s change through three `CORE_MIGRATIONS` redefines. The concept hash is salted with `OKF_READ_VERSION`, so the first sync after upgrading re-reads every unchanged Markdown file once. `superseded_by` and bundle metadata split to O7b. Design: `docs/superpowers/specs/2026-11-28-okf-v03-reads-design.md` | the `okf::parser` tests (`only_current_events_give_the_tier`, `the_tier_agrees_with_the_stored_times`, `a_legacy_timestamp_is_the_currency_time`, `with_no_content_time_every_event_is_current`, `an_unreadable_stale_after_is_stale`, `a_file_without_type_is_not_a_concept`, `a_file_that_is_not_utf8_is_not_a_concept`, `delimiters_are_exact_lines`, `a_near_miss_opener_is_skipped_with_a_warning`, `a_bom_before_frontmatter_is_ignored`, `dot_paths_are_not_part_of_the_bundle`, `a_symlink_is_never_followed`, `a_symlinked_root_index_is_not_read`, `a_date_only_value_is_midnight_utc`, `not_quite_dates_are_invalid`, `empty_and_null_values_are_absent`, `a_scalar_tags_is_one_tag`, `the_read_version_salts_the_file_hash`, …); `bundle_sync_test.rs` (`a_bundle_with_a_readme_syncs`, `a_concept_that_loses_its_type_is_dropped`, `a_referenced_concept_that_loses_its_type_is_retired`, `a_malformed_stale_after_reads_as_stale`, `a_concept_synced_by_the_previous_reader_is_rewritten`); `previous_core_schema_upgrades_to_the_shipped_schema` |
| **O7b** | OKF v0.3 `superseded_by`, bundle metadata and a strict `scopes`. `scopes` is absent, `[]` or a list of non-blank, unpadded strings; anything else, `null` included, fails the parse with `InvalidScopes`, naming the file and the value as written. A deprecated concept whose `superseded_by` resolves to another concept of the bundle gets a `concept-supersession` (`superseded-concept` → `replacing-concept`, `sub okf-link`); otherwise the value stays in `metadata-json`, warned about unless it is an external URL on a deprecated concept. The concept's hash is salted with the outcome, so a change in another file rewrites it. `OKF_READ_VERSION` is `2`. The root `index.md`'s `title`, `description` and `license` (`okf-license`) are read, `bundle.json`'s description is the fallback, and all four bundle attributes are replaced on every sync, which fixes the set-once description. Only the deletes naming the new types are guarded by the schema, so an older schema still syncs a bundle without them and refuses one with them. Design: `docs/superpowers/specs/2026-11-28-okf-v03-fields-design.md` | `a_non_list_scopes_is_refused_as_written`, `a_list_of_scopes_is_kept_in_order`, `a_bundle_with_a_scalar_scopes_fails_to_sync`; the `okf::parser::supersession_tests` (`a_deprecated_concept_is_superseded_by_its_replacement`, `superseded_by_without_deprecated_warns`, `a_non_deprecated_concept_with_an_external_replacement_warns`, `superseded_by_that_names_no_concept_warns`, `the_resolution_outcome_salts_the_hash`, …); `bundle_metadata_is_read_from_the_root_index`, `the_index_description_wins_over_bundle_json`, `bundle_json_gives_the_fallback_description`, `a_list_title_warns_and_is_not_recorded`; `defines_relation_matches_whole_labels_only`; `bundle_sync_test.rs` (`a_supersession_round_trips`, `metadata_json_follows_the_replacement`, `a_concept_that_is_no_longer_deprecated_loses_its_edge`, `a_replacement_that_leaves_the_bundle_takes_its_edge`, `bundle_metadata_follows_the_root_index`, `an_edited_bundle_json_description_reaches_the_database`); `a_supersession_against_an_older_schema_fails_the_sync`, `a_license_against_an_older_schema_fails_the_sync`; `bundles_sharing_a_database_keep_their_own_metadata` |
| **O3** | OKF v0.3 `sources`, keyed footnotes and the shared path rule. Each readable `sources` entry is a `citation` with its signals (`source-id`, `source-title`, `source-author`, `usage-count`, `source-last-modified`, `usage-window-from`, `usage-window-to`), to the cited concept when its `resource` resolves to another concept of the bundle (`concept plays citation:cited-resource`), otherwise to an `external-resource` as written. Bad entries and signals are warned about and keep the raw `sources` in `metadata-json`; one `id` names one entry, and a repeated `id`-less target is skipped. Body http(s) links are citations only for a concept without `sources` (`sources: []` is absent, §11.2). A footnote label matching no declared `id` is warned about. Links and path fields share one resolver that percent-decodes each segment; path fields get the v0.2 root fallback in a bundle declaring no version or `<= 0.2`. Each source's target salts the concept's hash, and `OKF_READ_VERSION` is `3`. The `citation`, `cited-resource`, `external-resource` and `target-url` `@doc`s change (`undefine @doc from citation sub okf-link;`, a new role-`@doc` `redefine` form in `check_migrations`); the guard naming `source-id` is used only when the schema defines it. An `external-resource` that plays no relation is collected at the end of every sync (landed with the OpenWiki refresh, PR #108). Design: `docs/superpowers/specs/2026-11-28-okf-v03-sources-design.md` | the `okf::sources` tests (`a_bad_signal_is_untyped_and_warned`, `a_duplicate_id_skips_the_later_entry`, `the_entry_window_wins_over_the_sibling`, …); `okf::parser::sources_resolution_tests` (`each_resource_form_cites_its_target`, `a_repeated_target_without_id_is_skipped`, `sources_suppress_body_link_citations`, `the_source_outcome_salts_the_hash`, `outcomes_cannot_run_together`, `an_unmatched_footnote_warns_once`, …); the `okf::linker` tests (`percent_encoded_segments_decode`, `a_truncated_or_non_ascii_escape_resolves_to_nothing`, `labels_in_code_are_skipped`, `non_ascii_text_is_scanned_without_panicking`); `path_fallback_reads_the_declared_version`, `superseded_by_falls_back_to_the_root_in_an_old_bundle`, `a_link_never_falls_back_to_the_root`; `a_role_doc_redefine_is_accepted`; `bundle_sync_test.rs` (`an_external_source_round_trips_with_its_signals`, `a_cited_concept_that_comes_and_goes_switches_the_edge`, `mixed_keys_on_one_target_stay_two_edges`, `a_concept_that_gains_sources_loses_its_body_citations`, `the_openwiki_bundle_syncs_its_sources`); `sources_against_an_older_schema_fail_the_sync`, `body_link_citations_sync_against_an_older_schema`, `previous_core_schema_upgrades_to_the_shipped_schema` |
| **N11** | Runtime Stage 1: the CLI's business logic moves from `gecko-bin` into the library crate `gecko-runtime`, and a global `--json` flag makes `gecko-bin` print one JSON document on stdout (the command's outcome, or `{"error": …}` with exit 1; a failed playbook prints its `RunOutcome` and exits 1). `query` gains `--limit` and a structured row encoding. Design: `docs/superpowers/specs/2026-11-29-gecko-runtime-and-cli-json-design.md` (PR #109) | `cli_json_test.rs` (the `--json` contract: one document, `{"error": …}` with exit 1, a failed run's `RunOutcome`, `doctor`'s `{ok, checks}`, `query --limit`); `server_and_read_ops_never_assemble_extensions`; `connection_test.rs`; `model_fetch_test.rs`; `doctor_cli_test.rs`; `up_cli_test.rs`; `error_codes_serialize_as_screaming_snake_case` |
| **N12–N14** | A long-lived host's async workers stay free. A playbook guest yields its worker at every epoch tick (`UpdateDeadline::YieldCustom` with `tokio::task::yield_now`) and is interrupted once the wall clock passes its `timeout-ms`; `timeout_epochs` is cut. `MemWriter`'s index hooks run one blocking task each, which reports its own failures to `IndexDrift` and carries drop guards, so a panic, or a caller dropped before the update finishes, flags the index; `supersede` removes and indexes in one task. Recall's query embed and index query, reconciliation's index reads (an index that tracks its ids is not asked its length) and the runtime's `detach` (in `settle`, and in `drop_database` through `RunResources::evict_index_off_thread`, which warns where a detach fails; the drop then keeps the file) run on the blocking pool; the sandbox's scheduling tests run alone (`.config/nextest.toml`, `threads-required = "num-cpus"`); `GeckoRuntime::evict_index` stays synchronous. N14 closed with no change to `CandleEmbedder` and no Tier-3 run: only the calling thread changed, and the stub embedder pins it (no local Tier-3 run happened). Design: `docs/superpowers/specs/2026-11-29-async-runtime-unblocked-design.md` | `wasm_executor.rs` (`a_spinning_guest_leaves_other_tasks_running`, `a_spinning_guest_leaves_the_one_worker_to_other_tasks`, `several_spinning_guests_each_time_out_on_time`, `dropping_a_spinning_run_leaves_the_executor_usable`, `a_neighbour_that_holds_the_thread_does_not_stretch_the_timeout`, `a_spin_never_times_out_before_its_timeout`, `a_one_ms_timeout_times_out`, `a_guest_spinning_after_a_host_call_leaves_the_worker_free_and_times_out`, `dropping_a_spinning_run_on_a_worker_leaves_the_executor_usable`); `gecko-runtime` `ops::resources::tests` (`settling_an_evicted_handle_waits_out_a_persist_off_the_async_thread`, `evicting_off_the_async_thread_waits_out_a_persist`, through `gecko-semantic-index`'s `test-hooks` feature); `mem-gecko` `writer::tests` (`a_slow_index_update_leaves_other_tasks_running`, `a_slow_supersede_leaves_other_tasks_running`, `a_slow_retract_leaves_other_tasks_running`, `a_dropped_write_still_raises_drift_when_its_update_fails`, `a_dropped_write_is_still_indexed`, `a_dropped_supersede_still_indexes_the_new_belief`, `a_dropped_retract_still_removes_the_vector`, `a_hook_that_panics_after_its_caller_left_raises_drift`, `a_hook_that_panics_raises_drift_and_the_write_succeeds`, `supersede_indexes_the_new_belief_when_the_remove_fails`, `a_slow_query_embed_leaves_other_tasks_running`, `a_slow_index_query_leaves_other_tasks_running`, `a_recall_whose_embed_panics_is_an_index_error`, `reconciling_a_slow_index_leaves_other_tasks_running`, `rebuilding_a_slow_index_leaves_other_tasks_running`, `reconciling_a_slow_index_without_ids_leaves_other_tasks_running`, `a_panicking_first_read_leaves_the_index_alone`, `an_index_that_tracks_its_ids_is_not_asked_its_length`, `an_index_without_ids_is_asked_its_length_once_per_read`, `writes_without_an_index_succeed_and_raise_no_drift`) |
| **BT** | Full bitemporality on `belief`. A belief's validity lives in `belief-validity` interval rows on two axes, world time `[valid-from, valid-to)` and system time `[recorded-from, recorded-to)`, and `belief` no longer owns a window. A committed world-time interval is never rewritten (rule 6a): only `recorded-to` closes. Every recorded time and every `created-at` on `supersession`, `retraction`, `contradiction` and `rests-on` is stamped under the writer gate from a per-database write clock (`max(clock.now(), last + 1µs)`), and a guest's `recorded_from`/`recorded_to` are refused. `supersede` has two modes, `world-change` (default) and `correction`, and a skew guard on the link op refuses a write stamped before an open row. `believed-at(t)` reads current knowledge about world time, `believed-as-of(t, tt)` what was recorded at `tt`, and `knowledge-diff` the difference; `gate`, `holds-at` and the cyber functions read intervals, never `belief-state`. `mem.recall` takes `asOf` and `knownAt`, `mem.derive` takes `validFrom`/`validTo`, and `mem.supersede` takes `mode`. The upgrade is a backfill through the `AfterDefine` migration phase, mapping legacy classes L1-L5. `belief plays supersession:superseded @card(0..1)`. Against Enterprise ATT&CK 20.1, `stix_full_bundle_resync_is_stable` passes with the S4 counts unchanged (4,877 concepts, 18,975 uses), first sync 155 s and re-sync 2.2 s; `blinded` takes 0.54 s a call and `recommend_sources` 0.53 s, within 10% of the S4 baseline of 0.53 s and 0.52 s (debug build, local 3.15). Decisions D-BT1 to D-BT12 below. Design: `docs/superpowers/specs/2026-11-30-belief-bitemporal-design.md` | `bitemporal_api_test.rs` (`payroll_q1_believed_at_reads_current_knowledge`, `payroll_q2_believed_as_of_reads_a_past_recording`, `payroll_q3_as_known_then_audit`, `payroll_q4_knowledge_diff_reports_dropped_and_added`, `a_correction_removes_the_old_belief_from_current_knowledge_only`, `a_world_change_on_a_multi_interval_belief_truncates_only_the_containing_row`, `a_future_effective_world_change_keeps_the_old_belief_gated_in_until_eff`, `known_at_occurred_at_does_not_see_the_runs_own_writes`, `canonical_entity_as_of_reads_a_superseded_resolution_as_recorded`, `knowledge_diff_is_scoped_to_the_callers_visibility`); `writer_reader_integration/` (`a_late_world_change_keeps_the_as_of_record`, `a_world_change_never_rewrites_a_committed_valid_to`, `a_same_instant_world_change_is_applied_as_a_correction`, `a_close_stamped_before_an_open_row_is_refused_and_commits_nothing`, `stamps_strictly_increase_per_database_in_commit_order`, `edges_and_intervals_share_the_write_stamp`, `belief_state_tracks_intervals`, `believed_at_agrees_with_holds_at`, `believed_as_of_agrees_with_held_as_of`, `two_racing_supersedes_commit_one`, `a_racing_supersede_and_retract_commit_one`, `a_second_supersession_of_one_belief_is_refused_at_commit`); `writer/tests.rs` (`a_future_effective_world_change_keeps_the_old_vector_until_reconcile`, `reconcile_drops_a_belief_whose_window_ended`); `mem_host.rs` (`a_guest_recorded_from_or_recorded_to_is_refused_naming_the_field`, `supersede_mode_must_be_world_change_or_correction`, `recall_known_at_routes_to_believed_as_of`); `a_playbook_corrects_a_belief_and_recalls_on_both_time_axes`; `previous_release_upgrades_to_the_shipped_schema`, `tightened_schema_applies_to_a_populated_database`, `the_bitemporal_upgrade_is_idempotent`, `a_forked_supersession_lineage_fails_the_upgrade_naming_the_type`, `a_pre_tightening_belief_without_valid_from_fails_the_upgrade_naming_belief_validity`; mem-gecko `lib.rs` (`mem_migrations_pass_check_migrations`); `cyber_detect_test.rs` (`a_future_effective_claim_is_not_coverage`, `an_expired_claim_reopens_the_gap`, `a_corrected_disposition_leaves_precision`, `claim_platforms_ignores_a_claim_that_does_not_hold_now`); `a_sync_leaves_intervals_unchanged`; `connection_test.rs` (`stamps_keep_increasing_after_every_router_onto_the_database_is_dropped`) |
| **BT-f** | The BT follow-ups. `believed-as-of` and `knowledge-diff` are timed over 10,000 beliefs under the shipped schema (BT-diff, and `TYPEDB-NOTES.md`). The index rebuild reads "now" from an injected clock: `WriteClock`, `SystemClock`, `FixedClock` and `StepClock` live in `gecko-extension-api` (the engine re-exports them), and `MemWriter::with_clock` sets the clock reconcile and the no-stamp fallback read. `writer_reader_integration` is one test binary of topic modules (`tests/writer_reader_integration/`). KNOWN-LIMITATIONS says the L1-L4 parity excludes a retracted belief whose `valid-to` is absent or after its retraction, which only a raw write leaves. The legacy seed covers both before-start entries on both their branches | `reconcile_drops_a_belief_whose_window_ended`, `a_future_effective_world_change_keeps_the_old_vector_until_reconcile`; the `legacy_beliefs` seed (`legacy/l4-at-start`, `legacy/l4-before-start`, `legacy/l3-empty-window`, `legacy/l4-empty-window`, `legacy/l4-unclosed`, `legacy/l4-closed-late`) through `previous_release_upgrades_to_the_shipped_schema` and `tightened_schema_applies_to_a_populated_database`; `shipped_two_axis_reads_over_10k_beliefs` (ignored, run on demand in release) |
| **N15** | A lost TypeDB server is reported as `TYPEDB_UNREACHABLE`. `RouterGraphStore` maps every `DbError` through one method: a lost server is the new `EpistemicError::Unreachable` (with the error's own message), is recorded if it is the first, and raises the store's stop flag; `Auth` and `ConnectionConfig` stay `Storage`. `PlaybookRun`/`SandboxRun` carry the flag as `stop`, and a host call that returns with it up traps the guest there (`FailureKind::Trap`, naming the call), so a script that catches the error runs no further. `run_playbook` reports a recorded loss before the run's outcome, with the concept and run id as context; reconciliation, the `sync-sensors` checks and its post-sync notices read map the variant through `db_error`, with the mode's hint. Design: `docs/superpowers/specs/2026-11-30-typed-unreachable-design.md` | `graph_store.rs` (`a_lost_server_is_unreachable_and_recorded`, `credentials_and_config_stay_storage_errors`, `only_the_first_loss_is_recorded`, `a_lazy_store_that_cannot_connect_is_unreachable`); `wasm_executor.rs` (`a_raised_stop_flag_traps_the_guest_at_that_host_call`, `a_stop_flag_that_stays_down_changes_nothing`); gecko-runtime `lib.rs` (`an_unreachable_epistemic_error_is_typedb_unreachable`, `other_epistemic_errors_stay_storage`, `a_run_store_that_lost_the_server_reports_it_with_the_run`, `a_lost_server_outweighs_whatever_the_run_returned`), `ops/sync.rs` (`a_lost_server_during_a_sensor_check_is_typedb_unreachable`, `a_lost_server_reading_the_notices_is_typedb_unreachable`), `two_runs_on_one_runtime_share_the_embedder_and_index`; `connection_test.rs` (`a_cut_connection_mid_store_is_unreachable_and_flagged`, `a_cut_store_fails_a_sensor_check_and_reconcile_as_unreachable`) |

## Deferred (reopen on the trigger)

| ID | Item | Reopen when |
|---|---|---|
| **S5** | Objects shared across STIX imports. Today a second ATT&CK domain is refused with one-database-per-domain guidance (history: S5) | A query or belief spans two ATT&CK domains, or MITRE ships differing copies of a shared object |
| **M1** | `pivot` reachable from a playbook. It has no writer and no caller, and nothing defines what its `calibration-score` measures. INVARIANTS 5 keeps the type | A playbook wants to record an investigative move, and a consumer defines its score |
| **M2** | Prediction calibration on a production path. `record_prediction` and `resolve_prediction` exist and nothing calls them | A playbook or cyber flow scores a prediction against an outcome |
| **M3-r** | Entity resolution. `resolution`/`resolves` stay (invariant 9 names them) and keep `canonical-entity`, `canonical-entity-at`, `canonical-entity-as-of` (D-BT11: the `-at` and `-as-of` pair are rewritten over intervals and kept), their step functions, `provably-derived` and `MemWriter::canonical_entity` alive with no writer and no caller | A writer that asserts two records denote one entity. If none appears, cutting them supersedes invariant 9 and is its own decision |
| **D-BT10** | The overlap check for single-valued domain edges (design §4.7). OP-7 covers only one belief's own intervals | A domain edge needs one value at a time and two beliefs can disagree about it |
| **BT-diff** | `knowledge-diff`'s cost. It calls `held-as-of` and `holds-at` once per candidate belief (`mem_functions.tql`). Over 10,000 beliefs (release build, local 3.15, `shipped_two_axis_reads_over_10k_beliefs`) it takes 0.81-0.91 s against 0.12 s for `believed-at` and 0.16 s for `believed-as-of`; with both windows inlined it takes 0.43-0.77 s for the same answers, and the gain shrinks as more beliefs hold on both axes (about 10% when nothing changed, the common audit shape). No caller reads it on a recall path. When it reopens, measure first: driving each branch from `believed-as-of`/`believed-at` with a bound-`$b` check call, which duplicates no window; a diff in Rust of the two reads (0.27 s together); and, for `$tt <= now`, a pre-filter to beliefs with a row recorded or closed after `$tt`, which scales with the change rather than the tier | A `knowledge-diff` read is slow for a caller, or a belief tier grows well past 10,000 beliefs |

## Open decisions

None. D-A and U1–U4 were decided on 2026-11-24 (below). `pivot`, `prediction-resolution`,
`rests-on` and `resolution`/`resolves` are kept because INVARIANTS 5 and 9 name them;
cutting any of them is a new decision.

## Decided 2026-11-30

Design: `docs/superpowers/specs/2026-11-30-belief-bitemporal-design.md` §9, landed as **BT**.

| ID | Decision | Lands in |
|---|---|---|
| **D-BT1** | Option A: intervals live in the `belief-validity` relation, and identity stays on `belief` | BT |
| **D-BT2** | Two supersede modes: `world-change` (the default, today's meaning) and `correction`. A world change with `eff` equal to the containing row's start, including a same-run assert-then-supersede, and no earlier current row remains is applied as a correction and reported as `mode: "correction"`; a world change with `eff` outside every current row is refused. **Revised 2026-11-30 after review:** refusing the same-instant case broke every same-run derive-then-supersede flow | BT |
| **D-BT3** | `asOf` is current knowledge about world time T (`believed-at`); `knownAt` selects system time S (`believed-as-of`), and `knownAt` alone means `(S, S)`. A retracted belief no longer answers `asOf` for times before its retraction; `knownAt` still returns it | BT |
| **D-BT4** | Graph datetimes stay UTC-normalized `datetime`, through one conversion path, documented and tested | BT |
| **D-BT5** | `belief-state` is a lineage label only: `gate`, `believed-*` and the domain functions don't read it, and the writer keeps it in step with the intervals | BT |
| **D-BT6** | Upgrade by backfill through the `AfterDefine` migration phase and its two checked forms; `mem/belief-valid-from-required` is deleted | BT |
| **D-BT7** | `belief plays supersession:superseded @card(0..1)`. TypeDB 3.15 also conflicts overlapping writes on a checked cardinality at commit (`[STC2]`), so a supersede racing a supersede or a retract commits one | BT |
| **D-BT8** | `contradiction owns created-at @card(0..1)`, always stamped from now on, with no backfill; `contest` doesn't change `belief-state` | BT |
| **D-BT9** | Host write clock: one stamp per batch, taken under the writer gate from a per-database stamper, `max(clock.now(), last + 1µs)`, with an injected clock in tests. Every recorded time and every `created-at` comes from it. The skew guard sits in the link op that has `expecting(1)` and allows `==` | BT |
| **D-BT10** | Defer the overlap helper for single-valued domain edges | Deferred, above |
| **D-BT11** | Ship `canonical-entity-as-of` alongside the rewritten `canonical-entity-at` | BT |
| **D-BT12** | A guest's `recorded_from`/`recorded_to` stay refused as unknown fields, not stripped | BT |

## Decided 2026-11-28

| ID | Decision | Lands in |
|---|---|---|
| **D-OKF-crate** | Don't depend on the `okf` crate (<https://docs.rs/okf>, W4G1/okf, 0.3.0). It is one person's pre-1.0 project, explicitly not affiliated with Google or the OKF project, and two crates depend on it. Its hand-written YAML subset refuses anchors, aliases, tags and complex keys that GECKO's `serde_yaml` accepts. It skips malformed values silently, where GECKO warns about each one. It would replace only the frontmatter-typing layer: `engine`, `scopes`, `timeout-ms`, one program per concept, link resolution, citations and hierarchy stay GECKO's. It may serve as a test oracle or cross-check. Reopen it if the crate reaches 1.0 or becomes the spec's named reference implementation | O7 (cross-check only) |

## Decided 2026-11-24

| ID | Decision | Lands in |
|---|---|---|
| **D-A / U4** | **Superseded 2026-11-30 by D-BT1, D-BT2 and D-BT5:** a belief's validity no longer ends by closing `valid-to`; `valid-to` is immutable once committed, an ending closes `recorded-to` on its `belief-validity` rows, and `believed-at`'s supersession clause is replaced by the backfilled intervals. As decided then: a belief's validity ends by closing `valid-to`: `supersede` and `retract` both set it (a retraction has no supersession edge, so `supersession.created-at` cannot cover it). `believed-at` reads the half-open window and drops its state gate. `asOf` stays on `mem.recall`. Refined 2026-11-25: `believed-at` also excludes beliefs a supersession at or before T replaced, so databases written before B1 answer correctly | B1, N4 |
| **U1** | Cut the shipped divergence mechanism, not only its writer rows: once populations went, `exception-scope` has no group-scoped belief producer, and instance-versus-instance disagreement already has `supersede` and `contest`. Reverses a non-goal of the populations cut. Supersedes SPEC-W2-W3 §2.1–§2.4 and INVARIANTS §8.2 | X1 (a) |
| **U2** | Cut the dedup tick with the ten stubs, rather than add `gecko consolidate`. `mem.remember` defaults `event_time` to the run's clock, so exact duplicates do not arise on the live path. Supersedes CONTRACT-W8's job list (§2, §2a) and its §3 checks | X1 (b) |
| **U3** | Delete the belief-tier labels nothing writes and no invariant names. The `@doc` strings exist for agents introspecting the graph, and a schema that advertises intentions and learned constraints it never holds misleads that reader. Supersedes D-O (2026-11-20). Existing databases keep the types as inert leftovers, as with populations | X1 (c) |

## Cut and superseded

- **Populations,** `scoped`, the cohort branch of `blast-radius` and its `-at` twins:
  A7, B4, P1–P4, D-F; `docs/superpowers/specs/2026-11-24-populations-cut-design.md`.
- **Divergence writers** A5 and A6, with D-C, D-E and D-K: nothing detects a divergence or
  reads a precedence (U1); the mechanism is cut by
  `docs/superpowers/specs/2026-11-24-second-cut-design.md`. Their owed tests go with them:
  `divergence_precedence_write_requires_cominted_anchor`,
  `empty_winner_yields_contested_anomaly_hub_no_exception_minted`, and the writer halves of
  the three partially graduated W2 tests.
- **Consolidation jobs** C2's remainder, C3–C7 and C9, with D-H, D-I and D-J: no scheduler,
  no CLI, no caller (U2); the daemon is cut by the second-cut design.
- **Belief-tier rows with no writer:** M4, M5, M6 and the four non-`rests-on` labels of M1
  (U3), their types cut by the second-cut design (`pivot` folds into M1); M3 as a work row
  (its types are deferred as M3-r).
- **B3** (`canonical-entity-at` past a superseded resolution): no resolution writer.
- **A8** (cyber sighting writer): blocked on a sighting feature that does not exist; its
  types are cut by the second-cut design.
- **O5** (Attested Computation) with D-N: pure design, no consumer, overlaps the sandbox.
- **A11's** remaining entry, `set_retrieval_provenance_op`'s row count: an opportunistic
  one-line fix, not a tracked row. Its guest half landed with N2.

### Superseded and stale passages in ratified text

Ratified documents are not edited; these are the passages a reader should not trust.

- Everything the populations-cut design lists under "Ratified docs are not edited".
- Everything `docs/superpowers/specs/2026-11-24-second-cut-design.md` lists under
  "Ratified and locked docs are not edited", including CONTRACT-W8 whole.
- The former D-G errata, verbatim in the history file: a renamed SPEC-W5 surface test; the
  `writer.rs` line anchors in SPEC-W5, SPEC-W2-W3 and CONTRACT-W8, which predate PR #50;
  CONTRACT-W8's description of the daemon as unbuilt; SPEC-W5's description of the daemon as
  a future caller; and SPEC-W2-W3 §2.1 showing `divergence-precedence`'s `prevailing` and
  `overridden` as optional roles.
- **Bitemporal beliefs (D-BT1 to D-BT12, track BT).** Passages in unedited docs that a
  reader should not trust:
  - `SPEC-W2-W3.md` §3.3: "each resolution constrained by its own validity window
    (`$res has valid-from $vf; …`)" (resolutions no longer own the window; read
    `holds-at($res, $t)`); "mirroring how `believed-at` … reads windows, not state" (still
    true, but the windows are `belief-validity` rows on two axes); and the
    `canonical-entity-at` description (its as-of is world time over current knowledge;
    historical knowledge is `canonical-entity-as-of`). Replacement text: design §4.4.
  - `docs/superpowers/specs/2026-11-25-belief-validity-window-design.md`, whole: goals 1-2
    and the "Decided with the user" note are superseded (`close_valid_to_op` is deleted,
    the supersession clause leaves `believed-at`, and a same-instant supersede is applied
    as a correction instead of minting the empty window `[t, t)`). Its legacy-database
    reasoning is replaced by design §7.2's L1-L5 mapping.
  - `INVARIANTS.md` invariant 6: the "verify against" anchors (`mem_types.tql` belief
    `valid-from`/`valid-to`; `mem_functions.tql` `believed-at`) and the T5 caveat (closed
    for identity by D-BT11). Replacement wording: "Bitemporal is substrate: episodes carry
    `event-time`/`ingest-time`. Beliefs carry `belief-validity` intervals on two axes:
    world time `[valid-from, valid-to)` and system time `[recorded-from, recorded-to)`. A
    committed world-time interval is immutable; only `recorded-to` closes (6a).
    `believed-at(vt)` and `believed-as-of(vt, tt)` are substrate capabilities, and recorded
    time is host-stamped (invariant 2)."
  - `INVARIANTS.md` invariant 2 and OP-1: their wording extends to system-time stamps from
    the host write clock: "run identity (`run_id`, `actor`, `source`, `occurred_at`) and
    every system-time stamp are host-minted; the sandbox can't forge or omit them".
  - `INVARIANTS.md` OP-4 now reads: a belief owns its embedding while it is currently
    believed to hold now or later; on a supersede effective now, ownership transfers to the
    successor (design §5.4).
  - **OP-7, new** (OP-6 is the Build/CI row), writer-enforced and inheriting invariant 2's
    contingency: currently believed intervals of one belief never overlap. Read it as an
    addition to the OP table's writer-enforced list.
