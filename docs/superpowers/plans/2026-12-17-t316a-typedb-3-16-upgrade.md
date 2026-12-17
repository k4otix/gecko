# T316a: TypeDB 3.16 Upgrade Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Move every TypeDB pin to server `3.16.0-rc1` / driver `=3.16.0-rc0` and carry a
`vector(N, "float32")` value through the graph seam and the runtime's JSON encoders, with
no HNSW change.

**Architecture:** The driver and server bump together (the 3.16 driver refuses a 3.15
server). `GraphValue::Vector(Vec<f32>)` joins the neutral value enum and maps to the
driver's `Value::Vector` at `graph_store::entry`. Both runtime encoders (`encode_value`
for rows, `value_json` for fetch documents) encode a vector the same way. `validate_vector`
refuses a zero-norm vector. `doctor` learns to order `-rcN` pre-releases.

**Tech Stack:** Rust, `typedb-driver 3.16.0-rc0`, TypeDB `3.16.0-rc1`, cargo-nextest.

**Spec:** `docs/superpowers/specs/2026-12-17-t316a-typedb-3-16-upgrade-design.md`
(spec review approved in round 2, `.superpowers/sdd/T316a/review-spec-r2.md`).

## Global Constraints

- Server `3.16.0-rc1`, driver `typedb-driver = "=3.16.0-rc0"`, in every pin site at once.
- Rc1 archive SHA-256s (computed from the downloads on 2026-12-17; they match Cloudsmith's
  API):
  - `mac-arm64`: `10cb3ccb0d4b6e5b47ac60f3c28b7d487294ae94dd0057fae61c51b1a195db28`
  - `mac-x86_64`: `ae664d4533491415e38962145b04bd8abc4113a00618b004cad6f10b7c3158f1`
  - `linux-arm64`: `d94d38d350c04cc214cfba7ef2c051a55ac95d754f07e1f887c99b1905c7856d`
  - `linux-x86_64`: `b72a334e9bf4114318038cd8bbb706ace9488fd47600fbe36f212be084f5d87f`
- No HNSW, recall, belief-schema or `gecko-server` contract change. `openapi.json` must be
  unchanged (`just openapi` produces no diff).
- `Params::vector` and `GraphReader::read_until` are **not** added (T316b).
- Do not edit ratified/historical docs (`SPEC-W5.md`, `LEDGER-HISTORY.md`, landed
  specs/plans), frozen fixtures, or `openwiki/`.
- All TQL in new code is parameterized (`given`). The tests define their own throwaway
  database and delete it. Never touch the database named `gecko`.
- Suite: `cargo nextest run --workspace --exclude js-sandbox --no-default-features --features cyber -j 1`.
- Comments are greenfield (CLAUDE.md). Stage named paths only.

## Review Focus

1. **A fetch over a vector attribute with a non-finite component.** It must return
   `"NaN"`/`"Infinity"` strings exactly as the row path does. Without Task 2, the driver's
   encoding silently turns each one into `null`. Pinned in Task 2's unit test.
2. **An older `gecko` binary against the new data dir.** `gecko up` after a pin change
   finds :1729 held by the old version. README's upgrade note (Task 6) states the order.
   No code test, because the design accepts the doc-only fix.
3. **A vector as a belief-edge player key.** It must be `InvalidInput` naming the role,
   never a raw TypeDB syntax error. Pinned in Task 4.
4. **A `doctor` run against a GA `3.16.0` server once it ships.** It must `Warn`, not
   `Fail`. Pinned in Task 3.
5. **A zero-norm query vector reaching TypeDB.** The server refuses it (`COR33`), and
   gecko's own `validate_vector` refuses it first. Pinned in Task 4 (server) and Task 5
   (gecko).

---

### Task 0: Local 3.16 server

**Files:** none.

- [ ] **Step 1:** Confirm nothing listens on :1729 (`lsof -nP -iTCP:1729 -sTCP:LISTEN`
  prints nothing). The user's 3.15 server was stopped on 2026-12-17.
- [ ] **Step 2:** After Task 1's pin change builds, run
  `cargo run -p gecko-bin --no-default-features -- up`. Expected: it downloads
  `3.16.0-rc1`, verifies the SHA-256 and reports ready on :1729. This session starts that
  server, so this session may stop it.
  - The spike ran rc1 only in Docker, so the native launch flags at `orchestrator.rs:15-24`
    are untested on rc1. If launch fails, compare them with the rc1 server binary's
    `--help`, and fix the flags as part of Task 1, recording a `Ruling:`.
- [ ] **Step 3:** Run `cargo run -p gecko-bin --no-default-features -- doctor`, and record
  the server version string it reports in the progress file. Expected: `3.16.0-rc1`. If it
  differs, stop: the pin and Task 3's parse must agree with what the server reports.

### Task 1: Bump every pin together

**Files:**
- Modify: `Cargo.toml:43-46` (the pin and its "3.15 line" comment), `Cargo.lock`,
  `fuzz/Cargo.lock`
- Modify: `gecko-runtime/src/orchestrator.rs:15` (comment), `:34`, `:249-260`, `:1400-1404`
- Modify: `gecko-runtime/src/ops/query.rs:127-148` (`encode_value`, forced by the new enum
  variant)
- Modify: `gecko-bin/tests/orchestrator_test.rs:133`,
  `gecko-runtime/src/ops/lifecycle.rs:970-995`,
  `gecko-server/src/openapi/contract_tests.rs:2663,2921,2925`
- Modify: `docker-compose.yml:17-19`, `.github/workflows/ci.yml:131`,
  `.github/workflows/model-integration.yml:47`, `.github/dependabot.yml:16-17`

**Interfaces:**
- Produces: `PINNED_TYPEDB == "3.16.0-rc1"`, and the arm
  `Value::Vector(v) => Json::Array(...)` in `encode_value`.

- [ ] **Step 1:** Set `typedb-driver = "=3.16.0-rc0"` in `Cargo.toml`, and rewrite the
  comment above it to say the driver is pinned exactly to the RC that matches the server
  (`3.16.0-rc1` in CI and `gecko up`). Run `cargo update -p typedb-driver` and
  `(cd fuzz && cargo update -p typedb-driver)`. Expected: both lockfiles show
  `typedb-driver` **and** `typedb-protocol` at `3.16.0-rc0` (the latter currently sits at
  `fuzz/Cargo.lock:2998`).
- [ ] **Step 2:** `cargo build --no-default-features`. Expected: it fails on the
  non-exhaustive `match` in `encode_value` (`Value::Vector`). Any other error is new
  information: record it in the SDD progress file before fixing it.
- [ ] **Step 3:** Add the `encode_value` arm. A vector becomes a JSON array. Each
  component goes through the same finite/`"NaN"`/`"Infinity"`/`"-Infinity"` rule as
  `Value::Double`, widened with `f64::from`. Factor the double rule into
  `fn encode_double(d: f64) -> Json` so both arms share it. Update the doc comment to name
  vectors.
  - Before writing the arm, add two cases to the table in
    `concept_value_encodes_all_value_variants_including_non_finite_double_and_struct`
    (`query.rs:545`): `Value::Vector(vec![1.0, -0.25])` → `json!([1.0, -0.25])`, and
    `Value::Vector(vec![0.5, f32::NAN, f32::INFINITY, f32::NEG_INFINITY])` →
    `json!([0.5, "NaN", "Infinity", "-Infinity"])`.
  - With a placeholder arm (`Value::Vector(_) => Json::Null`), run the test and watch it
    FAIL. Then write the real arm and watch it pass.
- [ ] **Step 4:** Set `PINNED_TYPEDB = "3.16.0-rc1"`. Replace the four `pinned_sha256`
  arms with the rc1 digests from Global Constraints, as the only arms: the 3.15 ones are
  dropped. Rewrite the `:15` comment to say the launch invocation is verified against the
  3.16.0-rc1 server. Task 0 step 2 verifies it.
- [ ] **Step 5:** The pin-guard test `pinned_version_is_3_15_0` (`orchestrator.rs:1400`)
  is renamed `pinned_version_is_3_16_0_rc1`, and its assert becomes
  `assert_eq!(PINNED_TYPEDB, "3.16.0-rc1")`, keeping the literal.
  `orchestrator_test.rs:133` uses `.join(PINNED_TYPEDB)`, importing it from
  `gecko_runtime::orchestrator`. The `lifecycle.rs` and `contract_tests.rs` fixtures use
  `"3.16.0-rc1"`, or `PINNED_TYPEDB` where the crate can see it.
- [ ] **Step 6:** Set `docker-compose.yml` to `image: typedb/typedb:3.16.0-rc1` and make
  its comment name `3.16.0-rc1`. Make the same image change in both workflows. Change
  `.github/dependabot.yml` to
  `update-types: ["version-update:semver-patch", "version-update:semver-minor", "version-update:semver-major"]`,
  with the comment noting that an RC pin makes even a patch bump unpaired.
- [ ] **Step 7:** Run Task 0 steps 2-3 (`gecko up`, then `doctor`'s version string). Then run the suite (Global
  Constraints). Expected: all pass. Any failure is a 3.16 behaviour change: record it
  under `Ruling:` and fix it, or stop and ask if it changes semantics.
- [ ] **Step 8:** `just lint`, then commit:
  `git add Cargo.toml Cargo.lock fuzz/Cargo.lock gecko-runtime/src/orchestrator.rs gecko-runtime/src/ops/query.rs gecko-runtime/src/ops/lifecycle.rs gecko-bin/tests/orchestrator_test.rs gecko-server/src/openapi/contract_tests.rs docker-compose.yml .github/workflows/ci.yml .github/workflows/model-integration.yml .github/dependabot.yml`
  with message `feat(t316a): pin TypeDB 3.16.0-rc1 and driver 3.16.0-rc0`.

### Task 2: Fetch documents encode vectors like rows

**Files:**
- Modify: `gecko-runtime/src/ops/query.rs:306-318` (`value_json`), tests in the
  `mod tests` at `:500`

**Interfaces:**
- Consumes: `encode_value` with its vector arm (Task 1).

- [ ] **Step 1: Write the failing test** `document_json_encodes_vectors_like_rows` next to
  `document_json_encodes_non_finite_doubles_like_rows`. It builds the vector
  `Value::Vector(vec![0.5, f32::NAN, f32::INFINITY, f32::NEG_INFINITY])` and asserts:
  - `encode_value(&v) == json!([0.5, "NaN", "Infinity", "-Infinity"])`;
  - `document_json(document(value_leaf(v.clone()))).unwrap() == encode_value(&v)`;
  - the same equality for `attribute_leaf("emb", v)`;
  - a finite `vec![1.0, -0.25]` is `json!([1.0, -0.25])` on both paths.
- [ ] **Step 2:** Run
  `cargo nextest run -p gecko-runtime --no-default-features document_json_encodes_vectors_like_rows`.
  Expected: FAIL on the non-finite assertions. The fetch path gives the driver's
  `[0.5, null, null, null]`. The `encode_value` and finite assertions already pass after
  Task 1: they guard the paths' agreement.
- [ ] **Step 3:** In `value_json`, route `Value::Vector(_)` with `Value::Double(_)` to
  `Ok(encode_value(&value))`. Update its doc comment.
- [ ] **Step 4:** Re-run. Expected: PASS.
- [ ] **Step 5:** Commit `gecko-runtime/src/ops/query.rs` with message
  `fix(t316a): fetch documents encode vectors like rows`.

### Task 3: `doctor` orders pre-releases

**Files:**
- Modify: `gecko-runtime/src/doctor.rs:271-303`, and the tests at `:612-638`

**Interfaces:**
- Produces: `enum Pre { Rc(u32), Release }` (private, with
  `#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]` in that variant order)
  and `fn parse_semver(v: &str) -> Option<(u32, u32, u32, Pre)>`.

- [ ] **Step 1: Write the failing tests.** Replace `parse_semver_tolerates_suffixes_and_short_forms`
  with `parse_semver_reads_rc_suffixes_and_refuses_others`:
  - `parse_semver("3.12.0") == Some((3, 12, 0, Pre::Release))`;
  - `"3.12"` → `Some((3, 12, 0, Pre::Release))`, and `"3"` → `Some((3, 0, 0, Pre::Release))`;
  - `"3.16.0-rc1"` → `Some((3, 16, 0, Pre::Rc(1)))`, and `"3.16.0-rc10"` → `Some((3, 16, 0, Pre::Rc(10)))`;
  - `"3.16.0-alpha1"`, `"3.16.0-rc"`, `"3.16.0-rcX"`, `"3.16.0-dev"`, `"3.16.0rc1"`
    (no dash) and `"nope"` → `None`.

  Add `version_status_orders_release_candidates`:
  - `version_status("3.16.0-rc1", "3.16.0-rc1") == Ok`;
  - `("3.16.0", "3.16.0-rc1") == Warn`, and `("3.16.0-rc2", "3.16.0-rc1") == Warn`;
  - `("3.16.0-rc10", "3.16.0-rc2") == Warn`;
  - `("3.16.0-rc1", "3.16.0") == Fail`, and `("3.15.0", "3.16.0-rc1") == Fail`;
  - `("3.16.0-alpha1", "3.16.0-rc1") == Fail`.

  The three existing `version_status_*` tests stay as they are.
- [ ] **Step 2:** Run `cargo nextest run -p gecko-runtime --no-default-features doctor::`.
  Expected: compile FAIL (`Pre` undefined).
- [ ] **Step 3:** Implement it. Split off an optional `-` suffix first. With no suffix it
  is `Release`. A suffix `rc<digits>` with at least one digit, and nothing after the
  digits, is `Rc(n)`. Anything else returns `None`. Each dotted component must be all
  digits, so `0rc1` is `None`. A missing minor or patch is still `0`. `version_status` keeps its
  body: tuple comparison now includes `Pre`.
- [ ] **Step 4:** Check that the version string recorded in Task 0 step 3 parses as
  `Some((3, 16, 0, Pre::Rc(1)))`, and that `gecko doctor`'s typedb check is now `OK`.
- [ ] **Step 5:** Re-run step 2. Expected: PASS.
- [ ] **Step 6:** Commit `gecko-runtime/src/doctor.rs` with message
  `fix(t316a): doctor orders release candidates before their release`.

### Task 4: `GraphValue::Vector` through the graph seam

**Files:**
- Modify: `core/gecko-extension-api/src/graph.rs:30-44`
- Modify: `core/gecko-engine/src/db/graph_store.rs:143-152` (`entry`)
- Modify: `core/mem-gecko/src/tql.rs:1343-1351` (`graph_value_type`) and its caller at `:1381`
- Modify: `core/mem-gecko/src/writer/edges.rs:258-268` (`shown`), `:315-337` (`validate_edge`)
- Test: `core/mem-gecko/src/writer/tests.rs` (beside the unknown-role test at `:1550`)
- Create: `gecko-runtime/tests/vector_value_test.rs` (Tier 2)

**Interfaces:**
- Produces: `GraphValue::Vector(Vec<f32>)`, documented as "a `vector(N, "float32")`
  value, bound in reads and writes alike". Its serde form is the derived one. The enum's
  doc comment (`graph.rs:25`, "Mirrors the driver's scalar value kinds") drops "scalar".
- Produces: `fn graph_value_type(v: &GraphValue) -> String`, where a vector is
  `vector(<len>, "float32")`.

- [ ] **Step 1: Write the failing unit test** `a_vector_player_key_is_refused` in
  `writer/tests.rs`. Copy the setup of the existing unknown-role refusal test. Supply a
  valid role whose key value is `GraphValue::Vector(vec![1.0, 0.0])`. Assert
  `EpistemicError::InvalidInput(msg)`, with `msg` containing the role name and `vector`.
- [ ] **Step 2: Write the failing Tier-2 tests** in `gecko-runtime/tests/vector_value_test.rs`.
  The setup follows `connection_test.rs`: a `unique("vec")` database, a `SharedConnection`
  on `127.0.0.1:1729`, and `RouterGraphStore::from_handle`. It applies the schema
  `define attribute emb, value vector(4, "float32") @index(hnsw:cosine); entity thing, owns emb, owns name @key; attribute name, value string;`,
  and deletes the database on drop (same guard as `memory_test.rs`).
  - `a_vector_written_through_given_reads_back_exactly`:
    - Write `GraphWrite { query: "given $n: string, $v: vector(4, \"float32\"); insert $t isa thing, has name == $n, has emb == $v;", vars: ["n","v"], rows: [[String("a"), Vector(vec![0.5, -0.25, 1.0, 0.125])]], expect_rows: Some(1) }`.
    - `store.read("match $t isa thing, has emb $e; fetch { \"e\": $e };", &[], &[])` returns one document whose `e` is `[0.5, -0.25, 1.0, 0.125]`.
  - `a_zero_query_vector_is_refused_by_the_server`:
    - First insert the row from the previous test, so the index is not empty. The spike
      saw `COR33` only on a populated index.
    - `store.read` of `given $q: vector(4, "float32"); match let $e, $s in cosine_similarity_search(emb, $q, 0.0); fetch { "s": $s };` with `$q = [0.0; 4]` is an `Err`.
    - Its message contains `COR33`. If 3.16 reports another code, record it in the
      progress file and assert that code.
  - `runtime_rows_and_documents_agree_on_a_stored_vector`:
    - After the same insert, `GeckoRuntime::database(name).query(...)` runs
      `match $t isa thing, has emb $e;` (rows) and
      `match $t isa thing, has emb $e; fetch { "e": $e };` (documents).
    - The row's `e` attribute value and the document's `e` are both
      `json!([0.5, -0.25, 1.0, 0.125])`.
- [ ] **Step 3:** Run the unit test (`cargo nextest run -p mem-gecko --no-default-features a_vector_player_key_is_refused`)
  and the Tier-2 file (`cargo nextest run -p gecko-runtime --no-default-features --test vector_value_test -j 1`).
  Expected: both fail to compile (`GraphValue::Vector` undefined).
- [ ] **Step 4:** Implement the plumbing, without the refusal:
  - the `GraphValue::Vector` variant;
  - `entry`: `GraphValue::Vector(v) => Value::Vector(v.clone())`;
  - `graph_value_type` returning `String`, and its caller taking `&str` from it;
  - `shown`: `GraphValue::Vector(v) => format!("a vector({})", v.len())`.
- [ ] **Step 5:** Re-run step 3. Expected:
  - The three Tier-2 tests PASS. They are characterization tests: once the variant
    exists they cannot fail first. Label them so in their doc comments.
  - `a_vector_player_key_is_refused` FAILS behaviourally: the error is not
    `InvalidInput` naming the role.
- [ ] **Step 6:** In `validate_edge`, inside the role loop, refuse a `GraphValue::Vector`
  player value with `invalid(format!("role `{role}` key cannot be a vector"))`. Re-run.
  Expected: PASS. Then
  `cargo build --workspace --exclude js-sandbox --no-default-features --features cyber`.
  Expected: no other exhaustive match on `GraphValue` breaks. If one does, add its arm the
  same way and list the file in the commit.
- [ ] **Step 7:** Commit the five files and the new test with message
  `feat(t316a): GraphValue::Vector through the graph seam`.

### Task 5: `validate_vector` refuses a zero-norm vector

**Files:**
- Modify: `core/gecko-semantic-index/src/index.rs:105-145` (`validate_vector`), `:1236-1240`
  (`a_zero_vector_is_accepted` and its doc comment, which wrongly says the stub embedder
  yields a zero vector), `:1301-1320` (`valid_vector`, `invalid_vector`), `:1366-1371`
  (`valid()` and its doc comment)
- Modify: `core/mem-gecko/tests/semantic_index_integration.rs:186,1017`

- [ ] **Step 1: Write the failing test.** Rename `a_zero_vector_is_accepted` to
  `a_zero_vector_is_refused`. It asserts that `upsert`, `upsert_many` and `query` each
  return `Err` for `[0.0; DIM]`, and that the index stays empty after the failed upsert.
  Move zero vectors from `valid_vector` to `invalid_vector`, so that `valid_vector` filters
  out a zero squared norm and `invalid_vector` can produce `vec![0.0; dim]`. `valid()`
  follows the new rule.
- [ ] **Step 2:** Run `cargo nextest run -p gecko-semantic-index --no-default-features`.
  Expected: `a_zero_vector_is_refused` FAILS, and so does the invalid-vector property.
- [ ] **Step 3:** In `validate_vector`, refuse `n2 == 0.0` with
  `"vector has zero norm; cosine distance is undefined"` (replacing the `n2 != 0.0 &&`
  carve-out). Update its doc comment.
- [ ] **Step 4:** Re-run. Expected: PASS.
- [ ] **Step 5:** Run
  `cargo nextest run -p mem-gecko --no-default-features --test semantic_index_integration -j 1`.
  Expected: the two tests that probe with `[0.0; DIM]` (`:186`, `:1017`) FAIL on the
  refused query.
- [ ] **Step 6:** Replace each probe with a unit vector
  (`let mut q = [0.0; DIM]; q[0] = 1.0;`). Each test keeps its assertion, since
  `HnswIndex::query` has no similarity cutoff. Re-run. Expected: PASS.
- [ ] **Step 7:** Commit both files with message
  `fix(t316a): validate_vector refuses a zero-norm vector`.

### Task 6: Re-checked 3.15 claims and docs

**Files:**
- Modify: `docs/refactor/TYPEDB-NOTES.md`, `docs/refactor/KNOWN-LIMITATIONS.md:599`,
  `CLAUDE.md:7,78`, `README.md:8,277` (plus the new upgrade note),
  `.agents/skills/spec-review/SKILL.md:26`, `verification/quint/README.md:192`,
  `verification/quint/sync_vs_beliefs.qnt:5`,
  `core/gecko-engine/src/db/required.rs:3`, `core/mem-gecko/src/reads/linked.rs:104`,
  `core/mem-gecko/tests/writer_reader_integration/concurrency.rs:503,517`,
  `gecko-bin/tests/cyber_stix_sync_test.rs:1663`, the two `query.rs` comments beginning
  "The 3.15 driver" (find them by content: Tasks 1-2 shift their lines),
  `docs/refactor/OWED-WORK-LEDGER.md` (standing rule "TypeDB 3.15 runs on …"; the D-BT7
  row's "TypeDB 3.15 also conflicts" claim, under the step 1/2 rule)
- Leave:
  - `KNOWN-LIMITATIONS.md:999` and the ledger's BT-diff timing row: 3.15 timings, kept as
    provenance;
  - the ledger's N26-pre and Next-up history prose;
  - `SPEC-W5.md`, `LEDGER-HISTORY.md`, `openwiki/`, and landed specs and plans.

- [ ] **Step 1: Behaviour pinned by a test.** After Task 1's green suite on rc1, the
  following claims hold on 3.16, and their text names `3.16.0-rc1`:
  - the concurrency regressions at `concurrency.rs:503,517` (`a_concept_delete_committed_before_a_racing_source_link`,
    `a_source_link_committed_before_a_racing_concept_delete`), which also back
    `sync_vs_beliefs.qnt:5` and `verification/quint/README.md:192`;
  - `cyber_stix_sync_test.rs:1663`.

  For each, confirm the named test is in the green run before editing.
- [ ] **Step 2: Behaviour with no pinning test.** Probe each on the rc1 server with a
  throwaway database (`typedb console` or a scratch test, not committed), and record the
  query and outcome in the progress file:
  - `required.rs:3`, "cannot query annotations": try a `match` that reads `@card`/`@key`
    off a type;
  - `linked.rs:104`, the `reduce … groupby` row shape.

  If either claim no longer holds, stop and report: a changed claim may change the code
  around it, which is outside T316a.
- [ ] **Step 3: Driver claims.** Fable checked these already. `Struct.fields` is still
  `pub(crate)` in rc0 (`concept/value.rs:703-705`), and `ValueStructNotImplemented` is
  still raised (`connection/network/proto/concept.rs:50`). The two comments only change
  "The 3.15 driver" to "The 3.16.0-rc0 driver".
- [ ] **Step 4: `TYPEDB-NOTES.md`.**
  - The header (lines 3-4) says that notes are re-checked on `3.16.0-rc1` where a test or
    probe pins them, and that a note dated "Observed on 3.15.0" with no pinning test keeps
    its provenance.
  - For each note that names a test (or whose behaviour a `grep` of the test suite finds
    pinned), add `re-checked on 3.16.0-rc1, 2026-12-<dd>`.
  - Notes on the probes cut at `8bf1131` (lines 161-188, `shipped_two_axis_reads_over_10k_beliefs`)
    stay as written.
  - Add one note: a vector attribute and a `given` vector bind as `vector(N, "float32")`,
    an insert needs `has emb == $v`, and a zero-norm query vector is refused (`COR33`).
    Cite `vector_value_test.rs`.
- [ ] **Step 5: Version mentions.** Update:
  - `CLAUDE.md:7,78`;
  - `README.md:8` (badge `3.16`) and `:277`;
  - `.agents/skills/spec-review/SKILL.md:26`;
  - `KNOWN-LIMITATIONS.md:599`, if its behaviour is pinned (step 1 rule), else keep it;
  - the ledger's standing rule, as "TypeDB 3.16.0-rc1 runs on `127.0.0.1:1729`".

  Add a README "Upgrading the pinned TypeDB" paragraph:
  - `gecko down` reads only the pinned version's pidfile, so stop the old server with the
    old binary (or the PID in `~/.cache/gecko/typedb/<old>/typedb.pid`) before running the
    new `gecko up`;
  - the new version starts on an empty data directory, and existing databases are rebuilt
    (D-ALPHA).
- [ ] **Step 6:** `just lint`, then commit the named files with message
  `docs(t316a): re-check 3.15 claims on 3.16.0-rc1`.

### Task 7: Close the item

**Files:**
- Modify: `docs/refactor/OWED-WORK-LEDGER.md`, `docs/refactor/KNOWN-LIMITATIONS.md`

- [ ] **Step 1:** `just openapi`, then `git diff --exit-code gecko-server/openapi.json`.
  Expected: no diff.
- [ ] **Step 2:** `just pre-review`, `just pre-review-it` (rc1 is on :1729), and
  `just pre-review-extra`. Expected: each exits 0. Check the exit code directly, never
  through a pipe.
- [ ] **Step 3:** `just test-counts -p gecko-runtime -p gecko-semantic-index -p mem-gecko -p gecko-engine`,
  and keep the output for the ledger row.
- [ ] **Step 4:** Move T316a's row to Landed since the review. It names the design doc,
  this plan, the pinning tests (from Tasks 2-5) and the counts from step 3. Update the
  ledger header's reconciled line. Record the pin in `KNOWN-LIMITATIONS.md` (TypeDB on a
  release candidate under D-ALPHA, and the upgrade order).
- [ ] **Step 5:** Commit both files with message `docs(t316a): limitations and ledger`.
