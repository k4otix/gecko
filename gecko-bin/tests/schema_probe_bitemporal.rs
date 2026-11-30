//! Live-TypeDB probes for the bitemporal `belief` redesign
//! (`docs/superpowers/specs/2026-11-30-belief-bitemporal-design.md`, §6), against a
//! throwaway database holding the core and mem schemas.
//!
//! Each test asserts the behavior observed on TypeDB 3.15.0 and is named for it; the
//! verdicts are logged in `docs/refactor/TYPEDB-NOTES.md`. The probes hand-author raw
//! TypeQL, bypassing the Rust writers.
//!
//! Needs the multi-thread runtime the TypeDB driver expects.

use futures_util::StreamExt;
use gecko_engine::db::run_graph_writes;
use gecko_engine::extension::GeckoExtension;
use mem_gecko::MemGecko;
use typedb_driver::Transaction;
use typedb_driver::answer::QueryAnswer;

mod common;
#[path = "common/provenance.rs"]
mod provenance;
use common::TestDb;

const CORE_SCHEMA: &str = include_str!("../../core/gecko-engine/schema/core_schema.tql");
const PRE_CORE: &str = include_str!("fixtures/schemas_pre_tightening/core_schema.tql");
const PRE_MEM_TYPES: &str = include_str!("fixtures/schemas_pre_tightening/mem_types.tql");
const PRE_MEM_FUNCTIONS: &str = include_str!("fixtures/schemas_pre_tightening/mem_functions.tql");

/// Spec §2.3: the interval relation, with `belief`'s `plays` at `@card(1..)`.
const VALIDITY_TYPES: &str = r#"define
  attribute recorded-from value datetime;
  attribute recorded-to   value datetime;

  relation belief-validity @doc("One interval of a belief's bitemporal history: the belief held over world time [valid-from, valid-to) according to what the system recorded over [recorded-from, recorded-to); a committed interval is never changed except to close recorded-to."),
      relates subject @card(1) @doc("The belief this interval belongs to."),
      owns valid-from    @card(1),
      owns valid-to      @card(0..1),
      owns recorded-from @card(1),
      owns recorded-to   @card(0..1);

  belief plays belief-validity:subject @card(1..);
"#;

/// Spec §4.1: the two substrate predicates.
const VALIDITY_PREDICATES: &str = r#"
  fun holds-at($b: belief, $vt: datetime) -> boolean @doc("True iff belief $b has a currently believed interval whose half-open world-time window [valid-from, valid-to) contains $vt."):
      match
          $v isa belief-validity, links (subject: $b), has valid-from $vf;
          $vf <= $vt;
          not { $v has valid-to $vto; $vto <= $vt; };
          not { $v has recorded-to $rt; };
      return check;

  fun held-as-of($b: belief, $vt: datetime, $tt: datetime) -> boolean @doc("True iff, as recorded at system time $tt, belief $b held at world time $vt: an interval of $b contains $vt in [valid-from, valid-to) and $tt in [recorded-from, recorded-to)."):
      match
          $v isa belief-validity, links (subject: $b), has valid-from $vf, has recorded-from $rf;
          $vf <= $vt;
          not { $v has valid-to $vto; $vto <= $vt; };
          $rf <= $tt;
          not { $v has recorded-to $rt; $rt <= $tt; };
      return check;
"#;

/// Spec §4.2 and §4.3: `believed-at` and `gate` over `holds-at`.
const REDEFINED_READS: &str = r#"redefine
  fun believed-at($vt: datetime) -> { belief } @doc("The beliefs currently believed to hold at world time $vt; belief-state is not read."):
      match $b isa belief; true == holds-at($b, $vt);
      return { $b };

  fun gate($n: belief, $agent: agent, $now: datetime) -> boolean @doc("Access predicate for present-state recall: true iff belief $n is currently believed to hold at $now and is visible to $agent."):
      match
          $n isa belief;
          true == holds-at($n, $now);
          true == visible-to($n, $agent);
      return check;
"#;

/// Spec §4.4: `canonical-step-at` over `holds-at`.
const REDEFINED_CANONICAL_STEP_AT: &str = r#"redefine
  fun canonical-step-at($rec: concept, $t: datetime) -> { concept } @doc("The source records a provable resolution belief currently believed to hold at world time $t resolves $rec directly to, in either record role."):
      match
          $res isa resolution;
          true == holds-at($res, $t);
          true == provably-derived($res);
          { resolves (resolution-belief: $res, record-a: $rec, record-b: $other); }
          or { resolves (resolution-belief: $res, record-a: $other, record-b: $rec); };
      return { $other };
"#;

/// The pre-tightening schema has no `canonical-step-at`; its `canonical-entity-at`
/// reads `resolution`'s window inline, so it is redefined over `holds-at` instead.
const PRE_REDEFINED_CANONICAL_ENTITY_AT: &str = r#"redefine
  fun canonical-entity-at($rec: concept, $t: datetime) -> { concept } @doc("Transitive closure of source records resolved to the same entity as $rec as of time $t, following provable resolution beliefs currently believed to hold at $t."):
      match
          {
              $res isa resolution;
              true == holds-at($res, $t);
              (derived: $res, source: $src) isa derivation, has derivation-method $dm;
              { $dm == "type-join"; } or { $dm == "cardinality"; } or { $dm == "functional-dependency"; };
              { (resolution-belief: $res, record-a: $rec, record-b: $other) isa resolves; }
              or
              { (resolution-belief: $res, record-a: $other, record-b: $rec) isa resolves; };
          } or {
              $res2 isa resolution;
              true == holds-at($res2, $t);
              (derived: $res2, source: $src2) isa derivation, has derivation-method $dm2;
              { $dm2 == "type-join"; } or { $dm2 == "cardinality"; } or { $dm2 == "functional-dependency"; };
              { (resolution-belief: $res2, record-a: $rec, record-b: $mid) isa resolves; }
              or
              { (resolution-belief: $res2, record-a: $mid, record-b: $rec) isa resolves; };
              let $other in canonical-entity-at($mid, $t);
          };
      return { $other };
"#;

/// Applies the shipped core and mem schemas.
async fn shipped_schema(db: &TestDb) {
    let mut router = db.router();
    router
        .apply_schema(CORE_SCHEMA)
        .await
        .expect("core schema applies");
    router
        .apply_schema(MemGecko::new().schema())
        .await
        .expect("mem schema applies");
}

/// Applies the frozen pre-tightening core and mem schemas (`belief owns valid-from
/// @card(0..1)`).
async fn pre_tightening_schema(db: &TestDb) {
    let mut router = db.router();
    router
        .apply_schema(PRE_CORE)
        .await
        .expect("pre-tightening core");
    let functions = PRE_MEM_FUNCTIONS
        .trim_start()
        .strip_prefix("define")
        .expect("the functions fragment starts with define");
    router
        .apply_schema(&format!("{}\n{functions}", PRE_MEM_TYPES.trim_end()))
        .await
        .expect("pre-tightening mem");
}

/// Drains an answer and returns its row count, surfacing a mid-stream error.
async fn count_rows(answer: QueryAnswer) -> usize {
    assert!(answer.is_row_stream(), "expected a row stream");
    let mut rows = answer.into_rows();
    let mut n = 0;
    while let Some(item) = rows.next().await {
        item.expect("row stream item");
        n += 1;
    }
    n
}

/// Runs a query inside `tx` and returns the number of answer rows.
async fn rows_of(tx: &Transaction, query: &str) -> usize {
    let answer = tx
        .query(query)
        .await
        .unwrap_or_else(|e| panic!("query failed: {e}\n{query}"));
    count_rows(answer).await
}

/// Inserts, in one committed transaction under today's schema, a belief with the
/// ownership and source-link it needs, `valid-from` and, when given, `valid-to`.
async fn seed_legacy_belief(db: &TestDb, id: &str, valid_from: &str, valid_to: Option<&str>) {
    let mut router = db.router();
    let tx = router.begin_write().await.expect("write tx");
    let to = valid_to
        .map(|t| format!(", has valid-to {t}"))
        .unwrap_or_default();
    tx.query(&format!(
        "insert $b isa belief, has concept-id \"{id}\", has belief-state \"asserted\", \
         has valid-from {valid_from}{to};"
    ))
    .await
    .expect("insert belief");
    run_graph_writes(&tx, &provenance::seed_provenance())
        .await
        .expect("seed provenance");
    tx.commit().await.expect("commit seed");
}

/// A query inserting the `belief-validity` row of belief `id` (spec §2.3).
fn validity_row(id: &str, vf: &str, vt: Option<&str>, rf: &str) -> String {
    let to = vt
        .map(|t| format!(", has valid-to {t}"))
        .unwrap_or_default();
    format!(
        "match $b isa belief, has concept-id \"{id}\"; \
         insert belief-validity (subject: $b), has valid-from {vf}{to}, has recorded-from {rf};"
    )
}

/// The introspected schema export.
async fn schema_export(db: &TestDb) -> String {
    db.router().database_schema().await.expect("schema export")
}

/// The statement of `export` that starts with `head`, up to the `;` that ends a line.
fn statement<'a>(export: &'a str, head: &str) -> &'a str {
    let start = export
        .find(head)
        .unwrap_or_else(|| panic!("`{head}` not in export:\n{export}"));
    let end = export[start..]
        .find(";\n")
        .unwrap_or_else(|| panic!("`{head}` has no terminator"))
        + start;
    &export[start..=end]
}

// ══════════════════════════════════════════════════════════════════════════════
// Schema shape
// ══════════════════════════════════════════════════════════════════════════════

/// `belief plays belief-validity:subject @card(1..)` defines, and a belief with no
/// row is refused only when the transaction commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn belief_validity_plays_card_is_checked_at_commit() {
    let db = TestDb::new("probe_bt_card");
    shipped_schema(&db).await;
    let mut router = db.router();

    // Define and a row-less belief in one schema transaction.
    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(&format!("{VALIDITY_TYPES}{VALIDITY_PREDICATES}"))
        .await
        .expect("§2.3 defines");
    let insert = tx
        .query(
            "insert $b isa belief, has concept-id \"no-row\", has belief-state \"asserted\", \
             has valid-from 2026-01-01T00:00:00;",
        )
        .await;
    insert.expect("the insert itself is not refused by the schema transaction");
    run_graph_writes(&tx, &provenance::seed_provenance())
        .await
        .expect("seed provenance");
    let err = tx
        .commit()
        .await
        .expect_err("a belief with no belief-validity row must fail the commit");
    let msg = err.to_string();
    assert!(
        msg.contains("belief-validity"),
        "error names the type: {msg}"
    );
}

/// The same `define` and a belief with a row commit in one schema transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn belief_validity_plays_card_accepts_a_belief_with_a_row() {
    let db = TestDb::new("probe_bt_card_ok");
    shipped_schema(&db).await;
    let mut router = db.router();

    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(&format!("{VALIDITY_TYPES}{VALIDITY_PREDICATES}"))
        .await
        .expect("§2.3 defines");
    tx.query(
        "insert $b isa belief, has concept-id \"with-row\", has belief-state \"asserted\", \
         has valid-from 2026-01-01T00:00:00;",
    )
    .await
    .expect("insert belief");
    rows_of(
        &tx,
        &validity_row(
            "with-row",
            "2026-01-01T00:00:00",
            None,
            "2026-01-01T00:00:00",
        ),
    )
    .await;
    run_graph_writes(&tx, &provenance::seed_provenance())
        .await
        .expect("seed provenance");
    tx.commit().await.expect("the commit succeeds with a row");
}

/// A schema transaction takes `define`, then a `match … insert` backfill, then commits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn define_then_backfill_commits_in_one_schema_transaction() {
    let db = TestDb::new("probe_bt_backfill");
    shipped_schema(&db).await;
    seed_legacy_belief(&db, "legacy", "2026-01-01T00:00:00", None).await;
    let mut router = db.router();

    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(&format!("{VALIDITY_TYPES}{VALIDITY_PREDICATES}"))
        .await
        .expect("§2.3 defines");
    let n = rows_of(
        &tx,
        "match $b isa belief, has valid-from $vf; \
         insert belief-validity (subject: $b), has $vf, has recorded-from 2026-01-01T00:00:00;",
    )
    .await;
    assert_eq!(n, 1, "one legacy belief backfilled");
    tx.commit()
        .await
        .expect("define and backfill commit together");
}

/// Runs the full upgrade in one schema transaction over `db` and checks its result.
async fn upgrade_in_one_schema_transaction(db: &TestDb, identity_reads: &str) {
    let mut router = db.router();
    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(&format!("{VALIDITY_TYPES}{VALIDITY_PREDICATES}"))
        .await
        .expect("§2.3 defines");
    let n = rows_of(
        &tx,
        "match $b isa belief, has valid-from $vf; \
         insert belief-validity (subject: $b), has $vf, has recorded-from 2026-01-01T00:00:00;",
    )
    .await;
    assert_eq!(n, 2, "two legacy beliefs backfilled");
    rows_of(
        &tx,
        "match $b isa belief, has valid-to $vt; \
         $v isa belief-validity, links (subject: $b); \
         insert $v has $vt;",
    )
    .await;
    tx.query(REDEFINED_READS)
        .await
        .expect("believed-at and gate redefine");
    tx.query(identity_reads)
        .await
        .expect("the identity read redefines");
    rows_of(
        &tx,
        "match $b isa belief, has valid-to $vt; delete has $vt of $b;",
    )
    .await;
    tx.query("undefine owns valid-to from belief;")
        .await
        .expect("undefine owns valid-to");
    rows_of(
        &tx,
        "match $b isa belief, has valid-from $vf; delete has $vf of $b;",
    )
    .await;
    tx.query("undefine owns valid-from from belief;")
        .await
        .expect("undefine owns valid-from");
    tx.commit().await.expect("the whole upgrade commits");
}

/// Asserts the export has `belief-validity` owning both attributes and `belief` neither;
/// `other_owners` counts the other types that own each attribute.
async fn assert_ownership_moved(db: &TestDb, other_owners: usize) {
    let export = schema_export(db).await;
    let belief = statement(&export, "entity belief,");
    let validity = statement(&export, "relation belief-validity");
    assert!(
        !belief.contains("owns valid-from") && !belief.contains("owns valid-to"),
        "belief still owns a validity attribute: {belief}"
    );
    assert_eq!(
        export.matches("owns valid-from").count(),
        1 + other_owners,
        "belief-validity owns valid-from, and no belief type does"
    );
    assert_eq!(
        export.matches("owns valid-to").count(),
        1 + other_owners,
        "belief-validity owns valid-to, and no belief type does"
    );
    assert!(validity.contains("owns valid-from") && validity.contains("owns valid-to"));
}

/// `define`, a backfill, the three function redefines and the two `undefine owns`
/// share one schema transaction, over today's shipped schema.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ownership_removal_after_define_commits_in_one_schema_transaction() {
    let db = TestDb::new("probe_bt_undefine");
    shipped_schema(&db).await;
    seed_legacy_belief(&db, "open", "2026-01-01T00:00:00", None).await;
    seed_legacy_belief(
        &db,
        "closed",
        "2026-01-01T00:00:00",
        Some("2026-02-01T00:00:00"),
    )
    .await;
    upgrade_in_one_schema_transaction(&db, REDEFINED_CANONICAL_STEP_AT).await;
    assert_ownership_moved(&db, 0).await;
    let ids = read_ids(&db).await;
    assert_eq!(ids, vec!["closed", "open"]);
}

/// The same upgrade over the pre-tightening schema, which stores `@card(0..1)`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ownership_removal_commits_over_the_pre_tightening_schema() {
    let db = TestDb::new("probe_bt_undefine_pre");
    pre_tightening_schema(&db).await;
    seed_legacy_belief(&db, "open", "2026-01-01T00:00:00", None).await;
    seed_legacy_belief(
        &db,
        "closed",
        "2026-01-01T00:00:00",
        Some("2026-02-01T00:00:00"),
    )
    .await;
    upgrade_in_one_schema_transaction(&db, PRE_REDEFINED_CANONICAL_ENTITY_AT).await;
    // `population-member` owns both attributes in the pre-tightening mem schema.
    assert_ownership_moved(&db, 1).await;
}

/// The belief concept ids that hold a `belief-validity` row.
async fn read_ids(db: &TestDb) -> Vec<String> {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx
        .query(
            "match $b isa belief, has concept-id $id; \
             belief-validity (subject: $b); select $id; sort $id;",
        )
        .await
        .expect("read query");
    let mut rows = answer.into_rows();
    let mut out = Vec::new();
    while let Some(item) = rows.next().await {
        let row = item.expect("row stream item");
        out.push(
            row.get("id")
                .expect("column present")
                .expect("column bound")
                .try_get_string()
                .expect("string")
                .to_string(),
        );
    }
    out
}

/// `undefine owns` while beliefs still hold the attribute is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ownership_removal_before_the_deletes_is_refused() {
    let db = TestDb::new("probe_bt_undefine_early");
    shipped_schema(&db).await;
    seed_legacy_belief(
        &db,
        "open",
        "2026-01-01T00:00:00",
        Some("2026-02-01T00:00:00"),
    )
    .await;
    let mut router = db.router();

    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(&format!("{VALIDITY_TYPES}{VALIDITY_PREDICATES}"))
        .await
        .expect("§2.3 defines");
    tx.query(REDEFINED_READS)
        .await
        .expect("believed-at and gate redefine");
    tx.query(REDEFINED_CANONICAL_STEP_AT)
        .await
        .expect("canonical-step-at redefines");
    let refused = tx.query("undefine owns valid-to from belief;").await;
    let err = refused.expect_err("undefine owns with instances present is refused");
    assert!(
        err.to_string().contains("[SVL51]"),
        "refused with SVL51 while instances hold the attribute: {err}"
    );
}
