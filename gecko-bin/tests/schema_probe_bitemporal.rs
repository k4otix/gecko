//! Live-TypeDB probes for the bitemporal `belief` redesign
//! (`docs/superpowers/specs/2026-11-30-belief-bitemporal-design.md`, §6), against a
//! throwaway database holding the core schema and the mem schema as shipped before
//! `belief-validity`.
//!
//! Each test asserts the behavior observed on TypeDB 3.15.0 and is named for it; the
//! verdicts are logged in `docs/refactor/TYPEDB-NOTES.md`. The probes hand-author raw
//! TypeQL, bypassing the Rust writers.
//!
//! Needs the multi-thread runtime the TypeDB driver expects.

use futures_util::StreamExt;
use gecko_engine::db::run_graph_writes;
use typedb_driver::Transaction;
use typedb_driver::answer::QueryAnswer;
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

mod common;
#[path = "common/provenance.rs"]
mod provenance;
use common::TestDb;

const CORE_SCHEMA: &str = include_str!("../../core/gecko-engine/schema/core_schema.tql");
const PRE_CORE: &str = include_str!("fixtures/schemas_pre_tightening/core_schema.tql");
const PRE_MEM_TYPES: &str = include_str!("fixtures/schemas_pre_tightening/mem_types.tql");
const PRE_MEM_FUNCTIONS: &str = include_str!("fixtures/schemas_pre_tightening/mem_functions.tql");
const PRE_BT_MEM_TYPES: &str = include_str!("fixtures/schemas_pre_bitemporal/mem_types.tql");
const PRE_BT_MEM_FUNCTIONS: &str =
    include_str!("fixtures/schemas_pre_bitemporal/mem_functions.tql");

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
              $d1 isa derivation (derived: $res, source: $src), has derivation-method $dm;
              { $dm == "type-join"; } or { $dm == "cardinality"; } or { $dm == "functional-dependency"; };
              { resolves (resolution-belief: $res, record-a: $rec, record-b: $other); }
              or
              { resolves (resolution-belief: $res, record-a: $other, record-b: $rec); };
          } or {
              $res2 isa resolution;
              true == holds-at($res2, $t);
              $d2 isa derivation (derived: $res2, source: $src2), has derivation-method $dm2;
              { $dm2 == "type-join"; } or { $dm2 == "cardinality"; } or { $dm2 == "functional-dependency"; };
              { resolves (resolution-belief: $res2, record-a: $rec, record-b: $mid); }
              or
              { resolves (resolution-belief: $res2, record-a: $mid, record-b: $rec); };
              let $other in canonical-entity-at($mid, $t);
          };
      return { $other };
"#;

/// Applies the shipped core schema and the frozen mem schema from before
/// `belief-validity` (`belief owns valid-from @card(1)`, no intervals).
async fn pre_bitemporal_schema(db: &TestDb) {
    let mut router = db.router();
    router
        .apply_schema(CORE_SCHEMA)
        .await
        .expect("core schema applies");
    let functions = PRE_BT_MEM_FUNCTIONS
        .trim_start()
        .strip_prefix("define")
        .expect("the functions fragment starts with define");
    router
        .apply_schema(&format!("{}\n{functions}", PRE_BT_MEM_TYPES.trim_end()))
        .await
        .expect("pre-bitemporal mem schema applies");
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
    run_graph_writes(&tx, &provenance::seed_legacy_provenance())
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
    pre_bitemporal_schema(&db).await;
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
    run_graph_writes(&tx, &provenance::seed_legacy_provenance())
        .await
        .expect("seed provenance");
    let err = tx
        .commit()
        .await
        .expect_err("a belief with no belief-validity row must fail the commit");
    let msg = err.to_string();
    assert!(
        msg.contains("[CNT5]") && msg.contains("belief-validity"),
        "a [CNT5] cardinality error naming the type: {msg}"
    );
}

/// After the `define` commits, a plain write transaction inserting a belief with no
/// row is refused at commit with `[CNT5]`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn belief_validity_plays_card_is_checked_at_commit_in_a_write_transaction() {
    let db = TestDb::new("probe_bt_card_write");
    pre_bitemporal_schema(&db).await;
    let mut router = db.router();

    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(&format!("{VALIDITY_TYPES}{VALIDITY_PREDICATES}"))
        .await
        .expect("§2.3 defines");
    tx.commit().await.expect("the define commits");

    let tx = router.begin_write().await.expect("write tx");
    tx.query(
        "insert $b isa belief, has concept-id \"no-row\", has belief-state \"asserted\", \
         has valid-from 2026-01-01T00:00:00;",
    )
    .await
    .expect("the insert itself is not refused");
    run_graph_writes(&tx, &provenance::seed_legacy_provenance())
        .await
        .expect("seed provenance");
    let msg = tx
        .commit()
        .await
        .expect_err("a belief with no belief-validity row must fail the commit")
        .to_string();
    assert!(
        msg.contains("[CNT5]") && msg.contains("belief-validity"),
        "a [CNT5] cardinality error naming the type: {msg}"
    );
}

/// The same `define` and a belief with a row commit in one schema transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn belief_validity_plays_card_accepts_a_belief_with_a_row() {
    let db = TestDb::new("probe_bt_card_ok");
    pre_bitemporal_schema(&db).await;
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
    pre_bitemporal_schema(&db).await;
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
/// share one schema transaction, over the pre-bitemporal schema.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ownership_removal_after_define_commits_in_one_schema_transaction() {
    let db = TestDb::new("probe_bt_undefine");
    pre_bitemporal_schema(&db).await;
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
    pre_bitemporal_schema(&db).await;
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

// ══════════════════════════════════════════════════════════════════════════════
// Write pipeline and cross-attribute copy
// ══════════════════════════════════════════════════════════════════════════════

/// Spec §4.2: `held-since`, returning a datetime through `let $start = $vf;`.
const HELD_SINCE: &str = r#"define
  fun held-since($b: belief, $vt: datetime) -> datetime @doc("The valid-from of belief $b's currently believed interval that contains world time $vt."):
      match
          $v isa belief-validity, links (subject: $b), has valid-from $vf;
          $vf <= $vt;
          not { $v has valid-to $vto; $vto <= $vt; };
          not { $v has recorded-to $rt; };
          let $start = $vf;
      return first $start;
"#;

/// Spec §3.2 op 4.
const TRUNCATE: &str = r#"given $oid: string, $eff: datetime, $now: datetime;
match
  $o isa belief, has concept-id $oc; $oc == $oid;
  $v isa belief-validity, links (subject: $o), has valid-from $vf;
  not { $v has recorded-to $rt; };
  $vf < $eff;
  not { $v has valid-to $vto; $vto <= $eff; };
update $v has recorded-to == $now;
insert belief-validity (subject: $o), has $vf, has valid-to == $eff,
       has recorded-from == $now;"#;

/// A datetime parameter from `YYYY-MM-DDTHH:MM:SS`.
fn dt(text: &str) -> Value {
    Value::Datetime(
        chrono::NaiveDateTime::parse_from_str(text, "%Y-%m-%dT%H:%M:%S").expect("a datetime"),
    )
}

/// A one-row `given` over `(name, value)` pairs.
fn given_row(pairs: Vec<(&str, Value)>) -> GivenRows {
    let (names, values): (Vec<_>, Vec<_>) = pairs.into_iter().unzip();
    let mut given = GivenRows::new(names.into_iter().map(String::from).collect(), 1);
    given
        .push_row(values.into_iter().map(GivenRowEntry::Value).collect())
        .expect("given row");
    given
}

/// The pre-bitemporal schema upgraded in place to the §2.3 shape, with no data.
async fn bitemporal_schema(db: &TestDb) {
    pre_bitemporal_schema(db).await;
    let mut router = db.router();
    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(&format!("{VALIDITY_TYPES}{VALIDITY_PREDICATES}"))
        .await
        .expect("§2.3 defines");
    tx.query(REDEFINED_READS).await.expect("reads redefine");
    tx.query(REDEFINED_CANONICAL_STEP_AT)
        .await
        .expect("canonical-step-at redefines");
    tx.query("undefine owns valid-to from belief;")
        .await
        .expect("undefine valid-to");
    tx.query("undefine owns valid-from from belief;")
        .await
        .expect("undefine valid-from");
    tx.commit().await.expect("schema commits");
}

/// Commits a belief with one interval row, its ownership and its source-link.
async fn seed_belief(db: &TestDb, id: &str, vf: &str, vt: Option<&str>, rf: &str) {
    let mut router = db.router();
    let tx = router.begin_write().await.expect("write tx");
    tx.query(&format!(
        "insert $b isa belief, has concept-id \"{id}\", has belief-state \"asserted\";"
    ))
    .await
    .expect("insert belief");
    rows_of(&tx, &validity_row(id, vf, vt, rf)).await;
    let seed = provenance::seed_legacy_provenance();
    run_graph_writes(&tx, &seed).await.expect("seed provenance");
    tx.commit().await.expect("commit seed");
}

/// The number of rows a read-only query returns.
async fn count_read(db: &TestDb, query: &str) -> usize {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    rows_of(&tx, query).await
}

/// Runs a write in its own transaction and commits; returns the answer row count, or
/// the first error from the query or the commit.
async fn try_write(db: &TestDb, query: &str) -> Result<usize, String> {
    let mut router = db.router();
    let tx = router.begin_write().await.map_err(|e| e.to_string())?;
    let answer = tx.query(query).await.map_err(|e| e.to_string())?;
    let n = count_rows(answer).await;
    tx.commit().await.map_err(|e| e.to_string())?;
    Ok(n)
}

/// The `id` of each document a `fetch` returns, in order.
async fn fetch_ids(db: &TestDb, query: &str) -> Vec<String> {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx.query(query).await.expect("fetch query");
    assert!(answer.is_document_stream(), "fetch returns documents");
    let mut docs = answer.into_documents();
    let mut out = Vec::new();
    while let Some(item) = docs.next().await {
        let json: serde_json::Value =
            serde_json::from_str(&item.expect("document").into_json().to_string())
                .expect("document json");
        out.push(json["id"].as_str().expect("an id").to_string());
    }
    out
}

/// Spec §3.2 op 4 runs as one query: one answer row, the old row closed at `$now`, and
/// a new row ending at `$eff` that shares the old row's `valid-from`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn truncate_pipeline_commits_as_one_countable_query() {
    let db = TestDb::new("probe_bt_truncate");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "b1",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;

    let mut router = db.router();
    let tx = router.begin_write().await.expect("write tx");
    let given = given_row(vec![
        ("oid", Value::String("b1".into())),
        ("eff", dt("2026-02-15T00:00:00")),
        ("now", dt("2026-03-15T00:00:00")),
    ]);
    let answer = tx
        .query_with_rows(TRUNCATE, given)
        .await
        .expect("the truncate pipeline runs");
    assert_eq!(count_rows(answer).await, 1, "one answer row for one match");
    tx.commit().await.expect("the pipeline commits");

    let rows = "match $o isa belief, has concept-id \"b1\"; \
                $v isa belief-validity, links (subject: $o), has valid-from $vf; \
                $vf == 2026-01-01T00:00:00;";
    assert_eq!(
        count_read(&db, &format!("{rows} select $v;")).await,
        2,
        "the belief now has the old row and the truncated row"
    );
    assert_eq!(
        count_read(
            &db,
            &format!(
                "{rows} not {{ $v has valid-to $x; }}; \
                 $v has recorded-to $rt; $rt == 2026-03-15T00:00:00; select $v;"
            )
        )
        .await,
        1,
        "the old row has recorded-to == $now and still no valid-to"
    );
    assert_eq!(
        count_read(
            &db,
            &format!(
                "{rows} $v has valid-to $x; $x == 2026-02-15T00:00:00; \
                 $v has recorded-from $rf; $rf == 2026-03-15T00:00:00; \
                 not {{ $v has recorded-to $rt; }}; select $v;"
            )
        )
        .await,
        1,
        "the new row keeps valid-from, ends at $eff, starts recording at $now, and is open"
    );
}

/// `let $vf in held-since(…)` binds a datetime that sorts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_since_returns_a_sortable_value() {
    let db = TestDb::new("probe_bt_held_since");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "older",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;
    seed_belief(
        &db,
        "newer",
        "2026-02-01T00:00:00",
        None,
        "2026-02-01T00:00:00",
    )
    .await;
    let mut router = db.router();
    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(HELD_SINCE).await.expect("held-since defines");
    tx.commit().await.expect("held-since commits");

    let read = |order: &str| {
        format!(
            "match let $b in believed-at(2026-03-01T00:00:00); \
                   $b has concept-id $bid; \
                   let $vf in held-since($b, 2026-03-01T00:00:00); \
             sort $vf {order}; \
             fetch {{ \"id\": $bid }};"
        )
    };
    assert_eq!(
        fetch_ids(&db, &read("desc")).await,
        vec!["newer", "older"],
        "newest start first"
    );
    assert_eq!(
        fetch_ids(&db, &read("asc")).await,
        vec!["older", "newer"],
        "oldest start first"
    );
}

/// The copy forms a backfill could use, tried in the order the plan lists them. The
/// `sink` belief takes each attempt's row; `$vf` and `$ca` are matched attribute
/// instances.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_copies_across_attribute_types_in_a_backfill() {
    let db = TestDb::new("probe_bt_copy");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "src",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;
    seed_belief(
        &db,
        "sink",
        "2026-02-01T00:00:00",
        None,
        "2026-02-01T00:00:00",
    )
    .await;
    try_write(
        &db,
        "match $a isa belief, has concept-id \"src\"; $b isa belief, has concept-id \"sink\"; \
         insert $s isa supersession (superseded: $a, superseding: $b), \
                has created-at 2026-03-01T00:00:00;",
    )
    .await
    .expect("seed a supersession");

    let on_valid_from = "match $a isa belief, has concept-id \"src\"; \
         $v isa belief-validity, links (subject: $a), has valid-from $vf; \
         $k isa belief, has concept-id \"sink\"; ";
    let on_created_at = "match $a isa belief, has concept-id \"src\"; \
         $s isa supersession, links (superseded: $a), has created-at $ca; \
         $k isa belief, has concept-id \"sink\"; ";

    // 1. A matched `valid-from` instance written as `recorded-from` through `==`.
    let by_instance_value_form = try_write(
        &db,
        &format!(
            "{on_valid_from} insert belief-validity (subject: $k), has $vf, \
             has recorded-from == $vf;"
        ),
    )
    .await;
    // 1b. The same, as an instance.
    let by_instance_form = try_write(
        &db,
        &format!(
            "{on_valid_from} insert belief-validity (subject: $k), has $vf, has recorded-from $vf;"
        ),
    )
    .await;
    // 2. Through a `let` value binding.
    let by_let = try_write(
        &db,
        &format!(
            "{on_valid_from} let $x = $vf; insert belief-validity (subject: $k), has $vf, \
             has recorded-from == $x;"
        ),
    )
    .await;
    // 3. A supersession's `created-at` into `valid-to`, by each form.
    let created_at_instance_value_form = try_write(
        &db,
        &format!(
            "{on_created_at} insert belief-validity (subject: $k), \
             has valid-from 2026-01-01T00:00:00, has valid-to == $ca, \
             has recorded-from 2026-01-01T00:00:00;"
        ),
    )
    .await;
    let created_at_instance_form = try_write(
        &db,
        &format!(
            "{on_created_at} insert belief-validity (subject: $k), \
             has valid-from 2026-01-01T00:00:00, has valid-to $ca, \
             has recorded-from 2026-01-01T00:00:00;"
        ),
    )
    .await;
    let created_at_by_let = try_write(
        &db,
        &format!(
            "{on_created_at} let $x = $ca; insert belief-validity (subject: $k), \
             has valid-from 2026-01-01T00:00:00, has valid-to == $x, \
             has recorded-from 2026-01-01T00:00:00;"
        ),
    )
    .await;
    assert_eq!(
        by_instance_value_form,
        Ok(1),
        "`has recorded-from == $vf` copies"
    );
    assert_eq!(
        by_let,
        Ok(1),
        "`let $x = $vf; has recorded-from == $x` copies"
    );
    assert_eq!(
        created_at_instance_value_form,
        Ok(1),
        "`has valid-to == $ca` copies a created-at"
    );
    assert_eq!(
        created_at_by_let,
        Ok(1),
        "`let $x = $ca; has valid-to == $x` copies a created-at"
    );
    for refused in [&by_instance_form, &created_at_instance_form] {
        let err = refused.as_ref().expect_err("the instance form is refused");
        assert!(err.contains("[INF11]"), "refused at type inference: {err}");
    }

    let sink = "match $k isa belief, has concept-id \"sink\"; \
         $v isa belief-validity, links (subject: $k), ";
    assert_eq!(
        count_read(
            &db,
            &format!(
                "{sink} has recorded-from $rf; $rf == 2026-01-01T00:00:00; \
                 not {{ $v has valid-to $y; }}; select $v;"
            )
        )
        .await,
        2,
        "both valid-from copies landed as recorded-from 2026-01-01"
    );
    assert_eq!(
        count_read(
            &db,
            &format!("{sink} has valid-to $x; $x == 2026-03-01T00:00:00; select $v;")
        )
        .await,
        2,
        "both created-at copies landed as valid-to 2026-03-01"
    );
}

/// The spec's typed form, `has valid-from $vf`, is refused in the truncate insert; only
/// the untyped `has $vf` reuses the matched instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn typed_attribute_reuse_in_the_truncate_insert_is_refused() {
    let db = TestDb::new("probe_bt_typed_reuse");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "b1",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;

    let mut router = db.router();
    let tx = router.begin_write().await.expect("write tx");
    let given = given_row(vec![
        ("oid", Value::String("b1".into())),
        ("eff", dt("2026-02-15T00:00:00")),
        ("now", dt("2026-03-15T00:00:00")),
    ]);
    let err = tx
        .query_with_rows(&TRUNCATE.replace("has $vf,", "has valid-from $vf,"), given)
        .await
        .expect_err("the typed form is refused");
    assert!(err.to_string().contains("[WCP1]"), "refused: {err}");
}

// ══════════════════════════════════════════════════════════════════════════════
// Overlapping write transactions
// ══════════════════════════════════════════════════════════════════════════════

/// Runs `first` and `second` in two separate write transactions, each from its own
/// router, doing both transactions' work before either commits, then commits `first`
/// and `second` in that order. Returns each commit's outcome.
async fn race(db: &TestDb, first: &str, second: &str) -> (Result<(), String>, Result<(), String>) {
    let mut router_a = db.router();
    let mut router_b = db.router();
    let tx_a = router_a.begin_write().await.expect("first write tx");
    let tx_b = router_b.begin_write().await.expect("second write tx");
    let n_a = rows_of(&tx_a, first).await;
    let n_b = rows_of(&tx_b, second).await;
    assert_eq!(
        (n_a, n_b),
        (1, 1),
        "each transaction's write matched one row"
    );
    let a = tx_a.commit().await.map_err(|e| e.to_string());
    let b = tx_b.commit().await.map_err(|e| e.to_string());
    (a, b)
}

/// Asserts the first commit succeeded and the second failed with a lock conflict.
fn assert_isolation_conflict(first: Result<(), String>, second: Result<(), String>) {
    first.expect("the first commit succeeds");
    let err = second.expect_err("the second commit conflicts");
    assert!(
        err.contains("[STC2]") && err.contains("isolation conflict"),
        "an isolation conflict at commit: {err}"
    );
}

/// Both transactions close the one open interval of `b1` with a different `recorded-to`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_recorded_to_updates_on_one_row_conflict_at_commit() {
    let db = TestDb::new("probe_bt_race_rt");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "b1",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;
    let close = |at: &str| {
        format!(
            "match $o isa belief, has concept-id \"b1\"; \
             $v isa belief-validity, links (subject: $o); \
             not {{ $v has recorded-to $rt; }}; \
             update $v has recorded-to == {at};"
        )
    };
    let (a, b) = race(
        &db,
        &close("2026-03-01T00:00:00"),
        &close("2026-03-02T00:00:00"),
    )
    .await;
    assert_isolation_conflict(a, b);
}

/// Both transactions set `belief-state` on `b1`, to different values.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_belief_state_updates_on_one_belief_conflict_at_commit() {
    let db = TestDb::new("probe_bt_race_state");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "b1",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;
    let set = |state: &str| {
        format!(
            "match $o isa belief, has concept-id \"b1\"; \
             update $o has belief-state == \"{state}\";"
        )
    };
    let (a, b) = race(&db, &set("superseded"), &set("retracted")).await;
    assert_isolation_conflict(a, b);
}

/// Both transactions insert a supersession of `b1`, with `belief plays
/// supersession:superseded @card(0..1)` defined.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_second_supersession_of_one_belief_conflict_at_commit() {
    let (a, b) = race_two_supersessions("probe_bt_race_supersede", true).await;
    assert_isolation_conflict(a, b);
}

/// Without the `@card(0..1)`, two overlapping supersessions of one belief both commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_second_supersession_without_the_card_both_commit() {
    let (a, b) = race_two_supersessions("probe_bt_race_supersede_open", false).await;
    a.expect("the first commit succeeds");
    b.expect("the second commit succeeds");
}

/// Two overlapping transactions each supersede `b1`, by `b2` and `b3`.
async fn race_two_supersessions(
    name: &str,
    with_card: bool,
) -> (Result<(), String>, Result<(), String>) {
    let db = TestDb::new(name);
    bitemporal_schema(&db).await;
    for id in ["b1", "b2", "b3"] {
        seed_belief(&db, id, "2026-01-01T00:00:00", None, "2026-01-01T00:00:00").await;
    }
    if with_card {
        let mut router = db.router();
        let tx = router.begin_schema().await.expect("schema tx");
        tx.query("define belief plays supersession:superseded @card(0..1);")
            .await
            .expect("the card defines");
        tx.commit().await.expect("the card commits");
    }
    let supersede = |by: &str| {
        format!(
            "match $a isa belief, has concept-id \"b1\"; $b isa belief, has concept-id \"{by}\"; \
             insert supersession (superseded: $a, superseding: $b), \
                    has created-at 2026-03-01T00:00:00;"
        )
    };
    race(&db, &supersede("b2"), &supersede("b3")).await
}

/// Overlapping updates on two different beliefs do not conflict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlapping_updates_on_different_beliefs_both_commit() {
    let db = TestDb::new("probe_bt_race_distinct");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "b1",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;
    seed_belief(
        &db,
        "b2",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;
    let close = |id: &str| {
        format!(
            "match $o isa belief, has concept-id \"{id}\"; \
             $v isa belief-validity, links (subject: $o); \
             not {{ $v has recorded-to $rt; }}; \
             update $v has recorded-to == 2026-03-01T00:00:00; \
             update $o has belief-state == \"superseded\";"
        )
    };
    let (a, b) = race(&db, &close("b1"), &close("b2")).await;
    a.expect("the first commit succeeds");
    b.expect("the second commit succeeds");
}

// ══════════════════════════════════════════════════════════════════════════════
// Read cost
// ══════════════════════════════════════════════════════════════════════════════

/// A check-based `believed-at` returns one row for a belief with two overlapping
/// currently believed rows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn believed_at_does_not_repeat_a_belief_with_two_matching_rows() {
    let db = TestDb::new("probe_bt_no_repeat");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "twice",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;
    try_write(
        &db,
        &validity_row("twice", "2026-01-15T00:00:00", None, "2026-01-15T00:00:00"),
    )
    .await
    .expect("a second overlapping row");
    assert_eq!(
        count_read(
            &db,
            "match let $b in believed-at(2026-06-01T00:00:00); select $b;"
        )
        .await,
        1,
        "the belief is returned once"
    );
}

const BELIEFS: usize = 10_000;
const SEED_CHUNK: usize = 2_000;
const GATE_CALLS: usize = 100;
const READ_AT: &str = "2026-06-01T00:00:00";

/// `believed-at` with `holds-at` inlined into its body (the spec §6 P6 fallback).
const INLINE_BELIEVED_AT: &str = r#"redefine
  fun believed-at($vt: datetime) -> { belief } @doc("The beliefs currently believed to hold at world time $vt; belief-state is not read."):
      match
          $b isa belief;
          $v isa belief-validity, links (subject: $b), has valid-from $vf;
          $vf <= $vt;
          not { $v has valid-to $vto; $vto <= $vt; };
          not { $v has recorded-to $rt; };
      return { $b };
"#;

/// Redefines `believed-at` with `holds-at` inlined.
async fn inline_believed_at(db: &TestDb) {
    let mut router = db.router();
    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(INLINE_BELIEVED_AT)
        .await
        .expect("inline believed-at redefines");
    tx.commit().await.expect("inline believed-at commits");
}

/// With `holds-at` inlined, a belief with two overlapping currently believed rows is
/// still returned once: a `{ belief }` return is a set.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inline_believed_at_does_not_repeat_a_belief_with_two_matching_rows() {
    let db = TestDb::new("probe_bt_repeat");
    bitemporal_schema(&db).await;
    seed_belief(
        &db,
        "twice",
        "2026-01-01T00:00:00",
        None,
        "2026-01-01T00:00:00",
    )
    .await;
    try_write(
        &db,
        &validity_row("twice", "2026-01-15T00:00:00", None, "2026-01-15T00:00:00"),
    )
    .await
    .expect("a second overlapping row");
    inline_believed_at(&db).await;
    assert_eq!(
        count_read(
            &db,
            "match let $b in believed-at(2026-06-01T00:00:00); select $b;"
        )
        .await,
        1,
        "the inlined body returns the belief once"
    );
}

/// Seeds `BELIEFS` beliefs through parameterized writes. Under the bitemporal schema
/// each gets one current row and, for two thirds of them, one or two closed rows;
/// under today's schema each gets its current `valid-from` only.
async fn seed_many(db: &TestDb, bitemporal: bool) {
    let current = |i: usize| {
        let day = chrono::NaiveDate::from_ymd_opt(2026, 1, 1).expect("date")
            + chrono::Duration::days((i % 100) as i64);
        day.and_hms_opt(0, 0, 0).expect("time")
    };
    let closed_valid_from = dt("2025-01-01T00:00:00");
    let closed_valid_to = dt("2025-06-01T00:00:00");
    let closed_recorded_to = dt("2026-01-01T00:00:00");
    let mut router = db.router();
    for start in (0..BELIEFS).step_by(SEED_CHUNK) {
        let ids = start..(start + SEED_CHUNK).min(BELIEFS);
        let id = |i: usize| Value::String(format!("b{i}"));
        let tx = router.begin_write().await.expect("write tx");
        let mut ops = Vec::new();
        let mut belief_rows = Vec::new();
        let mut closed_one = Vec::new();
        let mut closed_two = Vec::new();
        for i in ids {
            let vf = Value::Datetime(current(i));
            belief_rows.push(vec![id(i), vf]);
            if i % 3 >= 1 {
                closed_one.push(vec![id(i)]);
            }
            if i % 3 == 2 {
                closed_two.push(vec![id(i)]);
            }
        }
        let insert_beliefs = if bitemporal {
            "given $id: string, $vf: datetime; \
             insert $b isa belief, has concept-id == $id, has belief-state == \"asserted\";"
        } else {
            "given $id: string, $vf: datetime; \
             insert $b isa belief, has concept-id == $id, has belief-state == \"asserted\", \
                    has valid-from == $vf;"
        };
        run_given(&tx, insert_beliefs, &["id", "vf"], &belief_rows).await;
        if bitemporal {
            run_given(
                &tx,
                "given $id: string, $vf: datetime; \
                 match $b isa belief, has concept-id $c; $c == $id; \
                 insert belief-validity (subject: $b), has valid-from == $vf, \
                        has recorded-from == $vf;",
                &["id", "vf"],
                &belief_rows,
            )
            .await;
            for rows in [&closed_one, &closed_two] {
                let query = "given $id: string, $f: datetime, $t: datetime, $rt: datetime; \
                     match $b isa belief, has concept-id $c; $c == $id; \
                     insert belief-validity (subject: $b), has valid-from == $f, \
                            has valid-to == $t, has recorded-from == $f, has recorded-to == $rt;";
                let rows: Vec<Vec<Value>> = rows
                    .iter()
                    .map(|r| {
                        vec![
                            r[0].clone(),
                            closed_valid_from.clone(),
                            closed_valid_to.clone(),
                            closed_recorded_to.clone(),
                        ]
                    })
                    .collect();
                run_given(&tx, query, &["id", "f", "t", "rt"], &rows).await;
            }
        }
        // Each belief has its rows already under the bitemporal schema.
        if bitemporal {
            ops.extend(
                provenance::seed_provenance()
                    .into_iter()
                    .filter(|w| !w.query.contains("belief-validity")),
            );
        } else {
            ops.extend(provenance::seed_legacy_provenance());
        }
        run_graph_writes(&tx, &ops).await.expect("seed provenance");
        tx.commit().await.expect("commit seed chunk");
    }
}

/// Runs a parameterized write over `rows` in `tx`.
async fn run_given(tx: &Transaction, query: &str, vars: &[&str], rows: &[Vec<Value>]) {
    let mut given = GivenRows::new(vars.iter().map(|v| v.to_string()).collect(), rows.len());
    for row in rows {
        given
            .push_row(row.iter().cloned().map(GivenRowEntry::Value).collect())
            .expect("given row");
    }
    let answer = tx
        .query_with_rows(query, given)
        .await
        .unwrap_or_else(|e| panic!("seed query failed: {e}\n{query}"));
    assert_eq!(count_rows(answer).await, rows.len(), "one answer per row");
}

/// The wall time of the best of three runs of `read`, and its row count.
async fn best_of_three(db: &TestDb, read: &str) -> (std::time::Duration, usize) {
    let mut router = db.router();
    let mut best = None;
    let mut count = 0;
    for _ in 0..3 {
        let tx = router.begin_read().await.expect("read tx");
        let started = std::time::Instant::now();
        count = rows_of(&tx, read).await;
        let took = started.elapsed();
        best = Some(best.map_or(took, |b: std::time::Duration| b.min(took)));
    }
    (best.expect("three runs"), count)
}

/// The wall time of `GATE_CALLS` `gate` calls in one read transaction, best of three.
async fn gate_calls(db: &TestDb) -> std::time::Duration {
    let mut router = db.router();
    let mut best = None;
    for _ in 0..3 {
        let tx = router.begin_read().await.expect("read tx");
        let started = std::time::Instant::now();
        for i in 0..GATE_CALLS {
            let n = rows_of(
                &tx,
                &format!(
                    "match $n isa belief, has concept-id \"b{i}\"; \
                     $ag isa agent, has agent-id \"{}\"; \
                     true == gate($n, $ag, {READ_AT}); select $n;",
                    provenance::SEED_AGENT
                ),
            )
            .await;
            assert_eq!(n, 1, "b{i} passes the gate");
        }
        let took = started.elapsed();
        best = Some(best.map_or(took, |b: std::time::Duration| b.min(took)));
    }
    best.expect("three runs")
}

/// Today's `believed-at`, `gate` and `select-for-context` against the bitemporal bodies
/// over the same 10,000 beliefs. The 2x bound is the regression budget the redesign
/// accepts for a read: `believed-at` over `holds-at` is asserted to exceed it (the cost
/// the inlined form is measured against), and every other read must stay within it.
/// Run in release:
/// `cargo test --release -p gecko-bin --test schema_probe_bitemporal bitemporal_reads
/// --no-default-features -- --ignored --test-threads=1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "seeds 10,000 beliefs twice; run on demand in release"]
async fn bitemporal_reads_over_10k_beliefs_exceed_twice_the_baseline_for_believed_at_only() {
    let baseline_db = TestDb::new("probe_bt_cost_old");
    pre_bitemporal_schema(&baseline_db).await;
    seed_many(&baseline_db, false).await;
    let new_db = TestDb::new("probe_bt_cost_new");
    bitemporal_schema(&new_db).await;
    seed_many(&new_db, true).await;

    let believed_at = format!("match let $b in believed-at({READ_AT}); select $b;");
    let select_for_context = format!(
        "match $ag isa agent, has agent-id \"{}\"; \
         let $b, $score in select-for-context($ag, {READ_AT}); select $b, $score;",
        provenance::SEED_AGENT
    );

    let mut report = Vec::new();
    for (name, read) in [
        ("believed-at", &believed_at),
        ("select-for-context", &select_for_context),
    ] {
        let (old, old_rows) = best_of_three(&baseline_db, read).await;
        let (new, new_rows) = best_of_three(&new_db, read).await;
        assert_eq!(old_rows, BELIEFS, "{name}: baseline returns every belief");
        assert_eq!(new_rows, BELIEFS, "{name}: bitemporal returns every belief");
        report.push((name.to_string(), old, new));
    }
    let old = gate_calls(&baseline_db).await;
    let new = gate_calls(&new_db).await;
    report.push((format!("gate x{GATE_CALLS}"), old, new));

    inline_believed_at(&new_db).await;
    let (old, _) = best_of_three(&baseline_db, &believed_at).await;
    let (inline, inline_rows) = best_of_three(&new_db, &believed_at).await;
    assert_eq!(
        inline_rows, BELIEFS,
        "inline believed-at returns every belief"
    );
    report.push(("believed-at, holds-at inlined".to_string(), old, inline));

    for (name, old, new) in &report {
        eprintln!(
            "{name}: baseline {old:?}, bitemporal {new:?}, ratio {:.2}",
            new.as_secs_f64() / old.as_secs_f64()
        );
    }
    let ratio = |(_, old, new): &(String, std::time::Duration, std::time::Duration)| {
        new.as_secs_f64() / old.as_secs_f64()
    };
    assert!(
        ratio(&report[0]) > 2.0,
        "believed-at over holds-at is more than twice the baseline"
    );
    for row in &report[1..] {
        assert!(
            ratio(row) <= 2.0,
            "{}: bitemporal {:?} exceeds twice the baseline {:?}",
            row.0,
            row.2,
            row.1
        );
    }
}

/// Spec §4.2: `believed-as-of` with the window inlined.
const BELIEVED_AS_OF: &str = r#"define
  fun believed-as-of($vt: datetime, $tt: datetime) -> { belief } @doc("The beliefs that, as recorded at system time $tt, held at world time $vt; belief-state is not read."):
      match
          $b isa belief;
          $v isa belief-validity, links (subject: $b), has valid-from $vf, has recorded-from $rf;
          $vf <= $vt;
          not { $v has valid-to $vto; $vto <= $vt; };
          $rf <= $tt;
          not { $v has recorded-to $rt; $rt <= $tt; };
      return { $b };
"#;

/// The concept ids `believed-as-of(vt, tt)` returns, sorted.
async fn believed_as_of(db: &TestDb, vt: &str, tt: &str) -> Vec<String> {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx
        .query(format!(
            "match let $b in believed-as-of({vt}, {tt}); $b has concept-id $id; \
             select $id; sort $id;"
        ))
        .await
        .expect("believed-as-of runs");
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

/// The inlined `believed-as-of` answers the spec §3.2 example table, and the two spec §3.3
/// copy ops commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "checks the believed-as-of and copy-op query text; run on demand"]
async fn believed_as_of_answers_the_world_change_example_and_the_copy_ops_commit() {
    let db = TestDb::new("probe_bt_as_of");
    bitemporal_schema(&db).await;
    let mut router = db.router();
    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(BELIEVED_AS_OF)
        .await
        .expect("believed-as-of defines");
    tx.commit().await.expect("believed-as-of commits");

    // r2 and r3 are current; r1 is B1's original row, closed in system time (recorded-to)
    // at Mar 15.
    seed_belief(
        &db,
        "B1",
        "2026-01-01T00:00:00",
        Some("2026-02-15T00:00:00"),
        "2026-03-15T00:00:00",
    )
    .await;
    seed_belief(
        &db,
        "B2",
        "2026-02-15T00:00:00",
        None,
        "2026-03-15T00:00:00",
    )
    .await;
    try_write(
        &db,
        "match $b isa belief, has concept-id \"B1\"; \
         insert belief-validity (subject: $b), has valid-from 2026-01-01T00:00:00, \
                has recorded-from 2026-01-01T00:00:00, has recorded-to 2026-03-15T00:00:00;",
    )
    .await
    .expect("r1");

    let ids = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    assert_eq!(
        believed_as_of(&db, "2026-02-25T00:00:00", "2026-02-25T00:00:00").await,
        ids(&["B1"])
    );
    assert_eq!(
        believed_as_of(&db, "2026-02-25T00:00:00", "2026-03-20T00:00:00").await,
        ids(&["B2"])
    );
    assert_eq!(
        believed_as_of(&db, "2026-02-10T00:00:00", "2026-03-20T00:00:00").await,
        ids(&["B1"])
    );

    // §3.3: B3 inherits B1's open row with a valid-to; B4 inherits B2's open row without one.
    let mut router = db.router();
    let tx = router.begin_write().await.expect("write tx");
    for id in ["B3", "B4"] {
        tx.query(&format!(
            "insert $b isa belief, has concept-id \"{id}\", has belief-state \"asserted\";"
        ))
        .await
        .expect("insert belief");
    }
    let with_to = rows_of(
        &tx,
        "match $o isa belief, has concept-id \"B1\"; \
         $v isa belief-validity, links (subject: $o), has valid-from $vf, has valid-to $vto; \
         not { $v has recorded-to $rt; }; \
         $n isa belief, has concept-id \"B3\"; \
         insert belief-validity (subject: $n), has $vf, has $vto, \
                has recorded-from == 2026-03-15T00:00:00;",
    )
    .await;
    let without_to = rows_of(
        &tx,
        "match $o isa belief, has concept-id \"B2\"; \
         $v isa belief-validity, links (subject: $o), has valid-from $vf; \
         not { $v has valid-to $x; }; \
         not { $v has recorded-to $rt; }; \
         $n isa belief, has concept-id \"B4\"; \
         insert belief-validity (subject: $n), has $vf, \
                has recorded-from == 2026-03-15T00:00:00;",
    )
    .await;
    assert_eq!(
        (with_to, without_to),
        (1, 1),
        "each copy op matched one row"
    );
    let seed: Vec<_> = provenance::seed_provenance()
        .into_iter()
        .filter(|w| !w.query.contains("valid-from"))
        .collect();
    run_graph_writes(&tx, &seed).await.expect("seed provenance");
    tx.commit().await.expect("both copy ops commit");
}

/// The world time the closed rows of [`seed_many`] held at, and a system time inside
/// their recording.
const CLOSED_WORLD: &str = "2025-03-01T00:00:00";
const CLOSED_KNOWN: &str = "2025-12-01T00:00:00";
/// A system time by which 32 of each 100 current rows of [`seed_many`] were recorded.
const EARLY_KNOWN: &str = "2026-02-01T00:00:00";

/// The shipped `believed-at`, `believed-as-of`, `knowledge-diff` and the index
/// watermark over the same 10,000 beliefs, each with one current row and, for two thirds of them, one or two
/// rows closed in system time, under the shipped core and mem schemas. Each read
/// returns its expected row count; the times, best of three, are logged in
/// `docs/refactor/TYPEDB-NOTES.md`. Run in release:
/// `cargo test --release -p gecko-bin --test schema_probe_bitemporal shipped_two_axis_reads
/// --no-default-features -- --ignored --nocapture --test-threads=1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "seeds 10,000 beliefs; run on demand in release"]
async fn shipped_two_axis_reads_over_10k_beliefs() {
    use gecko_extension_api::GeckoExtension;

    let db = TestDb::new("probe_bt_two_axis_cost");
    let mut router = db.router();
    router
        .apply_schema(CORE_SCHEMA)
        .await
        .expect("core schema applies");
    router
        .apply_schema(mem_gecko::MemGecko::new().schema())
        .await
        .expect("shipped mem schema applies");
    seed_many(&db, true).await;

    let with_closed = (0..BELIEFS).filter(|i| i % 3 != 0).count();
    let recorded_late = (0..BELIEFS).filter(|i| i % 100 > 31).count();
    let reads = [
        (
            "believed-at(now)",
            format!("match let $b in believed-at({READ_AT}); select $b;"),
            BELIEFS,
        ),
        (
            "believed-as-of(now, now)",
            format!("match let $b in believed-as-of({READ_AT}, {READ_AT}); select $b;"),
            BELIEFS,
        ),
        (
            "believed-as-of(closed world, closed known)",
            format!("match let $b in believed-as-of({CLOSED_WORLD}, {CLOSED_KNOWN}); select $b;"),
            with_closed,
        ),
        (
            "knowledge-diff(closed world, closed known), all dropped",
            format!(
                "match let $b, $c in knowledge-diff({CLOSED_WORLD}, {CLOSED_KNOWN}); \
                 $c == \"dropped\"; select $b;"
            ),
            with_closed,
        ),
        (
            "knowledge-diff(now, early known), all added",
            format!(
                "match let $b, $c in knowledge-diff({READ_AT}, {EARLY_KNOWN}); \
                 $c == \"added\"; select $b;"
            ),
            recorded_late,
        ),
        (
            "knowledge-diff(now, now), empty",
            format!("match let $b, $c in knowledge-diff({READ_AT}, {READ_AT}); select $b;"),
            0,
        ),
    ];
    for (name, read, expected) in &reads {
        let (took, rows) = best_of_three(&db, read).await;
        eprintln!("{name}: {took:?}, {rows} rows");
        assert_eq!(rows, *expected, "{name}");
    }
    // The index watermark a long-lived runtime reads before every use of its index.
    let store = std::sync::Arc::new(gecko_engine::db::RouterGraphStore::new(
        std::sync::Arc::new(tokio::sync::Mutex::new(db.router())),
    ));
    let writer = mem_gecko::MemWriter::without_index(store);
    let mut best = None;
    let mut watermark = None;
    for _ in 0..3 {
        let started = std::time::Instant::now();
        watermark = Some(writer.index_watermark().await.expect("watermark reads"));
        let took = started.elapsed();
        best = Some(best.map_or(took, |b: std::time::Duration| b.min(took)));
    }
    let watermark = watermark.expect("three reads");
    eprintln!(
        "index watermark: {:?}, {watermark:?}",
        best.expect("three reads")
    );
    let closed_rows =
        (0..BELIEFS).filter(|i| i % 3 >= 1).count() + (0..BELIEFS).filter(|i| i % 3 == 2).count();
    assert_eq!(watermark.validity_rows as usize, BELIEFS + closed_rows);
    assert_eq!(watermark.closed_validity_rows as usize, closed_rows);

    // Each knowledge-diff above has only one change kind, so its filter drops nothing.
    let (_, all) = best_of_three(
        &db,
        &format!("match let $b, $c in knowledge-diff({CLOSED_WORLD}, {CLOSED_KNOWN}); select $b;"),
    )
    .await;
    assert_eq!(
        all, with_closed,
        "no belief was added at the closed world time"
    );

    // The same reads with the windows inlined into `knowledge-diff`.
    let mut router = db.router();
    let tx = router.begin_schema().await.expect("schema tx");
    tx.query(INLINE_KNOWLEDGE_DIFF)
        .await
        .expect("inline knowledge-diff redefines");
    tx.commit().await.expect("inline knowledge-diff commits");
    for (name, read, expected) in reads.iter().filter(|r| r.0.starts_with("knowledge-diff")) {
        let (took, rows) = best_of_three(&db, read).await;
        eprintln!("{name}, inlined: {took:?}, {rows} rows");
        assert_eq!(rows, *expected, "{name}, inlined");
    }
}

/// `knowledge-diff` with `held-as-of` and `holds-at` inlined: each branch scans the
/// rows its positive window matches and checks the other axis per belief.
const INLINE_KNOWLEDGE_DIFF: &str = r#"redefine
  fun knowledge-diff($vt: datetime, $tt: datetime) -> { belief, string } @doc("The beliefs whose holding at world time $vt differs between what was recorded at system time $tt and what is believed now: 'dropped' if believed then but not now (retracted or corrected), 'added' if believed now but not then (learned late)."):
      match
          {
              $v isa belief-validity, links (subject: $b), has valid-from $vf, has recorded-from $rf;
              $vf <= $vt;
              not { $v has valid-to $vto; $vto <= $vt; };
              $rf <= $tt;
              not { $v has recorded-to $rt; $rt <= $tt; };
              not {
                  $w isa belief-validity, links (subject: $b), has valid-from $wf;
                  $wf <= $vt;
                  not { $w has valid-to $wto; $wto <= $vt; };
                  not { $w has recorded-to $wrt; };
              };
              let $change = "dropped";
          } or {
              $aw isa belief-validity, links (subject: $b), has valid-from $awf;
              $awf <= $vt;
              not { $aw has valid-to $awto; $awto <= $vt; };
              not { $aw has recorded-to $awrt; };
              not {
                  $av isa belief-validity, links (subject: $b), has valid-from $avf, has recorded-from $arf;
                  $avf <= $vt;
                  not { $av has valid-to $avto; $avto <= $vt; };
                  $arf <= $tt;
                  not { $av has recorded-to $art; $art <= $tt; };
              };
              let $change = "added";
          };
      return { $b, $change };
"#;
