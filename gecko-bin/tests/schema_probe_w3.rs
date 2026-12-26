//! Schema probes over the composed production schema: core, then the ledger, then cyber,
//! applied as three separate schema transactions as `apply_all_schemas` applies them, against
//! a throwaway TypeDB.
//!
//! The probes check that a persisted function's body changes only through `redefine`, and
//! that the introspected belief-edge surface holds the belief-tier relations of the ledger
//! and of cyber.
//!
//! Gated on `cyber` (the probes compose the cyber schema) and needs the multi-thread
//! runtime the TypeDB driver expects.
#![cfg(feature = "cyber")]

use cyber_gecko::CyberGecko;
use futures_util::StreamExt;
use gecko_engine::db::run_graph_writes;
use gecko_engine::extension::GeckoExtension;

mod common;
#[path = "common/provenance.rs"]
mod provenance;
#[path = "common/surface.rs"]
mod surface;
use common::TestDb;
use surface::live_belief_tier_surface;

const CORE_SCHEMA: &str = include_str!("../../core/gecko-engine/schema/core_schema.tql");

/// Runs a raw-TQL read whose final stage is `select $<col>;` (one string column)
/// and collects the values, sorted for deterministic assertions.
///
/// A `Some(Err(_))` mid-stream is surfaced (via `.expect`), never silently swallowed
/// — an ended-early stream would otherwise mask a DB failure as a short result set.
async fn read_col(db: &TestDb, query: &str, col: &str) -> Vec<String> {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx.query(query).await.expect("read query");
    assert!(answer.is_row_stream(), "select returns a row stream");
    let mut rows = answer.into_rows();
    let mut out = Vec::new();
    while let Some(item) = rows.next().await {
        let row = item.expect("row stream item");
        let val = row
            .get(col)
            .expect("column present")
            .expect("column bound")
            .try_get_string()
            .expect("column is a string")
            .to_string();
        out.push(val);
    }
    out.sort();
    out
}

/// Applies the composed production schema as THREE separate schema transactions in
/// registration order — core, then the ledger, then cyber — exactly
/// as the Assembler's `apply_all_schemas` composes them at `SchemaInit` time.
async fn apply_composed_schema(db: &TestDb) {
    let mut router = db.router();
    router
        .apply_schema(CORE_SCHEMA)
        .await
        .expect("core schema applies");
    router
        .apply_schema(gecko_ledger::SCHEMA)
        .await
        .expect("ledger schema applies");
    let cyber = CyberGecko::new();
    router
        .apply_schema(cyber.schema())
        .await
        .expect("cyber schema applies");
}

/// Runs a raw-TQL write as one committed transaction against the test DB, giving
/// each raw memory item the ownership and source-link the schema requires.
async fn insert(db: &TestDb, query: &str) {
    let mut router = db.router();
    let tx = router.begin_write().await.expect("write tx");
    tx.query(query).await.expect("insert query");
    run_graph_writes(&tx, &provenance::seed_provenance())
        .await
        .expect("seed provenance");
    tx.commit().await.expect("commit");
}

/// Runs a raw-TQL read whose final stage is `select $cid;` (one `concept-id`
/// column) and collects the string values, sorted for deterministic assertions.
async fn read_concept_ids(db: &TestDb, query: &str) -> Vec<String> {
    read_col(db, query, "cid").await
}

/// The body of `earlier-version` changed to one that finds nothing.
const REDEF_CHANGED: &str = r#"define
  fun earlier-version($b: belief) -> { belief } @doc("Changed body — migration probe."):
      match
          $a isa belief; $a is $b; not { $a isa belief; };
      return { $a };
"#;

/// The text of the shipped `earlier-version`, as a `define` of its own.
fn shipped_earlier_version() -> String {
    let schema = gecko_ledger::SCHEMA;
    let start = schema.find("fun earlier-version(").expect("the function");
    let body = &schema[start..];
    let end = body.find("return {").expect("its return");
    let end = end + body[end..].find(';').expect("the end of its return") + 1;
    format!("define\n  {}\n", &body[..end])
}

/// A persisted function's body can only be mutated with `redefine`, so the production apply
/// path emits one.
///
/// From the shipped composed schema:
///   1. a raw `define` of a CHANGED body is refused by TypeDB with `[FUN5]` and the
///      stored body stays in force;
///   2. a byte-identical raw `define` of an existing function is ALSO refused —
///      `define fun` is not idempotent the way types are;
///   3. `apply_schema` with the same changed body succeeds and the new body is in
///      force, because it plans a `redefine` for every function the database holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shipped_function_mutation_requires_redefine_not_define() {
    let db = TestDb::new("probe_w3");
    apply_composed_schema(&db).await;

    insert(
        &db,
        r#"insert
             $a isa belief, has concept-id "redef/A";
             $m isa belief, has concept-id "redef/M";
             $run isa doc-run, has run-id "redef/run", has run-actor "redef/agent",
                 has actor-class "agent", has run-kind "manual";
             ending (ended: $a, successor: $m, run: $run), has edge-id "redef/edge",
                 has same-claim true, has created-at 2026-01-01T00:00:00;"#,
    )
    .await;
    let earlier_than_m = r#"match
             $m isa belief, has concept-id "redef/M";
             let $x in earlier-version($m);
             $x has concept-id $cid;
           select $cid;"#;

    // 1. Raw `define` of a changed body: refused, stored body untouched.
    let msg = raw_define_error(&db, REDEF_CHANGED).await;
    assert!(
        msg.contains("FUN5") || msg.contains("already exists"),
        "a raw define of an existing fun must be refused with [FUN5]/'already exists'; got {msg}"
    );
    assert_eq!(
        read_concept_ids(&db, earlier_than_m).await,
        vec!["redef/A".to_string()],
        "after the refused define the shipped body must remain in force"
    );

    // 2. Byte-identical raw `define`: also refused.
    let msg = raw_define_error(&db, &shipped_earlier_version()).await;
    assert!(
        msg.contains("FUN5") || msg.contains("already exists"),
        "an identical raw define of an existing fun must also be refused; got {msg}"
    );

    // 3. The production apply path lands the changed body.
    db.router()
        .apply_schema(REDEF_CHANGED)
        .await
        .expect("apply_schema redefines an existing function");
    assert!(
        read_concept_ids(&db, earlier_than_m).await.is_empty(),
        "after apply_schema the changed body must be in force"
    );
}

/// Runs `schema` as a raw `define` schema transaction (bypassing `apply_schema`'s
/// planning) and returns the error it fails with.
async fn raw_define_error(db: &TestDb, schema: &str) -> String {
    let mut router = db.router();
    let tx = router.begin_schema().await.expect("schema tx");
    let result = match tx.query(schema).await {
        Ok(_) => tx.commit().await.map(|_| ()),
        Err(e) => Err(e),
    };
    format!(
        "{:?}",
        result.expect_err("raw define of an existing fun must fail")
    )
}

/// The introspected belief-edge surface of the shipped composed schema holds cyber's
/// belief-referencing relations and the ledger's, with no list to keep.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_surface_contains_the_ledgers_and_cybers_relations() {
    let db = TestDb::new("probe_w3");
    apply_composed_schema(&db).await;

    let surface = live_belief_tier_surface(&db).await.relations;
    // cyber's belief-referencing relations are on the surface without a hand list;
    // cyber writes them through the belief-edge seam.
    assert!(
        surface.contains("technique-detection") && surface.contains("alert-disposition"),
        "surface must include cyber's technique-detection/alert-disposition; got {surface:?}"
    );
    for expected in [
        "derivation",
        "ending",
        "withdrawal",
        "surfaced",
        "informs-synthesis",
    ] {
        assert!(
            surface.contains(expected),
            "surface must include the belief-tier relation `{expected}`; got {surface:?}"
        );
    }
}
