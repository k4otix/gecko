//! Re-applying a schema whose function changes signature while a stored function calls
//! it. These are regression tests of TypeDB's own behaviour, which the schema planner
//! relies on: a compatible change commits and the stored callers keep running; an
//! incompatible one is refused at commit and leaves every stored function as it was.
use futures_util::StreamExt;
use gecko_engine::db::router::{DbError, TypeDbRouter};
use gecko_engine::db::schema_apply::{plan_queries, stored_functions};

mod common;
use common::TestDb;

/// The types every test schema builds on.
const PROBE_TYPES: &str = "define\n  entity base;\n  entity thing sub base;\n";

/// `f` taking one `thing`.
const F_ONE: &str =
    "define\n  fun f($x: thing) -> boolean:\n    match $x isa thing;\n    return check;\n";
/// `g`, calling `f` with one argument, defined in a fragment of its own.
const G_CALLS_F: &str = "define\n  fun g($t: thing) -> boolean:\n    match $t isa thing; true == f($t);\n    return check;\n";
/// `f` gaining a second parameter: incompatible with `g`'s call.
const F_TWO_ARGS: &str = "define\n  fun f($x: thing, $y: thing) -> boolean:\n    match $x isa thing; $y isa thing;\n    return check;\n";
/// `f` taking any `base`: compatible with `g`'s call.
const F_BASE: &str =
    "define\n  fun f($x: base) -> boolean:\n    match $x isa base;\n    return check;\n";
/// A read through `g`.
const READ_G: &str = "match $t isa thing; true == g($t);";

/// Where TypeDB settled a re-applied fragment.
#[derive(Debug)]
enum Outcome {
    Accepted,
    /// Refused at `tx.commit()`, with TypeDB's message.
    RefusedAtCommit(String),
}

/// Plans `fragment` against the database's stored functions and runs each query in
/// one schema transaction. A refused query is `Err`.
async fn apply_outcome(db: &mut TypeDbRouter, fragment: &str) -> Result<Outcome, String> {
    let current = db.database_schema().await.map_err(|e| e.to_string())?;
    let stored = stored_functions(&current)?;
    let plan = plan_queries(fragment, &stored)?;
    let tx = db.begin_schema().await.map_err(|e| e.to_string())?;
    for query in &plan.queries {
        tx.query(query.as_str())
            .await
            .map_err(|e| format!("refused at query: {e}"))?;
    }
    Ok(match tx.commit().await {
        Ok(()) => Outcome::Accepted,
        Err(e) => Outcome::RefusedAtCommit(e.to_string()),
    })
}

/// The number of rows `query` returns; a query error or any failed row is `Err`.
async fn read_rows(db: &mut TypeDbRouter, query: &str) -> Result<usize, String> {
    let tx = db.begin_read().await.map_err(|e| e.to_string())?;
    let answer = tx.query(query).await.map_err(|e| e.to_string())?;
    let rows: Vec<_> = answer.into_rows().collect().await;
    rows.iter().try_fold(0, |n, row| match row {
        Ok(_) => Ok(n + 1),
        Err(e) => Err(e.to_string()),
    })
}

/// Applies the types and each `before` fragment in turn, then inserts one `thing`.
async fn setup(db: &mut TypeDbRouter, before: &[&str]) -> Result<(), String> {
    db.apply_schema(PROBE_TYPES)
        .await
        .map_err(|e| e.to_string())?;
    for fragment in before {
        db.apply_schema(fragment).await.map_err(|e| e.to_string())?;
    }
    let tx = db.begin_schema().await.map_err(|e| e.to_string())?;
    tx.query("insert $t isa thing;")
        .await
        .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())
}

/// The header line of each stored function.
async fn stored_headers(db: &mut TypeDbRouter) -> Vec<String> {
    let schema = db.database_schema().await.expect("schema");
    schema
        .lines()
        .filter(|l| l.trim_start().starts_with("fun "))
        .map(str::to_string)
        .collect()
}

struct Probe {
    before: &'static [&'static str],
    after: &'static str,
    before_read: &'static str,
    after_read: &'static str,
    /// `None` when the re-apply commits; otherwise the error code of its refused commit.
    refused_with: Option<&'static str>,
    /// The error code a fresh database refuses `after` with, when it does.
    fresh_refused_with: Option<&'static str>,
}

async fn run_probe(p: &Probe) {
    let test_db = TestDb::new("gecko_test_schema_reapply");
    let mut db = test_db.router();
    setup(&mut db, p.before).await.expect("setup");
    assert_eq!(read_rows(&mut db, p.before_read).await, Ok(1), "before");
    let headers = stored_headers(&mut db).await;

    let outcome = apply_outcome(&mut db, p.after)
        .await
        .expect("no query refused");
    match (p.refused_with, &outcome) {
        (None, Outcome::Accepted) => {}
        (Some(code), Outcome::RefusedAtCommit(msg)) => {
            assert!(msg.contains(code), "expected {code}: {msg}");
            assert_eq!(
                stored_headers(&mut db).await,
                headers,
                "stored functions changed"
            );
        }
        (expected, got) => panic!("expected refusal {expected:?}, got {got:?}"),
    }
    assert_eq!(read_rows(&mut db, p.after_read).await, Ok(1), "after");
    drop(db);

    if let Some(code) = p.fresh_refused_with {
        let fresh = TestDb::new("gecko_test_schema_reapply_fresh");
        let mut fdb = fresh.router();
        fdb.apply_schema(PROBE_TYPES).await.expect("types");
        let err = fdb
            .apply_schema(p.after)
            .await
            .expect_err("a fresh database refuses the fragment");
        assert!(err.to_string().contains(code), "expected {code}: {err}");
    }
}

/// `f` and `g` in one fragment.
const F_AND_G: &str = "define\n  fun f($x: thing) -> boolean:\n    match $x isa thing;\n    return check;\n  fun g($t: thing) -> boolean:\n    match $t isa thing; true == f($t);\n    return check;\n";
/// `f0` and `f1` calling each other.
const CYCLE: &str = "define\n  fun f0($x: thing) -> { thing }:\n    match { $y isa thing; $y is $x; } or { let $y in f1($x); };\n    return { $y };\n  fun f1($x: thing) -> { thing }:\n    match let $y in f0($x);\n    return { $y };\n";
const READ_F1: &str = "match $t isa thing; let $y in f1($t);";

#[tokio::test]
async fn widened_parameter_with_an_unchanged_caller_is_accepted() {
    run_probe(&Probe {
        before: &[F_AND_G],
        after: "define\n  fun f($x: base) -> boolean:\n    match $x isa base;\n    return check;\n  fun g($t: thing) -> boolean:\n    match $t isa thing; true == f($t);\n    return check;\n",
        before_read: READ_G,
        after_read: READ_G,
        refused_with: None,
        fresh_refused_with: None,
    })
    .await;
}

#[tokio::test]
async fn arity_change_with_an_unchanged_caller_is_refused_at_commit() {
    run_probe(&Probe {
        before: &[F_AND_G],
        after: "define\n  fun f($x: thing, $y: thing) -> boolean:\n    match $x isa thing; $y isa thing;\n    return check;\n  fun g($t: thing) -> boolean:\n    match $t isa thing; true == f($t);\n    return check;\n",
        before_read: READ_G,
        after_read: READ_G,
        refused_with: Some("[REP3]"),
        fresh_refused_with: Some("[REP3]"),
    })
    .await;
}

#[tokio::test]
async fn arity_change_with_a_caller_in_another_fragment_is_refused_at_commit() {
    run_probe(&Probe {
        before: &[F_ONE, G_CALLS_F],
        after: F_TWO_ARGS,
        before_read: READ_G,
        after_read: READ_G,
        refused_with: Some("[REP3]"),
        fresh_refused_with: None,
    })
    .await;
}

#[tokio::test]
async fn widened_parameter_with_a_caller_in_another_fragment_is_accepted() {
    run_probe(&Probe {
        before: &[F_ONE, G_CALLS_F],
        after: F_BASE,
        before_read: READ_G,
        after_read: READ_G,
        refused_with: None,
        fresh_refused_with: None,
    })
    .await;
}

#[tokio::test]
async fn self_recursive_arity_change_is_accepted() {
    run_probe(&Probe {
        before: &["define\n  fun r($x: thing) -> { thing }:\n    match { $y isa thing; $y is $x; } or { let $y in r($x); };\n    return { $y };\n"],
        after: "define\n  fun r($x: thing, $w: thing) -> { thing }:\n    match { $y isa thing; $y is $x; } or { let $y in r($x, $w); };\n    return { $y };\n",
        before_read: "match $t isa thing; let $y in r($t);",
        after_read: "match $t isa thing; let $y in r($t, $t);",
        refused_with: None,
        fresh_refused_with: None,
    })
    .await;
}

#[tokio::test]
async fn widened_parameter_in_a_cycle_with_an_unchanged_caller_is_accepted() {
    run_probe(&Probe {
        before: &[CYCLE],
        after: "define\n  fun f0($x: base) -> { thing }:\n    match { $y isa thing; $y is $x; } or { $x isa thing; let $y in f1($x); };\n    return { $y };\n  fun f1($x: thing) -> { thing }:\n    match let $y in f0($x);\n    return { $y };\n",
        before_read: READ_F1,
        after_read: READ_F1,
        refused_with: None,
        fresh_refused_with: None,
    })
    .await;
}

#[tokio::test]
async fn arity_change_in_a_cycle_with_an_unchanged_caller_is_refused_at_commit() {
    run_probe(&Probe {
        before: &[CYCLE],
        after: "define\n  fun f0($x: thing, $w: thing) -> { thing }:\n    match $w isa thing; { $y isa thing; $y is $x; } or { let $y in f1($x); };\n    return { $y };\n  fun f1($x: thing) -> { thing }:\n    match let $y in f0($x);\n    return { $y };\n",
        before_read: READ_F1,
        after_read: READ_F1,
        refused_with: Some("[REP3]"),
        fresh_refused_with: Some("[REP3]"),
    })
    .await;
}

#[tokio::test]
async fn parameter_rename_in_a_cycle_is_accepted() {
    run_probe(&Probe {
        before: &[CYCLE],
        after: "define\n  fun f0($z: thing) -> { thing }:\n    match { $y isa thing; $y is $z; } or { let $y in f1($z); };\n    return { $y };\n  fun f1($z: thing) -> { thing }:\n    match let $y in f0($z);\n    return { $y };\n",
        before_read: READ_F1,
        after_read: READ_F1,
        refused_with: None,
        fresh_refused_with: None,
    })
    .await;
}

#[tokio::test]
async fn return_arity_change_with_a_caller_in_another_fragment_is_refused_at_commit() {
    run_probe(&Probe {
        before: &[
            "define\n  fun h() -> { thing }:\n    match $t isa thing;\n    return { $t };\n",
            "define\n  fun k() -> { thing }:\n    match let $t in h();\n    return { $t };\n",
        ],
        after: "define\n  fun h() -> { thing, base }:\n    match $t isa thing; $b isa base;\n    return { $t, $b };\n",
        before_read: "match let $t in k();",
        after_read: "match let $t in k();",
        refused_with: Some("[REP2]"),
        fresh_refused_with: None,
    })
    .await;
}

#[tokio::test]
async fn a_refused_commit_names_the_stored_caller() {
    let test_db = TestDb::new("gecko_test_schema_reapply_note");
    let mut db = test_db.router();
    setup(&mut db, &[F_ONE, G_CALLS_F]).await.expect("setup");
    let err = db
        .apply_schema(F_TWO_ARGS)
        .await
        .expect_err("the commit is refused");
    assert!(
        matches!(&err, DbError::SchemaRefused(m) if m.contains("[REP3]") && m.contains("f (called by g)")),
        "{err}"
    );
}

#[tokio::test]
async fn a_query_refusal_carries_no_caller_note() {
    let test_db = TestDb::new("gecko_test_schema_reapply_note");
    let mut db = test_db.router();
    let tagged = "define\n  entity tagged @doc(\"one\");\n";
    setup(&mut db, &[tagged, F_ONE, G_CALLS_F])
        .await
        .expect("setup");
    let fragment = format!(
        "define\n  entity tagged @doc(\"two\");\n{}",
        &F_TWO_ARGS["define\n".len()..]
    );

    let current = db.database_schema().await.expect("schema");
    let plan = plan_queries(&fragment, &stored_functions(&current).expect("stored")).expect("plan");
    assert!(
        !plan.unrewritten_callers.is_empty(),
        "the plan names a stored caller, so an absent note is meaningful"
    );

    let err = db
        .apply_schema(&fragment)
        .await
        .expect_err("the changed @doc is refused");
    assert!(
        matches!(&err, DbError::SchemaRefused(m) if m.contains("[DEX15]") && !m.contains("called by")),
        "{err}"
    );
}

#[tokio::test]
async fn a_compatible_change_commits_through_apply_schema() {
    let test_db = TestDb::new("gecko_test_schema_reapply_note");
    let mut db = test_db.router();
    setup(&mut db, &[F_ONE, G_CALLS_F]).await.expect("setup");
    db.apply_schema(F_BASE)
        .await
        .expect("a compatible signature change commits");
}
