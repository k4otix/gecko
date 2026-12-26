//! A delete of a concept racing a write that links to it, against a live TypeDB on
//! `localhost:1729`, on two connections with both transactions open before either commits.
//! A sync dropping a concept races a belief write in just this way, and TypeDB's answer to
//! each commit order is what `verification/quint/sync_vs_beliefs.qnt` assumes.

use std::panic::{AssertUnwindSafe, resume_unwind};

use futures_util::{FutureExt, StreamExt};
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter, WriteTransaction};
use gecko_extension_api::RunId;

const SCHEMA: &str = "define
attribute concept-id value string;
attribute claim-id value string;
entity concept, owns concept-id @key, plays backing:subject;
entity claim, owns claim-id @key, plays backing:claim;
relation backing, relates claim @card(1), relates subject @card(1);";

/// What a delete-vs-link race left behind.
#[derive(Debug)]
struct RaceOutcome {
    delete: Result<(), String>,
    link: Result<(), String>,
    /// Backings of the claim that have no subject.
    dangling: usize,
    /// Whether the concept still exists.
    concept_survives: bool,
}

fn router(database: &str) -> TypeDbRouter {
    TypeDbRouter::new(DbConfig {
        address: "localhost:1729".to_string(),
        database: database.to_string(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    })
}

async fn rows(database: &str, query: &str) -> usize {
    let mut router = router(database);
    let tx = router.begin_write().await.expect("a transaction");
    let answer = tx.query(query).await.expect("a read");
    let count = answer.into_rows().count().await;
    tx.commit().await.expect("an empty commit");
    count
}

async fn commit(tx: WriteTransaction) -> Result<(), String> {
    tx.commit().await.map_err(|e| e.to_string())
}

/// Deletes a concept on one connection and links a claim to it on another, both queries
/// before either commit, then commits the delete first when `delete_first`, else the link.
async fn race(database: &str, delete_first: bool) -> RaceOutcome {
    let (mut a, mut l) = (router(database), router(database));
    a.ensure_database().await.expect("create the database");
    a.apply_schema(SCHEMA).await.expect("define the schema");
    let tx = a.begin_write().await.expect("a transaction");
    tx.query("insert $c isa concept, has concept-id \"c\"; $m isa claim, has claim-id \"m\";")
        .await
        .expect("the seed");
    commit(tx).await.expect("seed the database");

    let delete_tx = a.begin_write().await.expect("delete tx");
    delete_tx
        .query("match $c isa concept, has concept-id \"c\"; delete $c;")
        .await
        .expect("delete query");
    let link_tx = l.begin_write().await.expect("link tx");
    link_tx
        .query(
            "match $m isa claim, has claim-id \"m\"; $c isa concept, has concept-id \"c\";
             insert backing (claim: $m, subject: $c);",
        )
        .await
        .expect("link query");
    let (delete, link) = if delete_first {
        let delete = commit(delete_tx).await;
        (delete, commit(link_tx).await)
    } else {
        let link = commit(link_tx).await;
        (commit(delete_tx).await, link)
    };
    let dangling = "match $b isa backing; not { $b links (subject: $s); };";
    RaceOutcome {
        delete,
        link,
        dangling: rows(database, dangling).await,
        concept_survives: rows(database, "match $c isa concept;").await > 0,
    }
}

/// [`race`] on a throwaway database, deleted whether it passed or panicked.
async fn raced(delete_first: bool) -> RaceOutcome {
    let database = format!("ledgertest_{}", RunId::new().to_string().to_lowercase());
    let outcome = AssertUnwindSafe(race(&database, delete_first))
        .catch_unwind()
        .await;
    let deleted = router(&database).delete_database(&database).await;
    match outcome {
        Ok(outcome) => {
            deleted.expect("delete the database");
            outcome
        }
        Err(panic) => resume_unwind(panic),
    }
}

/// catches: a TypeDB that stops conflicting a delete with a write that matched the deleted
/// concept, so that the link may dangle.
#[tokio::test(flavor = "multi_thread")]
async fn a_concept_delete_committed_before_a_racing_link_refuses_the_link() {
    let o = raced(true).await;
    assert!(o.delete.is_ok(), "{o:?}");
    let err = o.link.as_ref().expect_err("the link is refused");
    assert!(err.contains("[STC2]"), "{err}");
    assert_eq!((o.dangling, o.concept_survives), (0, false), "{o:?}");
}

/// catches: a TypeDB that stops conflicting a delete with a concurrent commit that requires
/// the concept, so that a sync leaves an edge on a deleted concept.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_committed_before_a_racing_concept_delete_refuses_the_delete() {
    let o = raced(false).await;
    assert!(o.link.is_ok(), "{o:?}");
    let err = o.delete.as_ref().expect_err("the delete is refused");
    assert!(err.contains("[STC2]"), "{err}");
    assert_eq!((o.dangling, o.concept_survives), (0, true), "{o:?}");
}
