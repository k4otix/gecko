//! The inlined visibility clause and the schema's `visible-to` function agree (live
//! TypeDB).
//!
//! One throwaway database on `localhost:1729` (admin/password) holds beliefs and
//! episodes of every visibility owned by one agent; each is checked for the owner,
//! another existing agent and an actor with no `agent` node. The real `gecko`
//! database is never touched.

use std::collections::BTreeSet;
use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::Mutex;

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{
    ActorId, BeliefDraft, DerivationMethod, EpisodeDraft, EpistemicWriter, GeckoExtension,
    GraphReader, GraphValue, MemId, ProvenanceSource, RunContext, Visibility,
};
use mem_gecko::MemWriter;
use ulid::Ulid;

mod common;

const CORE_SCHEMA: &str = include_str!("../../gecko-engine/schema/core_schema.tql");

const OWNER: &str = "agent-a";
const OTHER: &str = "agent-b";
const FRESH: &str = "agent-never-wrote";

fn ctx(actor: &str) -> RunContext {
    RunContext::new(
        ActorId::new(actor),
        ProvenanceSource::Manual,
        chrono::DateTime::parse_from_rfc3339("2026-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc),
    )
}

/// Owner `OWNER` observes an episode, whose ownership is then given visibility `vis`
/// when one is set.
async fn episode(w: &MemWriter, router: &Arc<Mutex<TypeDbRouter>>, vis: Option<&str>) -> MemId {
    let c = ctx(OWNER);
    let id = w
        .observe(
            &c,
            EpisodeDraft {
                text: format!("episode {vis:?}"),
                event_time: c.occurred_at,
                ingest_time: c.occurred_at,
            },
        )
        .await
        .unwrap();
    if let Some(vis) = vis {
        let mut router = router.lock().await;
        let tx = router.begin_write().await.expect("write tx");
        tx.query(&format!(
            r#"match $e isa episode, has concept-id "{}";
                 $o isa ownership, links (owned: $e);
               insert $o has visibility "{vis}";"#,
            id.0
        ))
        .await
        .expect("set visibility");
        tx.commit().await.expect("commit");
    }
    id
}

/// The concept-ids among `items` that `filter` admits for `actor`, with the number of
/// rows each matched.
async fn admitted(
    store: &RouterGraphStore,
    items: &[(String, MemId)],
    actor: &str,
    filter: &str,
) -> Vec<(String, usize)> {
    let mut out = Vec::new();
    for (label, id) in items {
        let q = format!(
            "given $aid: string, $id: string;
             match $x isa memory-item, has concept-id $xc; $xc == $id;
                   {filter}
             fetch {{ \"id\": $xc }};"
        );
        let rows = store
            .read(
                &q,
                &["aid".to_string(), "id".to_string()],
                &[GraphValue::from(actor), GraphValue::from(id.0.as_str())],
            )
            .await
            .unwrap_or_else(|e| panic!("{label} as {actor}: {e}\n{q}"));
        if !rows.is_empty() {
            out.push((label.clone(), rows.len()));
        }
    }
    out
}

#[tokio::test]
async fn rust_clause_and_schema_function_agree() {
    let name = format!("vis_parity_{}", Ulid::generate().to_string().to_lowercase());
    let mut router = TypeDbRouter::new(DbConfig {
        address: "localhost:1729".to_string(),
        database: name.clone(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    });
    router
        .apply_schema(CORE_SCHEMA)
        .await
        .expect("core schema applies");
    router
        .apply_schema(mem_gecko::MemGecko::new().schema())
        .await
        .expect("mem substrate schema applies");
    let shared = Arc::new(Mutex::new(router));
    let store = RouterGraphStore::new(shared.clone());
    let w = MemWriter::new(Arc::new(RouterGraphStore::new(shared.clone())), None, None);

    let mut items = Vec::new();
    for (label, vis) in [
        ("belief-private", Visibility::Private),
        ("belief-team", Visibility::Team),
        ("belief-shared", Visibility::Shared),
    ] {
        let id = w
            .assert_belief(
                &ctx(OWNER),
                BeliefDraft {
                    text: label.to_string(),
                    owner: ActorId::new(OWNER),
                    visibility: vis,
                    confidence: Some(0.8),
                    entrenchment: None,
                    valid_from: None,
                    valid_to: None,
                },
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .unwrap();
        items.push((label.to_string(), id));
    }
    for (label, vis) in [
        ("episode-unset", None),
        ("episode-private", Some("private")),
        ("episode-team", Some("team")),
        ("episode-shared", Some("shared")),
    ] {
        items.push((label.to_string(), episode(&w, &shared, vis).await));
    }
    // The other agent has an `agent` node; the fresh actor never writes.
    episode_by(&w, OTHER).await;

    let clause = visible_to_actor("$x", "x", "aid");
    let all: BTreeSet<&str> = items.iter().map(|(l, _)| l.as_str()).collect();
    let open: BTreeSet<&str> = [
        "belief-team",
        "belief-shared",
        "episode-team",
        "episode-shared",
    ]
    .into_iter()
    .collect();
    for (actor, want) in [(OWNER, &all), (OTHER, &open), (FRESH, &open)] {
        let by_clause = admitted(&store, &items, actor, &clause).await;
        let by_function = admitted(&store, &items, actor, "true == visible-to($x, $aid);").await;
        assert_eq!(by_clause, by_function, "{actor}: clause and function agree");
        let got: BTreeSet<&str> = by_clause.iter().map(|(l, _)| l.as_str()).collect();
        assert_eq!(&got, want, "{actor}");
        assert!(
            by_clause.iter().all(|(_, n)| *n == 1),
            "{actor}: one row per item: {by_clause:?}"
        );
    }

    let agents = raw_count(&shared, FRESH).await;
    assert_eq!(agents, 0, "reads write no agent for the fresh actor");

    let mut router = shared.lock().await;
    common::drop_db_with_retry(&mut router, &name).await;
}

/// `actor` observes one episode, so its `agent` node exists.
async fn episode_by(w: &MemWriter, actor: &str) {
    let c = ctx(actor);
    w.observe(
        &c,
        EpisodeDraft {
            text: format!("{actor} was here"),
            event_time: c.occurred_at,
            ingest_time: c.occurred_at,
        },
    )
    .await
    .unwrap();
}

/// The `agent` nodes whose agent-id is `actor`.
async fn raw_count(shared: &Arc<Mutex<TypeDbRouter>>, actor: &str) -> usize {
    let mut router = shared.lock().await;
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx
        .query(&format!(
            r#"match $a isa agent, has agent-id "{actor}"; fetch {{ "a": $a.agent-id }};"#
        ))
        .await
        .expect("read query");
    let mut n = 0;
    let mut stream = answer.into_documents();
    while let Some(doc) = stream.next().await {
        doc.expect("document");
        n += 1;
    }
    n
}
