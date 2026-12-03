//! The belief read and recall routes against live TypeDB (`localhost:1729`), with
//! beliefs derived through the runtime into a throwaway database.

mod common;

use axum::http::Method;
use chrono::{SecondsFormat, Utc};
use common::{created, indexed_runtime, runtime, send, state, state_with};
use gecko_runtime::{ActorName, Database, DerivationMethod, DeriveOpts, ProvenanceSource};
use gecko_server::config::ServerConfig;
use gecko_server::locks::{HoldKind, Holder};
use gecko_server::state::AppState;
use serde_json::{Value, json};

/// Derives a belief as `db`'s actor and returns its id.
async fn derive(db: &Database, text: &str) -> String {
    db.mem_session()
        .derive(DeriveOpts {
            text: text.to_string(),
            evidence: vec![],
            method: DerivationMethod::HumanAssertion,
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            source: ProvenanceSource::Manual,
        })
        .await
        .expect("derive")
        .id
}

fn as_actor(db: &Database, actor: &str) -> Database {
    db.with_actor(ActorName::try_from(actor.to_string()).unwrap())
}

async fn get(name: &str, tail: &str) -> (u16, Value) {
    send(
        state(ServerConfig::default()),
        Method::GET,
        &format!("/api/v0/db/{name}/{tail}"),
        None,
    )
    .await
}

async fn recall(state: AppState, name: &str, query: &str, body: Value) -> (u16, Value) {
    send(
        state,
        Method::POST,
        &format!("/api/v0/db/{name}/memory/recall{query}"),
        Some(body),
    )
    .await
}

fn ids(beliefs: &Value) -> Vec<&str> {
    beliefs
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap())
        .collect()
}

fn now() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[tokio::test(flavor = "multi_thread")]
async fn belief_reads_round_trip() {
    let guard = created().await;
    let name = guard.0.clone();
    let id = derive(&runtime().database(name.clone()), "the sky is blue").await;

    let (status, body) = get(&name, "memory/beliefs").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());
    assert_eq!(body["actor"], "system");
    assert!(ids(&body["beliefs"]).contains(&id.as_str()), "{body}");

    let filtered = format!(
        "memory/beliefs?state=asserted&visibility=private&entrenchment=user-stated\
         &contested=false&owner=system&limit=5&known_at={}",
        now()
    );
    let (status, body) = get(&name, &filtered).await;
    assert_eq!(status, 200, "{body}");
    assert!(ids(&body["beliefs"]).contains(&id.as_str()), "{body}");

    let (status, body) = get(&name, "memory/beliefs?state=retracted").await;
    assert_eq!(status, 200, "{body}");
    assert!(!ids(&body["beliefs"]).contains(&id.as_str()), "{body}");

    let (status, body) = get(&name, "memory/beliefs?state=gone").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "state");

    let (status, body) = get(&name, "memory/beliefs?owner=%20").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "owner");

    let (status, body) = get(&name, &format!("memory/belief?id={id}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["id"], id.as_str());

    let (status, body) = get(
        &name,
        &format!("memory/provenance?id={id}&max_depth=2&max_nodes=10"),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["root"], id.as_str());

    let (status, body) = get(&name, &format!("memory/blast-radius?id={id}")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["target"]["id"], id.as_str());

    let (status, body) = get(&name, "memory/belief?id=mem/bel/01NOTHINGHERE0000000000000").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "NOT_FOUND");
}

#[tokio::test(flavor = "multi_thread")]
async fn view_as_hides_a_private_belief() {
    let guard = created().await;
    let name = guard.0.clone();
    let db = runtime().database(name.clone());
    let id = derive(&as_actor(&db, "alice"), "alice's view").await;

    let (status, body) = get(&name, "memory/beliefs?view_as=alice").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "alice");
    assert!(ids(&body["beliefs"]).contains(&id.as_str()), "{body}");

    let (status, body) = get(&name, "memory/beliefs?view_as=bob").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "bob");
    assert!(!ids(&body["beliefs"]).contains(&id.as_str()), "{body}");

    for route in ["belief", "provenance", "blast-radius"] {
        let (status, body) = get(&name, &format!("memory/{route}?id={id}&view_as=alice")).await;
        assert_eq!(status, 200, "{route}: {body}");
        assert_eq!(body["actor"], "alice", "{route}");
        let (status, body) = get(&name, &format!("memory/{route}?id={id}&view_as=bob")).await;
        assert_eq!(status, 404, "{route}: {body}");
        assert_eq!(body["error"]["code"], "NOT_FOUND", "{route}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_or_blank_id_is_invalid_input() {
    let guard = created().await;
    let name = guard.0.clone();
    for route in ["belief", "provenance", "blast-radius"] {
        for query in ["", "?id=", "?id=%20%20"] {
            let tail = format!("memory/{route}{query}");
            let (status, body) = get(&name, &tail).await;
            assert_eq!(status, 400, "{tail}: {body}");
            assert_eq!(body["error"]["code"], "INVALID_INPUT", "{tail}");
            assert_eq!(body["error"]["field"], "id", "{tail}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn present_state_recall_ranks_by_similarity_and_releases_its_hold() {
    let dir = tempfile::tempdir().unwrap();
    let guard = created().await;
    let name = guard.0.clone();
    let rt = indexed_runtime(dir.path());
    let id = derive(&rt.database(name.clone()), "the sky is blue").await;
    let state = state_with(rt, ServerConfig::default());

    let (status, body) = recall(
        state.clone(),
        &name,
        "",
        json!({"text": "sky colour", "max_chunks": 3}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "system");
    assert_eq!(body["ranking"], "similarity");
    assert!(ids(&body["chunks"]).contains(&id.as_str()), "{body}");
    assert!(state.locks.holders(Some(&name)).is_empty());

    let (status, body) = recall(state.clone(), &name, "", json!({"text": "  "})).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["field"], "text");

    let (status, body) = recall(state, &name, "", json!({"text": "sky", "actor": "mallory"})).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_JSON");
}

#[tokio::test(flavor = "multi_thread")]
async fn present_state_recall_refuses_view_as() {
    let dir = tempfile::tempdir().unwrap();
    let guard = created().await;
    let name = guard.0.clone();
    let state = state_with(indexed_runtime(dir.path()), ServerConfig::default());
    let (status, body) = recall(state, &name, "?view_as=alice", json!({"text": "sky"})).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "view_as");
}

#[tokio::test(flavor = "multi_thread")]
async fn temporal_recall_accepts_view_as() {
    let dir = tempfile::tempdir().unwrap();
    let guard = created().await;
    let name = guard.0.clone();
    let rt = indexed_runtime(dir.path());
    let id = derive(
        &as_actor(&rt.database(name.clone()), "alice"),
        "alice's view",
    )
    .await;
    let state = state_with(rt, ServerConfig::default());
    let at = now();

    let (status, body) = recall(
        state.clone(),
        &name,
        "?view_as=alice",
        json!({"as_of": at, "known_at": at}),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "alice");
    assert_eq!(body["ranking"], "time");
    assert!(ids(&body["chunks"]).contains(&id.as_str()), "{body}");

    let (status, body) = recall(state, &name, "?view_as=bob", json!({"as_of": at})).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "bob");
    assert!(!ids(&body["chunks"]).contains(&id.as_str()), "{body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn recall_is_refused_during_an_exclusive_hold() {
    let dir = tempfile::tempdir().unwrap();
    let guard = created().await;
    let name = guard.0.clone();
    let state = state_with(indexed_runtime(dir.path()), ServerConfig::default());
    let _held = state
        .locks
        .try_exclusive(&name, Holder::request(HoldKind::SyncOkf))
        .unwrap();

    let (status, body) = recall(state.clone(), &name, "", json!({"text": "sky"})).await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "CONFLICT");
    assert_eq!(
        body["error"]["details"]["holders"],
        json!([{"kind": "sync_okf"}])
    );

    let (status, body) = recall(state, &name, "", json!({"as_of": now()})).await;
    assert_eq!(status, 200, "a temporal recall takes no hold: {body}");
}
