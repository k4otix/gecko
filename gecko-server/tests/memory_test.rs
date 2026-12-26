//! The memory read, recall and write routes against live TypeDB (`localhost:1729`),
//! each test in its own throwaway database.

mod common;

use std::collections::HashSet;

use axum::http::Method;
use chrono::{SecondsFormat, Utc};
use common::{created, indexed_runtime, runtime, send, state, state_with};
use gecko_runtime::config::IdentityConfig;
use gecko_runtime::{
    ActorName, Database, DerivationMethod, DeriveOpts, GeckoConfig, GeckoRuntime, ProvenanceSource,
    QueryOpts,
};
use gecko_server::config::ServerConfig;
use gecko_server::locks::{HoldKind, Holder};
use gecko_server::state::AppState;
use serde_json::{Value, json};

/// Derives a belief as `db`'s actor and returns its id.
async fn derive(db: &Database, text: &str) -> String {
    db.mem_session()
        .derive(DeriveOpts {
            visibility: None,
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
        &format!("/api/v1/db/{name}/{tail}"),
        None,
    )
    .await
}

async fn recall(state: AppState, name: &str, query: &str, body: Value) -> (u16, Value) {
    send(
        state,
        Method::POST,
        &format!("/api/v1/db/{name}/memory/recall{query}"),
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
    let db = runtime().database(name.clone());
    let id = derive(&db, "the sky is blue").await;
    let other = derive(&db, "the grass is green").await;

    let (status, body) = get(&name, "memory/beliefs").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());
    assert_eq!(body["actor"], "system");
    assert!(ids(&body["beliefs"]).contains(&id.as_str()), "{body}");

    let filtered = format!(
        "memory/beliefs?state=asserted&visibility=private&entrenchment=user-stated\
         &contested=false&owner=system&limit=5&as_of={at}&known_at={at}",
        at = now()
    );
    let (status, body) = get(&name, &filtered).await;
    assert_eq!(status, 200, "{body}");
    assert!(ids(&body["beliefs"]).contains(&id.as_str()), "{body}");

    let (status, first) = get(&name, "memory/beliefs?limit=1").await;
    assert_eq!(status, 200, "{first}");
    assert_eq!(first["beliefs"].as_array().unwrap().len(), 1, "{first}");
    assert_eq!(first["has_more"], true, "{first}");
    let cursor: String =
        form_urlencoded::byte_serialize(first["next_cursor"].as_str().unwrap().as_bytes())
            .collect();
    let (status, second) = get(&name, &format!("memory/beliefs?limit=1&cursor={cursor}")).await;
    assert_eq!(status, 200, "{second}");
    let mut paged = ids(&first["beliefs"]);
    paged.extend(ids(&second["beliefs"]));
    paged.sort_unstable();
    let mut both = vec![id.as_str(), other.as_str()];
    both.sort_unstable();
    assert_eq!(paged, both, "the two pages hold both beliefs once");

    let (status, body) = get(&name, "memory/beliefs?as_of=2026-01-01T00:00:00+00:00").await;
    assert_eq!(status, 400, "an unencoded '+' decodes to a space: {body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "as_of");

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
    let guard = created().await;
    let name = guard.0.clone();
    let rt = indexed_runtime();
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
    let guard = created().await;
    let name = guard.0.clone();
    let state = state_with(indexed_runtime(), ServerConfig::default());
    let (status, body) = recall(state, &name, "?view_as=alice", json!({"text": "sky"})).await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "view_as");
}

#[tokio::test(flavor = "multi_thread")]
async fn temporal_recall_accepts_view_as() {
    let guard = created().await;
    let name = guard.0.clone();
    let rt = indexed_runtime();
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
    let guard = created().await;
    let name = guard.0.clone();
    let state = state_with(indexed_runtime(), ServerConfig::default());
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

#[tokio::test(flavor = "multi_thread")]
async fn an_in_flight_recall_refuses_an_exclusive_request() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let _recall = state
        .locks
        .try_shared(&name, Holder::request(HoldKind::Recall))
        .unwrap();
    let (status, body) = send(
        state.clone(),
        Method::POST,
        &format!("/api/v1/databases/{name}/schema-init"),
        None,
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "CONFLICT");
    assert_eq!(
        body["error"]["details"]["holders"],
        json!([{"kind": "recall"}])
    );
}

/// How many memory items `name` holds.
async fn memory_items(name: &str) -> usize {
    let out = runtime()
        .database(name.to_string())
        .query("match $m isa memory-item; select $m;", QueryOpts::default())
        .await
        .expect("count memory items");
    serde_json::to_value(out).unwrap()["rows"]
        .as_array()
        .expect("rows")
        .len()
}

async fn post(state: AppState, name: &str, tail: &str, body: Value) -> (u16, Value) {
    send(
        state,
        Method::POST,
        &format!("/api/v1/db/{name}/{tail}"),
        Some(body),
    )
    .await
}

/// A runtime whose `[identity] actor` is `actor`.
fn runtime_as(actor: &str) -> GeckoRuntime {
    let cfg = GeckoConfig {
        identity: IdentityConfig {
            actor: ActorName::try_from(actor.to_string()).unwrap(),
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::new(cfg, common::conn())
}

/// Posts `body` to `tail`, expecting `200`, and returns the outcome.
async fn write(state: &AppState, name: &str, tail: &str, body: Value) -> Value {
    let (status, out) = post(state.clone(), name, tail, body).await;
    assert_eq!(status, 200, "{tail}: {out}");
    out
}

/// One of each write, in an order that lets each use the ids before it; returns
/// every outcome.
async fn every_write(state: &AppState, name: &str) -> Vec<Value> {
    let episode = write(state, name, "memory/episodes", json!({"text": "saw smoke"})).await;
    let ep = episode["id"].as_str().unwrap().to_string();
    let belief = write(
        state,
        name,
        "memory/beliefs",
        json!({"text": "there is a fire", "evidence": [ep], "method": "human-assertion"}),
    )
    .await;
    let b1 = belief["id"].as_str().unwrap().to_string();
    let other = write(
        state,
        name,
        "memory/beliefs",
        json!({"text": "there is no fire", "evidence": [], "method": "human-assertion",
               "confidence": 0.4}),
    )
    .await;
    let b2 = other["id"].as_str().unwrap().to_string();
    let anomaly = write(
        state,
        name,
        "memory/anomalies",
        json!({"claims": [b1.clone(), b2.clone()]}),
    )
    .await;
    let rests = write(
        state,
        name,
        "memory/rests-on",
        json!({"resting": b2.clone(), "assumptions": [b1.clone()]}),
    )
    .await;
    let superseded = write(
        state,
        name,
        &format!("memory/supersede?id={b1}"),
        json!({"text": "the fire is out", "mode": "world-change", "reason": "rain"}),
    )
    .await;
    let retracted = write(
        state,
        name,
        &format!("memory/retract?id={b2}"),
        json!({"reason": "wrong"}),
    )
    .await;
    vec![
        episode, belief, other, anomaly, rests, superseded, retracted,
    ]
}

/// Every write route, with a body it accepts in shape.
fn write_routes() -> [(&'static str, Value); 6] {
    [
        ("memory/episodes", json!({"text": "x"})),
        (
            "memory/beliefs",
            json!({"text": "x", "evidence": [], "method": "human-assertion"}),
        ),
        (
            "memory/supersede?id=mem/bel/x",
            json!({"text": "x", "mode": "correction"}),
        ),
        ("memory/retract?id=mem/bel/x", json!({})),
        ("memory/anomalies", json!({"claims": ["a", "b"]})),
        (
            "memory/rests-on",
            json!({"resting": "a", "assumptions": ["b"]}),
        ),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_are_stamped_with_the_configured_actor_and_manual_source() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state_with(runtime_as("carol"), ServerConfig::default());
    let outcomes = every_write(&state, &name).await;
    for out in &outcomes {
        assert_eq!(out["actor"], "carol", "{out}");
        assert_eq!(out["database"], name.as_str(), "{out}");
    }
    let (episode, belief) = (&outcomes[0], &outcomes[1]);
    let id = belief["id"].as_str().unwrap();

    let (status, card) = get_as(&state, &name, &format!("memory/belief?id={id}")).await;
    assert_eq!(status, 200, "{card}");
    assert_eq!(card["owners"], json!(["carol"]));

    let (status, prov) = get_as(&state, &name, &format!("memory/provenance?id={id}")).await;
    assert_eq!(status, 200, "{prov}");
    let origins = prov["origins"].as_array().unwrap();
    for (memory, out) in [(id, belief), (episode["id"].as_str().unwrap(), episode)] {
        let origin = origins
            .iter()
            .find(|o| o["memory"] == memory)
            .unwrap_or_else(|| panic!("no origin for {memory}: {prov}"));
        assert_eq!(origin["kind"], "manual", "{origin}");
        assert_eq!(origin["origin"]["type"], "doc-run", "{origin}");
        assert_eq!(origin["origin"]["run_id"], out["run_id"], "{origin}");
    }

    let superseded = &outcomes[5];
    let new = superseded["id"].as_str().unwrap();
    let (status, prov) = get_as(&state, &name, &format!("memory/provenance?id={new}")).await;
    assert_eq!(status, 200, "{prov}");
    let origin = prov["origins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["memory"] == new)
        .unwrap_or_else(|| panic!("no origin for {new}: {prov}"));
    assert_eq!(origin["kind"], "manual", "{origin}");
    assert_eq!(origin["origin"]["run_id"], superseded["run_id"], "{origin}");

    let retracted = outcomes.last().unwrap();
    let (status, card) = get_as(
        &state,
        &name,
        &format!("memory/belief?id={}", retracted["id"].as_str().unwrap()),
    )
    .await;
    assert_eq!(status, 200, "{card}");
    assert_eq!(card["retraction"]["retractor"], "carol", "{card}");
    assert_eq!(card["retraction"]["run_id"], retracted["run_id"], "{card}");
}

async fn get_as(state: &AppState, name: &str, tail: &str) -> (u16, Value) {
    send(
        state.clone(),
        Method::GET,
        &format!("/api/v1/db/{name}/{tail}"),
        None,
    )
    .await
}

#[tokio::test(flavor = "multi_thread")]
async fn each_write_gets_its_own_run_id() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let outcomes = every_write(&state, &name).await;
    let runs: HashSet<&str> = outcomes
        .iter()
        .map(|o| o["run_id"].as_str().unwrap())
        .collect();
    assert_eq!(runs.len(), outcomes.len(), "{outcomes:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_body_naming_an_actor_is_refused() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let (status, body) = post(
        state.clone(),
        &name,
        "memory/episodes",
        json!({"text": "x", "actor": "eve"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_JSON");

    for (tail, mut body) in write_routes() {
        for (field, value) in [("actor", "eve"), ("source", "tool")] {
            let mut smuggled = body.clone();
            smuggled[field] = json!(value);
            let (status, out) = post(state.clone(), &name, tail, smuggled).await;
            assert_eq!(status, 400, "{tail} {field}: {out}");
            assert_eq!(out["error"]["code"], "INVALID_JSON", "{tail} {field}");
        }
        body["run_id"] = json!("01FORGED");
        let (status, out) = post(state.clone(), &name, tail, body).await;
        assert_eq!(status, 400, "{tail} run_id: {out}");
        assert_eq!(out["error"]["code"], "INVALID_JSON", "{tail} run_id");
    }
    let listed = runtime()
        .database(name.clone())
        .belief_list(Default::default())
        .await
        .unwrap();
    assert!(listed.page.beliefs.is_empty(), "nothing is written");
}

#[tokio::test(flavor = "multi_thread")]
async fn view_as_on_a_write_is_refused() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    for (tail, body) in write_routes() {
        let sep = if tail.contains('?') { '&' } else { '?' };
        let tail = format!("{tail}{sep}view_as=alice");
        let (status, out) = post(state.clone(), &name, &tail, body).await;
        assert_eq!(status, 400, "{tail}: {out}");
        assert_eq!(out["error"]["code"], "INVALID_INPUT", "{tail}");
        assert_eq!(out["error"]["field"], "view_as", "{tail}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn supersede_and_retract_need_an_id() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    for (route, body) in [
        ("supersede", json!({"text": "x", "mode": "correction"})),
        ("retract", json!({})),
    ] {
        for query in ["", "?id=", "?id=%20"] {
            let tail = format!("memory/{route}{query}");
            let (status, out) = post(state.clone(), &name, &tail, body.clone()).await;
            assert_eq!(status, 400, "{tail}: {out}");
            assert_eq!(out["error"]["code"], "INVALID_INPUT", "{tail}");
            assert_eq!(out["error"]["field"], "id", "{tail}");
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_is_refused_during_an_exclusive_hold() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let _held = state
        .locks
        .try_exclusive(&name, Holder::request(HoldKind::SyncOkf))
        .unwrap();
    for (tail, body) in write_routes() {
        let (status, out) = post(state.clone(), &name, tail, body).await;
        assert_eq!(status, 409, "{tail}: {out}");
        assert_eq!(out["error"]["code"], "CONFLICT", "{tail}");
        assert_eq!(
            out["error"]["details"]["holders"],
            json!([{"kind": "sync_okf"}]),
            "{tail}"
        );
    }
    assert_eq!(memory_items(&name).await, 0, "nothing is written");
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_proceed_beside_a_shared_hold() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let _run = state
        .locks
        .try_shared(&name, Holder::job(HoldKind::PlaybookRun, "job-1".into()))
        .unwrap();
    every_write(&state, &name).await;
    assert_eq!(
        state.locks.holders(Some(&name)),
        vec![Holder::job(HoldKind::PlaybookRun, "job-1".into())],
        "each write releases its own hold"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn retract_honours_max_entrenchment() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let belief = write(
        &state,
        &name,
        "memory/beliefs",
        json!({"text": "stated by a human", "evidence": [], "method": "human-assertion"}),
    )
    .await;
    let id = belief["id"].as_str().unwrap();

    let (status, out) = post(
        state.clone(),
        &name,
        &format!("memory/retract?id={id}"),
        json!({"max_entrenchment": "tool-derived"}),
    )
    .await;
    assert_eq!(status, 409, "{out}");
    assert_eq!(out["error"]["code"], "ENTRENCHMENT_VIOLATION");
    let (_, card) = get_as(&state, &name, &format!("memory/belief?id={id}")).await;
    assert_eq!(
        card["state"], "asserted",
        "a refused retraction writes nothing"
    );

    let out = write(
        &state,
        &name,
        &format!("memory/retract?id={id}"),
        json!({"max_entrenchment": "user-stated", "reason": "withdrawn"}),
    )
    .await;
    assert_eq!(out["id"], id);
    assert_eq!(out["blast_radius"], json!([]));
    let (_, card) = get_as(&state, &name, &format!("memory/belief?id={id}")).await;
    assert_eq!(card["state"], "retracted", "{card}");
    assert_eq!(card["retraction"]["reason"], "withdrawn", "{card}");
}

#[tokio::test(flavor = "multi_thread")]
async fn kebab_values_round_trip() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let belief = write(
        &state,
        &name,
        "memory/beliefs",
        json!({"text": "a scanner said so", "evidence": [], "method": "external-tool"}),
    )
    .await;
    let id = belief["id"].as_str().unwrap();
    let (_, card) = get_as(&state, &name, &format!("memory/belief?id={id}")).await;
    assert_eq!(card["entrenchment"], "tool-derived", "{card}");

    let (status, out) = post(
        state.clone(),
        &name,
        "memory/beliefs",
        json!({"text": "x", "evidence": [], "method": "ExternalTool"}),
    )
    .await;
    assert_eq!(status, 400, "{out}");
    assert_eq!(out["error"]["code"], "INVALID_JSON");

    let (status, out) = post(
        state.clone(),
        &name,
        &format!("memory/supersede?id={id}"),
        json!({"text": "y", "mode": "Correction"}),
    )
    .await;
    assert_eq!(status, 400, "{out}");
    assert_eq!(out["error"]["code"], "INVALID_JSON");

    let out = write(
        &state,
        &name,
        &format!("memory/supersede?id={id}"),
        json!({"text": "the scanner was wrong", "mode": "correction",
               "entrenchment": "user-stated"}),
    )
    .await;
    assert_eq!(out["mode"], "correction");
    let new = out["id"].as_str().unwrap();
    let (_, card) = get_as(&state, &name, &format!("memory/belief?id={new}")).await;
    assert_eq!(card["entrenchment"], "user-stated", "{card}");

    let (status, out) = post(
        state,
        &name,
        &format!("memory/retract?id={new}"),
        json!({"max_entrenchment": "UserStated"}),
    )
    .await;
    assert_eq!(status, 400, "{out}");
    assert_eq!(out["error"]["code"], "INVALID_JSON");
}

#[tokio::test(flavor = "multi_thread")]
async fn belief_and_supersede_bodies_take_visibility() {
    let guard = created().await;
    let name = guard.0.clone();
    let st = state(ServerConfig::default());
    let team = write(
        &st,
        &name,
        "memory/beliefs",
        json!({"text": "the gateway is patched", "method": "human-assertion",
               "visibility": "team"}),
    )
    .await;
    let id = team["id"].as_str().unwrap().to_string();
    let (status, body) = post(
        st.clone(),
        &name,
        &format!("memory/supersede?id={id}"),
        json!({"text": "kept to myself", "mode": "correction", "visibility": "private"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
    write(
        &st,
        &name,
        "memory/beliefs",
        json!({"text": "unscoped", "method": "human-assertion", "visibility": null}),
    )
    .await;
    let (status, body) = post(
        st.clone(),
        &name,
        "memory/beliefs",
        json!({"text": "x", "method": "human-assertion", "visibility": "public"}),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_JSON", "{body}");
    let kept = write(
        &st,
        &name,
        &format!("memory/supersede?id={id}"),
        json!({"text": "patched and rebooted", "mode": "correction", "visibility": null}),
    )
    .await;
    assert!(kept["id"].is_string(), "{kept}");
}

/// catches: the flag lost between the body and the writer, or keeping only one of the two
/// kinds of link.
#[tokio::test(flavor = "multi_thread")]
async fn a_promotion_over_http_keeps_its_links() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let mut ids = Vec::new();
    for text in ["an assumption", "a claim", "a conclusion"] {
        let out = write(
            &state,
            &name,
            "memory/beliefs",
            json!({"text": text, "evidence": [], "method": "llm-synthesis"}),
        )
        .await;
        ids.push(out["id"].as_str().unwrap().to_string());
    }
    let [assumption, claim, conclusion] = &ids[..] else {
        unreachable!("three beliefs")
    };
    for (resting, on) in [(claim, assumption), (conclusion, claim)] {
        write(
            &state,
            &name,
            "memory/rests-on",
            json!({"resting": resting, "assumptions": [on]}),
        )
        .await;
    }

    let promoted = write(
        &state,
        &name,
        &format!("memory/supersede?id={claim}"),
        json!({"text": "a claim, confirmed", "mode": "correction",
               "entrenchment": "user-stated", "same_claim": true}),
    )
    .await;
    let promoted = promoted["id"].as_str().unwrap();

    let (_, card) = get_as(&state, &name, &format!("memory/belief?id={promoted}")).await;
    assert_eq!(card["rests_on"], json!([assumption]), "{card}");
    let out = write(
        &state,
        &name,
        &format!("memory/retract?id={promoted}"),
        json!({}),
    )
    .await;
    assert_eq!(out["blast_radius"], json!([conclusion]), "{out}");
}

/// catches: the rule missing from the request, where the refusal names the field.
#[tokio::test(flavor = "multi_thread")]
async fn same_claim_with_a_world_change_is_refused() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let belief = write(
        &state,
        &name,
        "memory/beliefs",
        json!({"text": "a claim", "evidence": [], "method": "human-assertion"}),
    )
    .await;
    let id = belief["id"].as_str().unwrap();
    let (status, out) = post(
        state.clone(),
        &name,
        &format!("memory/supersede?id={id}"),
        json!({"text": "a claim", "mode": "world-change", "same_claim": true}),
    )
    .await;
    assert_eq!(status, 400, "{out}");
    assert_eq!(out["error"]["code"], "INVALID_INPUT", "{out}");
    assert_eq!(out["error"]["field"], "mode", "{out}");
    let (_, card) = get_as(&state, &name, &format!("memory/belief?id={id}")).await;
    assert_eq!(card["state"], "asserted", "{card}");
}

/// A write naming an id its caller cannot use says which input named it, by the name
/// the route gives that input, and which ids are at fault.
///
/// catches: a route with another surface's field name, or a detail lost on the way out.
#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_id_is_named() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let belief = async |text: &str| {
        let body = json!({"text": text, "evidence": [], "method": "human-assertion"});
        let out = write(&state, &name, "memory/beliefs", body).await;
        out["id"].as_str().unwrap().to_string()
    };
    let real = belief("held").await;
    let superseded = belief("replaced").await;
    let successor = write(
        &state,
        &name,
        &format!("memory/supersede?id={superseded}"),
        json!({"text": "the replacement", "mode": "correction"}),
    )
    .await["id"]
        .clone();
    let retracted = belief("withdrawn").await;
    write(
        &state,
        &name,
        &format!("memory/retract?id={retracted}"),
        json!({}),
    )
    .await;
    let gone = "mem/bel/NOPE";
    let spaced = format!(" {real}");
    let derive = |evidence: Value| json!({"text": "derived", "evidence": evidence, "method": "llm-synthesis"});
    let none = |resource: &str, id: &str| json!({"resource": resource, "id": id, "ids": [id]});
    let supersede = json!({"text": "a revision", "mode": "correction"});

    for (tail, body, status, field, details) in [
        (
            "memory/beliefs".to_string(),
            derive(json!([real, gone])),
            404,
            "evidence",
            none("memory-item", gone),
        ),
        (
            "memory/beliefs".to_string(),
            derive(json!([spaced])),
            404,
            "evidence",
            none("memory-item", &spaced),
        ),
        (
            "memory/anomalies".to_string(),
            json!({"claims": [real, gone]}),
            404,
            "claims",
            none("belief", gone),
        ),
        (
            "memory/rests-on".to_string(),
            json!({"resting": gone, "assumptions": [real]}),
            404,
            "resting",
            none("memory-item", gone),
        ),
        (
            "memory/rests-on".to_string(),
            json!({"resting": real, "assumptions": [gone]}),
            404,
            "assumptions",
            none("memory-item", gone),
        ),
        (
            format!("memory/retract?id=%20{real}"),
            json!({}),
            404,
            "id",
            none("belief", &spaced),
        ),
        (
            format!("memory/retract?id={gone}"),
            json!({}),
            404,
            "id",
            none("belief", gone),
        ),
        (
            format!("memory/retract?id={gone}"),
            json!({"max_entrenchment": "tool-derived"}),
            404,
            "id",
            none("belief", gone),
        ),
        (
            format!("memory/supersede?id={gone}"),
            supersede.clone(),
            404,
            "id",
            none("belief", gone),
        ),
        (
            format!("memory/retract?id={superseded}"),
            json!({}),
            400,
            "id",
            json!({"id": superseded, "state": "superseded", "successor": successor}),
        ),
        (
            format!("memory/supersede?id={retracted}"),
            supersede.clone(),
            400,
            "id",
            json!({"id": retracted, "state": "retracted"}),
        ),
    ] {
        let (got, out) = post(state.clone(), &name, &tail, body.clone()).await;
        let case = format!("{tail} {body}: {out}");
        assert_eq!(got, status, "{case}");
        let code = if status == 404 {
            "NOT_FOUND"
        } else {
            "INVALID_INPUT"
        };
        assert_eq!(out["error"]["code"], code, "{case}");
        assert_eq!(out["error"]["field"], field, "{case}");
        assert_eq!(out["error"]["details"], details, "{case}");
        // Delimited, so a stray space around the id shows.
        let quoted = format!("`{}`", details["id"].as_str().unwrap());
        let message = out["error"]["message"].as_str().unwrap();
        assert!(message.contains(&quoted), "{case}");
    }
}

/// catches: blaming an input the caller never sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_world_change_outside_the_beliefs_window_names_its_input() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let january = write(
        &state,
        &name,
        "memory/beliefs",
        json!({"text": "true in january", "evidence": [], "method": "human-assertion",
               "valid_from": "2026-01-01T00:00:00Z", "valid_to": "2026-02-01T00:00:00Z"}),
    )
    .await;
    let id = january["id"].as_str().unwrap();
    for (valid_from, field) in [
        (Value::Null, "mode"),
        (json!("2026-03-01T00:00:00Z"), "valid_from"),
    ] {
        let (status, out) = post(
            state.clone(),
            &name,
            &format!("memory/supersede?id={id}"),
            json!({"text": "it changed", "mode": "world-change", "valid_from": valid_from}),
        )
        .await;
        assert_eq!(status, 400, "{out}");
        assert_eq!(out["error"]["code"], "INVALID_INPUT", "{out}");
        assert_eq!(out["error"]["field"], field, "{out}");
        assert!(
            out["error"].get("details").is_none_or(Value::is_null),
            "{out}"
        );
    }
}
