//! The memory read, recall and write routes against live TypeDB (`localhost:1729`),
//! each test in its own throwaway database.

mod common;

use std::collections::HashSet;

use axum::http::Method;
use chrono::{SecondsFormat, Utc};
use common::{belief, created, indexed_runtime, runtime, send, state, state_with};
use gecko_runtime::config::IdentityConfig;
use gecko_runtime::{ActorName, Database, GeckoConfig, GeckoRuntime, QueryOpts};
use gecko_server::config::ServerConfig;
use gecko_server::locks::{HoldKind, Holder};
use gecko_server::state::AppState;
use serde_json::{Value, json};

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
    let (id, _) = belief(&db, "the sky is blue").await;
    let (other, _) = belief(&db, "the grass is green").await;

    let (status, body) = get(&name, "memory/beliefs").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], name.as_str());
    assert_eq!(body["actor"], "system");
    assert!(ids(&body["beliefs"]).contains(&id.as_str()), "{body}");

    let filtered = format!(
        "memory/beliefs?state=asserted&visibility=private&entrenchment=user-stated\
         &min_tier=tool-derived&contested=false&owner=system&limit=5&as_of={at}&known_at={at}",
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

    let (status, body) = get(&name, "memory/beliefs?edge_kind=technique-detection").await;
    assert_eq!(status, 400, "no extension of this database: {body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "edge_kind");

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
    let (id, _) = belief(&as_actor(&db, "alice"), "alice's view").await;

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
    let (id, _) = belief(&rt.database(name.clone()), "the sky is blue").await;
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
    let (id, _) = belief(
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

/// catches: a temporal recall that writes: under the name `view_as` gives, or while something
/// else holds the database alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_temporal_recall_writes_nothing() {
    let guard = created().await;
    let name = guard.0.clone();
    let rt = indexed_runtime();
    let db = rt.database(name.clone());
    let state = state_with(rt, ServerConfig::default());
    let (status, body) = send(
        state.clone(),
        Method::POST,
        &format!("/api/v1/db/{name}/memory/beliefs"),
        Some(json!({"text": "seen by all", "method": "human-assertion", "visibility": "team"})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let id = body["id"].as_str().unwrap().to_string();
    let trace = async || {
        let mut trace = Vec::new();
        for label in ["agent", "doc-run", "retrieval-event", "surfaced"] {
            let tql = format!("match $x isa {label};");
            let outcome = db.query(&tql, QueryOpts::default()).await.unwrap();
            let outcome = serde_json::to_value(outcome).unwrap();
            trace.push((label, outcome["rows"].as_array().unwrap().len()));
        }
        trace
    };
    let before = trace().await;
    let _held = state
        .locks
        .try_exclusive(&name, Holder::request(HoldKind::SyncOkf))
        .unwrap();

    for (query, actor) in [("?view_as=mallory", "mallory"), ("", "system")] {
        for time in ["as_of", "known_at"] {
            let (status, body) = recall(state.clone(), &name, query, json!({ time: now() })).await;
            assert_eq!(status, 200, "{query} {time}: {body}");
            assert_eq!(body["actor"], actor);
            assert_eq!(body.get("run_id"), Some(&Value::Null), "{query} {time}");
            assert_eq!(ids(&body["chunks"]), [id.as_str()], "{query} {time}");
            assert_eq!(trace().await, before, "{query} {time}");
        }
    }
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
    let ingested = write(
        state,
        name,
        "memory/ingest",
        json!({"messages": [{"text": "I smell gas"}],
               "candidates": [{"text": "there is a leak", "from": [0]}]}),
    )
    .await;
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
    let ended = write(
        state,
        name,
        &format!("memory/end?id={b1}"),
        json!({"reason": "rain", "successor": {"text": "the fire is out", "method": "human-assertion"}}),
    )
    .await;
    let edge = anomaly["edge_id"].as_str().unwrap();
    let withdrawn = write(
        state,
        name,
        &format!("memory/withdraw?id={edge}"),
        json!({"reason": "wrong"}),
    )
    .await;
    vec![
        episode, belief, other, anomaly, rests, ended, withdrawn, ingested,
    ]
}

/// Every write route, with a body it accepts in shape.
fn write_routes() -> [(&'static str, Value); 7] {
    [
        ("memory/episodes", json!({"text": "x"})),
        (
            "memory/ingest",
            json!({"messages": [{"text": "m"}], "candidates": [{"text": "x", "from": [0]}]}),
        ),
        (
            "memory/beliefs",
            json!({"text": "x", "evidence": [], "method": "human-assertion"}),
        ),
        ("memory/end?id=mem/bel/x", json!({})),
        ("memory/withdraw?id=mem/edge/x", json!({})),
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
        let run = out["run_id"].as_str().unwrap();
        let (status, run) = get_as(&state, &name, &format!("runs/{run}")).await;
        assert_eq!(status, 200, "{out}: {run}");
        assert_eq!(run["run"]["actor_class"], "human", "{out}: {run}");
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

    let ended = &outcomes[5];
    let new = ended["successor"].as_str().unwrap();
    let (status, prov) = get_as(&state, &name, &format!("memory/provenance?id={new}")).await;
    assert_eq!(status, 200, "{prov}");
    let origin = prov["origins"]
        .as_array()
        .unwrap()
        .iter()
        .find(|o| o["memory"] == new)
        .unwrap_or_else(|| panic!("no origin for {new}: {prov}"));
    assert_eq!(origin["kind"], "manual", "{origin}");
    assert_eq!(origin["origin"]["run_id"], ended["run_id"], "{origin}");

    let (status, card) = get_as(&state, &name, &format!("memory/belief?id={id}")).await;
    assert_eq!(status, 200, "{card}");
    let ending = &card["ending"];
    assert_eq!(ending["ender"], "carol", "{card}");
    assert_eq!(ending["run_id"], ended["run_id"], "{card}");
    assert_eq!(ending["edge_id"], ended["edge_id"], "{card}");
    assert_eq!(ending["reason"], "rain", "{card}");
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

/// catches: a person's candidate that names its method and has it ignored, a refusal that does
/// not say which candidate, a bad candidate found after a good one was written, and a reply that
/// does not say that nothing was compared.
#[tokio::test(flavor = "multi_thread")]
async fn ingest_over_http() {
    let guard = created().await;
    let name = guard.0.clone();
    let said = |candidates: Value| {
        json!({"messages": [{"text": "it is wet", "author": "ana"}], "candidates": candidates,
               "visibility": "team"})
    };
    let state = state(ServerConfig::default());
    let good = json!({"text": "it rained", "from": [0]});
    let mut unknown = said(json!([good]));
    unknown["messages"][0]["role"] = json!("user");
    for (body, code, field) in [
        (
            said(json!([good, {"text": "x", "from": [0], "method": "human-assertion"}])),
            "INVALID_JSON",
            Value::Null,
        ),
        (unknown, "INVALID_JSON", Value::Null),
        (
            said(json!([good, {"text": "x", "from": [1]}])),
            "INVALID_INPUT",
            json!("candidates[1].from"),
        ),
    ] {
        let (status, error) = refused(&state, &name, "memory/ingest", body).await;
        assert_eq!((status, &error["code"]), (400, &json!(code)), "{error}");
        assert_eq!(error["field"], field, "{error}");
    }
    assert_eq!(memory_items(&name).await, 0, "nothing is written");

    let first = write(&state, &name, "memory/ingest", said(json!([good]))).await;
    assert_eq!(first["results"][0]["related"], Value::Null, "{first}");
    let id = first["results"][0]["id"].as_str().unwrap();
    assert_eq!(card(&state, &name, id).await["method"], "llm-synthesis");
}

/// catches: a parameter that is parsed and not passed on; messages that only their owner is
/// shown.
#[tokio::test(flavor = "multi_thread")]
async fn ingested_beliefs_are_listed_with_their_messages() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let said = json!({
        "messages": [
            {"text": "yes, since noon", "author": "ben", "at": "2026-01-02T00:00:00Z"},
            {"text": "is it raining?", "author": "ana", "at": "2026-01-01T00:00:00Z"},
        ],
        "candidates": [{"text": "it rained from noon", "from": [0, 1]}],
        "visibility": "team",
    });
    let first = write(&state, &name, "memory/ingest", said).await;
    let id = first["results"][0]["id"].as_str().unwrap();
    let plain =
        json!({"text": "the gate is shut", "method": "llm-synthesis", "visibility": "team"});
    write(&state, &name, "memory/beliefs", plain).await;

    for reader in ["", "&view_as=alice"] {
        let tail = format!("memory/beliefs?cites=episode&messages=true{reader}");
        let (status, body) = get(&name, &tail).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(ids(&body["beliefs"]), [id], "{body}");
        let row = &body["beliefs"][0];
        assert_eq!(row["other_sources"], 0, "{row}");
        let messages: Vec<_> = row["messages"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m["text"].as_str().unwrap(),
                    m["event_time"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            messages,
            [
                ("ana: is it raining?", "2026-01-01T00:00:00Z"),
                ("ben: yes, since noon", "2026-01-02T00:00:00Z"),
            ]
        );
    }

    let (_, body) = get(&name, "memory/beliefs").await;
    assert_eq!(ids(&body["beliefs"]).len(), 2, "{body}");
    for row in body["beliefs"].as_array().unwrap() {
        assert!(row.get("messages").is_none(), "{row}");
        assert!(row.get("other_sources").is_none(), "{row}");
    }

    let (status, body) = get(&name, "memory/beliefs?cites=belief").await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT");
    assert_eq!(body["error"]["field"], "cites");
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
async fn end_and_withdraw_need_an_id() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    for route in ["end", "withdraw"] {
        for query in ["", "?id=", "?id=%20"] {
            let tail = format!("memory/{route}{query}");
            let (status, out) = post(state.clone(), &name, &tail, json!({})).await;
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

/// States a belief of its own text over HTTP; its id.
async fn stated(state: &AppState, name: &str, text: &str) -> String {
    let body = json!({"text": text, "method": "human-assertion"});
    let out = write(state, name, "memory/beliefs", body).await;
    out["id"].as_str().unwrap().to_string()
}

async fn card(state: &AppState, name: &str, id: &str) -> Value {
    let (status, card) = get_as(state, name, &format!("memory/belief?id={id}")).await;
    assert_eq!(status, 200, "{card}");
    card
}

/// Posts `body` to `tail`, expecting a refusal, and returns its status and error.
async fn refused(state: &AppState, name: &str, tail: &str, body: Value) -> (u16, Value) {
    let (status, out) = post(state.clone(), name, tail, body).await;
    assert_ne!(status, 200, "{tail}: {out}");
    (status, out["error"].clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn end_honours_max_entrenchment() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let id = stated(&state, &name, "stated by a human").await;
    let tail = format!("memory/end?id={id}");

    let cap = json!({"max_entrenchment": "tool-derived"});
    let (status, error) = refused(&state, &name, &tail, cap).await;
    assert_eq!(status, 409, "{error}");
    assert_eq!(error["code"], "ENTRENCHMENT_VIOLATION", "{error}");
    let kept = card(&state, &name, &id).await;
    assert_eq!(kept["state"], "asserted", "a refused end writes nothing");

    let body = json!({"max_entrenchment": "user-stated", "reason": "withdrawn"});
    let out = write(&state, &name, &tail, body).await;
    assert_eq!(out["id"], id.as_str(), "{out}");
    assert_eq!(out["successor"], Value::Null, "{out}");
    assert_eq!(out["undermined"], json!([]), "{out}");
    let ended = card(&state, &name, &id).await;
    assert_eq!(ended["state"], "retracted", "{ended}");
    assert_eq!(ended["ending"]["reason"], "withdrawn", "{ended}");
}

#[tokio::test(flavor = "multi_thread")]
async fn kebab_values_round_trip() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let body = json!({"text": "a scanner said so", "method": "external-tool"});
    let out = write(&state, &name, "memory/beliefs", body).await;
    let id = out["id"].as_str().unwrap();
    assert_eq!(
        card(&state, &name, id).await["entrenchment"],
        "tool-derived"
    );
    let end = format!("memory/end?id={id}");

    for (tail, body) in [
        (
            "memory/beliefs",
            json!({"text": "x", "method": "ExternalTool"}),
        ),
        (
            &end,
            json!({"successor": {"text": "y", "method": "HumanAssertion"}}),
        ),
        (&end, json!({"max_entrenchment": "UserStated"})),
    ] {
        let (status, error) = refused(&state, &name, tail, body.clone()).await;
        assert_eq!(status, 400, "{body}: {error}");
        assert_eq!(error["code"], "INVALID_JSON", "{body}: {error}");
    }

    let successor = json!({"text": "the scanner was wrong", "method": "human-assertion"});
    let out = write(&state, &name, &end, json!({"successor": successor})).await;
    let new = out["successor"].as_str().unwrap();
    assert_eq!(
        card(&state, &name, new).await["entrenchment"],
        "user-stated"
    );
}

/// catches: a successor's visibility dropped on the way, which would inherit the ended
/// belief's in place of a refusal, or an audience the ledger does not have accepted.
#[tokio::test(flavor = "multi_thread")]
async fn belief_and_successor_bodies_take_visibility() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let body = json!({"text": "the gateway is patched", "method": "human-assertion",
                      "visibility": "team"});
    let team = write(&state, &name, "memory/beliefs", body).await;
    let end = format!("memory/end?id={}", team["id"].as_str().unwrap());
    let successor = |text: &str, visibility: Value| {
        json!({"successor": {"text": text, "method": "human-assertion",
                             "visibility": visibility}})
    };

    let narrowed = successor("kept to myself", json!("private"));
    let (status, error) = refused(&state, &name, &end, narrowed).await;
    assert_eq!(status, 400, "{error}");
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");
    assert_eq!(error["field"], "successor.visibility", "{error}");

    for unknown in ["public", "shared"] {
        let body = json!({"text": "x", "method": "human-assertion", "visibility": unknown});
        let (status, error) = refused(&state, &name, "memory/beliefs", body).await;
        assert_eq!(status, 400, "{error}");
        assert_eq!(error["code"], "INVALID_JSON", "{error}");
    }

    let body = json!({"text": "unscoped", "method": "human-assertion", "visibility": null});
    let unscoped = write(&state, &name, "memory/beliefs", body).await;
    let kept = write(&state, &name, &end, successor("patched twice", Value::Null)).await;
    for (id, visibility) in [(&unscoped["id"], "private"), (&kept["successor"], "team")] {
        let card = card(&state, &name, id.as_str().unwrap()).await;
        assert_eq!(card["visibility"], visibility, "{card}");
    }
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
        let body = json!({"text": text, "evidence": [], "method": "llm-synthesis"});
        let out = write(&state, &name, "memory/beliefs", body).await;
        ids.push(out["id"].as_str().unwrap().to_string());
    }
    let [assumption, claim, conclusion] = &ids[..] else {
        unreachable!("three beliefs")
    };
    for (resting, on) in [(claim, assumption), (conclusion, claim)] {
        let body = json!({"resting": resting, "assumptions": [on]});
        let out = write(&state, &name, "memory/rests-on", body).await;
        assert_eq!(out["edges"][0]["assumption"], on.as_str(), "{out}");
    }

    let promoted = write(
        &state,
        &name,
        &format!("memory/end?id={claim}"),
        json!({"successor": {"text": "a claim, confirmed", "method": "human-assertion"},
               "same_claim": true}),
    )
    .await;
    assert_eq!(promoted["undermined"], json!([]), "{promoted}");
    let promoted = promoted["successor"].as_str().unwrap();

    let after = card(&state, &name, promoted).await;
    let rests_on = after["rests_on"].as_array().unwrap();
    assert_eq!(rests_on.len(), 1, "{after}");
    assert_eq!(rests_on[0]["id"], assumption.as_str(), "{after}");
    let tail = format!("memory/end?id={promoted}");
    let out = write(&state, &name, &tail, json!({})).await;
    assert_eq!(
        out["undermined"],
        json!([{"id": conclusion, "undermined": "refuted"}]),
        "{out}"
    );
}

/// catches: a body field that never reaches the runtime, or a refusal that names its input
/// by another surface's name.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_end_names_its_input_and_writes_nothing() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let body = json!({"text": "true in january", "method": "human-assertion",
                      "valid_from": "2026-01-01T00:00:00Z", "valid_to": "2026-02-01T00:00:00Z"});
    let january = write(&state, &name, "memory/beliefs", body).await;
    let id = january["id"].as_str().unwrap();
    let tail = format!("memory/end?id={id}");
    let successor = json!({"text": "it changed", "method": "human-assertion"});
    let mut later = successor.clone();
    later["valid_from"] = json!("2026-01-20T00:00:00Z");

    for (body, field) in [
        (
            json!({"effective_at": "2026-03-01T00:00:00Z"}),
            "effective_at",
        ),
        (
            json!({"effective_at": "2026-01-10T00:00:00Z", "successor": later}),
            "successor.valid_from",
        ),
        (
            json!({"effective_at": "2026-01-10T00:00:00Z", "successor": successor,
                   "same_claim": true}),
            "same_claim",
        ),
        (json!({"same_claim": true}), "same_claim"),
    ] {
        let (status, error) = refused(&state, &name, &tail, body.clone()).await;
        assert_eq!(status, 400, "{body}: {error}");
        assert_eq!(error["code"], "INVALID_INPUT", "{body}: {error}");
        assert_eq!(error["field"], field, "{body}: {error}");
    }
    assert_eq!(card(&state, &name, id).await["state"], "asserted");

    let at = "2026-01-10T00:00:00Z";
    let body = json!({"effective_at": at, "successor": successor});
    let out = write(&state, &name, &tail, body).await;
    let instant = |v: &Value| {
        v.as_str()
            .unwrap()
            .parse::<chrono::DateTime<Utc>>()
            .unwrap()
    };
    assert_eq!(instant(&out["effective_at"]), instant(&json!(at)), "{out}");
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
    let real = stated(&state, &name, "held").await;
    let ended = stated(&state, &name, "withdrawn").await;
    let tail = format!("memory/end?id={ended}");
    let edge = write(&state, &name, &tail, json!({})).await["edge_id"].clone();
    let replaced = stated(&state, &name, "replaced").await;
    let successor = json!({"text": "the replacement", "method": "human-assertion"});
    let tail = format!("memory/end?id={replaced}");
    let replacing = write(&state, &name, &tail, json!({"successor": successor})).await;
    let gone = "mem/bel/NOPE";
    let spaced = format!(" {real}");
    let derived = |evidence: Value| json!({"text": "derived", "evidence": evidence, "method": "llm-synthesis"});
    let none = |resource: &str, id: &str| json!({"resource": resource, "id": id, "ids": [id]});

    for (tail, body, status, field, details) in [
        (
            "memory/beliefs".to_string(),
            derived(json!([real, gone])),
            404,
            "evidence",
            none("memory-item", gone),
        ),
        (
            "memory/beliefs".to_string(),
            derived(json!([spaced])),
            404,
            "evidence",
            none("memory-item", &spaced),
        ),
        (
            "memory/beliefs".to_string(),
            json!({"text": "new", "method": "human-assertion", "replaces": gone}),
            404,
            "replaces",
            none("belief", gone),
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
            none("belief", gone),
        ),
        (
            "memory/rests-on".to_string(),
            json!({"resting": real, "assumptions": [gone]}),
            404,
            "assumptions",
            none("memory-item", gone),
        ),
        (
            format!("memory/end?id=%20{real}"),
            json!({}),
            404,
            "id",
            none("belief", &spaced),
        ),
        (
            format!("memory/end?id={gone}"),
            json!({"max_entrenchment": "tool-derived"}),
            404,
            "id",
            none("belief", gone),
        ),
        (
            format!("memory/end?id={real}"),
            json!({"successor": derived(json!([gone]))}),
            404,
            "successor.evidence",
            none("memory-item", gone),
        ),
        (
            format!("memory/end?id={ended}"),
            json!({}),
            400,
            "id",
            json!({"id": ended, "state": "retracted", "edge_id": edge}),
        ),
        (
            format!("memory/end?id={replaced}"),
            json!({}),
            400,
            "id",
            json!({"id": replaced, "state": "superseded", "edge_id": replacing["edge_id"],
                   "successor": replacing["successor"]}),
        ),
        (
            "memory/withdraw?id=mem/edge/NOPE".to_string(),
            json!({}),
            404,
            "id",
            none("edge", "mem/edge/NOPE"),
        ),
    ] {
        let (got, error) = refused(&state, &name, &tail, body.clone()).await;
        let case = format!("{tail} {body}: {error}");
        assert_eq!(got, status, "{case}");
        let code = if status == 404 {
            "NOT_FOUND"
        } else {
            "INVALID_INPUT"
        };
        assert_eq!(error["code"], code, "{case}");
        assert_eq!(error["field"], field, "{case}");
        assert_eq!(error["details"], details, "{case}");
        // Delimited, so a stray space around the id shows.
        if let Some(id) = details["id"].as_str() {
            let message = error["message"].as_str().unwrap();
            assert!(message.contains(&format!("`{id}`")), "{case}");
        }
    }
}

/// catches: `proceed` or `replaces` dropped from the body, which would write a second
/// belief beside the one to correct.
#[tokio::test(flavor = "multi_thread")]
async fn a_belief_can_replace_another() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let old = stated(&state, &name, "the sky is green").await;
    let mut body = json!({"text": "the sky is blue", "method": "human-assertion",
                          "replaces": old, "proceed": true});
    let (status, error) = refused(&state, &name, "memory/beliefs", body.clone()).await;
    assert_eq!(status, 400, "{error}");
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");

    body["proceed"] = json!(false);
    let new = write(&state, &name, "memory/beliefs", body).await;
    assert_eq!(new["outcome"], "written", "{new}");
    assert_eq!(new["replaced"]["id"], old.as_str(), "{new}");
    let ended = card(&state, &name, &old).await;
    assert_eq!(ended["ending"]["successor"], new["id"], "{ended}");
    assert_eq!(
        ended["ending"]["edge_id"], new["replaced"]["edge_id"],
        "{ended}"
    );
}

/// catches: a withdrawal that answers but leaves the belief ended, or one that a second
/// call repeats.
#[tokio::test(flavor = "multi_thread")]
async fn withdrawing_an_ending_restores_the_belief() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state(ServerConfig::default());
    let id = stated(&state, &name, "the door is shut").await;
    let successor = json!({"text": "the door is open", "method": "human-assertion"});
    let tail = format!("memory/end?id={id}");
    let ended = write(&state, &name, &tail, json!({"successor": successor})).await;
    let new = ended["successor"].as_str().unwrap();

    let tail = format!("memory/withdraw?id={}", ended["edge_id"].as_str().unwrap());
    let out = write(&state, &name, &tail, json!({"reason": "a mistake"})).await;
    assert_eq!(out["kind"], "ending", "{out}");
    assert_eq!(out["restored"], id.as_str(), "{out}");
    assert_eq!(out["ended_successor"]["id"], new, "{out}");
    let restored = card(&state, &name, &id).await;
    assert_eq!(restored["state"], "asserted", "{restored}");
    assert_eq!(card(&state, &name, new).await["state"], "retracted");
    let (_, timeline) = get_as(&state, &name, "memory/timeline").await;
    let reasons: Vec<&Value> = timeline["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["kind"] == "withdrawal")
        .map(|e| &e["reason"])
        .collect();
    assert_eq!(reasons, [&json!("a mistake")], "{timeline}");

    let (status, error) = refused(&state, &name, &tail, json!({})).await;
    assert_eq!(status, 400, "{error}");
    assert_eq!(error["code"], "INVALID_INPUT", "{error}");
    assert_eq!(error["field"], "id", "{error}");
}

/// catches: a recall filter dropped from the body, so that a caller is shown what it asked
/// to leave out.
#[tokio::test(flavor = "multi_thread")]
async fn recall_takes_its_filters() {
    let guard = created().await;
    let name = guard.0.clone();
    let state = state_with(indexed_runtime(), ServerConfig::default());
    let calm = stated(&state, &name, "the sky is blue").await;
    let left = stated(&state, &name, "the sea is calm").await;
    let right = stated(&state, &name, "a storm is at sea").await;
    let claims = json!({"claims": [left, right]});
    write(&state, &name, "memory/anomalies", claims).await;
    let body = json!({"text": "it may rain", "method": "llm-synthesis"});
    let guess = write(&state, &name, "memory/beliefs", body).await;
    let guess = guess["id"].as_str().unwrap();

    for (filter, mut want) in [
        (json!({}), vec![calm.as_str(), &left, &right, guess]),
        (
            json!({"min_tier": "user-stated"}),
            vec![calm.as_str(), &left, &right],
        ),
        (
            json!({"exclude_contested": true}),
            vec![calm.as_str(), guess],
        ),
    ] {
        let mut body = filter.clone();
        body["text"] = json!("sky and sea");
        body["max_chunks"] = json!(20);
        let (status, out) = recall(state.clone(), &name, "", body).await;
        assert_eq!(status, 200, "{filter}: {out}");
        let mut got = ids(&out["chunks"]);
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want, "{filter}: {out}");
    }

    // No extension of this database defines it.
    let body = json!({"text": "sky and sea", "edge_kind": "technique-detection"});
    let (status, out) = recall(state, &name, "", body).await;
    assert_eq!(status, 400, "{out}");
    assert_eq!(out["error"]["code"], "INVALID_INPUT", "{out}");
    assert_eq!(out["error"]["field"], "edge_kind", "{out}");
}
