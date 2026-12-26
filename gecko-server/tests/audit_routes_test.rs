//! The timeline, diff and anomaly routes against live TypeDB (`localhost:1729`), each
//! on a throwaway database.

mod common;

use axum::http::Method;
use chrono::{SecondsFormat, Utc};
use common::{created, runtime, send, state};
use gecko_runtime::{
    ActorName, ContestOpts, Database, DerivationMethod, DeriveOpts, ProvenanceSource, RetractOpts,
    SupersedeMode, SupersedeOpts,
};
use gecko_server::config::ServerConfig;
use serde_json::Value;

async fn get(path: &str) -> (u16, Value) {
    send(state(ServerConfig::default()), Method::GET, path, None).await
}

fn field(body: &Value) -> &str {
    body["error"]["field"].as_str().unwrap_or_default()
}

fn alice(db: &str) -> Database {
    runtime()
        .database(db.to_string())
        .with_actor(ActorName::try_from("alice".to_string()).unwrap())
}

fn tool(name: &str) -> ProvenanceSource {
    ProvenanceSource::Tool { name: name.into() }
}

/// A private belief `alice` derives; its id.
async fn derive(db: &str, text: &str) -> String {
    alice(db)
        .mem_session()
        .derive(DeriveOpts {
            visibility: None,
            text: text.into(),
            evidence: vec![],
            method: DerivationMethod::HumanAssertion,
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            source: tool("derive"),
        })
        .await
        .expect("derive")
        .id
}

async fn retract(db: &str, id: &str) {
    alice(db)
        .mem_session()
        .retract(RetractOpts {
            id: id.into(),
            reason: Some("wrong".into()),
            max_entrenchment: None,
            source: tool("retract"),
        })
        .await
        .expect("retract");
}

/// RFC 3339 with nanoseconds, safe in a query string as written.
fn stamp(t: chrono::DateTime<Utc>) -> String {
    t.to_rfc3339_opts(SecondsFormat::Nanos, true)
}

#[tokio::test]
async fn audit_routes_serve_and_accept_view_as() {
    let guard = created().await;
    let db = &guard.0;
    let old = derive(db, "the office is in Leeds").await;
    let left = derive(db, "the cache is warm").await;
    let right = derive(db, "the cache is cold").await;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let from = Utc::now();
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let new = alice(db)
        .mem_session()
        .supersede(SupersedeOpts {
            visibility: None,
            same_claim: false,
            old: old.clone(),
            text: "the office is in York".into(),
            reason: Some("moved".into()),
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            mode: SupersedeMode::Correction,
            tier: gecko_runtime::SupersedeTier::Inherit,
            source: tool("supersede"),
        })
        .await
        .expect("supersede")
        .id;
    let anomaly = alice(db)
        .mem_session()
        .contest(ContestOpts {
            claims: vec![left.clone(), right.clone()],
            source: tool("contest"),
        })
        .await
        .expect("contest")
        .anomaly;
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    let to = Utc::now();
    let window = format!("from={}&to={}", stamp(from), stamp(to));

    // alice sees her supersede, the change it made and her anomaly.
    let (status, body) = get(&format!("/api/v0/db/{db}/memory/timeline?view_as=alice")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], db.as_str(), "{body}");
    assert_eq!(body["actor"], "alice", "{body}");
    assert_eq!(body["events"].as_array().unwrap().len(), 1, "{body}");
    let event = &body["events"][0];
    assert_eq!(event["kind"], "supersede", "{body}");
    assert_eq!(event["superseded"], old.as_str(), "{body}");
    assert_eq!(event["superseding"], new.as_str(), "{body}");
    assert_eq!(event["effect"]["mode"], "correction", "{body}");
    assert_eq!(body["has_more"], false, "{body}");
    assert_eq!(body["next_cursor"], Value::Null, "{body}");

    let (status, body) = get(&format!(
        "/api/v0/db/{db}/memory/diff?{window}&view_as=alice"
    ))
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "alice", "{body}");
    assert_eq!(body["added"][0]["id"], new.as_str(), "{body}");
    assert_eq!(body["added"][0]["cause"], "learned", "{body}");
    assert_eq!(body["removed"][0]["id"], old.as_str(), "{body}");
    assert_eq!(body["removed"][0]["cause"], "superseded", "{body}");
    assert_eq!(
        (body["added_total"].clone(), body["removed_total"].clone()),
        (1.into(), 1.into())
    );

    let (status, body) = get(&format!(
        "/api/v0/db/{db}/memory/anomalies?view_as=alice&status=active"
    ))
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "alice", "{body}");
    assert_eq!(body["anomalies"][0]["id"], anomaly.as_str(), "{body}");
    assert_eq!(body["anomalies"][0]["status"], "active", "{body}");
    assert_eq!(body["anomalies"][0]["claims"].as_array().unwrap().len(), 2);
    let (status, body) = get(&format!(
        "/api/v0/db/{db}/memory/anomalies?view_as=alice&known_at={}",
        stamp(from)
    ))
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["anomalies"], serde_json::json!([]), "{body}");

    // bob sees none of alice's private beliefs, so none of their events.
    let (status, body) = get(&format!("/api/v0/db/{db}/memory/timeline?view_as=bob")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "bob", "{body}");
    assert_eq!(body["events"], serde_json::json!([]), "{body}");
    let (status, body) = get(&format!("/api/v0/db/{db}/memory/diff?{window}&view_as=bob")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (body["added_total"].clone(), body["removed_total"].clone()),
        (0.into(), 0.into())
    );
    let (status, body) = get(&format!("/api/v0/db/{db}/memory/anomalies?view_as=bob")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["anomalies"], serde_json::json!([]), "{body}");
}

#[tokio::test]
async fn diff_from_after_to_is_400_naming_to() {
    let guard = created().await;
    let db = &guard.0;
    let (status, body) = get(&format!(
        "/api/v0/db/{db}/memory/diff?from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z"
    ))
    .await;
    assert_eq!((status, field(&body)), (400, "to"), "{body}");
    assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
}

#[tokio::test]
async fn diff_without_from_is_400() {
    let guard = created().await;
    let db = &guard.0;
    for query in [
        "to=2026-12-01T00:00:00Z",
        "from=yesterday&to=2026-12-01T00:00:00Z",
    ] {
        let (status, body) = get(&format!("/api/v0/db/{db}/memory/diff?{query}")).await;
        assert_eq!(status, 400, "{query}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{query}: {body}");
        assert_eq!(field(&body), "from", "{query}: {body}");
    }
}

#[tokio::test]
async fn invalid_audit_query_params_are_400() {
    let guard = created().await;
    let db = &guard.0;
    for query in ["status=open", "known_at=yesterday", "limit=0"] {
        let (status, body) = get(&format!("/api/v0/db/{db}/memory/anomalies?{query}")).await;
        assert_eq!(status, 400, "{query}: {body}");
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "{query}: {body}");
    }
    let (status, body) = get(&format!("/api/v0/db/{db}/memory/anomalies?limit=101")).await;
    assert_eq!((status, field(&body)), (400, "limit"), "{body}");
    let (status, body) = get(&format!("/api/v0/db/{db}/memory/timeline?cursor=")).await;
    assert_eq!((status, field(&body)), (400, "cursor"), "{body}");
}

#[tokio::test]
async fn cursors_page_over_http() {
    let guard = created().await;
    let db = &guard.0;
    let mut gone = Vec::new();
    for i in 0..3 {
        let id = derive(db, &format!("mistake {i}")).await;
        retract(db, &id).await;
        gone.push(id);
    }
    // One server state, so every request shares one cursor seal.
    let st = state(ServerConfig::default());
    let base = format!("/api/v0/db/{db}/memory/timeline?view_as=alice&limit=1");
    let mut seen = Vec::new();
    let mut path = base.clone();
    let mut first_cursor = None;
    loop {
        let (status, body) = send(st.clone(), Method::GET, &path, None).await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["events"][0]["kind"], "retract", "{body}");
        seen.push(body["events"][0]["belief"].as_str().unwrap().to_string());
        match body["next_cursor"].as_str() {
            Some(c) => {
                first_cursor.get_or_insert_with(|| c.to_string());
                path = format!("{base}&cursor={c}");
            }
            None => break,
        }
    }
    gone.reverse();
    assert_eq!(seen, gone);
    // A timeline cursor opens only on the timeline.
    let cursor = first_cursor.expect("a first page with a cursor");
    let (status, body) = send(
        st,
        Method::GET,
        &format!("/api/v0/db/{db}/memory/anomalies?view_as=alice&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!((status, field(&body)), (400, "cursor"), "{body}");
}
