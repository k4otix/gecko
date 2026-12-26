//! The run list and run page routes against live TypeDB (`localhost:1729`), each on
//! a throwaway database.

mod common;

use axum::http::Method;
use common::{created, runtime, send, state};
use gecko_runtime::{ActorName, DerivationMethod, DeriveOpts, ProvenanceSource};
use gecko_server::config::ServerConfig;
use serde_json::Value;

async fn get(path: &str) -> (u16, Value) {
    send(state(ServerConfig::default()), Method::GET, path, None).await
}

/// A run in which `actor` derived one private belief; its id.
async fn private_run(db: &str, actor: &str) -> String {
    runtime()
        .database(db.to_string())
        .with_actor(ActorName::try_from(actor.to_string()).unwrap())
        .mem_session()
        .derive(DeriveOpts {
            visibility: None,
            text: format!("{actor}'s view"),
            evidence: vec![],
            method: DerivationMethod::HumanAssertion,
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            source: ProvenanceSource::Tool {
                name: "derive".into(),
            },
        })
        .await
        .expect("derive")
        .run_id
}

fn field(body: &Value) -> &str {
    body["error"]["field"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn runs_routes_serve_and_accept_view_as() {
    let guard = created().await;
    let db = &guard.0;
    let run = private_run(db, "alice").await;

    let (status, body) = get(&format!("/api/v1/db/{db}/runs?view_as=alice")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["actor"], "alice", "{body}");
    assert_eq!(body["runs"][0]["run_id"], run.as_str(), "{body}");
    assert_eq!(body["runs"][0]["counts"]["beliefs"], 1, "{body}");
    assert_eq!(body["has_more"], false, "{body}");
    assert_eq!(body["next_cursor"], Value::Null, "{body}");

    let (status, body) = get(&format!("/api/v1/db/{db}/runs")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["runs"], serde_json::json!([]), "{body}");

    let (status, body) = get(&format!("/api/v1/db/{db}/runs/{run}?view_as=alice")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["database"], db.as_str(), "{body}");
    assert_eq!(body["actor"], "alice", "{body}");
    assert_eq!(body["run"]["run_id"], run.as_str(), "{body}");
    assert_eq!(body["run"]["actor"], "alice", "{body}");
    assert_eq!(
        body["run"]["tools"],
        serde_json::json!(["derive"]),
        "{body}"
    );
    assert_eq!(body["run"]["beliefs"]["items"].as_array().unwrap().len(), 1);

    let (status, body) = get(&format!("/api/v1/db/{db}/runs?kind=tool&view_as=alice")).await;
    assert_eq!(
        (status, body["runs"].as_array().unwrap().len()),
        (200, 1),
        "{body}"
    );
}

#[tokio::test]
async fn a_hidden_run_answers_like_a_missing_one() {
    let guard = created().await;
    let db = &guard.0;
    let hidden = private_run(db, "alice").await;
    let missing = "01J00000000000000000000000".to_string();

    let (s1, b1) = get(&format!("/api/v1/db/{db}/runs/{hidden}")).await;
    let (s2, b2) = get(&format!("/api/v1/db/{db}/runs/{missing}")).await;
    assert_eq!((s1, s2), (404, 404), "{b1} {b2}");
    assert_eq!(
        b1.to_string().replace(&hidden, "<id>"),
        b2.to_string().replace(&missing, "<id>")
    );
    assert_eq!(b1["error"]["code"], "NOT_FOUND", "{b1}");
}

#[tokio::test]
async fn run_id_path_is_validated_decoded() {
    // No such database: the run id is refused before the database is looked up.
    let long = "x".repeat(257);
    for bad in ["a%2Fb", "%20", long.as_str()] {
        let (status, body) = get(&format!("/api/v1/db/gecko_no_such_db/runs/{bad}")).await;
        assert_eq!(status, 400, "{bad}: {body}");
        assert_eq!(field(&body), "run_id", "{bad}: {body}");
    }
}

#[tokio::test]
async fn blank_filters_and_bad_actor_are_400() {
    let guard = created().await;
    let db = &guard.0;
    for (query, want) in [
        ("kind=", "kind"),
        ("concept_id=%20", "concept_id"),
        ("cursor=", "cursor"),
        ("cursor=01J00000000000000000000000", "cursor"),
        ("actor=%20", "actor"),
        ("limit=101", "limit"),
    ] {
        let (status, body) = get(&format!("/api/v1/db/{db}/runs?{query}")).await;
        assert_eq!(status, 400, "{query}: {body}");
        assert_eq!(field(&body), want, "{query}: {body}");
    }
}

#[tokio::test]
async fn existing_one_param_routes_still_extract_db() {
    let guard = created().await;
    let db = &guard.0;
    let (status, body) = get(&format!("/api/v1/db/{db}/memory/beliefs")).await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = get("/api/v1/db/gecko_no_such_db/memory/beliefs").await;
    assert_eq!(status, 404, "{body}");
    assert_eq!(body["error"]["code"], "DATABASE_NOT_FOUND", "{body}");
    let (status, body) = get("/api/v1/db/gecko_no_such_db/runs").await;
    assert_eq!(status, 404, "{body}");
}

#[tokio::test]
async fn cursors_page_over_http_and_stay_with_their_filters() {
    let guard = created().await;
    let db = &guard.0;
    let mut runs = Vec::new();
    for _ in 0..3 {
        runs.push(private_run(db, "alice").await);
    }
    runs.sort();
    runs.reverse();
    // One server state, so every request shares one cursor seal.
    let st = state(ServerConfig::default());
    let base = format!("/api/v1/db/{db}/runs?view_as=alice&limit=1&kind=tool");
    let mut seen = Vec::new();
    let mut path = base.clone();
    let mut first_cursor = None;
    loop {
        let (status, body) = send(st.clone(), Method::GET, &path, None).await;
        assert_eq!(status, 200, "{body}");
        seen.push(body["runs"][0]["run_id"].as_str().unwrap().to_string());
        match body["next_cursor"].as_str() {
            Some(c) => {
                first_cursor.get_or_insert_with(|| c.to_string());
                path = format!("{base}&cursor={c}");
            }
            None => break,
        }
    }
    assert_eq!(seen, runs);
    // The same cursor without the `kind` filter it was issued under.
    let cursor = first_cursor.expect("a first page with a cursor");
    let (status, body) = send(
        st,
        Method::GET,
        &format!("/api/v1/db/{db}/runs?view_as=alice&limit=1&cursor={cursor}"),
        None,
    )
    .await;
    assert_eq!((status, field(&body)), (400, "cursor"), "{body}");
}
