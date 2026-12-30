//! The routes that read and write a playbook's file, against live TypeDB (`localhost:1729`): the
//! gate, and one person's way from the list to the run of what they wrote.
#![cfg(unix)]

mod common;

use std::io;
use std::sync::{Arc, Mutex};

use axum::http::Method;
use gecko_runtime::policy::{AllowedRoots, EditableRoots};
use serde_json::{Value, json};

use common::{Throwaway, accepted, finished, runtime, send, state, state_with, throwaway_name};
use gecko_server::config::ServerConfig;
use gecko_server::jobs::JobState;

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl io::Write for Logs {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// catches: a route left open where nobody turned editing on.
#[tokio::test(flavor = "multi_thread")]
async fn without_editable_roots_each_route_is_off() {
    let body = json!({ "bundle": "b", "text": "t" });
    for (method, path, body) in [
        (Method::GET, "bundles/editable", None),
        (Method::GET, "concept/file?bundle=b&id=p", None),
        (
            Method::POST,
            "concept/file/preview?id=p",
            Some(body.clone()),
        ),
        (Method::POST, "concept/file?id=p", Some(body)),
    ] {
        let url = format!("/api/v1/db/none/{path}");
        let (status, answer) = send(state(ServerConfig::default()), method, &url, body).await;
        assert_eq!(status, 403, "{path}: {answer}");
        assert_eq!(answer["error"]["code"], "FEATURE_DISABLED", "{path}");
    }
}

/// catches: a path that the sync refuses; a file that is gone taken for a refusal; a program in
/// the log.
#[tokio::test(flavor = "multi_thread")]
async fn a_playbook_is_written_synced_and_run() {
    let logs = Logs::default();
    let writer = logs.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let db = Throwaway(throwaway_name());
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let okf = root.join("rig");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{ "name": "rig" }"#).unwrap();
    let playbook = |code: &str| {
        format!(
            "---\ntype: playbook\ntitle: P\nengine: quickjs\n---\n\n```javascript\n{code}\n```\n"
        )
    };
    std::fs::write(okf.join("playbooks/p.md"), playbook("({ is: 1 })")).unwrap();
    let rt = runtime();
    rt.database(db.0.clone())
        .sync_okf(&okf)
        .await
        .expect("sync");
    let allowed = AllowedRoots::new("allowed", std::slice::from_ref(&root)).unwrap();
    let editable = EditableRoots::new("editable", &[root], &allowed).unwrap();
    let state = state_with(rt, ServerConfig::default())
        .with_roots(allowed)
        .with_editable(editable);
    let ask = async |method: Method, path: &str, body: Option<Value>| {
        let url = format!("/api/v1/db/{}/{path}", db.0);
        send(state.clone(), method, &url, body).await
    };

    let (status, listed) = ask(Method::GET, "bundles/editable", None).await;
    assert_eq!(status, 200, "{listed}");
    assert_eq!(listed["bundles"][0]["folders"], json!(["", "playbooks"]));

    let (status, answer) = ask(Method::GET, "concept/file?bundle=rig&id=playbooks/no", None).await;
    assert_eq!(
        (status, &answer["error"]["code"]),
        (404, &json!("NOT_FOUND"))
    );
    let read = "concept/file?bundle=rig&id=playbooks/p";
    let (status, file) = ask(Method::GET, read, None).await;
    assert_eq!(status, 200, "{file}");
    assert_eq!(file["text"], playbook("({ is: 1 })"));

    let secret = "word_of_the_text";
    let edit = json!({
        "bundle": "rig",
        "text": playbook(&format!("const {secret} = 2;\n({{ is: {secret} }})")),
        "revision": file["revision"],
    });
    let path = "concept/file/preview?id=playbooks/p";
    let (status, preview) = ask(Method::POST, path, Some(edit.clone())).await;
    assert_eq!(status, 200, "{preview}");
    assert_eq!(
        preview["forecast"],
        json!({ "state": "known", "added": [], "updated": [], "removed": [], "more": 0 })
    );

    let save = "concept/file?id=playbooks/p";
    let (status, saved) = ask(Method::POST, save, Some(edit.clone())).await;
    assert_eq!(status, 200, "{saved}");
    let (status, answer) = ask(Method::POST, save, Some(edit)).await;
    assert_eq!(
        (status, &answer["error"]["code"]),
        (409, &json!("FILE_CHANGED"))
    );

    let sync = json!({ "path": saved["bundle_path"], "database": db.0 });
    let (status, job) = send(state.clone(), Method::POST, "/api/v1/sync/okf", Some(sync)).await;
    let synced = finished(&state, accepted(status, &job, "sync_okf")).await;
    assert!(
        matches!(synced.state, JobState::Succeeded { .. }),
        "{synced:?}"
    );

    let run = "playbooks/run?id=playbooks/p";
    let (status, job) = ask(Method::POST, run, Some(json!({}))).await;
    let ran = finished(&state, accepted(status, &job, "playbook_run")).await;
    let ran = serde_json::to_value(&ran).unwrap();
    assert!(ran.to_string().contains(r#""is":2"#), "{ran}");

    let logged = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    let revision = saved["revision"].as_str().unwrap();
    assert!(logged.contains(revision), "the save is logged: {logged}");
    assert!(!logged.contains(secret), "{logged}");
}
