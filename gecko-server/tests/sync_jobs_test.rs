//! The OKF, STIX and sensor sync routes against live TypeDB (`localhost:1729`), each
//! test syncing into its own throwaway database from a temporary allowed root.

mod common;

use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::http::Method;
use gecko_runtime::GeckoRuntime;
use gecko_runtime::policy::AllowedRoots;
use serde_json::{Value, json};

use common::{Throwaway, created, exists, send, state_with, throwaway_name};
use gecko_server::config::ServerConfig;
use gecko_server::jobs::{JobId, JobRecord, JobResult, JobState};
use gecko_server::locks::{HoldKind, Holder};
use gecko_server::state::AppState;

/// How long a job may take to finish; generous, since it only bounds a hang.
const END: Duration = Duration::from_secs(60);

/// State over `rt` whose sync routes may read under `root`.
fn rooted(rt: GeckoRuntime, root: &Path) -> AppState {
    let roots = AllowedRoots::new("allowed_roots", &[root.to_path_buf()]).expect("roots");
    state_with(rt, ServerConfig::default()).with_roots(roots)
}

/// Writes a one-playbook OKF bundle named `name` under `root` and returns its path.
fn okf_bundle(root: &Path, name: &str) -> PathBuf {
    let okf = root.join("bundle");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), json!({ "name": name }).to_string()).unwrap();
    std::fs::write(
        okf.join("playbooks/quiet.md"),
        "---\ntype: playbook\ntitle: quiet\nengine: quickjs\n---\n\n# quiet\n\n\
         ```javascript\n({ result: 1 })\n```\n",
    )
    .unwrap();
    okf
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// The job a `202` answered with.
fn accepted(status: u16, body: &Value) -> JobId {
    assert_eq!(status, 202, "{body}");
    body["id"]
        .as_str()
        .expect("a job id")
        .parse()
        .expect("a uuid")
}

/// Waits for job `id` to finish and returns its final record.
async fn finished(state: &AppState, id: JobId) -> JobRecord {
    let wait = async {
        let mut rx = {
            let sub = state
                .jobs
                .subscribe(&id, None)
                .expect("the job exists")
                .into_stream()
                .expect("a stream");
            if sub.backlog.last().is_some_and(|e| e.is_terminal()) {
                return state.jobs.get(&id).expect("the job exists");
            }
            sub.live.expect("the job is active")
        };
        loop {
            match rx.recv().await {
                Ok(event) if event.is_terminal() => break,
                Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                Err(e) => panic!("the job's events closed early: {e}"),
            }
        }
        state.jobs.get(&id).expect("the job exists")
    };
    tokio::time::timeout(END, wait)
        .await
        .expect("the job finishes")
}

/// The result of a job that must have succeeded.
fn succeeded(record: JobRecord) -> JobResult {
    match record.state {
        JobState::Succeeded { result, .. } => result,
        other => panic!("expected a succeeded job, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn okf_sync_defaults_its_database_to_the_bundle_name() {
    let root = tempfile::tempdir().unwrap();
    let guard = Throwaway(throwaway_name());
    let name = guard.0.clone();
    let bundle = okf_bundle(root.path(), &name);
    let state = rooted(common::runtime(), root.path());

    let (status, body) = send(
        state.clone(),
        Method::POST,
        "/api/v1/sync/okf",
        Some(json!({ "path": path(&bundle) })),
    )
    .await;
    let id = accepted(status, &body);
    assert_eq!(body["kind"], "sync_okf");
    assert_eq!(body["database"], name.as_str());

    match succeeded(finished(&state, id).await) {
        JobResult::SyncOkf(outcome) => {
            assert_eq!(outcome.database, name);
            assert_eq!(outcome.bundle_name, name);
            assert_eq!(outcome.concepts_found, 1);
        }
        other => panic!("expected an OKF sync, got {other:?}"),
    }
    assert!(state.locks.holders(None).is_empty(), "the hold is released");

    let (status, list) = send(
        state,
        Method::GET,
        &format!("/api/v1/jobs?database={name}"),
        None,
    )
    .await;
    assert_eq!(status, 200, "{list}");
    let ids: Vec<&str> = list["jobs"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|j| j["id"].as_str())
        .collect();
    assert_eq!(ids, [id.to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn okf_sync_into_a_named_database() {
    let root = tempfile::tempdir().unwrap();
    let declared = Throwaway(throwaway_name());
    let target = Throwaway(throwaway_name());
    let bundle = okf_bundle(root.path(), &declared.0);
    let state = rooted(common::runtime(), root.path());

    let (status, body) = send(
        state.clone(),
        Method::POST,
        "/api/v1/sync/okf",
        Some(json!({ "path": path(&bundle), "database": format!(" {} ", target.0) })),
    )
    .await;
    let id = accepted(status, &body);
    assert_eq!(body["database"], target.0.as_str(), "the name is trimmed");

    match succeeded(finished(&state, id).await) {
        JobResult::SyncOkf(outcome) => {
            assert_eq!(outcome.database, target.0);
            assert_eq!(outcome.bundle_name, declared.0);
        }
        other => panic!("expected an OKF sync, got {other:?}"),
    }
    assert!(exists(&target.0).await);
    assert!(!exists(&declared.0).await, "the declared name is not used");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_during_a_sync_is_409_naming_the_job() {
    let root = tempfile::tempdir().unwrap();
    let guard = created().await;
    let name = guard.0.clone();
    let bundle = okf_bundle(root.path(), &name);
    let state = rooted(common::runtime(), root.path());
    let job = JobId::new().to_string();
    let holder = Holder::job(HoldKind::SyncOkf, job.clone());
    let _held = state
        .locks
        .try_exclusive(&name, holder.clone())
        .expect("the sync's hold");
    let holders = json!([{ "kind": "sync_okf", "job_id": job }]);

    let (status, body) = send(
        state.clone(),
        Method::POST,
        &format!("/api/v1/db/{name}/memory/episodes"),
        Some(json!({ "text": "saw a thing" })),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "CONFLICT");
    assert_eq!(body["error"]["details"]["holders"], holders);

    let (status, body) = send(
        state.clone(),
        Method::POST,
        "/api/v1/sync/okf",
        Some(json!({ "path": path(&bundle) })),
    )
    .await;
    assert_eq!(status, 409, "a second sync waits too: {body}");
    assert_eq!(body["error"]["details"]["holders"], holders);
    assert!(
        state.jobs.list(None, None).is_empty(),
        "no job was recorded"
    );
}

#[cfg(feature = "cyber")]
mod cyber {
    use super::*;
    use common::{BUNDLE, cyber_runtime, file};
    use gecko_server::jobs::JobKind;

    /// A sensor file declaring one Linux sensor over the bundle's data component.
    const SENSORS: &str = "platforms: [Linux]\nsensors:\n  - name: auditd\n    \
                           platforms: [Linux]\n    components: [Command Execution]\n";

    #[tokio::test(flavor = "multi_thread")]
    async fn stix_sync_runs_as_a_job() {
        let root = tempfile::tempdir().unwrap();
        let guard = Throwaway(throwaway_name());
        let name = guard.0.clone();
        let stix = file(root.path(), "attack.json", BUNDLE);
        let state = rooted(cyber_runtime(), root.path());

        let (status, body) = send(
            state.clone(),
            Method::POST,
            &format!("/api/v1/db/{name}/cyber/sync-stix"),
            Some(json!({ "path": path(&stix), "bundle_name": "attack" })),
        )
        .await;
        let id = accepted(status, &body);
        assert_eq!(body["kind"], "sync_stix");
        assert_eq!(body["database"], name.as_str());

        match succeeded(finished(&state, id).await) {
            JobResult::SyncStix(outcome) => {
                assert_eq!(outcome.database, name);
                assert_eq!(outcome.bundle_name, "attack");
                assert!(outcome.concepts_found > 0, "{outcome:?}");
            }
            other => panic!("expected a STIX sync, got {other:?}"),
        }
        assert!(exists(&name).await, "the sync creates its database");
        assert_eq!(state.jobs.get(&id).unwrap().kind, JobKind::SyncStix);
        assert!(state.locks.holders(None).is_empty(), "the hold is released");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sensors_sync_needs_an_existing_database() {
        let root = tempfile::tempdir().unwrap();
        let sensors = file(root.path(), "sensors.yaml", SENSORS);
        let state = rooted(cyber_runtime(), root.path());

        let absent = throwaway_name();
        let (status, body) = send(
            state.clone(),
            Method::POST,
            &format!("/api/v1/db/{absent}/cyber/sync-sensors"),
            Some(json!({ "path": path(&sensors) })),
        )
        .await;
        assert_eq!(status, 404, "{body}");
        assert_eq!(body["error"]["code"], "DATABASE_NOT_FOUND");
        assert!(
            state.jobs.list(None, None).is_empty(),
            "no job was recorded"
        );
        assert!(!exists(&absent).await);

        let guard = Throwaway(throwaway_name());
        let name = guard.0.clone();
        let stix = file(root.path(), "attack.json", BUNDLE);
        cyber_runtime()
            .database(name.clone())
            .sync_stix(&stix, None)
            .await
            .expect("sync ATT&CK");
        let (status, body) = send(
            state.clone(),
            Method::POST,
            &format!("/api/v1/db/{name}/cyber/sync-sensors"),
            Some(json!({ "path": path(&sensors) })),
        )
        .await;
        let id = accepted(status, &body);
        assert_eq!(body["kind"], "sync_sensors");
        match succeeded(finished(&state, id).await) {
            JobResult::SyncSensors(outcome) => {
                assert_eq!(outcome.database, name);
                assert_eq!(outcome.bundle_name, "sensors");
                assert_eq!(outcome.sensors_found, 1);
            }
            other => panic!("expected a sensor sync, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_bad_sensor_bundle_name_is_refused_before_a_job() {
        let root = tempfile::tempdir().unwrap();
        let sensors = file(root.path(), "sensors.yaml", SENSORS);
        let guard = created().await;
        let state = rooted(cyber_runtime(), root.path());
        for bad in ["", "a b", "x/y"] {
            let (status, body) = send(
                state.clone(),
                Method::POST,
                &format!("/api/v1/db/{}/cyber/sync-sensors", guard.0),
                Some(json!({ "path": path(&sensors), "bundle_name": bad })),
            )
            .await;
            assert_eq!(status, 400, "{bad:?}: {body}");
            assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
            assert_eq!(body["error"]["field"], "bundle_name", "{body}");
        }
        assert!(
            state.jobs.list(None, None).is_empty(),
            "no job was recorded"
        );
        assert!(state.locks.holders(None).is_empty(), "no hold was taken");
    }

    const REPORT: &str = r#"{ "type": "bundle", "objects": [{ "type": "report",
        "id": "report--99000000-0000-4000-8000-000000000001", "name": "Winter" }] }"#;

    /// A database with ATT&CK, and the state and root that sync a report into it.
    async fn with_attack() -> (Throwaway, AppState, tempfile::TempDir) {
        let root = tempfile::tempdir().unwrap();
        let guard = Throwaway(throwaway_name());
        let stix = file(root.path(), "attack.json", BUNDLE);
        let db = cyber_runtime().database(guard.0.clone());
        db.sync_stix(&stix, None).await.expect("sync ATT&CK");
        file(root.path(), "report.json", REPORT);
        let state = rooted(cyber_runtime(), root.path());
        (guard, state, root)
    }

    async fn call(state: &AppState, method: Method, db: &str, tail: &str) -> (u16, Value) {
        let uri = format!("/api/v1/db/{db}/cyber/{tail}");
        send(state.clone(), method, &uri, None).await
    }

    async fn sync_intel(state: &AppState, db: &str, root: &Path, source: &str) -> (u16, Value) {
        let uri = format!("/api/v1/db/{db}/cyber/sync-intel");
        let body = json!({ "path": path(&root.join("report.json")), "source": source });
        send(state.clone(), Method::POST, &uri, Some(body)).await
    }

    /// catches: a route on another source or database, or a hold that is never released.
    #[tokio::test(flavor = "multi_thread")]
    async fn intel_sync_lists_and_removes() {
        let (guard, state, root) = with_attack().await;
        let db = guard.0.as_str();
        let (status, body) = sync_intel(&state, db, root.path(), "winter").await;
        let id = accepted(status, &body);
        assert_eq!(body["kind"], "sync_intel");
        match succeeded(finished(&state, id).await) {
            JobResult::SyncIntel(outcome) => {
                let said = (outcome.database.as_str(), outcome.source.as_str());
                assert_eq!((said, outcome.records), ((db, "winter"), 1));
            }
            other => panic!("expected an intel sync, got {other:?}"),
        }

        let (status, body) = call(&state, Method::GET, db, "intel-sources").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(body["sources"].as_array().unwrap().len(), 1, "{body}");
        assert_eq!(body["sources"][0]["name"], "winter");

        let (status, body) = call(&state, Method::DELETE, db, "intel-sources/autumn").await;
        let refused = (status, body["error"]["code"].as_str());
        assert_eq!(refused, (404, Some("NOT_FOUND")), "{body}");
        let (status, body) = call(&state, Method::DELETE, db, "intel-sources/winter").await;
        assert_eq!(status, 200, "{body}");
        assert_eq!(
            body,
            json!({ "database": db, "source": "winter", "retired": false })
        );
        let (_, body) = call(&state, Method::GET, db, "intel-sources").await;
        assert_eq!(body["sources"], json!([]));
        assert!(state.locks.holders(None).is_empty(), "no hold is left");
    }

    /// catches: a name that is found out only when its job fails.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_bad_source_name_is_refused_before_a_job() {
        let guard = created().await;
        let root = tempfile::tempdir().unwrap();
        file(root.path(), "report.json", REPORT);
        let state = rooted(cyber_runtime(), root.path());
        let refused = |(status, body): (u16, Value)| {
            assert_eq!(status, 400, "{body}");
            assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
            assert_eq!(body["error"]["field"], "source", "{body}");
        };
        for bad in ["", "..", "a b", "x/y"] {
            refused(sync_intel(&state, &guard.0, root.path(), bad).await);
        }
        // Before the database is looked for, too.
        for bad in ["%2E%2E", "a%20b", "x%2Fy", ".a"] {
            let tail = format!("intel-sources/{bad}");
            refused(call(&state, Method::DELETE, "nowhere", &tail).await);
        }
        assert!(
            state.jobs.list(None, None).is_empty(),
            "no job was recorded"
        );
        assert!(state.locks.holders(None).is_empty(), "no hold was taken");
    }

    /// catches: a removal in the middle of a write.
    #[tokio::test(flavor = "multi_thread")]
    async fn removing_is_refused_while_the_database_is_held() {
        let (guard, state, _root) = with_attack().await;
        let holder = Holder::request(HoldKind::CyberWrite);
        let held = state
            .locks
            .try_shared(&guard.0, holder)
            .expect("a shared hold");
        let tail = "intel-sources/winter";
        let (status, body) = call(&state, Method::DELETE, &guard.0, tail).await;
        assert_eq!(
            (status, body["error"]["code"].as_str()),
            (409, Some("CONFLICT")),
            "{body}"
        );
        drop(held);
        let (status, _) = call(&state, Method::DELETE, &guard.0, tail).await;
        assert_eq!(
            status, 404,
            "it is looked for once nothing holds the database"
        );
    }

    /// catches: a gate left off a route, or roots asked of a route that opens no file.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_gates_of_the_intel_routes() {
        let guard = created().await;
        let root = tempfile::tempdir().unwrap();
        let status_of = async |state: &AppState| {
            [
                sync_intel(state, &guard.0, root.path(), "a").await.0,
                call(state, Method::GET, &guard.0, "intel-sources").await.0,
                call(state, Method::DELETE, &guard.0, "intel-sources/a")
                    .await
                    .0,
            ]
        };
        let without_cyber = rooted(common::runtime(), root.path());
        assert_eq!(status_of(&without_cyber).await, [403, 403, 403]);
        let without_roots = state_with(cyber_runtime(), ServerConfig::default());
        let [sync, list, remove] = status_of(&without_roots).await;
        assert_eq!(sync, 403);
        // The database holds no schema yet, which only an open gate gets to say.
        assert_eq!((list, remove), (409, 409));
    }
}
