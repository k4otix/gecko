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
            let sub = state.jobs.subscribe(&id, None).expect("the job exists");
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
        "/api/v0/sync/okf",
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
        &format!("/api/v0/jobs?database={name}"),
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
        "/api/v0/sync/okf",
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
        &format!("/api/v0/db/{name}/memory/episodes"),
        Some(json!({ "text": "saw a thing" })),
    )
    .await;
    assert_eq!(status, 409, "{body}");
    assert_eq!(body["error"]["code"], "CONFLICT");
    assert_eq!(body["error"]["details"]["holders"], holders);

    let (status, body) = send(
        state.clone(),
        Method::POST,
        "/api/v0/sync/okf",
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
    use gecko_runtime::GeckoConfig;
    use gecko_runtime::config::ExtSel;
    use gecko_server::jobs::JobKind;

    /// A representative STIX 2.1 / ATT&CK bundle exercising SDOs, an SCO observable
    /// (defanged IP), a detection strategy with one analytic, and four SRO shapes, one
    /// of them the pre-current data-component `detects`.
    const BUNDLE: &str = r#"{
  "type": "bundle",
  "objects": [
    {
      "type": "attack-pattern",
      "id": "attack-pattern--00000000-0000-0000-0000-0000000000a1",
      "name": "Command and Scripting Interpreter",
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "T1059" }
      ],
      "kill_chain_phases": [
        { "kill_chain_name": "mitre-attack", "phase_name": "execution" }
      ],
      "x_mitre_platforms": ["Windows", "Linux"]
    },
    {
      "type": "malware",
      "id": "malware--00000000-0000-0000-0000-0000000000b2",
      "name": "ExampleRAT"
    },
    {
      "type": "indicator",
      "id": "indicator--00000000-0000-0000-0000-0000000000c3",
      "name": "Bad IP",
      "pattern": "[ipv4-addr:value = '1.1.1.1']",
      "valid_until": "2027-01-01T00:00:00Z"
    },
    {
      "type": "ipv4-addr",
      "id": "ipv4-addr--00000000-0000-0000-0000-0000000000d4",
      "value": "1.1.1[.]1"
    },
    {
      "type": "x-mitre-data-source",
      "id": "x-mitre-data-source--00000000-0000-0000-0000-0000000000e5",
      "name": "Command",
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "DS0017" }
      ],
      "x_mitre_platforms": ["Windows"]
    },
    {
      "type": "course-of-action",
      "id": "course-of-action--00000000-0000-0000-0000-0000000000a8",
      "name": "Command and Scripting Interpreter Mitigation",
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "T1059" }
      ],
      "x_mitre_deprecated": true
    },
    {
      "type": "attack-pattern",
      "id": "attack-pattern--00000000-0000-0000-0000-0000000000a9",
      "name": "Revoked Technique",
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "T1059" }
      ],
      "revoked": true
    },
    {
      "type": "x-mitre-detection-strategy",
      "id": "x-mitre-detection-strategy--00000000-0000-0000-0000-0000000000a6",
      "name": "Detect Command and Scripting Interpreter",
      "x_mitre_analytic_refs": ["x-mitre-analytic--00000000-0000-0000-0000-0000000000a7"]
    },
    {
      "type": "x-mitre-analytic",
      "id": "x-mitre-analytic--00000000-0000-0000-0000-0000000000a7",
      "name": "Analytic 0001",
      "x_mitre_platforms": ["Linux"],
      "x_mitre_log_source_references": [
        {
          "x_mitre_data_component_ref": "x-mitre-data-component--00000000-0000-0000-0000-0000000000f6",
          "name": "auditd:SYSCALL",
          "channel": "execve"
        }
      ]
    },
    {
      "type": "x-mitre-data-component",
      "id": "x-mitre-data-component--00000000-0000-0000-0000-0000000000f6",
      "name": "Command Execution",
      "x_mitre_data_source_ref": "x-mitre-data-source--00000000-0000-0000-0000-0000000000e5"
    },
    {
      "type": "relationship",
      "id": "relationship--00000000-0000-0000-0000-000000000104",
      "relationship_type": "detects",
      "source_ref": "x-mitre-detection-strategy--00000000-0000-0000-0000-0000000000a6",
      "target_ref": "attack-pattern--00000000-0000-0000-0000-0000000000a1"
    },
    {
      "type": "relationship",
      "id": "relationship--00000000-0000-0000-0000-000000000101",
      "relationship_type": "indicates",
      "source_ref": "indicator--00000000-0000-0000-0000-0000000000c3",
      "target_ref": "malware--00000000-0000-0000-0000-0000000000b2"
    },
    {
      "type": "relationship",
      "id": "relationship--00000000-0000-0000-0000-000000000102",
      "relationship_type": "uses",
      "source_ref": "malware--00000000-0000-0000-0000-0000000000b2",
      "target_ref": "attack-pattern--00000000-0000-0000-0000-0000000000a1"
    },
    {
      "type": "relationship",
      "id": "relationship--00000000-0000-0000-0000-000000000103",
      "relationship_type": "detects",
      "source_ref": "x-mitre-data-component--00000000-0000-0000-0000-0000000000f6",
      "target_ref": "attack-pattern--00000000-0000-0000-0000-0000000000a1"
    }
  ]
}"#;

    /// A sensor file declaring one Linux sensor over the bundle's data component.
    const SENSORS: &str = "platforms: [Linux]\nsensors:\n  - name: auditd\n    \
                           platforms: [Linux]\n    components: [Command Execution]\n";

    fn cyber_runtime() -> GeckoRuntime {
        let cfg = GeckoConfig {
            extensions: ExtSel {
                enabled: vec!["cyber".to_string()],
            },
            ..GeckoConfig::default()
        };
        GeckoRuntime::new(cfg, common::conn())
    }

    /// Writes `contents` to `root/file` and returns its path.
    fn file(root: &Path, file: &str, contents: &str) -> PathBuf {
        let p = root.join(file);
        std::fs::write(&p, contents).unwrap();
        p
    }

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
            &format!("/api/v0/db/{name}/cyber/sync-stix"),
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
            &format!("/api/v0/db/{absent}/cyber/sync-sensors"),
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
            &format!("/api/v0/db/{name}/cyber/sync-sensors"),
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
                &format!("/api/v0/db/{}/cyber/sync-sensors", guard.0),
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
}
