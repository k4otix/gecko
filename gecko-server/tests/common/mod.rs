//! Helpers shared by the live-TypeDB route tests: the real `app()` over
//! `localhost:1729` and throwaway databases that delete themselves.

use std::path::PathBuf;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Method, Request, header};
#[cfg(feature = "cyber")]
use gecko_runtime::config::ExtSel;
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::doctor::DoctorOpts;
use gecko_runtime::{
    AssertOpts, AssertOutcome, BeliefDraft, ConnectionOpts, Database, GeckoConfig, GeckoRuntime,
    Method as BeliefMethod, ProvenanceSource, Surface, TlsMode,
};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

use gecko_server::config::ServerConfig;
use gecko_server::jobs::{JobId, JobRecord};
use gecko_server::state::AppState;
use gecko_server::token::resolve_token;

#[allow(dead_code)]
pub const PORT: u16 = 7435;
#[allow(dead_code)]
pub const TOKEN: &str = "0123456789abcdef0123456789abcdef";

/// How long a job may take to finish; generous, since it only bounds a hang.
#[allow(dead_code)]
pub const END: Duration = Duration::from_secs(60);

pub fn conn() -> ConnectionOpts {
    ConnectionOpts {
        address: Some("127.0.0.1:1729".into()),
        username: "admin".into(),
        password: "password".into(),
        tls: TlsMode::Disabled,
    }
}

pub fn runtime() -> GeckoRuntime {
    GeckoRuntime::new(GeckoConfig::default(), conn())
}

/// State on the shared test port.
#[allow(dead_code)]
pub fn state(cfg: ServerConfig) -> AppState {
    state_on(PORT, cfg)
}

/// State whose Host check accepts `port`.
pub fn state_on(port: u16, cfg: ServerConfig) -> AppState {
    state_over(runtime(), port, cfg)
}

/// State over `rt` on the shared test port.
#[allow(dead_code)]
pub fn state_with(rt: GeckoRuntime, cfg: ServerConfig) -> AppState {
    state_over(rt, PORT, cfg)
}

fn state_over(rt: GeckoRuntime, port: u16, cfg: ServerConfig) -> AppState {
    let (token, _) = resolve_token(Some(TOKEN), &cfg, None, 0).unwrap();
    let doctor = DoctorOpts {
        config_path: PathBuf::from("/nonexistent/gecko.toml"),
        conn: conn(),
        only: None,
    };
    AppState::new(rt, cfg, token, port, doctor)
}

/// A runtime whose semantic recall is enabled with the stub embedder.
#[allow(dead_code)]
pub fn indexed_runtime() -> GeckoRuntime {
    let cfg = GeckoConfig {
        semantic_index: SemanticIndexConfig {
            enabled: true,
            embedder: "stub".to_string(),
            ..SemanticIndexConfig::default()
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::new(cfg, conn())
}

/// Sends `body` (JSON when present) to the real app and returns status and JSON.
#[allow(dead_code)]
pub async fn send(
    state: AppState,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (u16, Value) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::HOST, format!("127.0.0.1:{PORT}"))
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"));
    let body = match body {
        Some(json) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(json.to_string())
        }
        None => Body::empty(),
    };
    let res = gecko_server::app(state)
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = res.status().as_u16();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// The job of `kind` a `202` answered with.
#[allow(dead_code)]
pub fn accepted(status: u16, body: &Value, kind: &str) -> JobId {
    assert_eq!(status, 202, "{body}");
    assert_eq!(body["kind"], kind, "{body}");
    body["id"]
        .as_str()
        .expect("a job id")
        .parse()
        .expect("a uuid")
}

/// Waits for job `id` to finish and returns its final record.
#[allow(dead_code)]
pub async fn finished(state: &AppState, id: JobId) -> JobRecord {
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

/// Asks the server to cancel job `id`.
#[allow(dead_code)]
pub async fn cancel(state: &AppState, id: JobId) -> (u16, Value) {
    let path = format!("/api/v1/jobs/{id}/cancel");
    send(state.clone(), Method::POST, &path, None).await
}

#[allow(dead_code)]
pub fn throwaway_name() -> String {
    format!("gecko_server_test_{}", uuid::Uuid::new_v4().simple())
}

/// Deletes the named throwaway database when dropped.
pub struct Throwaway(pub String);

impl Drop for Throwaway {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            tokio::runtime::Runtime::new()
                .expect("runtime")
                .block_on(async {
                    let _ = runtime().drop_database(&name).await;
                });
        })
        .join();
    }
}

/// Writes a private belief that `db`'s actor states, as a tool's run; its id and run id.
#[allow(dead_code)]
pub async fn belief(db: &Database, text: &str) -> (String, String) {
    let written = db
        .mem_session(Surface::Http)
        .assert(AssertOpts {
            draft: BeliefDraft {
                text: text.to_string(),
                method: Some(BeliefMethod::HumanAssertion),
                confidence: Some(0.5),
                ..BeliefDraft::default()
            },
            proceed: false,
            replaces: None,
            source: ProvenanceSource::Tool {
                name: "assert".into(),
            },
        })
        .await
        .expect("write a belief");
    match written {
        AssertOutcome::Written { id, run_id, .. } => (id, run_id),
        other => panic!("not written: {other:?}"),
    }
}

/// Whether the server lists a database called `name`.
#[allow(dead_code)]
pub async fn exists(name: &str) -> bool {
    runtime()
        .databases()
        .await
        .expect("list databases")
        .databases
        .iter()
        .any(|d| d == name)
}

/// A throwaway database with the schema applied.
#[allow(dead_code)]
pub async fn created() -> Throwaway {
    let guard = Throwaway(throwaway_name());
    runtime()
        .database(guard.0.clone())
        .schema_init(None)
        .await
        .expect("schema init");
    guard
}

/// A representative STIX 2.1 / ATT&CK bundle exercising SDOs, an SCO observable
/// (defanged IP), a detection strategy with one analytic, and four SRO shapes, one
/// of them the pre-current data-component `detects`.
#[cfg(feature = "cyber")]
#[allow(dead_code)]
pub const BUNDLE: &str = r#"{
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

/// A runtime with the cyber extension enabled.
#[cfg(feature = "cyber")]
#[allow(dead_code)]
pub fn cyber_runtime() -> GeckoRuntime {
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: vec!["cyber".to_string()],
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::new(cfg, conn())
}

/// Writes `contents` to `root/file` and returns its path.
#[cfg(feature = "cyber")]
#[allow(dead_code)]
pub fn file(root: &std::path::Path, file: &str, contents: &str) -> PathBuf {
    let p = root.join(file);
    std::fs::write(&p, contents).unwrap();
    p
}
