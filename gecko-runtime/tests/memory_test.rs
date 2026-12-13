//! `MemSession`'s direct memory writes against live TypeDB (`localhost:1729`): each
//! write, recall → derive linking within a session, the retract cap, and the index
//! work a write does. Each test uses a throwaway database; the real `gecko`
//! database is never reached.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_runtime::config::SemanticIndexConfig;
use gecko_runtime::{
    ActorName, ConnectionOpts, ContestOpts, Database, DerivationMethod, DeriveOpts, Entrenchment,
    ErrorCode, GeckoConfig, GeckoRuntime, MemSession, Observer, ProvenanceSource, QueryOpts,
    QueryPayload, RecallOpts, RememberOpts, RestsOnOpts, RetractOpts, RuntimeEvent, SupersedeMode,
    SupersedeOpts, WritePolicy,
};

const LIVE: &str = "127.0.0.1:1729";

/// A database name no other test run uses.
fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

/// Deletes the database `0` when dropped, so a failing test leaves none behind.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let conn = Arc::new(SharedConnection::new(DbConfig {
                    address: LIVE.to_string(),
                    database: String::new(),
                    username: "admin".to_string(),
                    password: "password".to_string(),
                    tls: TlsMode::Disabled,
                }));
                let _ = conn.router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

/// Keeps every event it receives.
#[derive(Default)]
struct Recorder(Mutex<Vec<RuntimeEvent>>);

impl Observer for Recorder {
    fn event(&self, event: RuntimeEvent) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(event);
    }
}

/// A runtime whose semantic index, when `embedder` is given, is enabled with it and
/// keeps its files in `dir`.
fn runtime(dir: &Path, embedder: Option<&str>) -> GeckoRuntime {
    let semantic_index = match embedder {
        Some(embedder) => SemanticIndexConfig {
            enabled: true,
            dir: Some(dir.display().to_string()),
            embedder: embedder.to_string(),
            ..SemanticIndexConfig::default()
        },
        None => SemanticIndexConfig::default(),
    };
    GeckoRuntime::new(
        GeckoConfig {
            semantic_index,
            ..GeckoConfig::default()
        },
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

/// A fresh database with its schema, and a session on it.
async fn session(rt: &GeckoRuntime, name: &str) -> MemSession {
    let db = rt.database(name);
    db.schema_init(None).await.expect("schema");
    db.mem_session()
}

fn tool(name: &str) -> ProvenanceSource {
    ProvenanceSource::Tool { name: name.into() }
}

async fn remember(s: &MemSession, text: &str) -> String {
    s.remember(RememberOpts {
        text: text.into(),
        event_time: None,
        source: tool("remember"),
    })
    .await
    .expect("remember")
    .id
}

fn derive_opts(text: &str, evidence: Vec<String>, method: DerivationMethod) -> DeriveOpts {
    DeriveOpts {
        visibility: None,
        text: text.into(),
        evidence,
        method,
        confidence: Some(0.5),
        valid_from: None,
        valid_to: None,
        source: tool("derive"),
    }
}

async fn derive(
    s: &MemSession,
    text: &str,
    evidence: Vec<String>,
    method: DerivationMethod,
) -> String {
    s.derive(derive_opts(text, evidence, method))
        .await
        .expect("derive")
        .id
}

fn retract_opts(id: &str, cap: Option<Entrenchment>) -> RetractOpts {
    RetractOpts {
        id: id.into(),
        reason: Some("wrong".into()),
        max_entrenchment: cap,
        source: tool("retract"),
    }
}

/// Rows a read query matches.
async fn rows(db: &Database, tql: &str) -> usize {
    match db
        .query(tql, QueryOpts::default())
        .await
        .expect("query")
        .payload
    {
        QueryPayload::Rows { rows } => rows.len(),
        QueryPayload::Documents { documents } => documents.len(),
        QueryPayload::Ok => 0,
    }
}

async fn state(db: &Database, id: &str) -> usize {
    rows(
        db,
        &format!(r#"match $b isa belief, has concept-id "{id}", has belief-state "asserted";"#),
    )
    .await
}

async fn informs(db: &Database, id: &str) -> usize {
    rows(
        db,
        &format!(
            r#"match $b isa belief, has concept-id "{id}";
               $i isa informs-synthesis, links (synthesized: $b);"#
        ),
    )
    .await
}

async fn used(db: &Database) -> usize {
    rows(db, "match $s isa surfaced, has was-used true;").await
}

#[tokio::test(flavor = "multi_thread")]
async fn each_write_round_trips() {
    let name = unique("gecko_mem_round");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let run_id = s.run_id().to_string();

    let ep = remember(&s, "saw a beacon").await;
    let a = s
        .derive(derive_opts(
            "host a is compromised",
            vec![ep.clone()],
            DerivationMethod::LlmSynthesis,
        ))
        .await
        .unwrap();
    assert_eq!(
        (a.run_id.as_str(), a.database.as_str()),
        (run_id.as_str(), name.as_str())
    );
    let b = derive(
        &s,
        "host b is clean",
        vec![],
        DerivationMethod::LlmSynthesis,
    )
    .await;
    let sup = s
        .supersede(SupersedeOpts {
            visibility: None,
            old: a.id.clone(),
            text: "host a was compromised".into(),
            reason: Some("cleaned".into()),
            confidence: Some(0.6),
            valid_from: None,
            valid_to: None,
            mode: SupersedeMode::Correction,
            tier: gecko_runtime::SupersedeTier::Entrenchment(Entrenchment::Llm),
            source: tool("supersede"),
        })
        .await
        .unwrap();
    assert_eq!(sup.mode, SupersedeMode::Correction);
    assert_eq!(sup.run_id, run_id);
    let c = s
        .contest(ContestOpts {
            claims: vec![sup.id.clone(), b.clone()],
            source: tool("contest"),
        })
        .await
        .unwrap();
    assert!(!c.anomaly.is_empty());
    let r = s
        .rests_on(RestsOnOpts {
            resting: b.clone(),
            assumptions: vec![sup.id.clone()],
            source: tool("rests_on"),
        })
        .await
        .unwrap();
    assert_eq!(r.assumptions, vec![sup.id.clone()]);
    let gone = s
        .retract(retract_opts(&sup.id, Some(Entrenchment::ToolDerived)))
        .await
        .unwrap();
    assert_eq!(gone.blast_radius, Some(vec![b.clone()]));
    assert_eq!(gone.run_id, run_id);
    assert_eq!(state(s.database(), &sup.id).await, 0);
}

/// A recall and a later derive in one session link the derived belief to the
/// retrieval that surfaced its evidence.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_links_recall_to_derive() {
    let name = unique("gecko_mem_link");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), Some("stub"));
    let s = session(&rt, &name).await;
    let ep = remember(&s, "port 4444 open").await;
    let b = derive(
        &s,
        "a listener runs on 4444",
        vec![ep],
        DerivationMethod::LlmSynthesis,
    )
    .await;

    let recalled = s
        .recall(RecallOpts {
            text: Some("listener 4444".into()),
            as_of: None,
            known_at: None,
            max_chunks: None,
            source: tool("recall"),
        })
        .await
        .unwrap();
    assert!(recalled.chunks.iter().any(|c| c.id == b), "{recalled:?}");
    let synth = derive(
        &s,
        "the host runs a backdoor",
        vec![b],
        DerivationMethod::LlmSynthesis,
    )
    .await;
    assert_eq!(informs(s.database(), &synth).await, 1);
    assert_eq!(used(s.database()).await, 1);
}

/// A derive in another session does not link to this session's recall.
#[tokio::test(flavor = "multi_thread")]
async fn two_sessions_do_not_link() {
    let name = unique("gecko_mem_nolink");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), Some("stub"));
    let a = session(&rt, &name).await;
    let b_session = a.database().mem_session();
    let ep = remember(&a, "port 4444 open").await;
    let b = derive(
        &a,
        "a listener runs on 4444",
        vec![ep],
        DerivationMethod::LlmSynthesis,
    )
    .await;
    a.recall(RecallOpts {
        text: Some("listener 4444".into()),
        as_of: None,
        known_at: None,
        max_chunks: None,
        source: tool("recall"),
    })
    .await
    .unwrap();
    let synth = derive(
        &b_session,
        "the host runs a backdoor",
        vec![b],
        DerivationMethod::LlmSynthesis,
    )
    .await;
    assert_eq!(informs(a.database(), &synth).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn contest_and_rests_on_open_no_index() {
    let name = unique("gecko_mem_noindex");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let plain = runtime(idx.path(), None);
    let s = session(&plain, &name).await;
    let a = derive(&s, "one", vec![], DerivationMethod::LlmSynthesis).await;
    let b = derive(&s, "two", vec![], DerivationMethod::LlmSynthesis).await;

    // An embedder that cannot be built: any op that opened the index would fail.
    let broken = runtime(idx.path(), Some("no-such-embedder"))
        .database(&name)
        .mem_session();
    broken
        .contest(ContestOpts {
            claims: vec![a.clone(), b.clone()],
            source: tool("contest"),
        })
        .await
        .expect("contest opens no index");
    broken
        .rests_on(RestsOnOpts {
            resting: a,
            assumptions: vec![b],
            source: tool("rests_on"),
        })
        .await
        .expect("rests_on opens no index");
}

#[tokio::test(flavor = "multi_thread")]
async fn writes_skip_the_reconcile() {
    let name = unique("gecko_mem_skip");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), Some("stub"));
    let s = session(&rt, &name).await;
    let recall = || {
        s.recall(RecallOpts {
            text: Some("anything".into()),
            as_of: None,
            known_at: None,
            max_chunks: None,
            source: tool("recall"),
        })
    };
    recall().await.unwrap();
    assert_eq!(rt.index_reconciles(&name), Some(1));
    for i in 0..3 {
        derive(
            &s,
            &format!("belief {i}"),
            vec![],
            DerivationMethod::LlmSynthesis,
        )
        .await;
    }
    assert_eq!(
        rt.index_reconciles(&name),
        Some(1),
        "writes never reconcile"
    );
    recall().await.unwrap();
    assert_eq!(rt.index_reconciles(&name), Some(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unsaved_write_reports_it() {
    let name = unique("gecko_mem_unsaved");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let holder = runtime(idx.path(), Some("stub"));
    let s1 = session(&holder, &name).await;
    derive(&s1, "first", vec![], DerivationMethod::LlmSynthesis).await;

    let rec = Arc::new(Recorder::default());
    let other = runtime(idx.path(), Some("stub"));
    let s2 = other
        .database(&name)
        .mem_session()
        .with_observer(rec.clone());
    derive(&s2, "second", vec![], DerivationMethod::LlmSynthesis).await;
    let events = rec.0.lock().unwrap().clone();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RuntimeEvent::IndexNotSaved { .. })),
        "{events:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn retract_cap_refuses_a_user_stated_belief() {
    let name = unique("gecko_mem_capus");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let held = derive(
        &s,
        "a human said so",
        vec![],
        DerivationMethod::HumanAssertion,
    )
    .await;
    let err = s
        .retract(retract_opts(&held, Some(Entrenchment::ToolDerived)))
        .await
        .unwrap_err();
    assert_eq!(
        err.to_envelope().code,
        ErrorCode::EntrenchmentViolation,
        "{err}"
    );
    assert_eq!(state(s.database(), &held).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn retract_cap_refuses_an_invisible_belief_alike() {
    let name = unique("gecko_mem_capinv");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let mine = derive(&s, "private", vec![], DerivationMethod::LlmSynthesis).await;
    let stranger = s
        .database()
        .with_actor(ActorName::try_from("agent:stranger".to_string()).unwrap())
        .mem_session();
    remember(&stranger, "the stranger exists").await;
    let err = stranger
        .retract(retract_opts(&mine, Some(Entrenchment::ToolDerived)))
        .await
        .unwrap_err();
    assert_eq!(
        err.to_envelope().code,
        ErrorCode::EntrenchmentViolation,
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("its entrenchment is not readable as this actor"),
        "{err}"
    );
    assert_eq!(state(s.database(), &mine).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn retract_cap_allows_a_tool_derived_and_an_llm_belief() {
    let name = unique("gecko_mem_capok");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    for method in [
        DerivationMethod::ExternalTool,
        DerivationMethod::LlmSynthesis,
    ] {
        let id = derive(&s, method.as_str(), vec![], method).await;
        s.retract(retract_opts(&id, Some(Entrenchment::ToolDerived)))
            .await
            .expect("within the cap");
        assert_eq!(state(s.database(), &id).await, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn supersede_with_a_lower_tier_is_refused() {
    let name = unique("gecko_mem_suplow");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let held = derive(
        &s,
        "a human said so",
        vec![],
        DerivationMethod::HumanAssertion,
    )
    .await;
    let err = s
        .supersede(SupersedeOpts {
            visibility: None,
            old: held.clone(),
            text: "an agent thinks otherwise".into(),
            reason: None,
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            mode: SupersedeMode::WorldChange,
            tier: gecko_runtime::SupersedeTier::Entrenchment(Entrenchment::Llm),
            source: tool("supersede"),
        })
        .await
        .unwrap_err();
    assert_eq!(
        err.to_envelope().code,
        ErrorCode::EntrenchmentViolation,
        "{err}"
    );
    assert_eq!(state(s.database(), &held).await, 1);
}

/// A shared tool-derived belief written outside the runtime by `owner`.
async fn shared_tool_belief(name: &str, owner: &str) -> String {
    shared_belief(name, owner, DerivationMethod::ExternalTool).await
}

/// A shared belief derived by `method`, written outside the runtime by `owner`.
async fn shared_belief(name: &str, owner: &str, method: DerivationMethod) -> String {
    use gecko_engine::db::RouterGraphStore;
    use gecko_engine::db::router::TypeDbRouter;
    use gecko_extension_api::{ActorId, BeliefDraft, EpistemicWriter, RunContext, Visibility};

    let router = TypeDbRouter::new(DbConfig {
        address: LIVE.to_string(),
        database: name.to_string(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    });
    let store = RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(router)));
    let writer = mem_gecko::MemWriter::without_index(Arc::new(store));
    let ctx = RunContext::new(
        ActorId::new(owner),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    );
    writer
        .assert_belief(
            &ctx,
            BeliefDraft {
                text: "port 22 open".into(),
                visibility: Some(Visibility::Shared),
                confidence: Some(0.8),
                entrenchment: None,
                valid_from: None,
                valid_to: None,
            },
            &[],
            method,
        )
        .await
        .expect("shared belief")
        .0
}

/// An actor whose first action in the database is the retract can retract a shared
/// belief within the cap.
#[tokio::test(flavor = "multi_thread")]
async fn retract_cap_allows_a_fresh_actor_a_shared_belief() {
    let name = unique("gecko_mem_capfresh");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let shared = shared_tool_belief(&name, "agent:owner").await;
    let fresh = s
        .database()
        .with_actor(ActorName::try_from("agent:fresh".to_string()).unwrap())
        .mem_session();
    fresh
        .retract(retract_opts(&shared, Some(Entrenchment::ToolDerived)))
        .await
        .expect("a shared tool-derived belief is within the cap");
    assert_eq!(state(s.database(), &shared).await, 0);
}

/// A retract refused by the cap writes nothing, not even the actor's `agent` node.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_retract_by_a_fresh_actor_writes_nothing() {
    let name = unique("gecko_mem_capnowrite");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let held = shared_belief(&name, "agent:owner", DerivationMethod::HumanAssertion).await;
    let fresh = s
        .database()
        .with_actor(ActorName::try_from("agent:fresh".to_string()).unwrap())
        .mem_session();
    let err = fresh
        .retract(retract_opts(&held, Some(Entrenchment::ToolDerived)))
        .await
        .unwrap_err();
    assert_eq!(
        err.to_envelope().code,
        ErrorCode::EntrenchmentViolation,
        "{err}"
    );
    assert_eq!(
        rows(
            s.database(),
            r#"match $a isa agent, has agent-id "agent:fresh";"#
        )
        .await,
        0
    );
    assert_eq!(state(s.database(), &held).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_handle_retract_without_a_cap_is_capped_at_tool_derived() {
    let name = unique("gecko_mem_agentcap");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let held = derive(
        &s,
        "a human said so",
        vec![],
        DerivationMethod::HumanAssertion,
    )
    .await;
    let agent = s
        .database()
        .with_write_policy(WritePolicy::Agent)
        .mem_session();
    let err = agent.retract(retract_opts(&held, None)).await.unwrap_err();
    assert_eq!(
        err.to_envelope().code,
        ErrorCode::EntrenchmentViolation,
        "{err}"
    );
    assert_eq!(state(s.database(), &held).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_cap_tightens_an_agent_handle() {
    let name = unique("gecko_mem_agenttight");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let tool_derived = derive(&s, "a tool said so", vec![], DerivationMethod::ExternalTool).await;
    let agent = s
        .database()
        .with_write_policy(WritePolicy::Agent)
        .mem_session();
    let err = agent
        .retract(retract_opts(&tool_derived, Some(Entrenchment::Llm)))
        .await
        .unwrap_err();
    assert_eq!(
        err.to_envelope().code,
        ErrorCode::EntrenchmentViolation,
        "{err}"
    );
    assert_eq!(state(s.database(), &tool_derived).await, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agent_handle_derive_refuses_human_assertion() {
    let name = unique("gecko_mem_agenthuman");
    let _cleanup = Cleanup(name.clone());
    let idx = tempfile::tempdir().unwrap();
    let rt = runtime(idx.path(), None);
    let s = session(&rt, &name).await;
    let agent = s
        .database()
        .with_write_policy(WritePolicy::Agent)
        .mem_session();
    let err = agent
        .derive(derive_opts(
            "a human said so",
            vec![],
            DerivationMethod::HumanAssertion,
        ))
        .await
        .unwrap_err();
    assert_eq!(
        err.to_envelope().code,
        ErrorCode::EntrenchmentViolation,
        "{err}"
    );
    assert_eq!(rows(s.database(), "match $b isa belief;").await, 0);
}

/// The ids of the current team beliefs `db`'s actor can list.
async fn team_ids(db: &Database) -> Vec<String> {
    let page = db
        .belief_list(gecko_runtime::BeliefListOpts {
            visibility: Some(gecko_runtime::Visibility::Team),
            state: Some(gecko_runtime::BeliefState::Asserted),
            ..Default::default()
        })
        .await
        .expect("list");
    serde_json::to_value(page).unwrap()["beliefs"]
        .as_array()
        .expect("beliefs")
        .iter()
        .map(|b| b["id"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn derive_and_supersede_carry_visibility() {
    let name = unique("rt_mem_visibility");
    let _cleanup = Cleanup(name.clone());
    let dir = tempfile::tempdir().unwrap();
    let rt = runtime(dir.path(), None);
    let s = session(&rt, &name).await;
    let other = rt
        .database(name.as_str())
        .with_actor(ActorName::try_from("another-actor".to_string()).unwrap());

    let shared = s
        .derive(DeriveOpts {
            visibility: Some(gecko_runtime::Visibility::Team),
            ..derive_opts(
                "the gateway is patched",
                vec![],
                DerivationMethod::HumanAssertion,
            )
        })
        .await
        .expect("derive")
        .id;
    assert_eq!(team_ids(&other).await, vec![shared.clone()]);

    let successor = s
        .supersede(SupersedeOpts {
            old: shared.clone(),
            text: "the gateway is patched and rebooted".into(),
            reason: None,
            confidence: None,
            valid_from: None,
            valid_to: None,
            mode: SupersedeMode::Correction,
            tier: gecko_runtime::SupersedeTier::Inherit,
            visibility: None,
            source: tool("supersede"),
        })
        .await
        .expect("supersede")
        .id;
    assert_eq!(team_ids(&other).await, vec![successor.clone()]);

    let err = s
        .supersede(SupersedeOpts {
            old: successor,
            text: "kept to myself".into(),
            reason: None,
            confidence: None,
            valid_from: None,
            valid_to: None,
            mode: SupersedeMode::Correction,
            tier: gecko_runtime::SupersedeTier::Inherit,
            visibility: Some(gecko_runtime::Visibility::Private),
            source: tool("supersede"),
        })
        .await
        .expect_err("narrowing is refused");
    assert!(
        matches!(&err, gecko_runtime::RuntimeError::InvalidInput { field, .. } if field == "input"),
        "{err:?}"
    );
}
