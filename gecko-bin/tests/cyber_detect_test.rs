// End-to-end proof of the cyber-gecko detect host bridge: claim writes a real
// detection belief + technique-detection edge through the belief-edge seam,
// coverage_gaps and blinded read the claims the run's actor may see, and
// disposition/precision compute over real dispositions. The blinded cases each
// sync a sensor file over the ATT&CK fixture and assert the whole report. Exercises the sync->async
// bridge over a read-only graph handle and an edge writer bound to cyber-gecko.
//
// Gated on `cyber`; needs the multi-thread runtime the bridge's block_in_place
// requires.
#![cfg(feature = "cyber")]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Arc;

use cyber_gecko::detect::{
    self, ClaimRequest, DetectError, DetectionVerdict, MatrixRequest, NeighborhoodRequest,
    PrecisionWindow, PromoteClaimRequest, ReviseDispositionRequest, cyber_extension_callback,
};
use cyber_gecko::sensors;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_engine::okf::parser::parse_bundle;
use gecko_engine::sandbox::engine::ExtensionCallback;
use gecko_engine::syncer::bundle::sync_bundle;
use gecko_extension_api::ledger::{
    ActorClass, Audience, CallOutcome, Draft, EdgedEnd, EndRequest, LedgerEdgeWriter, Method,
    ObservationDraft,
};
use gecko_extension_api::{
    ActorId, BeliefEdge, BitemporalPoint, ConceptId, EndedBelief, EndedState, EpistemicError,
    GraphReader, GraphSnapshots, GraphValue, MemId, ProvenanceSource, RunContext,
};
use gecko_ledger::Ledger;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Mutex;

#[path = "common/attack.rs"]
mod attack;
mod common;
#[path = "common/stix_objects.rs"]
mod stix_objects;
#[path = "common/structure.rs"]
mod structure;
use common::TestDb;

const LOGIC_ID: &str = "playbooks/detect-t1059";

fn call(cb: &ExtensionCallback, func: &str, args: Value) -> Result<Value, String> {
    cb("cyber-gecko", func, args)
}

/// Syncs the ATT&CK fixture, then a playbook bundle holding the detection-logic
/// concept the claims reference.
async fn seed_detection_graph(test_db: &TestDb) {
    attack::sync_fixture(test_db).await;
    let mut db = test_db.router();

    let dir = TempDir::new().expect("tempdir");
    fs::create_dir_all(dir.path().join("playbooks")).expect("playbooks dir");
    fs::write(
        dir.path().join("bundle.json"),
        json!({ "name": "detect-playbooks" }).to_string(),
    )
    .expect("write bundle.json");
    fs::write(
        dir.path().join(format!("{LOGIC_ID}.md")),
        "---\ntype: playbook\ntitle: Detect T1059\n---\n\n# Detect T1059\n",
    )
    .expect("write playbook");
    let playbooks = parse_bundle(dir.path()).expect("parse playbook bundle");
    sync_bundle(&mut db, &playbooks, &[], gecko_ledger::TIER_ROOTS)
        .await
        .expect("sync playbook bundle");
}

/// The read-only graph handle and the cyber-bound belief-edge writer the host
/// gives the detect bridge.
fn detect_handles(test_db: &TestDb) -> (Arc<dyn GraphSnapshots>, Arc<dyn LedgerEdgeWriter>) {
    let (store, edges) = detect_store(test_db);
    (store as Arc<dyn GraphSnapshots>, edges)
}

/// The store behind [`detect_handles`] and its cyber-bound belief-edge writer.
fn detect_store(test_db: &TestDb) -> (Arc<RouterGraphStore>, Arc<dyn LedgerEdgeWriter>) {
    let store = Arc::new(RouterGraphStore::new(Arc::new(Mutex::new(
        test_db.router(),
    ))));
    let edges = common::ledger(store.clone())
        .edge_writer_for("cyber-gecko")
        .expect("cyber-gecko declares belief edges");
    (store, edges)
}

/// The ledger itself, for the ends and withdrawals the extension does not write.
fn ledger(test_db: &TestDb) -> Arc<Ledger> {
    common::ledger(Arc::new(RouterGraphStore::new(Arc::new(Mutex::new(
        test_db.router(),
    )))))
}

/// A run context for `actor`, of `class`.
fn run_ctx_of(actor: &str, class: ActorClass, concept_id: &str) -> RunContext {
    RunContext::new(
        ActorId::new(actor),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new(concept_id),
        },
        chrono::Utc::now(),
    )
    .with_class(class)
}

/// A human's run, which names the method of each claim.
fn run_ctx(concept_id: &str) -> RunContext {
    run_ctx_of("system", ActorClass::Human, concept_id)
}

/// The request that ends `id` as `end` says.
fn end_of(id: &MemId, successor: Option<Draft>) -> EndRequest {
    EndRequest {
        id: id.clone(),
        successor,
        effective_at: None,
        same_claim: false,
        reason: Some("reviewed again".into()),
        max_tier: None,
    }
}

/// A human's successor `text` for `end`, without the edge of the ended belief in `relation`.
fn without_edge(end: EndRequest, relation: &str) -> EdgedEnd {
    EdgedEnd {
        end,
        written: vec![],
        dropped: vec![relation.into()],
        keep_others: false,
        keep_assumptions: false,
    }
}

/// A human's draft of `text`.
fn draft(text: &str) -> Draft {
    Draft {
        text: text.into(),
        method: Some(Method::HumanAssertion),
        ..Draft::default()
    }
}

fn base() -> ExtensionCallback {
    Arc::new(|_, _, _| Err("base".to_string()))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detect_bridge_claims_disposes_and_reports() {
    let test_db = TestDb::new("gecko_test_detect");
    seed_detection_graph(&test_db).await;

    let (graph, edges) = detect_handles(&test_db);
    let cb = cyber_extension_callback(graph, edges, run_ctx(LOGIC_ID), false, base());

    // Before any claim, T1059 is an undetected technique.
    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    let before = gaps["undetected_techniques"].as_array().unwrap().len();
    assert_eq!(before, 1, "T1059 should start uncovered");

    // Claim: logic detects T1059 (external-tool, high confidence).
    let claimed = call(
        &cb,
        "claim",
        json!({ "logic_id": LOGIC_ID, "technique_id": attack::TECHNIQUE_ATTACK_ID, "method": "external-tool", "confidence": 0.9 }),
    )
    .expect("claim");
    assert!(
        claimed["belief_id"]
            .as_str()
            .unwrap()
            .starts_with("mem/bel/")
    );

    // Now the gap is closed.
    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    assert_eq!(
        gaps["undetected_techniques"].as_array().unwrap().len(),
        0,
        "claim should remove T1059 from the gap list"
    );

    // Dispose two alerts (1 TP, 1 FP) -> precision 0.5.
    for verdict in ["true-positive", "false-positive"] {
        call(
            &cb,
            "disposition",
            json!({ "logic_id": LOGIC_ID, "verdict": verdict }),
        )
        .unwrap_or_else(|e| panic!("disposition {verdict}: {e}"));
    }
    let prec = call(
        &cb,
        "precision",
        json!({ "logic_id": LOGIC_ID, "window": 3600 }),
    )
    .expect("precision");
    assert_eq!(prec["true_positives"], 1);
    assert_eq!(prec["false_positives"], 1);
    assert_eq!(prec["precision"], 0.5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn precision_counts_a_revised_disposition_once() {
    let test_db = TestDb::new("gecko_test_detect_revised");
    seed_detection_graph(&test_db).await;

    let (graph, edges) = detect_handles(&test_db);
    let ctx = run_ctx(LOGIC_ID);
    let cb = cyber_extension_callback(graph.clone(), edges, ctx.clone(), false, base());

    let mut fp_belief = String::new();
    for verdict in ["false-positive", "true-positive"] {
        let disposed = call(
            &cb,
            "disposition",
            json!({ "logic_id": LOGIC_ID, "verdict": verdict }),
        )
        .unwrap_or_else(|e| panic!("disposition {verdict}: {e}"));
        if verdict == "false-positive" {
            fp_belief = disposed["belief_id"].as_str().unwrap().to_string();
        }
    }

    // Revising the false positive ends it; its successor is one more true positive,
    // counted once.
    let revised = call(
        &cb,
        "revise_disposition",
        json!({ "belief_id": fp_belief, "verdict": "true-positive",
                "reason": "the alert was reviewed again" }),
    )
    .expect("revise the false-positive disposition");
    assert_eq!(revised["replaced"], fp_belief.as_str());

    let prec = call(
        &cb,
        "precision",
        json!({ "logic_id": LOGIC_ID, "window": 3600 }),
    )
    .expect("precision");
    assert_eq!(prec["true_positives"], 2);
    assert_eq!(prec["false_positives"], 0);
    assert_eq!(prec["precision"], 1.0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn precision_with_no_asserted_dispositions_is_null() {
    let test_db = TestDb::new("gecko_test_detect_no_dispositions");
    seed_detection_graph(&test_db).await;

    let (graph, edges) = detect_handles(&test_db);
    let ctx = run_ctx(LOGIC_ID);
    let cb = cyber_extension_callback(graph, edges.clone(), ctx.clone(), false, base());

    // One false-positive disposition exists, but its belief is superseded by one
    // that drops the disposition edge, so no asserted disposition remains: 0/0 is
    // reported as a null precision.
    let disposed = call(
        &cb,
        "disposition",
        json!({ "logic_id": LOGIC_ID, "verdict": "false-positive" }),
    )
    .expect("disposition");
    edges
        .end_with_edges(
            &ctx,
            without_edge(
                EndRequest {
                    effective_at: Some(ctx.occurred_at),
                    ..end_of(
                        &MemId::new(disposed["belief_id"].as_str().unwrap()),
                        Some(draft("the alert was reviewed again")),
                    )
                },
                "alert-disposition",
            ),
        )
        .await
        .expect("supersede the false-positive disposition, dropping its edge");

    let prec = call(
        &cb,
        "precision",
        json!({ "logic_id": LOGIC_ID, "window": 3600 }),
    )
    .expect("precision");
    assert_eq!(prec["true_positives"], 0);
    assert_eq!(prec["false_positives"], 0);
    assert!(prec["precision"].is_null(), "{prec}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn detect_rejects_bad_input_instead_of_fabricating() {
    let test_db = TestDb::new("gecko_test_detect_reject");
    seed_detection_graph(&test_db).await;

    let (graph, edges) = detect_handles(&test_db);
    let beliefs = belief_count(graph.as_ref()).await;
    let cb = cyber_extension_callback(graph.clone(), edges, run_ctx("x"), false, base());

    // A misspelt optional argument is refused by name, not dropped: the same claim
    // without it would be written.
    let err = call(
        &cb,
        "claim",
        json!({ "logic_id": LOGIC_ID, "technique_id": attack::TECHNIQUE_ATTACK_ID,
                "method": "external-tool", "confidence": 0.9, "visiblity": "team" }),
    )
    .expect_err("an unknown argument");
    assert!(err.contains("\"visiblity\""), "{err}");
    assert_eq!(belief_count(graph.as_ref()).await, beliefs);

    // Unknown method, out-of-range confidence, and unknown verdict must all error.
    assert!(
        call(
            &cb,
            "claim",
            json!({ "logic_id": "l", "technique_id": "T1", "method": "bogus", "confidence": 0.5 })
        )
        .is_err()
    );
    assert!(call(&cb, "claim", json!({ "logic_id": "l", "technique_id": "T1", "method": "external-tool", "confidence": 2.0 })).is_err());
    assert!(
        call(
            &cb,
            "disposition",
            json!({ "logic_id": "l", "verdict": "maybe" })
        )
        .is_err()
    );
    // A claim about a technique absent from the graph is refused, not fabricated.
    assert!(call(&cb, "claim", json!({ "logic_id": "nope", "technique_id": "T9999", "method": "external-tool", "confidence": 0.5 })).is_err());
}

/// The number of beliefs in the graph.
async fn belief_count(graph: &dyn GraphReader) -> usize {
    graph
        .read(
            "match $b isa belief; fetch { \"id\": $b.concept-id };",
            &[],
            &[],
        )
        .await
        .expect("count beliefs")
        .len()
}

fn edge(technique: &str) -> BeliefEdge {
    BeliefEdge {
        relation: "technique-detection".into(),
        players: vec![
            ("detecting-logic".into(), LOGIC_ID.into()),
            ("detected-technique".into(), technique.into()),
        ],
        attrs: vec![],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_to_an_unknown_technique_commits_no_belief() {
    let test_db = TestDb::new("gecko_test_detect_edge");
    seed_detection_graph(&test_db).await;

    let (graph, edges) = detect_handles(&test_db);
    let ctx = run_ctx(LOGIC_ID);
    let draft = Draft {
        text: format!("detection '{LOGIC_ID}' detects technique 'T1059' (confidence 0.9)"),
        method: Some(Method::ExternalTool),
        confidence: Some(0.9),
        ..Draft::default()
    };

    // Control: an edge to a technique in the graph commits one belief.
    let before = belief_count(graph.as_ref()).await;
    edges
        .assert_with_edges(&ctx, draft.clone(), &[edge("T1059")])
        .await
        .expect("an edge to a known technique commits");
    let after_control = belief_count(graph.as_ref()).await;
    assert_eq!(after_control, before + 1);

    // An edge whose technique matches nothing fails the whole write.
    let err = edges
        .assert_with_edges(&ctx, draft, &[edge("T9999")])
        .await
        .expect_err("an edge to an unknown technique must fail");
    assert!(
        matches!(&err, EpistemicError::NotFound { field, .. } if *field == "edges"),
        "{err:?}"
    );
    assert!(
        err.to_string().contains("T9999"),
        "it names the technique: {err}"
    );
    assert_eq!(
        belief_count(graph.as_ref()).await,
        after_control,
        "a failed edge must commit no belief"
    );
}

// ── blinded ─────────────────────────────────────────────────────────────────

/// The technique's concept id, which `blinded` reports even once its attack-id is gone.
const TECHNIQUE_CONCEPT_ID: &str = "stix/attack-pattern/a0000000-0000-4000-8000-000000000001";

/// The Windows analytic's requirements, grouped by log source, with no sensor.
fn windows_missing() -> Value {
    json!([
        { "log_source": "NSM:Flow", "data_components": [attack::NETWORK_CONNECTION_CREATION] },
        { "log_source": "WinEventLog:Security",
          "data_components": [attack::COMMAND_EXECUTION, attack::PROCESS_CREATION] },
        { "log_source": "WinEventLog:Sysmon", "data_components": [attack::PROCESS_CREATION] },
    ])
}

/// The Linux analytic's requirements, grouped by log source, with no sensor.
fn linux_missing() -> Value {
    json!([
        { "log_source": "auditd:SYSCALL", "data_components": [attack::PROCESS_CREATION] },
        { "log_source": "linux:syslog", "data_components": [attack::COMMAND_EXECUTION] },
        { "log_source": "nsm:flow", "data_components": [attack::NETWORK_CONNECTION_CREATION] },
    ])
}

fn blind(platform: &str, analytic: &str, missing: Value) -> Value {
    json!({ "platform": platform, "analytic": analytic, "no_log_sources": false, "missing": missing })
}

fn macos_blind() -> Value {
    json!({ "platform": "macOS", "analytic": attack::MACOS_ANALYTIC, "no_log_sources": true, "missing": [] })
}

/// One `blinded_detections` entry for the claim of `logic` on T1059.
fn entry(logic: &str, blind_platforms: Value, unassessed: &[&str]) -> Value {
    json!({
        "concept_id": logic,
        "technique": attack::TECHNIQUE_ATTACK_ID,
        "technique_concept_id": TECHNIQUE_CONCEPT_ID,
        "blind_platforms": blind_platforms,
        "unassessed_platforms": unassessed,
    })
}

/// The whole `blinded` report for `entries` and no stale components.
fn report(entries: Vec<Value>) -> Value {
    json!({ "blinded_detections": entries, "stale_sensor_components": [] })
}

/// Syncs a playbook bundle holding one detection-logic concept per id in `logic_ids`.
async fn sync_playbooks(test_db: &TestDb, logic_ids: &[&str]) {
    let dir = TempDir::new().expect("tempdir");
    fs::create_dir_all(dir.path().join("playbooks")).expect("playbooks dir");
    fs::write(
        dir.path().join("bundle.json"),
        json!({ "name": "detect-playbooks" }).to_string(),
    )
    .expect("write bundle.json");
    for id in logic_ids {
        fs::write(
            dir.path().join(format!("{id}.md")),
            format!("---\ntype: playbook\ntitle: {id}\n---\n\n# {id}\n"),
        )
        .expect("write playbook");
    }
    let playbooks = parse_bundle(dir.path()).expect("parse playbook bundle");
    let mut db = test_db.router();
    sync_bundle(&mut db, &playbooks, &[], gecko_ledger::TIER_ROOTS)
        .await
        .expect("sync playbook bundle");
}

/// The ATT&CK fixture as JSON, with `edit` applied to its object list.
fn attack_bundle(edit: impl FnOnce(&mut Vec<Value>)) -> String {
    let mut bundle: Value = serde_json::from_str(&attack::fixture_json()).expect("fixture json");
    edit(bundle["objects"].as_array_mut().expect("objects"));
    bundle.to_string()
}

/// The fixture object `stix_id`.
fn object_mut<'a>(objects: &'a mut [Value], stix_id: &str) -> &'a mut Value {
    objects
        .iter_mut()
        .find(|o| o["id"] == stix_id)
        .unwrap_or_else(|| panic!("no fixture object {stix_id}"))
}

/// Re-syncs the ATT&CK bundle `json` with its post-sync writes.
async fn resync_attack(test_db: &TestDb, json: &str) {
    let (manifest, rels) = cyber_gecko::stix::to_okf(json).expect("bundle converts");
    let mut db = test_db.router();
    sync_bundle(
        &mut db,
        &manifest,
        &cyber_gecko::stix::cyber_post_sync(&rels),
        gecko_ledger::TIER_ROOTS,
    )
    .await
    .expect("re-sync the ATT&CK bundle");
}

/// Syncs the sensor file `yaml` under the bundle `bundle_name`.
async fn sync_sensor_file(test_db: &TestDb, yaml: &str, bundle_name: &str) {
    let file = sensors::parse(yaml).expect("the sensor file parses");
    let mut db = test_db.router();
    sync_bundle(
        &mut db,
        &sensors::to_okf(&file, bundle_name),
        &[],
        gecko_ledger::TIER_ROOTS,
    )
    .await
    .expect("sync the sensor file");
}

/// The `blinded` test rig: the ATT&CK fixture (technique, strategy, analytics for
/// Windows, Linux and the zero-requirement macOS, components), the detection
/// logic `logic_ids`, each claiming T1059, and the bridge.
struct Rig {
    test_db: TestDb,
    cb: ExtensionCallback,
    /// Each claim's belief id, in `logic_ids` order.
    claims: Vec<MemId>,
}

impl Rig {
    async fn new(name: &str, logic_ids: &[&str]) -> Self {
        let test_db = TestDb::new(name);
        attack::sync_fixture(&test_db).await;
        sync_playbooks(&test_db, logic_ids).await;
        let (graph, edges) = detect_handles(&test_db);
        let cb = cyber_extension_callback(graph, edges, run_ctx(logic_ids[0]), false, base());
        let mut claims = Vec::new();
        for logic in logic_ids {
            let claimed = call(
                &cb,
                "claim",
                json!({ "logic_id": logic, "technique_id": attack::TECHNIQUE_ATTACK_ID,
                        "method": "external-tool", "confidence": 0.9 }),
            )
            .unwrap_or_else(|e| panic!("claim {logic}: {e}"));
            claims.push(MemId::new(claimed["belief_id"].as_str().unwrap()));
        }
        Rig {
            test_db,
            cb,
            claims,
        }
    }

    /// A rig with the single claim of [`LOGIC_ID`] and the sensor file `yaml`.
    async fn with_sensors(name: &str, yaml: &str) -> Self {
        let rig = Rig::new(name, &[LOGIC_ID]).await;
        rig.sensors(yaml).await;
        rig
    }

    async fn sensors(&self, yaml: &str) {
        sync_sensor_file(&self.test_db, yaml, sensors::DEFAULT_BUNDLE_NAME).await;
    }

    fn blinded(&self) -> Value {
        call(&self.cb, "blinded", json!({})).expect("blinded")
    }
}

const WINDOWS_FULL: &str = r#"
platforms: [Windows]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, WinEventLog:Security, NSM:Flow]
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blind_with_no_sensor_lists_every_requirement_by_log_source() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_no_sensor",
        "platforms: [Windows]\nsensors: []\n",
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([blind(
                "Windows",
                attack::WINDOWS_ANALYTIC,
                windows_missing()
            )]),
            &[],
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retracting_a_claim_removes_it_from_blinded_and_reopens_its_gap() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_retract",
        "platforms: [Windows]\nsensors: []\n",
    )
    .await;
    let undetected = |cb: &ExtensionCallback| {
        call(cb, "coverage_gaps", json!({})).expect("coverage_gaps")["undetected_techniques"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_ne!(rig.blinded(), report(vec![]), "the claim starts blind");
    assert_eq!(undetected(&rig.cb), 0, "the claim covers T1059");

    ledger(&rig.test_db)
        .end(&run_ctx(LOGIC_ID), end_of(&rig.claims[0], None))
        .await
        .expect("retract the claim");

    assert_eq!(
        rig.blinded(),
        report(vec![]),
        "a retracted claim is not blind"
    );
    assert_eq!(undetected(&rig.cb), 1, "T1059 is uncovered again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn correcting_a_claim_removes_it_from_blinded_and_reopens_its_gap() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_correct",
        "platforms: [Windows]\nsensors: []\n",
    )
    .await;
    let undetected = |cb: &ExtensionCallback| {
        call(cb, "coverage_gaps", json!({})).expect("coverage_gaps")["undetected_techniques"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_ne!(rig.blinded(), report(vec![]), "the claim starts blind");
    assert_eq!(undetected(&rig.cb), 0, "the claim covers T1059");

    let (_, edges) = detect_handles(&rig.test_db);
    let ctx = run_ctx(LOGIC_ID);
    edges
        .end_with_edges(
            &ctx,
            without_edge(
                end_of(&rig.claims[0], Some(draft("the rule never detected T1059"))),
                "technique-detection",
            ),
        )
        .await
        .expect("correct the claim");

    assert_eq!(
        rig.blinded(),
        report(vec![]),
        "a corrected claim is not blind"
    );
    assert_eq!(undetected(&rig.cb), 1, "T1059 is uncovered again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn covered_by_log_source_including_a_whitespace_or_case_variant() {
    // ATT&CK spells `NSM:Flow ` with a trailing space and `wineventlog:security`
    // in lower case; clean, differently-cased sensor entries cover both.
    let rig = Rig::with_sensors(
        "gecko_test_blinded_by_log_source",
        r#"
platforms: [Windows]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, WINEVENTLOG:Security, nsm:FLOW]
"#,
    )
    .await;
    assert_eq!(rig.blinded(), report(vec![]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn covered_by_component_fallback() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_by_component",
        r#"
platforms: [Linux]
sensors:
  - name: linux-audit
    platforms: [Linux]
    log_sources: [auditd:SYSCALL]
    components: [command execution, Network Connection Creation]
"#,
    )
    .await;
    assert_eq!(rig.blinded(), report(vec![]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_coverage_is_blind_listing_only_gaps() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_partial",
        r#"
platforms: [Windows]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, NSM:Flow]
"#,
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([blind(
                "Windows",
                attack::WINDOWS_ANALYTIC,
                json!([{ "log_source": "WinEventLog:Security",
                         "data_components": [attack::COMMAND_EXECUTION, attack::PROCESS_CREATION] }]),
            )]),
            &[],
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn undeclared_platform_is_never_reported() {
    // Linux and macOS have analytics that cannot run, but only Windows is declared,
    // and a sensor on an undeclared platform does not bring it in.
    let rig = Rig::with_sensors(
        "gecko_test_blinded_undeclared",
        r#"
platforms: [Windows]
sensors:
  - name: linux-audit
    platforms: [Linux]
    log_sources: [auditd:SYSCALL]
"#,
    )
    .await;
    let out = rig.blinded();
    let platforms: Vec<&str> = out["blinded_detections"][0]["blind_platforms"]
        .as_array()
        .expect("blind platforms")
        .iter()
        .map(|p| p["platform"].as_str().expect("platform"))
        .collect();
    assert_eq!(platforms, ["Windows"]);
    assert_eq!(
        out["blinded_detections"][0]["unassessed_platforms"],
        json!([])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn declared_platform_without_analytic_is_unassessed() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_unassessed",
        r#"
platforms: [Windows, Containers]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, WinEventLog:Security, NSM:Flow]
"#,
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(LOGIC_ID, json!([]), &["Containers"])])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn zero_requirement_analytic_reports_no_log_sources() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_zero_requirement",
        r#"
platforms: [macOS]
sensors:
  - name: mac-edr
    platforms: [macOS]
    log_sources: [macos:unifiedlog]
    components: [Process Creation]
"#,
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(LOGIC_ID, json!([macos_blind()]), &[])])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sensor_on_wrong_platform_does_not_cover() {
    // The Linux sensor collects every Windows log source too, but only Linux's.
    let rig = Rig::with_sensors(
        "gecko_test_blinded_wrong_platform",
        r#"
platforms: [Windows, Linux]
sensors:
  - name: linux-audit
    platforms: [Linux]
    log_sources: [auditd:SYSCALL, linux:syslog, nsm:flow, WinEventLog:Sysmon, WinEventLog:Security]
"#,
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([blind(
                "Windows",
                attack::WINDOWS_ANALYTIC,
                windows_missing()
            )]),
            &[],
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_platform_analytic_is_covered_only_by_a_sensor_on_the_assessed_platform() {
    // The Windows analytic also runs on Linux; a Windows sensor collecting every
    // log source it reads covers it on Windows, not on Linux.
    let rig = Rig::new("gecko_test_blinded_multi_platform", &[LOGIC_ID]).await;
    let json = attack_bundle(|objects| {
        object_mut(objects, attack::WINDOWS_ANALYTIC_STIX_ID)["x_mitre_platforms"] =
            json!(["Windows", "Linux"]);
    });
    resync_attack(&rig.test_db, &json).await;
    rig.sensors(
        r#"
platforms: [Linux]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, WinEventLog:Security, NSM:Flow]
"#,
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([
                blind("Linux", attack::WINDOWS_ANALYTIC, windows_missing()),
                blind("Linux", attack::LINUX_ANALYTIC, linux_missing()),
            ]),
            &[],
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_sensor_stops_covering() {
    let rig = Rig::with_sensors("gecko_test_blinded_removed_sensor", WINDOWS_FULL).await;
    assert_eq!(rig.blinded(), report(vec![]));

    rig.sensors("platforms: [Windows]\nsensors: []\n").await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([blind(
                "Windows",
                attack::WINDOWS_ANALYTIC,
                windows_missing()
            )]),
            &[],
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_component_stops_covering() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_removed_component",
        r#"
platforms: [Linux]
sensors:
  - name: linux-audit
    platforms: [Linux]
    log_sources: [auditd:SYSCALL, nsm:flow]
    components: [Command Execution]
"#,
    )
    .await;
    assert_eq!(rig.blinded(), report(vec![]));

    rig.sensors(
        r#"
platforms: [Linux]
sensors:
  - name: linux-audit
    platforms: [Linux]
    log_sources: [auditd:SYSCALL, nsm:flow]
"#,
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([blind(
                "Linux",
                attack::LINUX_ANALYTIC,
                json!([{ "log_source": "linux:syslog", "data_components": [attack::COMMAND_EXECUTION] }]),
            )]),
            &[],
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deprecated_analytic_is_ignored() {
    // The deprecated Windows analytic reads only WinEventLog:Security, which this
    // sensor covers; were it counted, Windows would be covered.
    let rig = Rig::with_sensors(
        "gecko_test_blinded_deprecated_analytic",
        r#"
platforms: [Windows]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Security]
"#,
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([blind(
                "Windows",
                attack::WINDOWS_ANALYTIC,
                json!([
                    { "log_source": "NSM:Flow", "data_components": [attack::NETWORK_CONNECTION_CREATION] },
                    { "log_source": "WinEventLog:Sysmon", "data_components": [attack::PROCESS_CREATION] },
                ]),
            )]),
            &[],
        )])
    );
}

/// The report for a claim of [`LOGIC_ID`] whose technique is dead, with
/// `technique` as the output carries it.
fn dead_technique_report(technique: Value) -> Value {
    json!({
        "blinded_detections": [{
            "concept_id": LOGIC_ID,
            "technique": technique,
            "technique_concept_id": TECHNIQUE_CONCEPT_ID,
            "blind_platforms": [],
            "unassessed_platforms": ["Linux", "Windows"],
        }],
        "stale_sensor_components": [],
    })
}

const WINDOWS_LINUX_FULL: &str = r#"
platforms: [Windows, Linux]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, WinEventLog:Security, NSM:Flow]
  - name: linux-audit
    platforms: [Linux]
    log_sources: [auditd:SYSCALL, linux:syslog, nsm:flow]
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_on_retired_technique_is_unassessed() {
    let rig = Rig::with_sensors("gecko_test_blinded_retired_technique", WINDOWS_LINUX_FULL).await;
    assert_eq!(rig.blinded(), report(vec![]));

    // The technique leaves ATT&CK, which keeps another technique's strategy; the
    // claim's belief edge retires it, and its attack-id goes with its other
    // attributes.
    let json = attack_bundle(|objects| {
        objects.retain(|o| o["id"] != attack::TECHNIQUE_STIX_ID && o["type"] != "relationship");
        let other = "attack-pattern--a0000000-0000-4000-8000-000000000002";
        let strategy = "x-mitre-detection-strategy--d0000000-0000-4000-8000-000000000002";
        objects.extend([
            json!({ "type": "attack-pattern", "id": other, "name": "Valid Accounts",
                    "external_references": [{ "source_name": "mitre-attack", "external_id": "T1078" }] }),
            json!({ "type": "x-mitre-detection-strategy", "id": strategy, "name": "Detect Valid Accounts",
                    "external_references": [{ "source_name": "mitre-attack", "external_id": "DET0002" }] }),
            json!({ "type": "relationship", "id": "relationship--e0000000-0000-4000-8000-000000000003",
                    "relationship_type": "detects", "source_ref": strategy, "target_ref": other }),
        ]);
    });
    resync_attack(&rig.test_db, &json).await;
    assert_eq!(rig.blinded(), dead_technique_report(Value::Null));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_on_deprecated_technique_is_unassessed() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_deprecated_technique",
        WINDOWS_LINUX_FULL,
    )
    .await;
    let json = attack_bundle(|objects| {
        object_mut(objects, attack::TECHNIQUE_STIX_ID)["x_mitre_deprecated"] = json!(true);
    });
    resync_attack(&rig.test_db, &json).await;
    // A deprecated object does not claim its unique attack-id; it keeps it as its
    // retired attack-id, and has no replacement.
    let mut expected = dead_technique_report(Value::Null);
    let row = &mut expected["blinded_detections"][0];
    row["retired_technique"] = json!(attack::TECHNIQUE_ATTACK_ID);
    row["replaced_by"] = Value::Null;
    assert_eq!(rig.blinded(), expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_on_technique_with_only_deprecated_strategy_is_unassessed() {
    let rig = Rig::with_sensors("gecko_test_blinded_deprecated_strategy", WINDOWS_LINUX_FULL).await;
    let json = attack_bundle(|objects| {
        object_mut(objects, attack::STRATEGY_STIX_ID)["x_mitre_deprecated"] = json!(true);
    });
    resync_attack(&rig.test_db, &json).await;
    assert_eq!(
        rig.blinded(),
        dead_technique_report(json!(attack::TECHNIQUE_ATTACK_ID))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn output_order_is_deterministic() {
    let (a, b) = ("playbooks/detect-a", "playbooks/detect-b");
    // Claimed b first, so the report's order is its own, not the claims'.
    let rig = Rig::new("gecko_test_blinded_order", &[b, a]).await;
    rig.sensors("platforms: [Windows, Linux]\nsensors: []\n")
        .await;
    let platforms = json!([
        blind("Linux", attack::LINUX_ANALYTIC, linux_missing()),
        blind("Windows", attack::WINDOWS_ANALYTIC, windows_missing()),
    ]);
    let expected = report(vec![
        entry(a, platforms.clone(), &[]),
        entry(b, platforms, &[]),
    ]);
    assert_eq!(rig.blinded(), expected);
    assert_eq!(rig.blinded(), expected, "a second call reports the same");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_groups_log_source_spellings_by_key() {
    // ATT&CK names `WinEventLog:Security` for Process Creation and
    // `wineventlog:security` for Command Execution: one entry, the smaller spelling.
    let rig = Rig::with_sensors(
        "gecko_test_blinded_grouping",
        r#"
platforms: [Windows]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, NSM:Flow]
"#,
    )
    .await;
    let out = rig.blinded();
    assert_eq!(
        out["blinded_detections"][0]["blind_platforms"][0]["missing"],
        json!([{ "log_source": "WinEventLog:Security",
                 "data_components": [attack::COMMAND_EXECUTION, attack::PROCESS_CREATION] }])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_fallback_component_is_reported() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_stale",
        r#"
platforms: [Linux]
sensors:
  - name: linux-audit
    platforms: [Linux]
    log_sources: [auditd:SYSCALL, nsm:flow]
    components: [Command Execution]
"#,
    )
    .await;
    assert_eq!(rig.blinded(), report(vec![]));

    // Command Execution leaves ATT&CK, along with the requirements naming it.
    let json = attack_bundle(|objects| {
        objects.retain(|o| o["name"] != attack::COMMAND_EXECUTION);
    });
    resync_attack(&rig.test_db, &json).await;
    assert_eq!(
        rig.blinded(),
        json!({
            "blinded_detections": [],
            "stale_sensor_components": [{ "sensor": "linux-audit", "component": attack::COMMAND_EXECUTION }],
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_sensor_files_union_platforms_and_coverage() {
    let rig = Rig::new("gecko_test_blinded_two_files", &[LOGIC_ID]).await;
    sync_sensor_file(
        &rig.test_db,
        r#"
platforms: [Windows]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, WinEventLog:Security]
"#,
        "sensors-a",
    )
    .await;
    sync_sensor_file(
        &rig.test_db,
        r#"
platforms: [Linux]
sensors:
  - name: network
    platforms: [Windows, Linux]
    log_sources: [NSM:Flow, auditd:SYSCALL]
"#,
        "sensors-b",
    )
    .await;
    // Windows is covered by the two files together; Linux, declared by the
    // second, still lacks linux:syslog.
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([blind(
                "Linux",
                attack::LINUX_ANALYTIC,
                json!([{ "log_source": "linux:syslog", "data_components": [attack::COMMAND_EXECUTION] }]),
            )]),
            &[],
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_sensor_list_is_blind_everywhere_assessed() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_empty_list",
        "platforms: [Windows, Linux, macOS, Containers]\nsensors: []\n",
    )
    .await;
    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([
                blind("Linux", attack::LINUX_ANALYTIC, linux_missing()),
                blind("Windows", attack::WINDOWS_ANALYTIC, windows_missing()),
                macos_blind(),
            ]),
            &["Containers"],
        )])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_errors_without_a_sensor_file() {
    let rig = Rig::new("gecko_test_blinded_no_file", &[LOGIC_ID]).await;
    let err = call(&rig.cb, "blinded", json!({})).expect_err("no sensor file is an error");
    assert!(err.contains("no sensor file synced"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_errors_on_a_pre_current_graph() {
    let (_test_db, cb) = pre_current_bridge("gecko_test_blinded_pre_current").await;
    let err = call(&cb, "blinded", json!({})).expect_err("a pre-current graph is an error");
    assert!(err.contains("no current ATT&CK detection data"), "{err}");
    assert!(err.contains("re-sync the ATT&CK bundle"), "{err}");
}

/// A graph holding a pre-v18 bundle, where a data component detects the technique
/// directly, and a sensor file; and the bridge over it.
async fn pre_current_bridge(name: &str) -> (TestDb, ExtensionCallback) {
    let test_db = TestDb::new(name);
    stix_objects::prepare(&test_db).await;
    let json = json!({
        "type": "bundle",
        "id": "bundle--f0000000-0000-4000-8000-000000000002",
        "objects": [
            { "type": "attack-pattern", "id": attack::TECHNIQUE_STIX_ID, "name": "T",
              "external_references": [{ "source_name": "mitre-attack", "external_id": "T1059" }] },
            { "type": "x-mitre-data-component",
              "id": "x-mitre-data-component--c0000000-0000-4000-8000-000000000001",
              "name": attack::PROCESS_CREATION },
            { "type": "relationship", "id": "relationship--e0000000-0000-4000-8000-000000000002",
              "relationship_type": "detects",
              "source_ref": "x-mitre-data-component--c0000000-0000-4000-8000-000000000001",
              "target_ref": attack::TECHNIQUE_STIX_ID },
        ],
    })
    .to_string();
    resync_attack(&test_db, &json).await;
    sync_sensor_file(&test_db, WINDOWS_FULL, sensors::DEFAULT_BUNDLE_NAME).await;

    let (graph, edges) = detect_handles(&test_db);
    let cb = cyber_extension_callback(graph, edges, run_ctx(LOGIC_ID), false, base());
    (test_db, cb)
}

// ── recommend_sources ───────────────────────────────────────────────────────

impl Rig {
    fn recommend(&self) -> Value {
        call(&self.cb, "recommend_sources", json!({})).expect("recommend_sources")
    }
}

fn source(log_source: &str, key: &str, channels: &[&str]) -> Value {
    json!({ "log_source": log_source, "key": key, "channels": channels })
}

fn claim_ref(logic: &str) -> Value {
    json!({ "concept_id": logic, "technique": attack::TECHNIQUE_ATTACK_ID,
            "technique_concept_id": TECHNIQUE_CONCEPT_ID })
}

fn unfixable(logic: &str, platform: &str, reason: &str) -> Value {
    json!({ "concept_id": logic, "technique": attack::TECHNIQUE_ATTACK_ID,
            "technique_concept_id": TECHNIQUE_CONCEPT_ID, "platform": platform,
            "reason": reason })
}

fn linux_sources() -> Value {
    json!([
        source("auditd:SYSCALL", "auditd:syscall", &["execve"]),
        source("linux:syslog", "linux:syslog", &[]),
        source("nsm:flow", "nsm:flow", &["connect"]),
    ])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_sensor_recommends_each_platform_in_order() {
    let (a, b) = ("playbooks/detect-a", "playbooks/detect-b");
    let rig = Rig::new("gecko_test_recommend_no_sensor", &[b, a]).await;
    rig.sensors("platforms: [Windows, Linux, macOS, Containers]\nsensors: []\n")
        .await;
    let both = json!([claim_ref(a), claim_ref(b)]);
    assert_eq!(
        rig.recommend(),
        json!({
            "steps": [
                { "platform": "Linux", "add": linux_sources(), "unblinds": both,
                  "cumulative_unblinded": 2 },
                { "platform": "Windows",
                  "add": [
                      source("NSM:Flow", "nsm:flow", &[]),
                      source("WinEventLog:Security", "wineventlog:security",
                             &["EventCode=4103", "EventCode=4688"]),
                      source("WinEventLog:Sysmon", "wineventlog:sysmon",
                             &["EventCode=1", "EventCode=10"]),
                  ],
                  "unblinds": both, "cumulative_unblinded": 4 },
            ],
            "unfixable": [
                unfixable(a, "Containers", "no-analytic"),
                unfixable(a, "macOS", "no-requirements"),
                unfixable(b, "Containers", "no-analytic"),
                unfixable(b, "macOS", "no-requirements"),
            ],
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn partial_sensor_recommends_only_the_remainder() {
    let rig = Rig::with_sensors(
        "gecko_test_recommend_partial",
        r#"
platforms: [Windows, Linux]
sensors:
  - name: windows-edr
    platforms: [Windows]
    log_sources: [WinEventLog:Sysmon, WinEventLog:Security]
"#,
    )
    .await;
    let one = json!([claim_ref(LOGIC_ID)]);
    assert_eq!(
        rig.recommend(),
        json!({
            "steps": [
                { "platform": "Windows", "add": [source("NSM:Flow", "nsm:flow", &[])],
                  "unblinds": one, "cumulative_unblinded": 1 },
                { "platform": "Linux", "add": linux_sources(), "unblinds": one,
                  "cumulative_unblinded": 2 },
            ],
            "unfixable": [],
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fully_covered_recommends_nothing() {
    let rig = Rig::with_sensors("gecko_test_recommend_covered", WINDOWS_FULL).await;
    assert_eq!(rig.recommend(), json!({ "steps": [], "unfixable": [] }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zero_requirement_analytic_beside_a_gapped_one_on_one_platform() {
    // The Linux analytic also runs on macOS, beside the zero-requirement macOS
    // analytic: both are blind there, and only the Linux one can be fixed. Windows
    // is declared too, so two analytics with requirements are checked at once.
    let rig = Rig::new("gecko_test_detect_two_analytics_one_platform", &[LOGIC_ID]).await;
    let json = attack_bundle(|objects| {
        object_mut(objects, attack::LINUX_ANALYTIC_STIX_ID)["x_mitre_platforms"] =
            json!(["Linux", "macOS"]);
    });
    resync_attack(&rig.test_db, &json).await;
    rig.sensors("platforms: [Windows, macOS]\nsensors: []\n")
        .await;

    assert_eq!(
        rig.blinded(),
        report(vec![entry(
            LOGIC_ID,
            json!([
                blind("Windows", attack::WINDOWS_ANALYTIC, windows_missing()),
                blind("macOS", attack::LINUX_ANALYTIC, linux_missing()),
                macos_blind(),
            ]),
            &[],
        )])
    );
    let one = json!([claim_ref(LOGIC_ID)]);
    assert_eq!(
        rig.recommend(),
        json!({
            "steps": [
                { "platform": "Windows",
                  "add": [
                      source("NSM:Flow", "nsm:flow", &[]),
                      source("WinEventLog:Security", "wineventlog:security",
                             &["EventCode=4103", "EventCode=4688"]),
                      source("WinEventLog:Sysmon", "wineventlog:sysmon",
                             &["EventCode=1", "EventCode=10"]),
                  ],
                  "unblinds": one, "cumulative_unblinded": 1 },
                { "platform": "macOS", "add": linux_sources(), "unblinds": one,
                  "cumulative_unblinded": 2 },
            ],
            "unfixable": [],
        })
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recommend_sources_errors_without_a_sensor_file() {
    let rig = Rig::new("gecko_test_recommend_no_file", &[LOGIC_ID]).await;
    let err = call(&rig.cb, "recommend_sources", json!({})).expect_err("no sensor file");
    let blinded = call(&rig.cb, "blinded", json!({})).expect_err("no sensor file");
    assert_eq!(err, blinded);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recommend_sources_errors_without_detection_strategies() {
    let (_test_db, cb) = pre_current_bridge("gecko_test_recommend_pre_current").await;
    let err = call(&cb, "recommend_sources", json!({})).expect_err("a pre-current graph");
    let blinded = call(&cb, "blinded", json!({})).expect_err("a pre-current graph");
    assert_eq!(err, blinded);
}

// ── coverage property ───────────────────────────────────────────────────────

/// One generated sensor: its platforms, log sources as written, and fallback
/// components.
#[derive(Debug, Clone)]
struct GenSensor {
    platforms: Vec<&'static str>,
    log_sources: Vec<String>,
    components: Vec<&'static str>,
}

const GEN_PLATFORMS: [&str; 4] = ["Windows", "Linux", "macOS", "Containers"];
const GEN_LOG_SOURCES: [&str; 6] = [
    "WinEventLog:Sysmon",
    "WinEventLog:Security",
    "NSM:Flow",
    "auditd:SYSCALL",
    "linux:syslog",
    "macos:unifiedlog",
];
const GEN_COMPONENTS: [&str; 3] = [
    attack::PROCESS_CREATION,
    attack::COMMAND_EXECUTION,
    attack::NETWORK_CONNECTION_CREATION,
];

/// The fixture's live requirements on each platform with an analytic that names
/// log sources: (data component, log-source key).
fn fixture_requirements(platform: &str) -> Vec<(&'static str, &'static str)> {
    match platform {
        "Windows" => vec![
            (attack::PROCESS_CREATION, "wineventlog:sysmon"),
            (attack::PROCESS_CREATION, "wineventlog:security"),
            (attack::COMMAND_EXECUTION, "wineventlog:security"),
            (attack::NETWORK_CONNECTION_CREATION, "nsm:flow"),
        ],
        "Linux" => vec![
            (attack::PROCESS_CREATION, "auditd:syscall"),
            (attack::COMMAND_EXECUTION, "linux:syslog"),
            (attack::NETWORK_CONNECTION_CREATION, "nsm:flow"),
        ],
        _ => vec![],
    }
}

fn gen_sensor() -> impl proptest::strategy::Strategy<Value = GenSensor> {
    use proptest::prelude::*;
    let spelling =
        (0..GEN_LOG_SOURCES.len(), 0..3usize, any::<bool>()).prop_map(|(i, case, padded)| {
            let name = match case {
                0 => GEN_LOG_SOURCES[i].to_string(),
                1 => GEN_LOG_SOURCES[i].to_lowercase(),
                _ => GEN_LOG_SOURCES[i].to_uppercase(),
            };
            if padded { format!(" {name} ") } else { name }
        });
    (
        proptest::sample::subsequence(GEN_PLATFORMS.to_vec(), 1..=4),
        proptest::collection::vec(spelling, 0..=3),
        proptest::sample::subsequence(GEN_COMPONENTS.to_vec(), 0..=2),
    )
        .prop_filter("a sensor collects something", |(_, l, c)| {
            !l.is_empty() || !c.is_empty()
        })
        .prop_map(|(platforms, log_sources, components)| GenSensor {
            platforms,
            log_sources,
            components,
        })
}

/// The sensor file for `declared` and `sensors`, with every name quoted so its
/// spaces survive YAML.
fn gen_yaml(declared: &[&str], sensors: &[GenSensor]) -> String {
    let quoted = |items: &[String]| {
        items
            .iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let owned = |items: &[&str]| items.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut yaml = format!("platforms: [{}]\nsensors:\n", quoted(&owned(declared)));
    if sensors.is_empty() {
        yaml = format!("platforms: [{}]\nsensors: []\n", quoted(&owned(declared)));
    }
    for (i, s) in sensors.iter().enumerate() {
        yaml.push_str(&format!(
            "  - name: s{i}\n    platforms: [{}]\n",
            quoted(&owned(&s.platforms))
        ));
        if !s.log_sources.is_empty() {
            yaml.push_str(&format!("    log_sources: [{}]\n", quoted(&s.log_sources)));
        }
        if !s.components.is_empty() {
            yaml.push_str(&format!(
                "    components: [{}]\n",
                quoted(&owned(&s.components))
            ));
        }
    }
    yaml
}

/// What the coverage rule says of one declared platform: unassessed, blind with
/// each missing key's components (empty for the zero-requirement macOS analytic),
/// or covered.
#[derive(Debug, PartialEq)]
enum Expected {
    Unassessed,
    Blind(BTreeMap<String, BTreeSet<String>>),
    Covered,
}

/// The coverage rule, independently of TypeDB: a requirement is covered by a sensor
/// on the platform that collects its log-source key (trimmed, case-insensitive) or
/// covers its data component; an analytic runs when it has a requirement and all are
/// covered.
fn expected(platform: &str, sensors: &[GenSensor]) -> Expected {
    if platform == "Containers" {
        return Expected::Unassessed;
    }
    let mut missing: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (component, key) in fixture_requirements(platform) {
        let covered = sensors.iter().any(|s| {
            s.platforms.contains(&platform)
                && (s.log_sources.iter().any(|l| l.trim().to_lowercase() == key)
                    || s.components.contains(&component))
        });
        if !covered {
            missing
                .entry(key.to_string())
                .or_default()
                .insert(component.to_string());
        }
    }
    if platform == "macOS" || !missing.is_empty() {
        Expected::Blind(missing)
    } else {
        Expected::Covered
    }
}

/// What `blinded` reported for each declared platform of the one claim.
fn observed(report: &Value, declared: &[&str]) -> BTreeMap<String, Expected> {
    let mut out: BTreeMap<String, Expected> = declared
        .iter()
        .map(|p| (p.to_string(), Expected::Covered))
        .collect();
    for d in report["blinded_detections"].as_array().expect("detections") {
        for p in d["unassessed_platforms"].as_array().expect("unassessed") {
            out.insert(p.as_str().expect("platform").into(), Expected::Unassessed);
        }
        for b in d["blind_platforms"].as_array().expect("blind_platforms") {
            let mut missing = BTreeMap::new();
            for m in b["missing"].as_array().expect("missing") {
                let key = m["log_source"].as_str().expect("log_source").to_lowercase();
                let components = m["data_components"]
                    .as_array()
                    .expect("data_components")
                    .iter()
                    .map(|c| c.as_str().expect("component").to_string())
                    .collect();
                missing.insert(key, components);
            }
            out.insert(
                b["platform"].as_str().expect("platform").into(),
                Expected::Blind(missing),
            );
        }
    }
    out
}

/// Random sensor files over the fixture: `blinded` matches the coverage rule on
/// every declared platform, and `recommend_sources` adds exactly the missing keys
/// of each blind platform with requirements and reports the rest as unfixable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coverage_matches_the_rule_for_random_sensor_files() {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner;

    let cases = (
        proptest::sample::subsequence(GEN_PLATFORMS.to_vec(), 1..=4),
        proptest::collection::vec(gen_sensor(), 0..=3),
    );
    let mut runner = TestRunner::deterministic();
    let rig = Rig::new("gecko_test_coverage_property", &[LOGIC_ID]).await;
    let mut seen = BTreeSet::new();
    for case in 0..48 {
        let (declared, sensors) = cases.new_tree(&mut runner).expect("a case").current();
        let yaml = gen_yaml(&declared, &sensors);
        rig.sensors(&yaml).await;

        let want: BTreeMap<String, Expected> = declared
            .iter()
            .map(|p| (p.to_string(), expected(p, &sensors)))
            .collect();
        for e in want.values() {
            seen.insert(match e {
                Expected::Covered => "covered",
                Expected::Unassessed => "unassessed",
                Expected::Blind(m) if m.is_empty() => "zero-requirement blind",
                Expected::Blind(_) => "blind",
            });
        }
        assert_eq!(
            observed(&rig.blinded(), &declared),
            want,
            "case {case}, sensor file:\n{yaml}"
        );

        let recommend = rig.recommend();
        let mut added: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for step in recommend["steps"].as_array().expect("steps") {
            let platform = step["platform"].as_str().expect("platform").to_string();
            for a in step["add"].as_array().expect("add") {
                added
                    .entry(platform.clone())
                    .or_default()
                    .insert(a["key"].as_str().expect("key").to_string());
            }
        }
        let mut unfixable = BTreeMap::new();
        for u in recommend["unfixable"].as_array().expect("unfixable") {
            unfixable.insert(
                u["platform"].as_str().expect("platform").to_string(),
                u["reason"].as_str().expect("reason").to_string(),
            );
        }
        let mut want_added = BTreeMap::new();
        let mut want_unfixable = BTreeMap::new();
        for (platform, e) in &want {
            match e {
                Expected::Unassessed => {
                    want_unfixable.insert(platform.clone(), "no-analytic".to_string());
                }
                Expected::Blind(missing) if missing.is_empty() => {
                    want_unfixable.insert(platform.clone(), "no-requirements".to_string());
                }
                Expected::Blind(missing) => {
                    want_added.insert(
                        platform.clone(),
                        missing.keys().cloned().collect::<BTreeSet<_>>(),
                    );
                }
                Expected::Covered => {}
            }
        }
        assert_eq!(added, want_added, "case {case}, sensor file:\n{yaml}");
        assert_eq!(
            unfixable, want_unfixable,
            "case {case}, sensor file:\n{yaml}"
        );
    }
    assert_eq!(
        seen.len(),
        4,
        "the cases never produced every outcome: only {seen:?}"
    );
}

/// The `attack_id`s `coverage_gaps` lists.
fn gap_ids(gaps: &Value) -> BTreeSet<String> {
    gaps["undetected_techniques"]
        .as_array()
        .expect("undetected_techniques array")
        .iter()
        .map(|row| row["attack_id"].as_str().expect("attack_id").to_string())
        .collect()
}

/// The `coverage_gaps` row for `attack_id`.
fn gap_row<'a>(gaps: &'a Value, attack_id: &str) -> &'a Value {
    gaps["undetected_techniques"]
        .as_array()
        .expect("undetected_techniques array")
        .iter()
        .find(|row| row["attack_id"] == attack_id)
        .unwrap_or_else(|| panic!("{attack_id} is not listed in {gaps}"))
}

/// The `coverage_gaps` `by_tactic` entry for tactic `attack_id`, if listed.
fn tactic_row<'a>(gaps: &'a Value, attack_id: &str) -> Option<&'a Value> {
    gaps["by_tactic"]
        .as_array()
        .expect("by_tactic array")
        .iter()
        .find(|row| row["attack_id"] == attack_id)
}

/// Seeds the structure fixture and the playbook bundle, and returns the detect
/// bridge over them.
async fn structure_bridge(test_db: &TestDb) -> ExtensionCallback {
    structure::sync_fixture(test_db).await;
    sync_playbooks(test_db, &[LOGIC_ID]).await;
    let (graph, edges) = detect_handles(test_db);
    cyber_extension_callback(graph, edges, run_ctx(LOGIC_ID), false, base())
}

fn claim_technique(cb: &ExtensionCallback, attack_id: &str) {
    call(
        cb,
        "claim",
        json!({ "logic_id": LOGIC_ID, "technique_id": attack_id, "method": "external-tool", "confidence": 0.9 }),
    )
    .unwrap_or_else(|e| panic!("claim {attack_id}: {e}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coverage_gaps_skips_retired_techniques() {
    let test_db = TestDb::new("gecko_test_detect_gaps_retired");
    let cb = structure_bridge(&test_db).await;

    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    assert_eq!(
        gap_ids(&gaps),
        BTreeSet::from([
            structure::PARENT_ATTACK_ID.to_string(),
            structure::SUB1_ATTACK_ID.to_string(),
            structure::SUB2_ATTACK_ID.to_string(),
        ]),
        "revoked, deprecated and retired sub-techniques are not gaps: {gaps}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coverage_gaps_counts_a_parents_claimed_sub_techniques() {
    let test_db = TestDb::new("gecko_test_detect_gaps_counts");
    let cb = structure_bridge(&test_db).await;
    claim_technique(&cb, structure::SUB1_ATTACK_ID);

    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    assert_eq!(
        gap_row(&gaps, structure::PARENT_ATTACK_ID)["sub_techniques"],
        json!({ "claimed": 1, "total": 2 }),
        "the retired sub-technique is not counted: {gaps}"
    );
    assert!(
        gap_row(&gaps, structure::SUB2_ATTACK_ID)
            .get("sub_techniques")
            .is_none(),
        "a sub-technique has no sub-technique counts: {gaps}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coverage_gaps_groups_gaps_by_tactic() {
    let test_db = TestDb::new("gecko_test_detect_gaps_by_tactic");
    let cb = structure_bridge(&test_db).await;

    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    let attack_ids: Vec<&Value> = gaps["by_tactic"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| &t["attack_id"])
        .collect();
    assert_eq!(
        attack_ids,
        vec![
            structure::EXECUTION_ATTACK_ID,
            structure::PERSISTENCE_ATTACK_ID
        ],
        "{gaps}"
    );
    let execution = tactic_row(&gaps, structure::EXECUTION_ATTACK_ID).unwrap();
    assert_eq!(execution["shortname"], "execution");
    assert_eq!(execution["name"], "Execution");
    assert_eq!(execution["live"], 2, "{gaps}");
    assert_eq!(execution["undetected"], 2);
    assert_eq!(
        execution["techniques"],
        json!([structure::PARENT_ATTACK_ID, structure::SUB1_ATTACK_ID])
    );
    let persistence = tactic_row(&gaps, structure::PERSISTENCE_ATTACK_ID).unwrap();
    assert_eq!(persistence["name"], "Persistence");
    assert_eq!(persistence["live"], 2);
    assert_eq!(persistence["undetected"], 2);
    assert_eq!(
        persistence["techniques"],
        json!([structure::PARENT_ATTACK_ID, structure::SUB2_ATTACK_ID])
    );
    assert_eq!(
        gap_row(&gaps, structure::PARENT_ATTACK_ID)["tactics"],
        json!([
            structure::EXECUTION_ATTACK_ID,
            structure::PERSISTENCE_ATTACK_ID
        ])
    );
    assert_eq!(
        gap_row(&gaps, structure::SUB1_ATTACK_ID)["tactics"],
        json!([structure::EXECUTION_ATTACK_ID])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fully_covered_tactic_stays_with_no_gaps() {
    let test_db = TestDb::new("gecko_test_detect_gaps_tactic_covered");
    let cb = structure_bridge(&test_db).await;
    claim_technique(&cb, structure::PARENT_ATTACK_ID);
    claim_technique(&cb, structure::SUB1_ATTACK_ID);

    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    let execution = tactic_row(&gaps, structure::EXECUTION_ATTACK_ID).expect("still listed");
    assert_eq!(execution["live"], 2, "{gaps}");
    assert_eq!(execution["undetected"], 0);
    assert_eq!(execution["techniques"], json!([]));
    let persistence = tactic_row(&gaps, structure::PERSISTENCE_ATTACK_ID).unwrap();
    assert_eq!(persistence["undetected"], 1);
    assert_eq!(
        persistence["techniques"],
        json!([structure::SUB2_ATTACK_ID])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_technique_counts_in_no_tactic() {
    // The deprecated sub-technique keeps its execution edge; it is not live there.
    let test_db = TestDb::new("gecko_test_detect_gaps_tactic_retired");
    let cb = structure_bridge(&test_db).await;
    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    let execution = tactic_row(&gaps, structure::EXECUTION_ATTACK_ID).unwrap();
    assert_eq!(execution["live"], 2, "{gaps}");
    assert_eq!(
        execution["techniques"],
        json!([structure::PARENT_ATTACK_ID, structure::SUB1_ATTACK_ID]),
        "the retired sub-technique is no gap: {gaps}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_titleless_tactic_is_grouped_with_a_null_name() {
    let test_db = TestDb::new("gecko_test_detect_gaps_tactic_titleless");
    let cb = edited_structure_bridge(&test_db, |objects| {
        object_mut(objects, structure::PERSISTENCE_STIX_ID)
            .as_object_mut()
            .unwrap()
            .remove("name");
    })
    .await;
    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    let persistence = tactic_row(&gaps, structure::PERSISTENCE_ATTACK_ID).expect("grouped");
    assert_eq!(persistence["name"], Value::Null, "{gaps}");
    assert_eq!(persistence["shortname"], "persistence");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tactic_without_an_attack_id_fails_coverage_gaps() {
    let test_db = TestDb::new("gecko_test_detect_gaps_tactic_no_attack_id");
    let cb = edited_structure_bridge(&test_db, |objects| {
        object_mut(objects, structure::PERSISTENCE_STIX_ID)
            .as_object_mut()
            .unwrap()
            .remove("external_references");
    })
    .await;
    let err = call(&cb, "coverage_gaps", json!({})).expect_err("an id-less tactic");
    let uuid = structure::PERSISTENCE_STIX_ID
        .strip_prefix("x-mitre-tactic--")
        .unwrap();
    assert!(
        err.contains(&format!("stix/x-mitre-tactic/{uuid}")),
        "the error names the tactic: {err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dead_tactic_is_not_grouped() {
    let test_db = TestDb::new("gecko_test_detect_gaps_tactic_dead");
    let cb = edited_structure_bridge(&test_db, |objects| {
        object_mut(objects, structure::PERSISTENCE_STIX_ID)["x_mitre_deprecated"] = json!(true);
    })
    .await;
    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    assert!(
        tactic_row(&gaps, structure::PERSISTENCE_ATTACK_ID).is_none(),
        "{gaps}"
    );
    assert_eq!(
        gap_row(&gaps, structure::PARENT_ATTACK_ID)["tactics"],
        json!([structure::EXECUTION_ATTACK_ID])
    );
    assert_eq!(
        gap_row(&gaps, structure::SUB2_ATTACK_ID)["tactics"],
        json!([]),
        "a technique with no live tactic"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claimed_parent_does_not_cover_its_sub_techniques() {
    let test_db = TestDb::new("gecko_test_detect_gaps_parent");
    let cb = structure_bridge(&test_db).await;
    claim_technique(&cb, structure::PARENT_ATTACK_ID);

    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    assert_eq!(
        gap_ids(&gaps),
        BTreeSet::from([
            structure::SUB1_ATTACK_ID.to_string(),
            structure::SUB2_ATTACK_ID.to_string(),
        ]),
        "{gaps}"
    );
}

/// The error of claiming `attack_id`, after checking it committed no belief.
async fn refused_claim(test_db: &TestDb, cb: &ExtensionCallback, attack_id: &str) -> String {
    let (graph, _) = detect_handles(test_db);
    let before = belief_count(graph.as_ref()).await;
    let err = call(
        cb,
        "claim",
        json!({ "logic_id": LOGIC_ID, "technique_id": attack_id, "method": "external-tool", "confidence": 0.9 }),
    )
    .expect_err("a claim on a retired technique is refused");
    assert_eq!(
        belief_count(graph.as_ref()).await,
        before,
        "a refused claim commits no belief"
    );
    err
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claiming_a_revoked_technique_names_its_replacement() {
    let test_db = TestDb::new("gecko_test_detect_claim_revoked");
    let cb = structure_bridge(&test_db).await;
    let err = refused_claim(&test_db, &cb, structure::REVOKED_SECOND_ATTACK_ID).await;
    assert_eq!(
        err,
        format!(
            "technique '{}' is revoked; ATT&CK replaces it with '{}'; claim that technique instead",
            structure::REVOKED_SECOND_ATTACK_ID,
            structure::SUB1_ATTACK_ID
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claiming_through_a_revocation_chain_names_the_live_end() {
    let test_db = TestDb::new("gecko_test_detect_claim_chain");
    let cb = structure_bridge(&test_db).await;
    let err = refused_claim(&test_db, &cb, structure::REVOKED_FIRST_ATTACK_ID).await;
    assert!(
        err.contains(structure::REVOKED_FIRST_ATTACK_ID)
            && err.contains("revoked")
            && err.contains(&format!("replaces it with '{}'", structure::SUB1_ATTACK_ID)),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claiming_a_deprecated_technique_says_it_has_no_replacement() {
    let test_db = TestDb::new("gecko_test_detect_claim_deprecated");
    let cb = structure_bridge(&test_db).await;
    let err = refused_claim(&test_db, &cb, structure::DEPRECATED_ATTACK_ID).await;
    assert_eq!(
        err,
        format!(
            "technique '{}' is deprecated (or revoked) with no replacement",
            structure::DEPRECATED_ATTACK_ID
        )
    );
}

/// Seeds the structure fixture with `edit` applied to its object list, and the
/// playbook bundle, and returns the detect bridge over them.
async fn edited_structure_bridge(
    test_db: &TestDb,
    edit: impl FnOnce(&mut Vec<Value>),
) -> ExtensionCallback {
    let mut bundle: Value = serde_json::from_str(&structure::fixture_json()).expect("fixture json");
    edit(bundle["objects"].as_array_mut().expect("objects"));
    stix_objects::sync_stix_fixture(test_db, &bundle.to_string(), "the edited structure fixture")
        .await;
    sync_playbooks(test_db, &[LOGIC_ID]).await;
    let (graph, edges) = detect_handles(test_db);
    cyber_extension_callback(graph, edges, run_ctx(LOGIC_ID), false, base())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_logic_on_a_live_technique_is_not_called_revoked() {
    let test_db = TestDb::new("gecko_test_detect_claim_missing_logic");
    // R2 keeps its revocation by S1 but carries the live parent's attack-id, so
    // a retired attack-pattern holds P's id as its retired-attack-id.
    let cb = edited_structure_bridge(&test_db, |objects| {
        object_mut(objects, structure::REVOKED_SECOND_STIX_ID)["external_references"] =
            json!([{ "source_name": "mitre-attack", "external_id": structure::PARENT_ATTACK_ID }]);
    })
    .await;
    let err = call(
        &cb,
        "claim",
        json!({ "logic_id": "playbooks/no-such-logic", "technique_id": structure::PARENT_ATTACK_ID, "method": "external-tool", "confidence": 0.9 }),
    )
    .expect_err("a claim by a missing logic is refused");
    assert_eq!(
        err,
        "no detection logic 'playbooks/no-such-logic' in the graph"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claiming_a_technique_revoked_by_a_non_technique_has_no_replacement() {
    let test_db = TestDb::new("gecko_test_detect_claim_non_technique");
    // R2 is revoked by the live tool rather than S1.
    let cb = edited_structure_bridge(&test_db, |objects| {
        let link = objects
            .iter_mut()
            .find(|o| {
                o["relationship_type"] == "revoked-by"
                    && o["source_ref"] == structure::REVOKED_SECOND_STIX_ID
            })
            .expect("R2's revoked-by");
        link["target_ref"] = json!(structure::TOOL_STIX_ID);
    })
    .await;
    let err = refused_claim(&test_db, &cb, structure::REVOKED_SECOND_ATTACK_ID).await;
    assert_eq!(
        err,
        format!(
            "technique '{}' is deprecated (or revoked) with no replacement",
            structure::REVOKED_SECOND_ATTACK_ID
        )
    );
}

/// The concept id the importer gives the attack-pattern `stix_id`.
fn technique_concept_id(stix_id: &str) -> String {
    let uuid = stix_id
        .strip_prefix("attack-pattern--")
        .expect("an attack-pattern STIX id");
    format!("stix/attack-pattern/{uuid}")
}

/// Claims SUB2 over the structure fixture with a Windows sensor file, re-syncs
/// the fixture with `edit` applied to SUB2, and returns the `blinded` report.
async fn blinded_after_retiring_sub2(name: &str, edit: impl FnOnce(&mut Vec<Value>)) -> Value {
    let test_db = TestDb::new(name);
    let cb = structure_bridge(&test_db).await;
    claim_technique(&cb, structure::SUB2_ATTACK_ID);
    sync_sensor_file(
        &test_db,
        "platforms: [Windows]\nsensors: []\n",
        sensors::DEFAULT_BUNDLE_NAME,
    )
    .await;
    let mut bundle: Value = serde_json::from_str(&structure::fixture_json()).expect("fixture json");
    edit(bundle["objects"].as_array_mut().expect("objects"));
    resync_attack(&test_db, &bundle.to_string()).await;
    call(&cb, "blinded", json!({})).expect("blinded")
}

/// Revokes SUB2 in the structure fixture's `objects`, with SUB1 as its replacement.
fn revoke_sub2_for_sub1(objects: &mut Vec<Value>) {
    object_mut(objects, structure::SUB2_STIX_ID)["revoked"] = json!(true);
    objects.push(json!({
        "type": "relationship",
        "id": "relationship--5e000000-0000-4000-8000-000000000100",
        "relationship_type": "revoked-by",
        "source_ref": structure::SUB2_STIX_ID,
        "target_ref": structure::SUB1_STIX_ID,
    }));
}

/// The `blinded` report of the one claim on the retired SUB2.
fn retired_sub2_report(replaced_by: Value) -> Value {
    json!({
        "blinded_detections": [{
            "concept_id": LOGIC_ID,
            "technique": null,
            "technique_concept_id": technique_concept_id(structure::SUB2_STIX_ID),
            "blind_platforms": [],
            "unassessed_platforms": ["Windows"],
            "retired_technique": structure::SUB2_ATTACK_ID,
            "replaced_by": replaced_by,
        }],
        "stale_sensor_components": [],
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_names_the_replacement_of_a_revoked_claimed_technique() {
    let report =
        blinded_after_retiring_sub2("gecko_test_blinded_revoked_claim", revoke_sub2_for_sub1).await;
    assert_eq!(
        report,
        retired_sub2_report(json!(structure::SUB1_ATTACK_ID))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_on_a_deprecated_claimed_technique_has_no_replacement() {
    let report = blinded_after_retiring_sub2("gecko_test_blinded_deprecated_claim", |objects| {
        object_mut(objects, structure::SUB2_STIX_ID)["x_mitre_deprecated"] = json!(true);
    })
    .await;
    assert_eq!(report, retired_sub2_report(Value::Null));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn precision_reads_a_whole_float_window_and_refuses_one_past_the_ceiling() {
    let test_db = TestDb::new("gecko_test_detect_window");
    seed_detection_graph(&test_db).await;

    let (graph, edges) = detect_handles(&test_db);
    let cb = cyber_extension_callback(graph, edges, run_ctx(LOGIC_ID), false, base());

    let prec = call(
        &cb,
        "precision",
        json!({ "logic_id": LOGIC_ID, "window": 5.0 }),
    )
    .expect("a whole float window is read");
    assert_eq!(prec["window_seconds"], 5);

    let err = call(
        &cb,
        "precision",
        json!({ "logic_id": LOGIC_ID, "window": 100_000_000_000_000u64 }),
    )
    .expect_err("a window past the ceiling is refused");
    assert!(err.contains("3155760000"), "{err}");

    // `logic_id` is checked before `window`, so a call missing both names `logic_id`.
    let err = call(&cb, "precision", json!({ "window": 0 })).expect_err("no logic_id");
    assert!(err.contains("logic_id"), "{err}");
}

/// Asserts a detection claim of `LOGIC_ID` on `technique` that holds over
/// `[valid_from, valid_to)` in world time.
async fn claim_with_window(
    edges: &Arc<dyn LedgerEdgeWriter>,
    ctx: &RunContext,
    technique: &str,
    valid_from: chrono::DateTime<chrono::Utc>,
    valid_to: Option<chrono::DateTime<chrono::Utc>>,
) -> MemId {
    let draft = Draft {
        confidence: Some(0.9),
        valid_from: Some(valid_from),
        valid_to,
        ..draft(&format!(
            "detection '{LOGIC_ID}' detects technique '{technique}'"
        ))
    };
    edges
        .assert_with_edges(ctx, draft, &[edge(technique)])
        .await
        .expect("assert the windowed claim")
}

fn undetected_ids(cb: &ExtensionCallback) -> BTreeSet<String> {
    gap_ids(&call(cb, "coverage_gaps", json!({})).expect("coverage_gaps"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_future_effective_claim_is_not_coverage() {
    let test_db = TestDb::new("gecko_test_detect_future_claim");
    seed_detection_graph(&test_db).await;
    let (graph, edges) = detect_handles(&test_db);
    let ctx = run_ctx(LOGIC_ID);
    let cb = cyber_extension_callback(graph, edges.clone(), ctx.clone(), false, base());

    let hour = chrono::Duration::hours(1);
    claim_with_window(
        &edges,
        &ctx,
        attack::TECHNIQUE_ATTACK_ID,
        ctx.occurred_at + hour,
        None,
    )
    .await;

    assert!(
        undetected_ids(&cb).contains(attack::TECHNIQUE_ATTACK_ID),
        "a claim that takes effect later leaves the technique a gap"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_expired_claim_reopens_the_gap() {
    let test_db = TestDb::new("gecko_test_detect_expired_claim");
    seed_detection_graph(&test_db).await;
    let (graph, edges) = detect_handles(&test_db);
    let ctx = run_ctx(LOGIC_ID);
    let cb = cyber_extension_callback(graph, edges.clone(), ctx.clone(), false, base());

    let hour = chrono::Duration::hours(1);
    claim_with_window(
        &edges,
        &ctx,
        attack::TECHNIQUE_ATTACK_ID,
        ctx.occurred_at - hour * 2,
        Some(ctx.occurred_at - hour),
    )
    .await;
    assert!(
        undetected_ids(&cb).contains(attack::TECHNIQUE_ATTACK_ID),
        "a claim whose window ended leaves the technique a gap"
    );

    claim_with_window(
        &edges,
        &ctx,
        attack::TECHNIQUE_ATTACK_ID,
        ctx.occurred_at - hour,
        Some(ctx.occurred_at + hour),
    )
    .await;
    assert!(
        !undetected_ids(&cb).contains(attack::TECHNIQUE_ATTACK_ID),
        "a claim holding now covers the technique"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_corrected_disposition_leaves_precision() {
    let test_db = TestDb::new("gecko_test_detect_corrected_disposition");
    seed_detection_graph(&test_db).await;
    let (graph, edges) = detect_handles(&test_db);
    let ctx = run_ctx(LOGIC_ID);
    let cb = cyber_extension_callback(graph, edges, ctx.clone(), false, base());

    let mut fp_belief = String::new();
    for verdict in ["false-positive", "true-positive"] {
        let disposed = call(
            &cb,
            "disposition",
            json!({ "logic_id": LOGIC_ID, "verdict": verdict }),
        )
        .unwrap_or_else(|e| panic!("disposition {verdict}: {e}"));
        if verdict == "false-positive" {
            fp_belief = disposed["belief_id"].as_str().unwrap().to_string();
        }
    }
    call(
        &cb,
        "revise_disposition",
        json!({ "belief_id": fp_belief, "verdict": "true-positive",
                "reason": "mis-recorded" }),
    )
    .expect("correct the false-positive disposition");

    let prec = call(
        &cb,
        "precision",
        json!({ "logic_id": LOGIC_ID, "window": 3600 }),
    )
    .expect("precision");
    assert_eq!(prec["true_positives"], 2);
    assert_eq!(prec["false_positives"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn claim_platforms_ignores_a_claim_that_does_not_hold_now() {
    let test_db = TestDb::new("gecko_test_detect_platforms_hold_now");
    attack::sync_fixture(&test_db).await;
    sync_playbooks(&test_db, &[LOGIC_ID]).await;
    sync_sensor_file(
        &test_db,
        "platforms: [Windows]\nsensors: []\n",
        sensors::DEFAULT_BUNDLE_NAME,
    )
    .await;
    let (graph, edges) = detect_handles(&test_db);
    let ctx = run_ctx(LOGIC_ID);
    let cb = cyber_extension_callback(graph, edges.clone(), ctx.clone(), false, base());

    let hour = chrono::Duration::hours(1);
    claim_with_window(
        &edges,
        &ctx,
        attack::TECHNIQUE_ATTACK_ID,
        ctx.occurred_at + hour,
        None,
    )
    .await;
    assert_eq!(
        call(&cb, "blinded", json!({})).expect("blinded"),
        report(vec![]),
        "a claim that takes effect later is not judged"
    );

    claim_with_window(
        &edges,
        &ctx,
        attack::TECHNIQUE_ATTACK_ID,
        ctx.occurred_at - hour,
        None,
    )
    .await;
    assert_ne!(
        call(&cb, "blinded", json!({})).expect("blinded"),
        report(vec![]),
        "a claim holding now is judged"
    );
}

/// The visibility on belief `id`'s ownership.
async fn visibility_of(graph: &dyn GraphReader, id: &str) -> String {
    let rows = graph
        .read(
            "given $id: string; \
             match $b isa belief, has concept-id $bid; $bid == $id; \
                   $o isa ownership, links (owned: $b), has visibility $v; \
             fetch { \"v\": $v };",
            &["id".into()],
            &[id.into()],
        )
        .await
        .expect("read visibility");
    assert_eq!(rows.len(), 1, "{rows:?}");
    rows[0]["v"].as_str().expect("a visibility").to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_team_claim_is_written_team() {
    let test_db = TestDb::new("gecko_test_detect");
    seed_detection_graph(&test_db).await;
    let (graph, edges) = detect_handles(&test_db);
    let cb = cyber_extension_callback(graph.clone(), edges, run_ctx(LOGIC_ID), false, base());
    let claim = |visibility: Value| {
        let mut args = json!({ "logic_id": LOGIC_ID, "technique_id": attack::TECHNIQUE_ATTACK_ID,
                               "method": "external-tool", "confidence": 0.9 });
        if !visibility.is_null() {
            args["visibility"] = visibility;
        }
        call(&cb, "claim", args).expect("claim")["belief_id"]
            .as_str()
            .expect("a belief id")
            .to_string()
    };
    let team = claim(json!("team"));
    let private = claim(Value::Null);
    assert_eq!(visibility_of(graph.as_ref(), &team).await, "team");
    assert_eq!(visibility_of(graph.as_ref(), &private).await, "private");
    let verdict = call(
        &cb,
        "disposition",
        json!({ "logic_id": LOGIC_ID, "verdict": "true-positive", "visibility": "team" }),
    )
    .expect("disposition");
    assert_eq!(
        visibility_of(graph.as_ref(), verdict["belief_id"].as_str().unwrap()).await,
        "team"
    );
}

// ── the telemetry evaluator against `claim-platforms` ───────────────────────

/// Runs a raw TypeQL write against the test database.
async fn raw_write(test_db: &TestDb, query: &str) {
    let mut router = test_db.router();
    let tx = router.begin_write().await.expect("begin write");
    tx.query(query).await.expect("raw write");
    tx.commit().await.expect("commit raw write");
}

/// `claim-platforms($now)` reduced to one status per (logic, technique, platform),
/// covered over blind over unassessed, as the detect reads have always read it.
async fn function_statuses(
    graph: &dyn GraphReader,
    now: chrono::DateTime<chrono::Utc>,
) -> BTreeSet<(String, String, String, String)> {
    let rows = graph
        .read(
            "given $now: datetime; \
             match let $d, $t, $p, $s in claim-platforms($now); \
             fetch { \"d\": $d.concept-id, \"t\": $t.concept-id, \"p\": $p, \"s\": $s };",
            &["now".into()],
            &[gecko_extension_api::GraphValue::Datetime(now)],
        )
        .await
        .expect("claim-platforms");
    let mut by_key: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();
    for row in rows {
        let s = |f: &str| row[f].as_str().expect("a string").to_string();
        by_key
            .entry((s("d"), s("t"), s("p")))
            .or_default()
            .insert(s("s"));
    }
    by_key
        .into_iter()
        .map(|((d, t, p), statuses)| {
            let status = ["covered", "blind", "unassessed"]
                .into_iter()
                .find(|s| statuses.contains(*s))
                .expect("a known status");
            (d, t, p, status.to_string())
        })
        .collect()
}

/// Asserts the evaluator's statuses equal `claim-platforms($now)`'s, and returns
/// them for the phase's own expectations.
async fn assert_parity(
    test_db: &TestDb,
    phase: &str,
) -> BTreeSet<(String, String, String, String)> {
    let (graph, _) = detect_handles(test_db);
    let now = chrono::Utc::now();
    let expected = function_statuses(graph.as_ref(), now).await;
    let ours: BTreeSet<(String, String, String, String)> =
        cyber_gecko::detect::claim_platform_statuses(graph.as_ref(), &ActorId::new("system"), now)
            .await
            .unwrap_or_else(|e| panic!("{phase}: {e}"))
            .into_iter()
            .map(|(d, t, p, s)| (d, t, p, s.to_string()))
            .collect();
    assert!(
        !expected.is_empty(),
        "{phase}: the function returned no rows"
    );
    assert_eq!(ours, expected, "{phase}");
    expected
}

/// The status of `platform` for the claim of [`LOGIC_ID`] in `rows`.
fn status_on(rows: &BTreeSet<(String, String, String, String)>, platform: &str) -> String {
    rows.iter()
        .find(|(d, _, p, _)| d == LOGIC_ID && p == platform)
        .unwrap_or_else(|| panic!("no row for {platform}: {rows:?}"))
        .3
        .clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_evaluator_matches_claim_platforms() {
    let rig = Rig::new("gecko_test_detect_parity", &[LOGIC_ID, "playbooks/second"]).await;

    // Windows collected in full, Linux missing sources, macOS with a zero-requirement
    // analytic, AWS with no analytic at all.
    sync_sensor_file(
        &rig.test_db,
        "platforms: [Windows, Linux, macOS, AWS]\nsensors:\n  - name: windows-edr\n    platforms: [Windows]\n    log_sources: [WinEventLog:Sysmon, WinEventLog:Security, NSM:Flow]\n",
        sensors::DEFAULT_BUNDLE_NAME,
    )
    .await;
    let rows = assert_parity(&rig.test_db, "one sensor file").await;
    assert_eq!(status_on(&rows, "Windows"), "covered");
    assert_eq!(status_on(&rows, "Linux"), "blind");
    assert_eq!(status_on(&rows, "macOS"), "blind");
    assert_eq!(status_on(&rows, "AWS"), "unassessed");

    // A second sensor bundle covers Linux by fallback components; a third, retired,
    // declares a platform that must not count.
    sync_sensor_file(
        &rig.test_db,
        "platforms: [Linux]\nsensors:\n  - name: linux-fallback\n    platforms: [Linux]\n    components: [Process Creation, Command Execution, Network Connection Creation]\n",
        "linux-sensors",
    )
    .await;
    sync_sensor_file(
        &rig.test_db,
        "platforms: [Containers]\nsensors: []\n",
        "retired-sensors",
    )
    .await;
    raw_write(
        &rig.test_db,
        "match $e isa monitored-environment, has platform \"Containers\"; \
         insert $e has retired-at 2026-01-01T00:00:00;",
    )
    .await;
    let rows = assert_parity(&rig.test_db, "fallback and a retired bundle").await;
    assert_eq!(status_on(&rows, "Linux"), "covered");
    assert!(
        rows.iter().all(|(_, _, p, _)| p != "Containers"),
        "{rows:?}"
    );

    // The Linux analytic also runs on Windows, where only its sources are collected:
    // the Windows analytic is blind and the Linux one covers the platform.
    let json = attack_bundle(|objects| {
        object_mut(objects, attack::LINUX_ANALYTIC_STIX_ID)["x_mitre_platforms"] =
            json!(["Linux", "Windows"]);
    });
    resync_attack(&rig.test_db, &json).await;
    sync_sensor_file(
        &rig.test_db,
        "platforms: [Windows, Linux, macOS, AWS]\nsensors:\n  - name: windows-edr\n    platforms: [Windows]\n    log_sources: [auditd:SYSCALL, linux:syslog, nsm:flow]\n",
        sensors::DEFAULT_BUNDLE_NAME,
    )
    .await;
    let rows = assert_parity(&rig.test_db, "two analytics on Windows").await;
    assert_eq!(status_on(&rows, "Windows"), "covered");

    // A deprecated technique kept in the bundle is unassessed everywhere, though its
    // strategy, analytics and sensors are live.
    let json = attack_bundle(|objects| {
        object_mut(objects, attack::TECHNIQUE_STIX_ID)["x_mitre_deprecated"] = json!(true);
    });
    resync_attack(&rig.test_db, &json).await;
    let rows = assert_parity(&rig.test_db, "a deprecated technique").await;
    assert!(
        rows.iter().all(|(_, _, _, s)| s == "unassessed"),
        "{rows:?}"
    );
}

/// A human's run by `actor`.
fn run_ctx_as(actor: &str) -> RunContext {
    run_ctx_of(actor, ActorClass::Human, LOGIC_ID)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blinded_ignores_another_actors_private_claim() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_other_actor",
        "platforms: [Windows]\nsensors: []\n",
    )
    .await;
    let owner = rig.blinded();
    assert_eq!(
        owner["blinded_detections"].as_array().unwrap().len(),
        1,
        "{owner}"
    );
    let owner_steps = call(&rig.cb, "recommend_sources", json!({})).expect("recommend");
    assert!(
        !owner_steps["steps"].as_array().unwrap().is_empty(),
        "{owner_steps}"
    );

    let (graph, edges) = detect_handles(&rig.test_db);
    let other = cyber_extension_callback(
        graph.clone(),
        edges,
        run_ctx_as("someone-else"),
        false,
        base(),
    );
    let blinded = call(&other, "blinded", json!({})).expect("blinded");
    assert_eq!(blinded["blinded_detections"], json!([]), "{blinded}");
    let steps = call(&other, "recommend_sources", json!({})).expect("recommend");
    assert_eq!(steps, json!({ "steps": [], "unfixable": [] }));
    assert_eq!(
        agent_nodes(graph.as_ref(), "someone-else").await,
        0,
        "a read writes no agent node"
    );
}

// ── visibility of coverage gaps and precision ───────────────────────────────

/// How many `agent` nodes carry `actor`'s id.
async fn agent_nodes(graph: &dyn GraphReader, actor: &str) -> usize {
    graph
        .read(
            "given $id: string; match $a isa agent, has agent-id $aid; $aid == $id; \
             fetch { \"id\": $aid };",
            &["id".into()],
            &[actor.into()],
        )
        .await
        .expect("read agents")
        .len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fresh_actor_sees_team_claims_and_no_private_ones() {
    let test_db = TestDb::new("gecko_test_detect_fresh_actor");
    seed_detection_graph(&test_db).await;
    let (graph, edges) = detect_handles(&test_db);
    let owner = cyber_extension_callback(
        graph.clone(),
        edges.clone(),
        run_ctx(LOGIC_ID),
        false,
        base(),
    );
    let fresh = cyber_extension_callback(
        graph.clone(),
        edges,
        run_ctx_as("fresh-actor"),
        false,
        base(),
    );
    let claim = |visibility: &str| {
        call(
            &owner,
            "claim",
            json!({ "logic_id": LOGIC_ID, "technique_id": attack::TECHNIQUE_ATTACK_ID,
                    "method": "external-tool", "confidence": 0.9, "visibility": visibility }),
        )
        .expect("claim");
    };
    let gaps_of = |cb: &ExtensionCallback| {
        call(cb, "coverage_gaps", json!({})).expect("coverage_gaps")["undetected_techniques"]
            .as_array()
            .expect("a gap list")
            .len()
    };

    claim("private");
    assert_eq!(gaps_of(&owner), 0, "the owner sees its private claim");
    assert_eq!(gaps_of(&fresh), 1, "another actor does not");
    claim("team");
    assert_eq!(gaps_of(&fresh), 0, "a team claim is seen by every actor");

    for (verdict, visibility) in [("true-positive", "private"), ("false-positive", "team")] {
        call(
            &owner,
            "disposition",
            json!({ "logic_id": LOGIC_ID, "verdict": verdict, "visibility": visibility }),
        )
        .expect("disposition");
    }
    let precision = |cb: &ExtensionCallback| {
        call(
            cb,
            "precision",
            json!({ "logic_id": LOGIC_ID, "window": 3600 }),
        )
        .expect("precision")
    };
    let mine = precision(&owner);
    assert_eq!(
        (
            mine["true_positives"].clone(),
            mine["false_positives"].clone()
        ),
        (json!(1), json!(1))
    );
    let theirs = precision(&fresh);
    assert_eq!(
        (
            theirs["true_positives"].clone(),
            theirs["false_positives"].clone()
        ),
        (json!(0), json!(1)),
        "{theirs}"
    );
    assert_eq!(
        agent_nodes(graph.as_ref(), "fresh-actor").await,
        0,
        "a read writes no agent node"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coverage_gaps_matches_undetected_techniques_for_the_owner() {
    let test_db = TestDb::new("gecko_test_detect_gaps_parity");
    let cb = structure_bridge(&test_db).await;
    claim_technique(&cb, structure::SUB1_ATTACK_ID);
    let (graph, _) = detect_handles(&test_db);
    let expected: BTreeSet<String> = graph
        .read(
            "given $now: datetime; match let $t in undetected-techniques($now); \
             fetch { \"id\": $t.concept-id };",
            &["now".into()],
            &[gecko_extension_api::GraphValue::Datetime(chrono::Utc::now())],
        )
        .await
        .expect("undetected-techniques")
        .iter()
        .map(|r| r["id"].as_str().expect("an id").to_string())
        .collect();
    let gaps = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    let ours: BTreeSet<String> = gaps["undetected_techniques"]
        .as_array()
        .expect("a gap list")
        .iter()
        .map(|r| r["concept_id"].as_str().expect("a concept id").to_string())
        .collect();
    assert!(!expected.is_empty());
    assert_eq!(ours, expected);
}

/// A write a [`WriteMidCall`] commits once.
type MidCallWrite = Box<dyn Fn() -> futures_util::future::BoxFuture<'static, ()> + Send + Sync>;

/// A store that commits `write` right after the first read anyone makes through it
/// or its snapshots.
struct WriteMidCall {
    store: Arc<RouterGraphStore>,
    write: MidCallWrite,
    fired: std::sync::atomic::AtomicBool,
}

impl WriteMidCall {
    fn new(store: Arc<RouterGraphStore>, write: MidCallWrite) -> Self {
        WriteMidCall {
            store,
            write,
            fired: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Commits the write, once.
    async fn fire(&self) {
        if !self.fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
            (self.write)().await;
        }
    }
}

/// A claim of [`LOGIC_ID`] on T1059 under `ctx`, the bridge's own run context, so
/// the claim holds for that bridge.
fn claim_t1059(
    store: Arc<RouterGraphStore>,
    edges: Arc<dyn LedgerEdgeWriter>,
    ctx: RunContext,
) -> MidCallWrite {
    Box::new(move || {
        let (store, edges, ctx) = (store.clone(), edges.clone(), ctx.clone());
        Box::pin(async move {
            let req = ClaimRequest::new(
                LOGIC_ID.to_string(),
                attack::TECHNIQUE_ATTACK_ID.to_string(),
                None,
                Some(Method::ExternalTool),
                0.9,
                vec![],
                Audience::Private,
            )
            .expect("claim request");
            cyber_gecko::detect::claim(store.as_ref(), edges.as_ref(), &ctx, req)
                .await
                .expect("the mid-call claim commits");
        })
    })
}

/// A sync of the sensor file `yaml` through `router`, replacing the default sensor
/// bundle.
fn sync_sensors(
    router: Arc<Mutex<gecko_engine::db::router::TypeDbRouter>>,
    yaml: &'static str,
) -> MidCallWrite {
    Box::new(move || {
        let router = router.clone();
        Box::pin(async move {
            let file = sensors::parse(yaml).expect("the sensor file parses");
            sync_bundle(
                &mut *router.lock().await,
                &sensors::to_okf(&file, sensors::DEFAULT_BUNDLE_NAME),
                &[],
                gecko_ledger::TIER_ROOTS,
            )
            .await
            .expect("the mid-call sensor sync commits");
        })
    })
}

#[async_trait::async_trait]
impl GraphReader for WriteMidCall {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        let out = self.store.read(query, vars, row).await;
        self.fire().await;
        out
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<Value>, EpistemicError> {
        let out = self.store.read_rows(query, vars, rows).await;
        self.fire().await;
        out
    }
}

#[async_trait::async_trait]
impl GraphSnapshots for WriteMidCall {
    async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>, EpistemicError> {
        Ok(Box::new(FireAfterRead {
            inner: self.store.snapshot().await?,
            owner: self,
        }))
    }
}

/// A snapshot of [`WriteMidCall`]'s store that fires its write after each read.
struct FireAfterRead<'a> {
    inner: Box<dyn GraphReader + 'a>,
    owner: &'a WriteMidCall,
}

#[async_trait::async_trait]
impl GraphReader for FireAfterRead<'_> {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        let out = self.inner.read(query, vars, row).await;
        self.owner.fire().await;
        out
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<Value>, EpistemicError> {
        let out = self.inner.read_rows(query, vars, rows).await;
        self.owner.fire().await;
        out
    }
}

/// A claim committed between two reads of one `coverage_gaps` call is not seen by
/// that call, which answers from the graph as it stood when the call began; the
/// next call sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_detect_read_answers_from_one_snapshot() {
    let test_db = TestDb::new("gecko_test_detect_snapshot");
    seed_detection_graph(&test_db).await;
    let (store, edges) = detect_store(&test_db);
    let ctx = run_ctx(LOGIC_ID);
    let write = claim_t1059(store.clone(), edges.clone(), ctx.clone());
    let graph = Arc::new(WriteMidCall::new(store, write));
    let cb = cyber_extension_callback(graph, edges, ctx, false, base());

    let in_flight = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    assert_eq!(
        gap_ids(&in_flight),
        BTreeSet::from([attack::TECHNIQUE_ATTACK_ID.to_string()]),
        "the claim committed mid-call is not seen: {in_flight}"
    );
    let after = call(&cb, "coverage_gaps", json!({})).expect("coverage_gaps");
    assert!(
        gap_ids(&after).is_empty(),
        "the next call sees the claim: {after}"
    );
}

/// A sensor sync committed between two reads of one `blinded` call is not seen by
/// that call; the next call sees the platform covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_blinded_read_answers_from_one_snapshot() {
    let rig = Rig::with_sensors(
        "gecko_test_blinded_snapshot",
        "platforms: [Windows]\nsensors: []\n",
    )
    .await;
    let (store, edges) = detect_store(&rig.test_db);
    let write = sync_sensors(Arc::new(Mutex::new(rig.test_db.router())), WINDOWS_FULL);
    let graph = Arc::new(WriteMidCall::new(store, write));
    let cb = cyber_extension_callback(graph, edges, run_ctx(LOGIC_ID), false, base());

    let in_flight = call(&cb, "blinded", json!({})).expect("blinded");
    assert_eq!(
        in_flight,
        report(vec![entry(
            LOGIC_ID,
            json!([blind(
                "Windows",
                attack::WINDOWS_ANALYTIC,
                windows_missing()
            )]),
            &[],
        )]),
        "the sensor file synced mid-call is not seen"
    );
    let after = call(&cb, "blinded", json!({})).expect("blinded");
    assert_eq!(after, report(vec![]), "the next call sees the sensor file");
}

// ── endings, withdrawals and what a verdict rests on ────────────────────────

/// Every read of the claims and verdicts on [`LOGIC_ID`] and T1059 for `actor`, by name.
/// The bridge's reads are at `now` as now recorded; the workbench's at `now` as recorded by
/// `known_at`, if given.
async fn every_read(
    test_db: &TestDb,
    actor: &str,
    now: chrono::DateTime<chrono::Utc>,
    known_at: Option<chrono::DateTime<chrono::Utc>>,
) -> BTreeMap<&'static str, Value> {
    fn value<T: serde::Serialize>(read: Result<T, DetectError>) -> Value {
        serde_json::to_value(read.expect("the read answers")).expect("it serializes")
    }
    let (store, _) = detect_store(test_db);
    let who = ActorId::new(actor);
    let point = match known_at {
        None => BitemporalPoint::Present { now },
        Some(recorded_at) => BitemporalPoint::AsRecorded {
            valid_at: now,
            recorded_at,
        },
    };
    let window = PrecisionWindow::DEFAULT;
    let around = NeighborhoodRequest::new(
        LOGIC_ID,
        None,
        Some("technique-detection"),
        None,
        None,
        None,
    )
    .expect("a request");
    let mut reads = BTreeMap::from([
        (
            "matrix",
            value(detect::matrix(&*store, &who, &point, &MatrixRequest::default()).await),
        ),
        (
            "detections",
            detect::detections(&*store, &who, &point, window)
                .await
                .map(|list| json!({ "rules": list.rules }))
                .expect("the read answers"),
        ),
        (
            "detection",
            value(detect::detection(&*store, &who, &point, window, LOGIC_ID).await),
        ),
        (
            "neighborhood",
            value(detect::neighborhood(&*store, &who, &point, &around).await),
        ),
    ]);
    if known_at.is_none() {
        reads.extend([
            (
                "coverage_gaps",
                value(detect::coverage_gaps(&*store, &who, now).await),
            ),
            ("blinded", value(detect::blinded(&*store, &who, now).await)),
            (
                "recommend_sources",
                value(detect::recommend_sources(&*store, &who, now).await),
            ),
        ]);
    }
    reads
}

/// Asserts that every read of `a` differs from the one of its name in `b`.
fn assert_all_differ(a: &BTreeMap<&str, Value>, b: &BTreeMap<&str, Value>, what: &str) {
    for (name, read) in a {
        assert_ne!(read, &b[name], "{what}: `{name}` reads the same");
    }
}

/// catches: a read that misses an ending, or one that still counts it once withdrawn. The
/// answers before the ending and after its withdrawal are compared whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_ending_brings_the_claim_back_to_every_read() {
    let rig = Rig::with_sensors(
        "gecko_test_detect_restored",
        "platforms: [Windows]\nsensors: []\n",
    )
    .await;
    let ledger = ledger(&rig.test_db);
    let (_, edges) = detect_handles(&rig.test_db);
    let ctx = run_ctx(LOGIC_ID);
    let now = ctx.occurred_at;
    let claim = &rig.claims[0];
    let before = every_read(&rig.test_db, "system", now, None).await;

    for how in ["retraction", "correction", "world change"] {
        let successor = (how != "retraction").then(|| draft("the rule changed"));
        let end = EndRequest {
            effective_at: (how == "world change").then_some(now),
            ..end_of(claim, successor)
        };
        let ended = if end.successor.is_none() {
            ledger.end(&ctx, end).await
        } else {
            let end = without_edge(end, "technique-detection");
            edges.end_with_edges(&ctx, end).await
        }
        .unwrap_or_else(|e| panic!("{how}: {e}"));

        let without = every_read(&rig.test_db, "system", now, None).await;
        assert_all_differ(&before, &without, how);
        let listed = &without["detection"]["ended_claims"];
        assert_eq!(listed.as_array().map(Vec::len), Some(1), "{how}: {listed}");
        assert_eq!(listed[0]["belief_id"], claim.0.as_str(), "{how}");
        assert_eq!(listed[0]["edge_id"], ended.edge.0.as_str(), "{how}");
        let recorded_at = listed[0]["ended_recorded_at"]
            .as_str()
            .and_then(|t| t.parse().ok())
            .expect("when the ending was recorded");

        ledger
            .withdraw(&ctx, &ended.edge.0, Some("it does detect it"))
            .await
            .unwrap_or_else(|e| panic!("withdraw the {how}: {e}"));
        let after = every_read(&rig.test_db, "system", now, None).await;
        assert_eq!(after, before, "the {how} is withdrawn");

        // As recorded between the two, the claim is still ended.
        let then = every_read(&rig.test_db, "system", now, Some(recorded_at)).await;
        assert_eq!(
            then["detection"]["ended_claims"], *listed,
            "the {how}, before its withdrawal"
        );
        assert_eq!(then["detection"]["claims"], json!([]), "{how}");
    }
}

/// catches: a workbench or graph read without the visibility rule, or one that needs the
/// actor's `agent` node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_read_shows_another_actors_private_claim_or_verdict() {
    let rig = Rig::with_sensors(
        "gecko_test_detect_hidden",
        "platforms: [Windows]\nsensors: []\n",
    )
    .await;
    let now = run_ctx(LOGIC_ID).occurred_at;
    let empty = every_read(&rig.test_db, "nobody", now, None).await;
    assert_eq!(empty["detections"]["rules"], json!({}), "a private claim");

    call(
        &rig.cb,
        "disposition",
        json!({ "logic_id": LOGIC_ID, "verdict": "true-positive" }),
    )
    .expect("a private verdict");
    // Retracting the claim lists it as ended, for those who see it.
    ledger(&rig.test_db)
        .end(&run_ctx(LOGIC_ID), end_of(&rig.claims[0], None))
        .await
        .expect("retract the claim");
    let owner = every_read(&rig.test_db, "system", now, None).await;
    assert_eq!(owner["detection"]["ended_claims_total"], json!(1));
    assert_eq!(owner["detection"]["dispositions_total"], json!(1));
    assert_eq!(
        every_read(&rig.test_db, "nobody", now, None).await,
        empty,
        "another actor's verdict and ended claim"
    );
}

/// catches: a verdict that keeps an assumption whose rests-on was withdrawn, or loses one
/// still in force; or a past read that applies the withdrawal too early.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_withdrawn_rests_on_leaves_the_verdict() {
    let rig = Rig::new(
        "gecko_test_detect_rests_on",
        &[LOGIC_ID, "playbooks/second"],
    )
    .await;
    rig.sensors("platforms: [Windows]\nsensors: []\n").await;
    let verdict = call(
        &rig.cb,
        "disposition",
        json!({ "logic_id": LOGIC_ID, "verdict": "false-positive" }),
    )
    .expect("disposition");
    let verdict = MemId::new(verdict["belief_id"].as_str().unwrap());
    let ledger = ledger(&rig.test_db);
    let ctx = run_ctx(LOGIC_ID);
    let declared = ledger
        .rests_on(&ctx, &verdict, &rig.claims)
        .await
        .expect("the verdict rests on both claims");

    let now = chrono::Utc::now();
    let rests_on = async |known_at| {
        let reads = every_read(&rig.test_db, "system", now, known_at).await;
        reads["detection"]["dispositions"][0]["rests_on"].clone()
    };
    let mut both: Vec<&str> = rig.claims.iter().map(|c| c.0.as_str()).collect();
    both.sort_unstable();
    assert_eq!(rests_on(None).await, json!(both));

    let known_at = chrono::Utc::now();
    ledger
        .withdraw(&ctx, &declared[0].1.0, Some("it never relied on it"))
        .await
        .expect("withdraw one assumption");
    assert_eq!(rests_on(None).await, json!([rig.claims[1].0]));
    assert_eq!(
        rests_on(Some(known_at)).await,
        json!(both),
        "as recorded before the withdrawal"
    );
}

/// catches: a revision whose reply names another belief or edge than the ending it wrote,
/// or that loses the assumptions of the belief it replaces.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_promotion_and_a_revision_name_the_ending_and_keep_the_assumptions() {
    let test_db = TestDb::new("gecko_test_detect_promote");
    seed_detection_graph(&test_db).await;
    sync_sensor_file(&test_db, WINDOWS_FULL, sensors::DEFAULT_BUNDLE_NAME).await;
    let (store, edges) = detect_store(&test_db);
    let ledger = ledger(&test_db);
    let agent = run_ctx_of("bot", ActorClass::Agent, LOGIC_ID);
    let human = run_ctx(LOGIC_ID);
    let as_agent =
        cyber_extension_callback(store.clone(), edges.clone(), agent.clone(), false, base());
    let as_human =
        cyber_extension_callback(store.clone(), edges.clone(), human.clone(), false, base());
    let write = |cb: &ExtensionCallback, func: &str, args: Value| {
        call(cb, func, args).unwrap_or_else(|e| panic!("{func}: {e}"))
    };
    let id_of = |reply: &Value| MemId::new(reply["belief_id"].as_str().expect("a belief id"));

    let claimed = write(
        &as_agent,
        "claim",
        json!({ "logic_id": LOGIC_ID, "technique_id": attack::TECHNIQUE_ATTACK_ID,
                "confidence": 0.6, "visibility": "team" }),
    );
    let verdict = write(
        &as_human,
        "disposition",
        json!({ "logic_id": LOGIC_ID, "verdict": "false-positive", "visibility": "team" }),
    );
    let ground = ledger
        .assert(
            &human,
            Draft {
                visibility: Some(Audience::Team),
                ..draft("the sensor was healthy")
            },
        )
        .await
        .expect("an assumption");
    for resting in [id_of(&claimed), id_of(&verdict)] {
        ledger
            .rests_on(&human, &resting, std::slice::from_ref(&ground))
            .await
            .expect("rests on it");
    }

    let promoted = write(
        &as_human,
        "promote_claim",
        json!({ "belief_id": claimed["belief_id"], "method": "human-assertion",
                "confidence": 1.0, "reason": "tested against the emulation" }),
    );
    let revised = write(
        &as_human,
        "revise_disposition",
        json!({ "belief_id": verdict["belief_id"], "verdict": "true-positive",
                "reason": "reviewed" }),
    );
    for (old, reply) in [(&claimed, &promoted), (&verdict, &revised)] {
        assert_eq!(reply["replaced"], old["belief_id"]);
        let row = store
            .read(
                "given $id: string; \
                 match $b isa belief, has concept-id $bc; $bc == $id; \
                       $e isa ending, links (ended: $b, successor: $s), has edge-id $edge; \
                 fetch { \"edge\": $edge, \"successor\": $s.concept-id, \
                         \"rests_on\": [ match $r isa rests-on, links (resting: $s, assumption: $a); \
                                         fetch { \"id\": $a.concept-id }; ] };",
                &["id".into()],
                &[GraphValue::from(old["belief_id"].as_str().unwrap())],
            )
            .await
            .expect("read the ending");
        assert_eq!(
            row,
            vec![
                json!({ "edge": reply["edge_id"], "successor": reply["belief_id"],
                         "rests_on": [{ "id": ground.0 }] })
            ]
        );
    }

    let reads = every_read(&test_db, "bot", human.occurred_at, None).await;
    let detail = &reads["detection"];
    let claims = detail["claims"].as_array().expect("claims");
    assert_eq!(claims.len(), 1, "{detail}");
    assert_eq!(claims[0]["belief_id"], promoted["belief_id"]);
    assert_eq!(claims[0]["method"], "human-assertion");
    assert_eq!(claims[0]["visibility"], "team", "kept from the old claim");
    assert_eq!(detail["ended_claims"][0]["reason"], "superseded");
    assert_eq!(detail["ended_claims"][0]["edge_id"], promoted["edge_id"]);
    assert_eq!(detail["ended_claims"][0]["entrenchment"], "llm");
    assert_eq!(detail["dispositions"][0]["rests_on"], json!([ground.0]));

    // The claim is now a human's, which an agent may not replace.
    let req = PromoteClaimRequest::new(
        promoted["belief_id"].as_str().unwrap().into(),
        None,
        None,
        0.5,
        vec![],
        None,
        "doubtful".into(),
    )
    .expect("a request");
    let refused = detect::promote_claim(&*store, &*edges, &agent, req).await;
    assert!(
        matches!(
            refused,
            Err(DetectError::Epistemic(
                EpistemicError::EntrenchmentViolation(_)
            ))
        ),
        "{refused:?}"
    );
}

/// catches: a revision that says more than "no claim" of a belief its actor may not see,
/// ended or not; one that calls a belief with an ending absent, whether the ending has taken
/// effect or not, or that writes anyway; and one still refused once the ending is withdrawn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revision_finds_only_a_visible_target_and_is_refused_by_its_ending() {
    let rig = Rig::new("gecko_test_detect_revise_target", &[LOGIC_ID]).await;
    let (store, edges) = detect_store(&rig.test_db);
    let ledger = ledger(&rig.test_db);
    let verdict = call(
        &rig.cb,
        "disposition",
        json!({ "logic_id": LOGIC_ID, "verdict": "true-positive" }),
    )
    .expect("a private verdict");
    let verdict = MemId::new(verdict["belief_id"].as_str().unwrap());
    let claim = rig.claims[0].clone();

    let method = Some(Method::HumanAssertion);
    let promote = async |ctx: &RunContext| {
        let req = PromoteClaimRequest::new(
            claim.0.clone(),
            None,
            method,
            1.0,
            vec![],
            None,
            "tested".into(),
        )
        .expect("a request");
        detect::promote_claim(&*store, &*edges, ctx, req).await
    };
    let revise = async |ctx: &RunContext| {
        let req = ReviseDispositionRequest::new(
            verdict.0.clone(),
            DetectionVerdict::FalsePositive,
            method,
            vec![],
            None,
            "reviewed".into(),
        )
        .expect("a request");
        detect::revise_disposition(&*store, &*edges, ctx, req).await
    };
    let assert_absent = async |ctx: &RunContext, why: &str| {
        let refused = promote(ctx).await;
        assert!(
            matches!(&refused, Err(DetectError::NotFound { resource, id, .. })
                if resource == "claim" && *id == claim.0),
            "{why}: {refused:?}"
        );
        let refused = revise(ctx).await;
        assert!(
            matches!(&refused, Err(DetectError::NotFound { resource, id, .. })
                if resource == "disposition" && *id == verdict.0),
            "{why}: {refused:?}"
        );
    };

    let other = run_ctx_of("nobody", ActorClass::Human, LOGIC_ID);
    assert_absent(&other, "another actor's").await;

    let owner = run_ctx(LOGIC_ID);
    let to_come = owner.occurred_at + chrono::TimeDelta::hours(1);
    for effective_at in [None, Some(to_come)] {
        let mut endings = vec![];
        for id in [&claim, &verdict] {
            let end = EndRequest {
                effective_at,
                ..end_of(id, None)
            };
            endings.push(ledger.end(&owner, end).await.expect("end it").edge);
        }
        let beliefs = belief_count(&*store).await;
        let refusals = [
            promote(&owner).await.expect_err("the claim has an ending"),
            revise(&owner).await.expect_err("the verdict has an ending"),
        ];
        for ((refused, id), edge) in refusals.iter().zip([&claim, &verdict]).zip(&endings) {
            let by_its_ending = EndedBelief {
                id: id.clone(),
                state: EndedState::Retracted,
                edge: Some(edge.clone()),
                effective_at,
            };
            assert!(
                matches!(refused, DetectError::Epistemic(EpistemicError::Refused {
                    field: "id", ended: Some(ended), ..
                }) if **ended == by_its_ending),
                "{effective_at:?}: {refused:?}"
            );
        }
        assert_absent(&other, "another actor's, with an ending").await;
        assert_eq!(belief_count(&*store).await, beliefs, "{effective_at:?}");

        for ending in endings {
            ledger
                .withdraw(&owner, &ending.0, Some("it was right"))
                .await
                .expect("withdraw the ending");
        }
    }
    let promoted = promote(&owner).await.expect("promote the restored claim");
    assert_eq!(promoted.replaced, claim.0);
    let revised = revise(&owner).await.expect("revise the restored verdict");
    assert_eq!(revised.replaced, verdict.0);
}

/// catches: an ending reported before a retired technique, which sends the caller to a
/// withdrawal that does not help; and advice to end a claim that has an ending.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retired_technique_is_reported_before_the_claims_ending() {
    let test_db = TestDb::new("gecko_test_detect_retired_and_ended");
    let cb = structure_bridge(&test_db).await;
    let claimed = call(
        &cb,
        "claim",
        json!({ "logic_id": LOGIC_ID, "technique_id": structure::SUB2_ATTACK_ID,
                "method": "external-tool", "confidence": 0.9 }),
    )
    .expect("claim");
    let claim = MemId::new(claimed["belief_id"].as_str().unwrap());
    let owner = run_ctx(LOGIC_ID);
    let to_come = EndRequest {
        effective_at: Some(owner.occurred_at + chrono::TimeDelta::hours(1)),
        ..end_of(&claim, None)
    };
    ledger(&test_db).end(&owner, to_come).await.expect("end it");
    let mut bundle: Value = serde_json::from_str(&structure::fixture_json()).expect("fixture json");
    revoke_sub2_for_sub1(bundle["objects"].as_array_mut().expect("objects"));
    resync_attack(&test_db, &bundle.to_string()).await;

    let err = call(
        &cb,
        "promote_claim",
        json!({ "belief_id": claim.0, "method": "human-assertion", "confidence": 1.0,
                "reason": "tested" }),
    )
    .expect_err("its technique is retired");
    assert!(err.contains(structure::SUB1_ATTACK_ID), "{err}");
    assert!(
        err.ends_with(
            "claim a live replacement and end this claim, unless it already has an ending"
        ),
        "{err}"
    );
}

/// catches: an agent's claim whose method is not decided by its evidence, or one that
/// names a method and is written all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_agents_claim_takes_its_method_from_its_evidence() {
    let test_db = TestDb::new("gecko_test_detect_agent_method");
    seed_detection_graph(&test_db).await;
    sync_sensor_file(&test_db, WINDOWS_FULL, sensors::DEFAULT_BUNDLE_NAME).await;
    let (store, edges) = detect_store(&test_db);
    let agent = run_ctx_of("bot", ActorClass::Agent, LOGIC_ID);
    let host = run_ctx_of("bot", ActorClass::Host, LOGIC_ID);
    let tool_run = ledger(&test_db)
        .host_observe(
            &host,
            vec![ObservationDraft {
                extension: "cyber-gecko".into(),
                function: "blinded".into(),
                outcome: CallOutcome::Ok,
                args_digest: "sha256:0".into(),
                result_digest: "sha256:1".into(),
                result_size: 2,
                summary: json!({}),
            }],
        )
        .await
        .expect("an observation");
    let cb = cyber_extension_callback(store.clone(), edges, agent.clone(), false, base());
    let claim = |extra: Value| {
        let mut args = json!({ "logic_id": LOGIC_ID, "confidence": 0.9,
                               "technique_id": attack::TECHNIQUE_ATTACK_ID });
        args.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        call(&cb, "claim", args)
    };

    let cited = claim(json!({ "evidence": [tool_run[0].0] })).expect("cites the observation");
    let bare = claim(json!({})).expect("cites nothing");
    let beliefs = belief_count(store.as_ref()).await;
    let refused = claim(json!({ "method": "external-tool" })).expect_err("names a method");
    assert!(refused.contains("method"), "{refused}");
    assert_eq!(belief_count(store.as_ref()).await, beliefs);

    let reads = every_read(&test_db, "bot", agent.occurred_at, None).await;
    let methods: BTreeMap<&str, &str> = reads["detection"]["claims"]
        .as_array()
        .expect("claims")
        .iter()
        .map(|c| {
            (
                c["belief_id"].as_str().unwrap(),
                c["method"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        methods,
        BTreeMap::from([
            (cited["belief_id"].as_str().unwrap(), "external-tool"),
            (bare["belief_id"].as_str().unwrap(), "llm-synthesis"),
        ])
    );
}
