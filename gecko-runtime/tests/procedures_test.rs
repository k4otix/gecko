//! Procedures, the `attack-procedure` documents cyber types, synced against live TypeDB
//! (`localhost:1729`) beside the walkthrough's ATT&CK. Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use common::{Cleanup, LIVE, conn, rows, unique};
use gecko_runtime::config::ExtSel;
use gecko_runtime::{
    Audience, ClaimOpts, Database, DetectionOpts, ErrorCode, ErrorEnvelope, GeckoConfig,
    GeckoRuntime, MatrixOpts, MemSession, NeighborhoodOpts, ProceduresOpts, PromoteClaimOpts,
    QueryOpts, QueryPayload, RunOpts, RuntimeError, SyncOkfOutcome, TelemetryMapOpts,
};
use serde_json::{Value, json};

#[path = "../../gecko-bin/tests/common/walkthrough.rs"]
mod walkthrough;

fn runtime(enabled: &[&str]) -> GeckoRuntime {
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: enabled.iter().map(|e| e.to_string()).collect(),
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::new(cfg, conn(LIVE))
}

fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

/// The walkthrough's ATT&CK, its objects changed by `edit`.
fn attack(edit: impl FnOnce(&mut Vec<Value>)) -> String {
    let mut bundle: Value = serde_json::from_str(&walkthrough::bundle()).expect("JSON");
    edit(bundle["objects"].as_array_mut().expect("objects"));
    bundle.to_string()
}

fn attack_id(object: &Value) -> Option<&str> {
    object["external_references"][0]["external_id"].as_str()
}

/// A revoked technique `name` that had the ATT&CK id `id`.
fn revoked(n: u32, id: &str, name: &str) -> Value {
    json!({
        "type": "attack-pattern",
        "id": format!("attack-pattern--71000000-0000-4000-8000-{n:012}"),
        "name": name,
        "external_references": [{ "source_name": "mitre-attack", "external_id": id }],
        "x_mitre_platforms": ["Windows"],
        "kill_chain_phases": [],
        "revoked": true,
    })
}

/// The walkthrough's ATT&CK with `T9999`, which two revoked techniques had, one of them
/// replaced by `T1059.001`; and an older technique that had the live `T1053.005`.
fn attack_with_retired() -> String {
    attack(|objects| {
        let live = objects
            .iter()
            .find(|o| attack_id(o) == Some("T1059.001"))
            .expect("T1059.001")["id"]
            .clone();
        let replaced = revoked(1, "T9999", "Old PowerShell");
        objects.push(json!({
            "type": "relationship",
            "id": "relationship--71000000-0000-4000-8000-000000000009",
            "relationship_type": "revoked-by",
            "source_ref": replaced["id"],
            "target_ref": live,
        }));
        objects.push(replaced);
        objects.push(revoked(2, "T9999", "Older PowerShell"));
        objects.push(revoked(3, "T1053.005", "Old Scheduled Task"));
    })
}

async fn sync_attack(db: &Database, stix: &str) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("attack.json");
    std::fs::write(&file, stix).expect("write the fixture");
    db.sync_stix(&file, None).await.expect("sync ATT&CK");
}

/// A throwaway database holding `stix`.
async fn seeded(prefix: &str, stix: &str) -> (Database, Cleanup) {
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = runtime(&["cyber"]).database(&name);
    sync_attack(&db, stix).await;
    (db, cleanup)
}

/// A procedure's file, its lists as YAML writes them.
fn procedure(techniques: &str, platforms: &str, visible_in: &str) -> String {
    format!(
        "---\ntype: attack-procedure\ntitle: A way\ntechniques: {techniques}\n\
         platforms: {platforms}\nvisible_in: {visible_in}\n---\nWhat it does.\n"
    )
}

fn on(techniques: &str) -> String {
    procedure(techniques, "[Windows]", "[WinEventLog:Security]")
}

/// Syncs a bundle of `files`, each a name and its text, into `db`.
async fn sync(db: &Database, files: &[(&str, String)]) -> Result<SyncOkfOutcome, RuntimeError> {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("bundle.json"), r#"{"name":"ways"}"#).expect("write");
    for (file, text) in files {
        std::fs::write(dir.path().join(file), text).expect("write a file");
    }
    db.sync_okf(dir.path()).await
}

fn refused(result: Result<SyncOkfOutcome, RuntimeError>) -> ErrorEnvelope {
    let envelope = result.expect_err("refused").to_envelope();
    assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
    envelope
}

async fn documents(db: &Database, tql: &str) -> Vec<Value> {
    let outcome = db.query(tql, QueryOpts::default()).await.expect("query");
    match outcome.payload {
        QueryPayload::Documents { documents } => documents,
        other => panic!("expected documents, got {other:?}"),
    }
}

/// Every stored link, as the procedure's id and the technique's title, sorted.
async fn links(db: &Database) -> Vec<(String, String)> {
    let text = |v: &Value| v.as_str().expect("a string").to_string();
    let mut out: Vec<_> = documents(
        db,
        "match $r isa procedure-of, links (procedure: $p, technique: $t); \
         fetch { \"procedure\": $p.concept-id, \"technique\": $t.title };",
    )
    .await
    .iter()
    .map(|d| (text(&d["procedure"]), text(&d["technique"])))
    .collect();
    out.sort();
    out
}

fn linked(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
    pairs
        .iter()
        .map(|(p, t)| (p.to_string(), t.to_string()))
        .collect()
}

fn claim_opts(logic: &str, technique: &str, procedure: Option<&str>) -> ClaimOpts {
    ClaimOpts {
        logic_id: logic.into(),
        technique_id: technique.into(),
        procedure_id: procedure.map(str::to_string),
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: common::tool("cyber_claim"),
    }
}

fn promote_opts(belief_id: &str, procedure: Option<&str>) -> PromoteClaimOpts {
    PromoteClaimOpts {
        belief_id: belief_id.into(),
        procedure_id: procedure.map(str::to_string),
        method: None,
        confidence: 0.9,
        evidence: vec![],
        visibility: None,
        reason: "read again".into(),
        source: common::tool("cyber_promote_claim"),
    }
}

/// Claims that the document `logic` detects `T1053.005`, so that a belief refers to it.
async fn claim(db: &Database, logic: &str) {
    common::agent(db, "hunter")
        .claim(claim_opts(logic, "T1053.005", None))
        .await
        .expect("a claim on the procedure");
}

/// A detection rule's file.
fn rule() -> String {
    "---\ntype: concept\ntitle: A rule\ntags: [detection]\n---\nWhat it finds.\n".into()
}

/// Every belief's `claim-procedure`, as the belief, the procedure and the hash it holds.
async fn named(db: &Database) -> Vec<Value> {
    documents(
        db,
        "match $c isa claim-procedure, links (procedure-claim: $b, claimed-procedure: $p), \
               has procedure-hash $h; \
         fetch { \"claim\": $b.concept-id, \"procedure\": $p.concept-id, \"hash\": $h };",
    )
    .await
}

/// The present definition hash of the procedure `p`.
async fn definition_of_p(db: &Database) -> Value {
    documents(
        db,
        "match $p isa attack-procedure, has concept-id \"p\"; \
         fetch { \"hash\": $p.definition-hash };",
    )
    .await[0]["hash"]
        .clone()
}

/// The procedures that the claims in `list` of the rule `logic` show.
async fn shown(db: &Database, logic: &str, list: &str) -> Vec<Value> {
    let opts = DetectionOpts {
        window: None,
        as_of: None,
        known_at: None,
    };
    let db = common::as_actor(db, "hunter");
    let detail = db
        .cyber_detection(logic, opts)
        .await
        .expect("a rule's detail");
    let detail = serde_json::to_value(detail).expect("json");
    let claims = detail[list].as_array().expect("a list").iter();
    claims
        .map(|c| c.get("procedure").expect("procedure").clone())
        .collect()
}

/// The rule `d` claimed on `T1053.005` through `procedure`.
async fn claimed(s: &MemSession, procedure: Option<&str>) -> String {
    let outcome = s.claim(claim_opts("d", "T1053.005", procedure)).await;
    outcome.expect("a claim").reply.belief_id
}

/// The reply of promoting `belief_id`, as the JSON a client reads.
async fn promoted(s: &MemSession, belief_id: &str, procedure: Option<&str>) -> Value {
    let outcome = s.promote_claim(promote_opts(belief_id, procedure)).await;
    serde_json::to_value(outcome.expect("promoted")).expect("json")
}

/// A promotion refused on `procedure_id`, which leaves the claim holding.
async fn refuses_procedure(s: &MemSession, belief_id: &str, procedure: &str, part: &str) {
    let refused = s
        .promote_claim(promote_opts(belief_id, Some(procedure)))
        .await
        .map(|o| o.reply);
    let envelope = refused.expect_err(part).to_envelope();
    assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
    assert_eq!(envelope.field.as_deref(), Some("procedure_id"));
    assert!(envelope.message.contains(part), "{envelope:?}");
    assert!(common::holds(s, belief_id).await, "{part}");
}

/// The hash that the belief `id` holds of the procedure it names.
async fn hash_of(db: &Database, id: &str) -> Vec<Value> {
    let edges = named(db).await.into_iter().filter(|e| e["claim"] == id);
    edges.map(|e| e["hash"].clone()).collect()
}

/// The text of the belief `id`.
async fn text_of(db: &Database, id: &str) -> Value {
    let all = documents(
        db,
        "match $b isa belief; fetch { \"id\": $b.concept-id, \"text\": $b.title };",
    )
    .await;
    let found = all.iter().find(|b| b["id"] == id);
    found.unwrap_or_else(|| panic!("no belief {id}: {all:?}"))["text"].clone()
}

const ANY_PROCEDURE: &str = "match $p isa attack-procedure; select $p;";

#[tokio::test(flavor = "multi_thread")]
async fn a_procedure_is_stored_with_its_techniques() {
    let (db, _cleanup) = seeded("gecko_procedures_stored", &walkthrough::bundle()).await;
    let text = procedure(
        "[T1053.005, ' T1053.005 ']",
        "[Windows]",
        "[WinEventLog:Sysmon]",
    );
    let outcome = sync(&db, &[("p.md", text)]).await.expect("sync");
    assert_eq!(outcome.warnings, Vec::<String>::new());

    let stored = documents(
        &db,
        "match $p isa attack-procedure, has concept-id $id, has definition-hash $h; \
         fetch { \"id\": $id, \"platforms\": [$p.platform], \"names\": [$p.log-source-name], \
                 \"keys\": [$p.log-source-key] };",
    )
    .await;
    assert_eq!(
        stored,
        [json!({
            "id": "p", "platforms": ["Windows"],
            "names": ["WinEventLog:Sysmon"], "keys": ["wineventlog:sysmon"],
        })]
    );
    // Its own technique, once, and not that one's parent.
    assert_eq!(links(&db).await, linked(&[("p", "Scheduled Task")]));
}

/// catches: a bad bundle half-written, or a typo answered as a server failure.
#[tokio::test(flavor = "multi_thread")]
async fn what_attack_does_not_know_is_refused_together() {
    let (db, _cleanup) = seeded("gecko_procedures_unknown", &walkthrough::bundle()).await;
    let envelope = refused(
        sync(
            &db,
            &[
                ("good.md", on("[T1053.005]")),
                ("id.md", on("[T1053.005, T9999]")),
                (
                    "platform.md",
                    procedure("[T1053.005]", "[windows]", "[WinEventLog:Security]"),
                ),
            ],
        )
        .await,
    );
    let message = &envelope.message;
    for part in ["id.md", "'T9999'", "platform.md", "'windows'", "'Windows'"] {
        assert!(message.contains(part), "{part}: {message}");
    }
    assert!(!message.contains("good.md"), "{message}");
    assert_eq!(rows(&db, ANY_PROCEDURE).await, 0);
}

/// catches: every bundle now needing ATT&CK, or an ATT&CK of a version without analytics
/// taken for none.
#[tokio::test(flavor = "multi_thread")]
async fn without_attack_only_procedures_are_refused() {
    let name = unique("gecko_procedures_no_attack");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(&["cyber"]).database(&name);
    let files = [("a.md", on("[T1053.005]")), ("b.md", on("[T1059.001]"))];
    assert_eq!(
        refused(sync(&db, &files).await).message,
        "the database holds no ATT&CK techniques; sync into the database that holds them, or \
         sync the ATT&CK bundle into this one first"
    );
    db.sync_okf(&repo("extensions/cyber-gecko/sample-bundle"))
        .await
        .expect("a bundle without a procedure syncs");

    let techniques_only = attack(|objects| {
        objects.retain(|o| {
            ![
                "x-mitre-analytic",
                "x-mitre-detection-strategy",
                "relationship",
            ]
            .contains(&o["type"].as_str().expect("a type"))
        })
    });
    sync_attack(&db, &techniques_only).await;
    let outcome = sync(&db, &files[..1]).await.expect("sync");
    assert_eq!(outcome.warnings.len(), 1, "{outcome:?}");
    assert!(
        outcome.warnings[0].contains("WinEventLog:Security"),
        "{outcome:?}"
    );
}

/// catches: a misspelt log source, which would make every clean search impossible, passed
/// over in silence; or one that only a sensor collects reported as unknown.
#[tokio::test(flavor = "multi_thread")]
async fn doubtful_names_are_warned_about() {
    let (db, _cleanup) = seeded("gecko_procedures_doubtful", &walkthrough::bundle()).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let sensors = tmp.path().join("sensors.yaml");
    std::fs::write(
        &sensors,
        "platforms: [Windows]\nsensors:\n  - name: edr\n    platforms: [Windows]\n    \
         log_sources: [EDR:Tasks]\n",
    )
    .expect("write the sensor file");
    db.sync_sensors(&sensors, None).await.expect("sync sensors");

    let text = procedure(
        "[T1053.005]",
        "[Windows, Plan9]",
        "[edr:tasks, WinEventLog:Security, WinEventLog:Sysmno]",
    );
    let warnings = sync(&db, &[("p.md", text)]).await.expect("sync").warnings;
    assert_eq!(warnings.len(), 2, "{warnings:?}");
    for name in ["'Plan9'", "'WinEventLog:Sysmno'"] {
        assert!(
            warnings
                .iter()
                .any(|w| w.starts_with("p.md: ") && w.contains(name)),
            "{name}: {warnings:?}"
        );
    }
}

/// catches: an ATT&CK upgrade that stops a team's bundle from syncing, or a link to what
/// had the id of a live technique before it.
#[tokio::test(flavor = "multi_thread")]
async fn a_retired_technique_is_linked_with_a_warning() {
    let (db, _cleanup) = seeded("gecko_procedures_retired", &attack_with_retired()).await;
    let outcome = sync(
        &db,
        &[("live.md", on("[T1053.005]")), ("old.md", on("[T9999]"))],
    )
    .await
    .expect("sync");
    assert_eq!(outcome.warnings.len(), 1, "{outcome:?}");
    for part in ["old.md: ", "'T9999'", "'T1059.001'"] {
        assert!(outcome.warnings[0].contains(part), "{outcome:?}");
    }
    assert_eq!(
        links(&db).await,
        linked(&[
            ("live", "Scheduled Task"),
            ("old", "Old PowerShell"),
            ("old", "Older PowerShell"),
        ])
    );
}

/// catches: links written only for changed files, links that pile up, and a link that keeps
/// a procedure whose file is gone from being deleted.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_link_comes_back() {
    let (db, _cleanup) = seeded("gecko_procedures_relinked", &walkthrough::bundle()).await;
    let files = [("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");

    let without = attack(|objects| {
        let gone = objects
            .iter()
            .find(|o| attack_id(o) == Some("T1053.005"))
            .expect("T1053.005")["id"]
            .clone();
        objects.retain(|o| o["id"] != gone && o["source_ref"] != gone && o["target_ref"] != gone);
    });
    sync_attack(&db, &without).await;
    assert_eq!(links(&db).await, linked(&[]));
    sync_attack(&db, &walkthrough::bundle()).await;
    assert_eq!(links(&db).await, linked(&[]));

    let outcome = sync(&db, &files).await.expect("sync again");
    assert_eq!(outcome.result.concepts_skipped, 1, "{outcome:?}");
    assert_eq!(links(&db).await, linked(&[("p", "Scheduled Task")]));

    sync(&db, &[("p.md", on("[T1059.001]"))])
        .await
        .expect("sync another technique");
    assert_eq!(links(&db).await, linked(&[("p", "PowerShell")]));

    sync(&db, &[("q.md", on("[T1059.001]"))])
        .await
        .expect("sync without the first file");
    assert_eq!(links(&db).await, linked(&[("q", "PowerShell")]));
}

/// catches: a file skipped by its hash when its type is new, and a refusal that does not say
/// what to do.
#[tokio::test(flavor = "multi_thread")]
async fn cyber_turned_on_and_off_retypes_procedures() {
    let (db, _cleanup) = seeded("gecko_procedures_toggled", &walkthrough::bundle()).await;
    let plain = runtime(&[]).database(db.name());
    let files = [("p.md", on("[T1053.005]"))];

    sync(&plain, &files).await.expect("sync without cyber");
    assert_eq!(rows(&db, ANY_PROCEDURE).await, 0);
    sync(&db, &files).await.expect("sync with cyber");
    assert_eq!(links(&db).await, linked(&[("p", "Scheduled Task")]));
    sync(&plain, &files).await.expect("sync without it again");
    assert_eq!(rows(&db, ANY_PROCEDURE).await, 0);

    sync(&db, &files).await.expect("sync with cyber again");
    claim(&db, "p").await;
    let refusal = sync(&plain, &files)
        .await
        .expect_err("a belief refers to it")
        .to_envelope();
    assert_eq!(refusal.code, ErrorCode::TypeChangeReferenced);
    for part in [
        "Failed to sync bundle",
        "add \"cyber\" to [extensions] enabled",
    ] {
        assert!(refusal.message.contains(part), "{}", refusal.message);
    }
}

/// The listed procedures of `technique`, as the JSON a client reads.
async fn listed(db: &Database, technique: Option<&str>) -> Value {
    listed_at(db, technique, None, None).await
}

async fn listed_at(
    db: &Database,
    technique: Option<&str>,
    as_of: Option<DateTime<Utc>>,
    known_at: Option<DateTime<Utc>>,
) -> Value {
    let opts = ProceduresOpts {
        technique: technique.map(str::to_string),
        as_of,
        known_at,
    };
    let out = db.cyber_procedures(opts).await.expect("procedures");
    serde_json::to_value(out).expect("json")
}

/// The ids of the claims listed on the procedure `id`, which must be listed.
fn claims_on<'a>(listed: &'a Value, id: &str) -> Vec<&'a str> {
    let row = &listed["procedures"][position(listed, id)];
    belief_ids(&row["claims"])
}

fn position(listed: &Value, id: &str) -> usize {
    let at = ids(listed).iter().position(|p| *p == id);
    at.unwrap_or_else(|| panic!("no procedure {id}: {listed}"))
}

fn belief_ids(claims: &Value) -> Vec<&str> {
    let claims = claims.as_array().expect("a list").iter();
    claims
        .map(|c| c["belief_id"].as_str().expect("an id"))
        .collect()
}

fn ids(listed: &Value) -> Vec<&str> {
    listed["procedures"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|p| p["concept_id"].as_str().expect("an id"))
        .collect()
}

/// catches: a row that loses its other techniques to the filter, a typo read as "no
/// procedures", and a list of one technique that reads as all its ways.
#[tokio::test(flavor = "multi_thread")]
async fn procedures_are_listed_whole_or_by_technique() {
    let (db, _cleanup) = seeded("gecko_procedures_listed", &attack_with_retired()).await;
    let two = procedure(
        "[T1059.001, T1053.005]",
        "[Windows, Linux]",
        "[WinEventLog:Sysmon, WinEventLog:Security]",
    );
    let draft = on("[T1053.005]").replace("title: A way", "title: A way\nstatus: draft");
    let files = [("c.md", on("[T9999]")), ("b.md", draft), ("a.md", two)];
    sync(&db, &files).await.expect("sync");

    let all = listed(&db, None).await;
    assert_eq!(ids(&all), ["a", "b", "c"]);
    assert_eq!(all["database"], db.name());
    assert!(all.get("other_ways").is_none(), "{all}");
    assert_eq!(all["procedures"][1]["status"], "draft");
    let first = &all["procedures"][0];
    assert_eq!(first["status"], Value::Null);
    assert_eq!(first["title"], "A way");
    assert_eq!(first["platforms"], json!(["Linux", "Windows"]));
    assert_eq!(
        first["log_sources"],
        json!(["WinEventLog:Security", "WinEventLog:Sysmon"])
    );

    let one = listed(&db, Some("T1053.005")).await;
    assert_eq!(ids(&one), ["a", "b"]);
    assert_eq!(one["other_ways"], "unknown");
    let mut techniques: Vec<_> = one["procedures"][0]["techniques"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|t| (t["attack_id"].as_str(), t["live"].as_bool()))
        .collect();
    techniques.sort();
    assert_eq!(
        techniques,
        [
            (Some("T1053.005"), Some(true)),
            (Some("T1059.001"), Some(true))
        ]
    );

    let parent = listed(&db, Some("T1053")).await;
    assert_eq!(ids(&parent), Vec::<&str>::new());
    assert_eq!(parent["other_ways"], "unknown");

    let retired = listed(&db, Some("T9999")).await;
    assert_eq!(ids(&retired), ["c"]);
    let techniques = retired["procedures"][0]["techniques"].as_array().unwrap();
    assert_eq!(techniques.len(), 2, "{techniques:?}");
    for t in techniques {
        assert_eq!(t["live"], false, "{t}");
        assert_eq!(t["retired_attack_id"], "T9999", "{t}");
        let by = (t["name"] == "Old PowerShell").then_some("T1059.001");
        assert_eq!(t["replaced_by"].as_str(), by, "{t}");
    }

    let unknown = db
        .cyber_procedures(ProceduresOpts {
            technique: Some("T0000".into()),
            ..Default::default()
        })
        .await;
    let envelope = unknown.expect_err("no such technique").to_envelope();
    assert_eq!(envelope.code, ErrorCode::NotFound, "{envelope:?}");
    assert!(envelope.message.contains("T0000"), "{envelope:?}");
    let blank = db
        .cyber_procedures(ProceduresOpts {
            technique: Some(" ".into()),
            ..Default::default()
        })
        .await;
    let envelope = blank.expect_err("a blank id").to_envelope();
    assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
    assert_eq!(envelope.field.as_deref(), Some("technique"));
}

/// catches: the import missing from the bridge, a misspelt filter that lists everything, and
/// a time parsed and not passed on.
#[tokio::test(flavor = "multi_thread")]
async fn a_playbook_reads_procedures() {
    let (db, _cleanup) = seeded("gecko_procedures_playbook", &walkthrough::bundle()).await;
    let playbook = "---\ntype: playbook\ntitle: List\nengine: quickjs\n\
                    scopes: [cyber-gecko:procedures]\n---\n```javascript\n\
                    const list = (args) => gecko.callExtension(\"cyber-gecko\", \"procedures\", args);\n\
                    let refused = null;\n\
                    try { list({ techniqe: \"T1053.005\" }) } catch (e) { refused = String(e) }\n\
                    let time = null;\n\
                    try { list({ as_of: \"yesterday\" }) } catch (e) { time = String(e) }\n\
                    const claims = (args) => list(args).procedures.find((p) => p.concept_id === \"p\").claims.length;\n\
                    ({ refused, time, now: claims({}), before: claims({ known_at: gecko.args.before }), ids: list({ technique: \"T1053.005\" }).procedures.map((p) => p.concept_id),\n\
                    all: list({ technique: null }).procedures.length })\n```\n";
    let files = [
        ("list.md", playbook.to_string()),
        ("p.md", on("[T1053.005]")),
        ("q.md", on("[T1059.001]")),
        ("d.md", rule()),
    ];
    sync(&db, &files).await.expect("sync");
    let before = Utc::now();
    let mut through_p = claim_opts("d", "T1053.005", Some("p"));
    through_p.visibility = Audience::Team;
    let hunter = common::agent(&db, "hunter");
    hunter.claim(through_p).await.expect("a claim through p");

    let args = json!({ "before": before });
    let args = args.as_object().cloned();
    let run = db
        .run_playbook("list", RunOpts::cli(false).with_args(args))
        .await
        .expect("run");
    let value = &run.execution.output;
    assert_eq!(value["ids"], json!(["p"]), "{:?}", run.execution);
    assert_eq!(value["all"], 2, "{value}");
    let refused = value["refused"].as_str().expect("refused");
    assert!(refused.contains("techniqe"), "{refused}");
    let time = value["time"].as_str().expect("refused");
    assert!(time.contains("'as_of'"), "{time}");
    assert_eq!((&value["now"], &value["before"]), (&json!(1), &json!(0)));
}

/// catches: a sample that breaks its own rules, or ids that collide with the detections'.
#[tokio::test(flavor = "multi_thread")]
async fn the_sample_procedures_sync_beside_the_sample_detections() {
    let (db, _cleanup) = seeded("gecko_procedures_samples", &walkthrough::bundle()).await;
    for bundle in ["sample-bundle", "sample-procedures"] {
        let path = repo("extensions/cyber-gecko").join(bundle);
        let outcome = db.sync_okf(&path).await.expect(bundle);
        assert_eq!(outcome.warnings, Vec::<String>::new(), "{bundle}");
    }
    assert_eq!(
        ids(&listed(&db, Some("T1053.005")).await),
        [
            "procedures/register_scheduled_task",
            "procedures/schtasks_create"
        ]
    );
}

/// catches: a retired procedure still listed, one that loses what identifies its definition,
/// and a required field that makes retiring it keep its platforms or log sources.
#[tokio::test(flavor = "multi_thread")]
async fn a_retired_procedure_keeps_only_its_definition_hash() {
    let (db, _cleanup) = seeded("gecko_procedures_gone", &walkthrough::bundle()).await;
    let (p, q) = (("p.md", on("[T1053.005]")), ("q.md", on("[T1053.005]")));
    let both = [p, q.clone()];
    let stored = "match $p isa attack-procedure, has concept-id \"p\", has definition-hash $h; \
                  fetch { \"hash\": $h, \"platforms\": [$p.platform], \
                          \"names\": [$p.log-source-name], \"keys\": [$p.log-source-key] };";
    sync(&db, &both).await.expect("sync");
    let hash = documents(&db, stored).await[0]["hash"].clone();
    claim(&db, "p").await;

    let outcome = sync(&db, &[q]).await.expect("sync without p");
    assert_eq!(outcome.result.concepts_retired, 1, "{outcome:?}");
    assert_eq!(
        documents(&db, stored).await,
        [json!({ "hash": hash, "platforms": [], "names": [], "keys": [] })]
    );
    assert_eq!(ids(&listed(&db, None).await), ["q"]);
    assert_eq!(ids(&listed(&db, Some("T1053.005")).await), ["q"]);

    sync(&db, &both).await.expect("sync with p again");
    assert_eq!(ids(&listed(&db, Some("T1053.005")).await), ["p", "q"]);
}

/// catches: an argument parsed and not passed on, or an edge without the definition's hash.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_names_its_procedure() {
    let (db, _cleanup) = seeded("gecko_procedures_claimed", &walkthrough::bundle()).await;
    let files = [("d.md", rule()), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    let hunter = common::agent(&db, "hunter");

    let through = hunter
        .claim(claim_opts("d", "T1053.005", Some("p")))
        .await
        .expect("a claim through p");
    assert_eq!(
        serde_json::to_value(&through).expect("json")["procedure"],
        json!({ "concept_id": "p", "title": "A way", "retired": false, "definition_changed": false })
    );
    let claim_id = &through.reply.belief_id;
    let hash = definition_of_p(&db).await;
    let edge = json!({ "claim": claim_id, "procedure": "p", "hash": hash });
    assert_eq!(named(&db).await, std::slice::from_ref(&edge));
    assert_eq!(
        text_of(&db, claim_id).await,
        "detection 'd' detects technique 'T1053.005' through procedure 'p' (confidence 0.8)"
    );

    let plain = hunter
        .claim(claim_opts("d", "T1053.005", None))
        .await
        .expect("a claim without one");
    let reply = serde_json::to_value(&plain).expect("json");
    assert_eq!(reply.get("procedure"), Some(&Value::Null), "{reply}");
    assert_eq!(
        text_of(&db, &plain.reply.belief_id).await,
        "detection 'd' detects technique 'T1053.005' (confidence 0.8)"
    );
    assert_eq!(named(&db).await, [edge]);
}

/// catches: a claim on a procedure nobody accepted or whose file is gone, or on a technique
/// that the procedure does not list itself.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_on_an_unusable_procedure_is_refused() {
    let (db, _cleanup) = seeded("gecko_procedures_unusable", &walkthrough::bundle()).await;
    let with_status = |status: &str| {
        on("[T1053.005]").replace("title: A way", &format!("title: A way\nstatus: {status}"))
    };
    let files = [
        ("d.md", rule()),
        ("draft.md", with_status("Draft")),
        ("old.md", with_status("DEPRECATED")),
        ("other.md", on("[T1059.001]")),
        ("parent.md", on("[T1053]")),
        ("gone.md", on("[T1053.005]")),
    ];
    sync(&db, &files).await.expect("sync");
    claim(&db, "gone").await;
    sync(&db, &files[..5]).await.expect("sync without `gone`");

    let hunter = common::agent(&db, "hunter");
    let beliefs = rows(&db, "match $b isa belief; select $b;").await;
    for (procedure, code, part) in [
        ("absent", ErrorCode::NotFound, "no procedure 'absent'"),
        ("d", ErrorCode::NotFound, "no procedure 'd'"),
        ("draft", ErrorCode::InvalidInput, "is a draft"),
        ("old", ErrorCode::InvalidInput, "is deprecated"),
        (
            "other",
            ErrorCode::InvalidInput,
            "it is linked to 'T1059.001'",
        ),
        ("other", ErrorCode::InvalidInput, "sync its bundle again"),
        ("parent", ErrorCode::InvalidInput, "it is linked to 'T1053'"),
        ("gone", ErrorCode::InvalidInput, "is retired"),
        (" ", ErrorCode::InvalidInput, "must not be blank"),
    ] {
        let refused = hunter
            .claim(claim_opts("d", "T1053.005", Some(procedure)))
            .await
            .map(|o| o.reply);
        let Err(e) = refused else {
            panic!("a claim through `{procedure}` was written: {refused:?}");
        };
        let envelope = e.to_envelope();
        assert_eq!(envelope.code, code, "{procedure}: {envelope:?}");
        assert!(envelope.message.contains(part), "{procedure}: {envelope:?}");
        if code == ErrorCode::InvalidInput {
            assert_eq!(
                envelope.field.as_deref(),
                Some("procedure_id"),
                "{procedure}"
            );
        }
    }
    assert_eq!(rows(&db, "match $b isa belief; select $b;").await, beliefs);
}

/// catches: `definition_changed` set by a change of status, a procedure shown on holding
/// claims only, and a retired one shown as if its file were there.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_says_when_its_procedure_changed() {
    let (db, _cleanup) = seeded("gecko_procedures_changed", &walkthrough::bundle()).await;
    let first = on("[T1053.005]");
    let deprecated = first.replace("title: A way", "title: A way\nstatus: deprecated");
    let other = first.replace("What it does.", "What it does now.");
    let files = |p: Option<&String>| {
        let mut files = vec![("d.md", rule()), ("e.md", rule())];
        files.extend(p.map(|text| ("p.md", text.clone())));
        files
    };
    sync(&db, &files(Some(&first))).await.expect("sync");
    let hunter = common::agent(&db, "hunter");
    for logic in ["d", "d", "e"] {
        let through = (logic == "d").then_some("p");
        let claimed = hunter.claim(claim_opts(logic, "T1053.005", through)).await;
        let id = claimed.expect("a claim").reply.belief_id;
        if logic == "d" && shown(&db, "d", "ended_claims").await.is_empty() {
            common::end(&hunter, &id).await;
        }
    }
    assert_eq!(shown(&db, "e", "claims").await, [Value::Null]);

    for (what, file, changed, retired) in [
        ("as claimed", Some(&first), false, false),
        ("deprecated", Some(&deprecated), false, false),
        ("another body", Some(&other), true, false),
        ("gone", None, true, true),
        ("back as claimed", Some(&first), false, false),
        ("gone again", None, false, true),
        ("back with another body", Some(&other), true, false),
    ] {
        sync(&db, &files(file)).await.expect(what);
        let title = (!retired).then_some("A way");
        let expected = [json!({
            "concept_id": "p", "title": title, "retired": retired, "definition_changed": changed
        })];
        for list in ["claims", "ended_claims"] {
            assert_eq!(shown(&db, "d", list).await, expected, "{what}: {list}");
        }
    }
}

/// catches: a promotion that the ledger refuses for the edge it would lose, that drops the
/// procedure or takes its present hash unasked, or that a change to the procedure stops.
#[tokio::test(flavor = "multi_thread")]
async fn a_promoted_claim_keeps_its_procedure() {
    let (db, _cleanup) = seeded("gecko_procedures_kept", &walkthrough::bundle()).await;
    let first = on("[T1053.005]");
    let files = |p: &str| [("d.md", rule()), ("p.md", p.to_string())];
    sync(&db, &files(&first)).await.expect("sync");
    let hunter = common::agent(&db, "hunter");
    let claim = claimed(&hunter, Some("p")).await;
    let hash = definition_of_p(&db).await;
    let resting = common::assert(&hunter, "The alert was real", &[]).await;
    common::rests_on(&hunter, &resting, &claim).await;

    let changed = first
        .replace("What it does.", "What it does now.")
        .replace("title: A way", "title: A way\nstatus: deprecated");
    sync(&db, &files(&changed)).await.expect("sync a change");
    let kept = promoted(&hunter, &claim, None).await;
    assert_eq!(
        kept["procedure"],
        json!({ "concept_id": "p", "title": "A way", "retired": false, "definition_changed": true })
    );
    assert_eq!(kept["undermined"], json!([]), "{kept}");
    let kept_id = kept["belief_id"].as_str().expect("an id");
    assert_eq!(hash_of(&db, kept_id).await, std::slice::from_ref(&hash));
    let text = text_of(&db, kept_id).await;
    let text = text.as_str().expect("text");
    assert!(text.contains(" through procedure 'p' "), "{text}");

    sync(&db, &files(&first)[..1])
        .await
        .expect("sync without p");
    let retired = promoted(&hunter, kept_id, None).await;
    assert_eq!(
        retired["procedure"],
        json!({ "concept_id": "p", "title": null, "retired": true, "definition_changed": true })
    );
    let last = retired["belief_id"].as_str().expect("an id");
    assert_eq!(hash_of(&db, last).await, [hash]);
}

/// catches: a flag that nobody can clear, an edge both copied and written, and a definition
/// confirmed that nobody can read or has accepted.
#[tokio::test(flavor = "multi_thread")]
async fn naming_its_own_procedure_records_the_present_definition() {
    let (db, _cleanup) = seeded("gecko_procedures_checked", &walkthrough::bundle()).await;
    let first = on("[T1053.005]");
    let changed = first.replace("What it does.", "What it does now.");
    let draft = changed.replace("title: A way", "title: A way\nstatus: draft");
    let files = |p: &str| [("d.md", rule()), ("p.md", p.to_string())];
    sync(&db, &files(&first)).await.expect("sync");
    let hunter = common::agent(&db, "hunter");
    let claim = claimed(&hunter, Some("p")).await;
    let resting = common::assert(&hunter, "The alert was real", &[]).await;
    common::rests_on(&hunter, &resting, &claim).await;

    sync(&db, &files(&changed)).await.expect("sync a change");
    let checked = promoted(&hunter, &claim, Some("p")).await;
    let current = json!({ "concept_id": "p", "title": "A way", "retired": false, "definition_changed": false });
    assert_eq!(checked["procedure"], current);
    assert_eq!(checked["undermined"], json!([]), "{checked}");
    assert_eq!(shown(&db, "d", "claims").await, [current]);
    let id = checked["belief_id"].as_str().expect("an id");
    assert_eq!(hash_of(&db, id).await, [definition_of_p(&db).await]);

    sync(&db, &files(&draft)).await.expect("sync a draft");
    refuses_procedure(&hunter, id, "p", "is a draft").await;
    sync(&db, &files(&first)[..1])
        .await
        .expect("sync without p");
    refuses_procedure(&hunter, id, "p", "is retired").await;
}

/// catches: a narrowed claim passed off as the same one, and a promotion that does not say
/// what rested on the claim as it was.
#[tokio::test(flavor = "multi_thread")]
async fn adding_a_procedure_narrows_the_claim() {
    let (db, _cleanup) = seeded("gecko_procedures_added", &walkthrough::bundle()).await;
    let files = [("d.md", rule()), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    let hunter = common::agent(&db, "hunter");
    let claim = claimed(&hunter, None).await;
    let assumed = common::assert(&hunter, "Auditing is on", &[]).await;
    common::rests_on(&hunter, &claim, &assumed).await;
    let resting = common::assert(&hunter, "The alert was real", &[]).await;
    common::rests_on(&hunter, &resting, &claim).await;

    let narrowed = promoted(&hunter, &claim, Some("p")).await;
    assert_eq!(narrowed["procedure"]["concept_id"], "p", "{narrowed}");
    assert_eq!(
        narrowed["undermined"],
        json!([{ "id": resting, "undermined": "refuted" }]),
        "{narrowed}"
    );
    let id = narrowed["belief_id"].as_str().expect("an id");
    assert_eq!(hash_of(&db, id).await, [definition_of_p(&db).await]);
    let kept = "match $r isa rests-on, links (resting: $b, assumption: $a); \
                fetch { \"resting\": $b.concept-id, \"on\": $a.concept-id };";
    let kept = documents(&db, kept).await;
    assert!(
        kept.contains(&json!({ "resting": id, "on": assumed })),
        "{kept:?}"
    );
    assert_eq!(
        rows(&db, "match $e isa ending, has same-claim true;").await,
        0
    );
}

/// catches: a claim moved from one procedure to another, or onto one nobody accepted.
#[tokio::test(flavor = "multi_thread")]
async fn a_promotion_cannot_swap_or_add_a_bad_procedure() {
    let (db, _cleanup) = seeded("gecko_procedures_swapped", &walkthrough::bundle()).await;
    let way = on("[T1053.005]");
    let draft = way.replace("title: A way", "title: A way\nstatus: draft");
    let files = [
        ("d.md", rule()),
        ("p.md", way.clone()),
        ("q.md", way),
        ("r.md", draft),
    ];
    sync(&db, &files).await.expect("sync");
    let hunter = common::agent(&db, "hunter");
    let through = claimed(&hunter, Some("p")).await;
    refuses_procedure(&hunter, &through, "q", "names procedure 'p'").await;
    let plain = claimed(&hunter, None).await;
    refuses_procedure(&hunter, &plain, "r", "is a draft").await;
}

/// catches: a hidden claim shown, or given away by the row of a retired procedure, and a claim
/// that names a procedure listed as naming none.
#[tokio::test(flavor = "multi_thread")]
async fn procedures_list_the_claims_a_reader_may_see() {
    let (db, _cleanup) = seeded("gecko_procedures_visible", &walkthrough::bundle()).await;
    let files = [
        ("d.md", rule()),
        ("q.md", on("[T1053.005]")),
        ("p.md", on("[T1053.005]")),
    ];
    sync(&db, &files).await.expect("sync");
    let ann = common::agent(&db, "ann");
    let private = claimed(&ann, Some("p")).await;
    let mut team = Vec::new();
    for procedure in [Some("q"), None] {
        let mut opts = claim_opts("d", "T1053.005", procedure);
        opts.visibility = Audience::Team;
        team.push(ann.claim(opts).await.expect("a team claim").reply.belief_id);
    }

    let bob = common::as_actor(&db, "bob");
    let seen = listed(&bob, Some("T1053.005")).await;
    assert_eq!(seen["actor"], "bob");
    assert_eq!(claims_on(&seen, "p"), Vec::<&str>::new());
    assert_eq!(claims_on(&seen, "q"), [&team[0]]);
    let claim = &seen["procedures"][position(&seen, "q")]["claims"][0];
    assert_eq!(claim["logic_id"], "d", "{claim}");
    assert_eq!(claim["technique"]["attack_id"], "T1053.005", "{claim}");
    assert_eq!(claim["definition_changed"], false, "{claim}");
    assert_eq!(belief_ids(&seen["unspecified_claims"]), [&team[1]]);
    let all = listed(&bob, None).await;
    assert!(all.get("unspecified_claims").is_none(), "{all}");

    sync(&db, &files[..2]).await.expect("sync without p");
    let ann = listed(&common::as_actor(&db, "ann"), None).await;
    assert_eq!(ids(&ann), ["p", "q"]);
    assert_eq!(ann["procedures"][0]["retired"], true, "{ann}");
    assert_eq!(ann["procedures"][0]["title"], Value::Null, "{ann}");
    assert_eq!(claims_on(&ann, "p"), [&private]);
    assert_eq!(ids(&listed(&bob, None).await), ["q"]);
}

/// catches: a claim whose procedure dropped the technique, or was retired, in neither list of
/// the technique.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_stays_under_its_technique() {
    let (db, _cleanup) = seeded("gecko_procedures_dropped", &walkthrough::bundle()).await;
    let files = |technique: &str| [("d.md", rule()), ("p.md", on(technique))];
    sync(&db, &files("[T1053.005]")).await.expect("sync");
    let claim = claimed(&common::agent(&db, "hunter"), Some("p")).await;
    let hunter = common::as_actor(&db, "hunter");

    sync(&db, &files("[T1059.001]"))
        .await
        .expect("sync another technique");
    let one = listed(&hunter, Some("T1053.005")).await;
    assert_eq!(claims_on(&one, "p"), [&claim]);
    let row = &one["procedures"][0];
    assert_eq!(row["claims"][0]["definition_changed"], true, "{row}");
    assert_eq!(row["techniques"].as_array().map(Vec::len), Some(1), "{row}");
    assert_eq!(row["techniques"][0]["attack_id"], "T1059.001", "{row}");
    assert_eq!(one["unspecified_claims"], json!([]));

    sync(&db, &files("")[..1]).await.expect("sync without p");
    let one = listed(&hunter, Some("T1053.005")).await;
    assert_eq!(claims_on(&one, "p"), [&claim]);
    assert_eq!(
        ids(&listed(&hunter, Some("T1059.001")).await),
        Vec::<&str>::new()
    );
}

/// catches: a time parsed and not passed on, and documents passed off as those of the time
/// asked for.
#[tokio::test(flavor = "multi_thread")]
async fn procedures_as_of_an_earlier_time() {
    let (db, _cleanup) = seeded("gecko_procedures_as_of", &walkthrough::bundle()).await;
    let files = [("d.md", rule()), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    let session = common::agent(&db, "hunter");
    let hunter = common::as_actor(&db, "hunter");
    let before = Utc::now();
    let claim = claimed(&session, Some("p")).await;
    let between = Utc::now();
    common::end(&session, &claim).await;

    let none = Vec::<&str>::new();
    for (as_of, known_at, basis, expected) in [
        (None, None, "current", none.clone()),
        (None, Some(between), "as-recorded", vec![claim.as_str()]),
        (Some(before), None, "as-of", none),
    ] {
        let list = listed_at(&hunter, None, as_of, known_at).await;
        assert_eq!(claims_on(&list, "p"), expected, "{basis}");
        assert_eq!(list["basis"]["claims"], basis, "{list}");
        assert_eq!(list["basis"]["documents"], "current", "{list}");
        assert_eq!(list["known_at"], json!(known_at), "{list}");
        assert_eq!(list["as_of"], json!(as_of), "{list}");
    }
}

/// catches: an existing write or read broken on a database that was last synced by a version
/// without `claim-procedure`.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_without_claim_procedure_still_takes_claims() {
    let (db, _cleanup) = seeded("gecko_procedures_earlier", &walkthrough::bundle()).await;
    sync(&db, &[("d.md", rule()), ("p.md", on("[T1053.005]"))])
        .await
        .expect("sync");
    let session = common::agent(&db, "hunter");
    let hunter = common::as_actor(&db, "hunter");
    let claim = claimed(&session, None).await;
    let earlier = "undefine\n\
                   plays claim-procedure:claimed-procedure from attack-procedure;\n\
                   plays claim-procedure:procedure-claim from belief;\n\
                   claim-procedure;\nprocedure-hash;";
    let mut router = common::shared().router(db.name());
    router
        .apply_schema(earlier)
        .await
        .expect("the earlier schema");

    let detail = || async {
        let opts = DetectionOpts::default();
        hunter.cyber_detection("d", opts).await.map(drop)
    };
    claimed(&session, None).await;
    hunter.coverage_gaps().await.expect("coverage");
    hunter
        .cyber_matrix(MatrixOpts::default())
        .await
        .expect("the matrix");
    let rules = hunter.cyber_detections(DetectionOpts::default()).await;
    rules.expect("the rules");

    let through = session.claim(claim_opts("d", "T1053.005", Some("p"))).await;
    let promoted = session.promote_claim(promote_opts(&claim, None)).await;
    let procedures = hunter.cyber_procedures(ProceduresOpts::default()).await;
    for (what, result) in [
        ("a claim through p", through.map(drop)),
        ("a promotion", promoted.map(drop)),
        ("the procedures", procedures.map(drop)),
        ("a rule's detail", detail().await),
    ] {
        let envelope = result.expect_err(what).to_envelope();
        assert_eq!(
            envelope.code,
            ErrorCode::SchemaMissing,
            "{what}: {envelope:?}"
        );
    }

    db.schema_init(None).await.expect("schema-init");
    detail()
        .await
        .expect("a rule's detail, with the schema up to date");
}

/// catches: a rule listed or counted once for each procedure it claims a technique through, or
/// a technique judged otherwise because a claim on it names one.
#[tokio::test(flavor = "multi_thread")]
async fn claims_through_procedures_leave_coverage_as_it_was() {
    let (db, _cleanup) = seeded("gecko_procedures_coverage", &walkthrough::bundle()).await;
    let sensors = repo("extensions/cyber-gecko/sample-sensors.yaml");
    db.sync_sensors(&sensors, None).await.expect("sync sensors");
    let way = || on("[T1053.005]");
    let files = [("d.md", rule()), ("p.md", way()), ("q.md", way())];
    sync(&db, &files).await.expect("sync");
    let session = common::agent(&db, "hunter");
    let hunter = common::as_actor(&db, "hunter");
    let coverage = || async {
        let gaps = hunter.coverage_gaps().await.expect("coverage gaps").report;
        let blinded = hunter.blinded().await.expect("blinded").report;
        let sources = hunter.recommend_sources().await.expect("sources").report;
        json!([gaps, blinded, sources])
    };

    claimed(&session, None).await;
    let before = coverage().await;
    assert_eq!(
        before[1]["blinded_detections"].as_array().map(Vec::len),
        Some(1),
        "{before}"
    );
    claimed(&session, Some("p")).await;
    claimed(&session, Some("q")).await;
    assert_eq!(coverage().await, before);

    let json = |v: Result<Value, _>| v.expect("json");
    let matrix = hunter
        .cyber_matrix(MatrixOpts::default())
        .await
        .expect("the matrix");
    let matrix = json(serde_json::to_value(matrix));
    let cells = matrix["techniques"].as_array().expect("cells");
    let cell = cells
        .iter()
        .find(|c| c["attack_id"] == "T1053.005")
        .expect("the cell");
    assert_eq!(cell["rule_count"], 1, "{cell}");
    assert_eq!(cell["claims"].as_array().map(Vec::len), Some(3), "{cell}");

    let map = hunter
        .cyber_telemetry_map(TelemetryMapOpts::default())
        .await;
    let map = json(serde_json::to_value(map.expect("the telemetry map")));
    assert_eq!(map["rules"].as_array().map(Vec::len), Some(1), "{map}");

    let rules = hunter.cyber_detections(DetectionOpts::default()).await;
    let rules = json(serde_json::to_value(rules.expect("the rules")));
    let rows = rules["rules"].as_array().expect("rules");
    assert_eq!(rows.len(), 1, "{rules}");
    assert_eq!(
        rows[0]["techniques"].as_array().map(Vec::len),
        Some(1),
        "{rules}"
    );

    let around = hunter
        .cyber_neighborhood("d", NeighborhoodOpts::default())
        .await;
    let around = json(serde_json::to_value(around.expect("the neighborhood")));
    let edges = around["edges"].as_array().expect("edges");
    let claims = edges.iter().filter(|e| !e["claim_count"].is_null());
    assert_eq!(claims.count(), 1, "{around}");
}
