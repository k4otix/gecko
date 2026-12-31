//! What several intelligence sources say, beside ATT&CK, against live TypeDB
//! (`localhost:1729`). Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;
#[path = "../../gecko-bin/tests/common/intel.rs"]
mod stored;

use std::collections::BTreeMap;

use common::attack::{Attack, flagged, stix, technique};
use common::cyber::{documents, on, rule, runtime, seeded, sync, sync_as, sync_attack};
use common::{agent, as_actor, store};
use cyber_gecko::detect::Replacement;
use cyber_gecko::intel::Content;
use cyber_gecko::intel::convert::convert;
use cyber_gecko::intel::resolve::{
    How, Listed, Match, OnlyHere, Recognised, RetiredId, recognised, resolve,
};
use gecko_runtime::{
    Audience, ClaimOpts, Database, DetectionOpts, DetectionVerdict, DispositionOpts, ErrorCode,
    ErrorEnvelope, FindingFields, FindingOutcome, FindingsOpts, IntelSourceRow, Marking,
    MatrixOpts, NeighborhoodOpts, PrecisionOpts, PrecisionWindow, ProceduresOpts,
    RecordFindingOpts, RuntimeError, StixCatalogOpts, SyncIntelOutcome, TelemetryMapOpts,
    ThreatOpts, ThreatsOpts,
};
use serde_json::{Value, json};
use stored::rows;

/// The threats' ATT&CK, where T1212 is a technique and was once a mitigation.
fn attack() -> Attack {
    let mut attack = Attack::new();
    attack.0.extend([
        technique(20, "T1212", "Exploitation for Credential Access"),
        flagged(
            stix("course-of-action", 21, "T1212", "Old Mitigation"),
            "x_mitre_deprecated",
        ),
    ]);
    attack
}

/// The id of a source's own object, which ATT&CK does not have.
fn id(kind: &str, n: usize) -> String {
    format!("{kind}--99000000-0000-4000-8000-{n:012x}")
}

/// A source's own object that cites `attack_id`.
fn theirs(kind: &str, n: usize, attack_id: &str) -> Value {
    json!({
        "type": kind,
        "id": id(kind, n),
        "external_references": [{ "source_name": "mitre-attack", "external_id": attack_id }],
    })
}

/// An object of ATT&CK's as a source without its references repeats it.
fn repeated(attack: &Attack, attack_id: &str) -> Value {
    let object = attack.object(attack_id);
    json!({ "type": object["type"], "id": object["id"] })
}

/// A report on `named`.
fn report(n: usize, named: &[&str]) -> Value {
    json!({ "type": "report", "id": id("report", n), "object_refs": named })
}

fn file(objects: &[Value]) -> String {
    json!({ "type": "bundle", "id": id("bundle", 0), "objects": objects }).to_string()
}

fn content(objects: &[Value]) -> Content {
    convert(&file(objects)).expect("the file converts")
}

/// The concept id of each STIX object, by its STIX id.
async fn concepts(db: &Database) -> BTreeMap<String, String> {
    let tql = "match $o isa cyber-object, has stix-id $s; \
               fetch { \"stix\": $s, \"concept\": $o.concept-id };";
    let text = |v: &Value| v.as_str().expect("text").to_string();
    let rows = documents(db, tql).await;
    rows.iter()
        .map(|row| (text(&row["stix"]), text(&row["concept"])))
        .collect()
}

fn listed(ids: &[&str]) -> Listed {
    Listed {
        count: ids.len(),
        first: ids.iter().map(|id| id.to_string()).collect(),
    }
}

/// catches: a mitigation read as a technique; a retired id without its replacement.
#[tokio::test(flavor = "multi_thread")]
async fn the_order_of_matching() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_intel_order", &attack.bundle()).await;
    let concepts = concepts(&db).await;

    let old_mitigation = "course-of-action--72000000-0000-4000-8000-000000000021";
    let of = |attack_id: &str| attack.id(attack_id).as_str().expect("an id").to_string();
    // A source's object, and the STIX id, ATT&CK id, retirement and basis of what it is.
    let cases = [
        (
            repeated(&attack, "T1105"),
            of("T1105"),
            "T1105",
            false,
            How::StixId,
        ),
        (
            repeated(&attack, "T1086"),
            of("T1086"),
            "T1086",
            true,
            How::StixId,
        ),
        (
            theirs("attack-pattern", 1, "T1059.001"),
            of("T1059.001"),
            "T1059.001",
            false,
            How::AttackId,
        ),
        (
            theirs("attack-pattern", 2, "T1086"),
            of("T1086"),
            "T1086",
            true,
            How::AttackId,
        ),
        (
            theirs("attack-pattern", 3, "T1212"),
            of("T1212"),
            "T1212",
            false,
            How::AttackId,
        ),
        (
            theirs("course-of-action", 4, "T1212"),
            old_mitigation.into(),
            "T1212",
            true,
            How::AttackId,
        ),
        (
            theirs("threat-actor", 5, "G0016"),
            of("G0016"),
            "G0016",
            false,
            How::AttackId,
        ),
        (
            theirs("tool", 6, "S0154"),
            of("S0154"),
            "S0154",
            false,
            How::AttackId,
        ),
        (
            theirs("course-of-action", 7, "T1105"),
            of("T1105"),
            "T1105",
            false,
            How::OtherKind,
        ),
    ];
    let mut objects: Vec<Value> = cases.iter().map(|c| c.0.clone()).collect();
    objects.push(theirs("attack-pattern", 8, "T9999"));
    let want: BTreeMap<String, Match> = cases
        .into_iter()
        .map(|(object, stix_id, attack_id, retired, how)| {
            let matched = Match {
                concept_id: concepts[&stix_id].clone(),
                attack_id: Some(attack_id.into()),
                retired,
                replaced_by: (attack_id == "T1086").then(|| Replacement {
                    concept_id: concepts[&of("T1059.001")].clone(),
                    attack_id: "T1059.001".into(),
                }),
                how,
            };
            (object["id"].as_str().expect("an id").to_string(), matched)
        })
        .collect();

    let graph = store(db.name()).await;
    let got = resolve(&graph, &content(&objects).records).await;
    assert_eq!(got.expect("matches"), want);
}

/// catches: ids that were not matched missing from the reply.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_reply_recognises() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_intel_reply", &attack.bundle()).await;
    let unknown: Vec<String> = (0..21).map(|n| format!("T99{n:02}")).collect();
    let mut objects: Vec<Value> = unknown
        .iter()
        .enumerate()
        .map(|(n, id)| theirs("attack-pattern", 100 + n, id))
        .collect();
    let (held, missing) = (attack.id("T1021"), id("attack-pattern", 90));
    objects.extend([
        theirs("attack-pattern", 1, "T1059.001"),
        theirs("attack-pattern", 2, "T1086"),
        theirs("course-of-action", 3, "T1212"),
        theirs("course-of-action", 4, "T1105"),
        theirs("campaign", 5, "C9999"),
        json!({ "type": "threat-actor", "id": id("threat-actor", 6), "name": "APT29" }),
        json!({ "type": "malware", "id": id("malware", 7), "name": "Unheard of" }),
        report(8, &[held.as_str().expect("an id"), &missing]),
    ]);

    let graph = store(db.name()).await;
    let got = recognised(&graph, "a", &content(&objects)).await;
    let retired = |attack_id: &str, by: Option<&str>| RetiredId {
        attack_id: attack_id.into(),
        replaced_by: by.map(String::from),
    };
    // In order: the campaign's id comes first, so the last two techniques are not listed.
    let mut first = vec!["C9999".to_string()];
    first.extend(unknown[..19].iter().cloned());
    let want = Recognised {
        unknown_attack_ids: Listed { count: 22, first },
        retired_attack_ids: 2,
        retired_first: vec![retired("T1086", Some("T1059.001")), retired("T1212", None)],
        other_kind: listed(&["T1105"]),
        stubs_in_attack: 1,
        unmatched_stubs: listed(&[&missing]),
        only_here: OnlyHere {
            actors: 1,
            campaigns: 1,
            software: 1,
            techniques: 21,
        },
    };
    assert_eq!(got.expect("figures"), want);
}

/// catches: "only here" said of what another source has.
#[tokio::test(flavor = "multi_thread")]
async fn an_object_two_sources_name_is_in_neither_only_here() {
    let (db, _cleanup) = seeded("gecko_intel_only_here", &attack().bundle()).await;
    let named = |kind: &str, n: usize| json!({ "type": kind, "id": id(kind, n) });
    let first = [
        named("malware", 1),
        theirs("intrusion-set", 2, "G9001"),
        theirs("attack-pattern", 3, "T9001"),
        named("campaign", 4),
    ];
    loaded(&db, "a", &first).await;

    let second = [
        named("malware", 1),
        // The same actor by its id; not the same technique, which is a mitigation here.
        theirs("threat-actor", 12, "G9001"),
        theirs("course-of-action", 13, "T9001"),
        theirs("attack-pattern", 14, "T9002"),
    ];
    let of_second = OnlyHere {
        techniques: 1,
        ..OnlyHere::default()
    };
    let got = loaded(&db, "b", &second).await;
    assert_eq!(got.recognised.only_here, of_second);
    let of_first = OnlyHere {
        campaigns: 1,
        techniques: 1,
        ..OnlyHere::default()
    };
    let again = loaded(&db, "a", &first).await;
    assert_eq!(again.recognised.only_here, of_first);
}

/// catches: observables reported as not recognised.
#[tokio::test(flavor = "multi_thread")]
async fn only_observables_are_not_unrecognised() {
    let (db, _cleanup) = seeded("gecko_intel_observables", &attack().bundle()).await;
    let objects = [
        theirs("indicator", 1, "T9999"),
        json!({ "type": "ipv4-addr", "id": id("ipv4-addr", 2), "value": "198.51.100.1" }),
        json!({ "type": "vulnerability", "id": id("vulnerability", 3), "name": "CVE-2025-53770" }),
        theirs("attack-pattern", 4, "T9998"),
        report(5, &[&id("indicator", 6), &id("vulnerability", 7)]),
    ];
    let graph = store(db.name()).await;
    let got = recognised(&graph, "a", &content(&objects)).await;
    let want = Recognised {
        unknown_attack_ids: listed(&["T9998"]),
        only_here: OnlyHere {
            techniques: 1,
            ..OnlyHere::default()
        },
        ..Recognised::default()
    };
    assert_eq!(got.expect("figures"), want);
}

/// Loads `objects` as the source `name`.
async fn load(
    db: &Database,
    name: &str,
    objects: &[Value],
) -> Result<SyncIntelOutcome, RuntimeError> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("file.json");
    std::fs::write(&path, file(objects)).expect("write the file");
    db.sync_intel(&path, name).await
}

async fn loaded(db: &Database, name: &str, objects: &[Value]) -> SyncIntelOutcome {
    load(db, name, objects).await.expect("load a source")
}

async fn removed(db: &Database, name: &str) -> bool {
    let outcome = db.remove_intel(name).await.expect("remove a source");
    assert_eq!(
        (outcome.database.as_str(), outcome.source.as_str()),
        (db.name(), name)
    );
    outcome.retired
}

async fn listed_sources(db: &Database) -> Vec<IntelSourceRow> {
    db.intel_sources().await.expect("the sources").sources
}

async fn intel_rows(db: &Database) -> Vec<(String, Value)> {
    rows(&store(db.name()).await).await
}

/// A report that says of G0016 what ATT&CK says, and more.
fn on_apt29(attack: &Attack) -> Vec<Value> {
    let group = attack.id("G0016");
    let powershell = theirs("attack-pattern", 2, "T1059.001");
    vec![
        report(1, &[group.as_str().expect("an id"), &id("malware", 3)]),
        repeated(attack, "G0016"),
        powershell,
        json!({ "type": "vulnerability", "id": id("vulnerability", 4), "name": "CVE-2025-53770" }),
        json!({ "type": "relationship", "id": id("relationship", 5), "relationship_type": "uses",
                "source_ref": group, "target_ref": id("attack-pattern", 2) }),
    ]
}

/// A second file, which holds what the first only names.
fn on_malware(attack: &Attack) -> Vec<Value> {
    vec![
        json!({ "type": "malware", "id": id("malware", 3), "name": "Beacon" }),
        repeated(attack, "G0016"),
        theirs("attack-pattern", 6, "T9999"),
        json!({ "type": "vulnerability", "id": id("vulnerability", 7), "name": "cve-2025-53770" }),
        json!({ "type": "relationship", "id": id("relationship", 8), "relationship_type": "uses",
                "source_ref": attack.id("G0016"), "target_ref": id("attack-pattern", 6) }),
    ]
}

/// catches: a reply or a list with figures missing, zero, or of another source.
#[tokio::test(flavor = "multi_thread")]
async fn the_reply_says_what_was_kept_left_out_and_not_recognised() {
    let (db, _cleanup) = seeded("gecko_intel_says", &attack().bundle()).await;
    let nobody = id("marking-definition", 99);
    let mut labelled = report(1, &[&id("malware", 90)]);
    labelled["labels"] = json!([r#"misp-galaxy:mitre-malware="Beacon - S0154""#, "tlp:amber"]);
    let mut traffic = json!({ "type": "network-traffic", "id": id("network-traffic", 2) });
    traffic["dst_ref"] = json!(id("ipv4-addr", 3));
    traffic["object_marking_refs"] = json!([nobody]);
    let objects = [
        labelled,
        traffic,
        json!({ "type": "misp-object", "id": id("misp-object", 4) }),
        theirs("attack-pattern", 5, "T9999"),
        theirs("attack-pattern", 6, "T1086"),
        json!({ "type": "relationship", "id": id("relationship", 7), "relationship_type": "uses",
                "source_ref": id("malware", 90), "target_ref": id("attack-pattern", 5) }),
    ];
    let before = chrono::Utc::now();
    let got = loaded(&db, "a", &objects).await;
    let after = chrono::Utc::now();
    let want = SyncIntelOutcome {
        database: db.name().into(),
        source: "a".into(),
        objects_found: 6,
        records: 6,
        statements: 1,
        mentions: 2,
        left_out: [
            ("misp-object", 1),
            ("reference: dst_ref", 1),
            ("value: network-traffic", 1),
        ]
        .map(|(what, n)| (what.to_string(), n))
        .into(),
        recognised: Recognised {
            unknown_attack_ids: listed(&["T9999"]),
            retired_attack_ids: 1,
            retired_first: vec![RetiredId {
                attack_id: "T1086".into(),
                replaced_by: Some("T1059.001".into()),
            }],
            unmatched_stubs: listed(&[&id("malware", 90)]),
            only_here: OnlyHere {
                techniques: 1,
                ..OnlyHere::default()
            },
            ..Recognised::default()
        },
        marking: Some(Marking::Unknown),
        unread_markings: listed(&[&nobody]),
        result: got.result.clone(),
    };
    assert_eq!(got, want);
    assert_eq!(got.result.concepts_inserted, 1);

    let sources = listed_sources(&db).await;
    let at = sources[0].imported_at.expect("a time");
    assert!(before <= at && at <= after, "{before} {at} {after}");
    let row = IntelSourceRow {
        name: "a".into(),
        marking: Some(Marking::Unknown),
        imported_at: Some(at),
        records: 6,
        statements: 1,
        mentions: 2,
        retired: false,
    };
    assert_eq!(sources, [row]);
}

/// catches: anything stored that depends on what came first.
#[tokio::test(flavor = "multi_thread")]
async fn order_does_not_matter() {
    let attack = attack();
    let (one, _one) = seeded("gecko_intel_ab", &attack.bundle()).await;
    let (other, _other) = seeded("gecko_intel_ba", &attack.bundle()).await;
    let (a, b) = (on_apt29(&attack), on_malware(&attack));
    loaded(&one, "a", &a).await;
    let a_alone = intel_rows(&one).await;
    loaded(&one, "b", &b).await;
    loaded(&other, "b", &b).await;
    let b_alone = intel_rows(&other).await;
    loaded(&other, "a", &a).await;
    let both = intel_rows(&one).await;
    assert_eq!(both, intel_rows(&other).await);
    assert_eq!(both.len(), a_alone.len() + b_alone.len());
    assert!(!a_alone.is_empty() && !b_alone.is_empty());

    assert!(!removed(&one, "b").await);
    assert_eq!(intel_rows(&one).await, a_alone);
    assert!(!removed(&other, "a").await);
    assert_eq!(intel_rows(&other).await, b_alone);
}

/// What every read of the cyber extension answers.
async fn answers(db: &Database, rule: &str) -> BTreeMap<&'static str, Value> {
    fn json<T: serde::Serialize>(answer: Result<T, RuntimeError>) -> Value {
        serde_json::to_value(answer.expect("an answer")).expect("JSON")
    }
    let of = |attack_id: &str| ProceduresOpts {
        technique: Some(attack_id.into()),
        ..ProceduresOpts::default()
    };
    let findings = FindingsOpts {
        technique: Some("T1059.001".into()),
        ..FindingsOpts::default()
    };
    let overlay = MatrixOpts {
        overlay: Some("G0016".into()),
        ..MatrixOpts::default()
    };
    let threat = ThreatOpts {
        id: "G0016".into(),
        include_software_techniques: true,
        ..ThreatOpts::default()
    };
    let retired_too = StixCatalogOpts {
        include_retired: true,
        limit: Some(200),
        ..StixCatalogOpts::default()
    };
    let every_threat = ThreatsOpts {
        q: Some("a".into()),
        include_retired: true,
        ..ThreatsOpts::default()
    };
    let precision = PrecisionOpts {
        logic_id: rule.into(),
        window: PrecisionWindow::DEFAULT,
    };
    let group = db
        .cyber_stix(retired_too.clone())
        .await
        .expect("the catalog");
    let group = group
        .rows
        .iter()
        .find(|r| r.attack_id.as_deref() == Some("G0016"));
    let group = group.expect("G0016").concept_id.clone();
    [
        ("coverage_gaps", json(db.coverage_gaps().await)),
        ("cyber_matrix", json(db.cyber_matrix(overlay.clone()).await)),
        ("cyber_navigator", json(db.cyber_navigator(overlay).await)),
        (
            "cyber_telemetry_map",
            json(db.cyber_telemetry_map(TelemetryMapOpts::default()).await),
        ),
        ("recommend_sources", json(db.recommend_sources().await)),
        ("cyber_stix", json(db.cyber_stix(retired_too).await)),
        ("cyber_threats", json(db.cyber_threats(every_threat).await)),
        ("cyber_threat", json(db.cyber_threat(threat).await)),
        (
            "cyber_procedures",
            json(db.cyber_procedures(of("T1059.001")).await),
        ),
        ("cyber_findings", json(db.cyber_findings(findings).await)),
        (
            "cyber_detections",
            json(db.cyber_detections(DetectionOpts::default()).await),
        ),
        (
            "cyber_detection",
            json(db.cyber_detection(rule, DetectionOpts::default()).await),
        ),
        (
            "cyber_neighborhood",
            json(
                db.cyber_neighborhood(&group, NeighborhoodOpts::default())
                    .await,
            ),
        ),
        ("cyber_sensors", json(db.cyber_sensors().await)),
        ("blinded", json(db.blinded().await)),
        ("precision", json(db.precision(precision).await)),
    ]
    .into()
}

/// catches: a report's technique counted as a coverage gap.
#[tokio::test(flavor = "multi_thread")]
async fn todays_answers_do_not_change() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_intel_answers", &attack.bundle()).await;
    let documents = [("rule.md", rule()), ("way.md", on("[T1059.001]"))];
    sync(&db, &documents).await.expect("the documents");
    sync_sensors(&db).await;
    let db = as_actor(&db, "ann");
    let ann = agent(&db, "ann");
    let tool = || common::tool("test");
    let claim = ClaimOpts {
        logic_id: "rule".into(),
        technique_id: "T1059.001".into(),
        procedure_id: Some("way".into()),
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: tool(),
    };
    ann.claim(claim).await.expect("a claim");
    let finding = RecordFindingOpts {
        procedure_id: "way".into(),
        hunt_id: None,
        fields: FindingFields {
            platform: "Windows".into(),
            outcome: FindingOutcome::Observed,
            from: "2026-11-01".into(),
            to: "2026-11-30".into(),
            location: "production servers".into(),
            log_sources: vec!["WinEventLog:Security".into()],
            not_examined: None,
            inconclusive_because: None,
        },
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: tool(),
    };
    ann.record_finding(finding).await.expect("a finding");
    ann.disposition(verdict_on("rule"))
        .await
        .expect("a verdict");

    let before = answers(&db, "rule").await;
    let same = async |when: &str| {
        for (read, answer) in answers(&db, "rule").await {
            assert_eq!(answer, before[read], "{read} {when}");
        }
    };
    same("asked again").await;
    loaded(&db, "a", &on_apt29(&attack)).await;
    loaded(&db, "b", &on_malware(&attack)).await;
    same("with two sources").await;
    removed(&db, "a").await;
    removed(&db, "b").await;
    same("with both removed").await;
}

fn verdict_on(logic: &str) -> DispositionOpts {
    DispositionOpts {
        logic_id: logic.into(),
        verdict: DetectionVerdict::TruePositive,
        method: None,
        evidence: vec![],
        visibility: Audience::Private,
        source: common::tool("test"),
    }
}

/// Declares Windows, and has one sensor.
async fn sync_sensors(db: &Database) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("sensors.yaml");
    let text = "platforms: [Windows]\nsensors:\n  - name: windows-sysmon\n    \
                platforms: [Windows]\n    log_sources: [WinEventLog:Sysmon]\n";
    std::fs::write(&file, text).expect("write the sensor file");
    db.sync_sensors(&file, None).await.expect("sync sensors");
}

/// catches: either sync sweeping the other's rows.
#[tokio::test(flavor = "multi_thread")]
async fn attack_and_a_source_do_not_disturb_each_other() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_intel_apart", &attack.bundle()).await;
    let of_attack = async || {
        let tql = "match $b isa bundle, has bundle-name \"stix-sync\"; \
                   containment (container: $b, member: $c); $c isa! $t; let $type = label($t); \
                   fetch { \"id\": $c.concept-id, \"type\": $type, \"hash\": $c.file-hash };";
        let mut all: Vec<String> = documents(&db, tql)
            .await
            .iter()
            .map(Value::to_string)
            .collect();
        all.sort();
        all
    };
    let before = of_attack().await;
    assert!(before.len() > 20, "{before:?}");
    loaded(&db, "a", &on_apt29(&attack)).await;
    assert_eq!(of_attack().await, before);

    let source = intel_rows(&db).await;
    assert!(!source.is_empty());
    let mut newer = attack.bundle();
    newer = newer.replace("\"APT29\"", "\"APT 29\"");
    sync_attack(&db, &newer).await;
    assert_ne!(of_attack().await, before, "ATT&CK was synced again");
    assert_eq!(intel_rows(&db).await, source);
}

/// catches: `retired` read from a count that is 0 the second time.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_with_a_verdict_is_retired() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_intel_verdict", &attack.bundle()).await;
    loaded(&db, "a", &on_apt29(&attack)).await;
    let before = intel_rows(&db).await;
    let ann = agent(&db, "ann");
    ann.disposition(verdict_on("intel/a"))
        .await
        .expect("a verdict");

    for _ in 0..2 {
        assert!(removed(&db, "a").await);
        let [row] = &listed_sources(&db).await[..] else {
            panic!("one source");
        };
        assert_eq!(
            (row.name.as_str(), row.retired, row.marking),
            ("a", true, None)
        );
        assert_eq!((row.records, row.statements, row.mentions), (0, 0, 0));
    }
    loaded(&db, "a", &on_apt29(&attack)).await;
    assert_eq!(intel_rows(&db).await, before);
    assert!(!listed_sources(&db).await[0].retired);
}

/// catches: a wrong code, or a source nobody can remove.
#[tokio::test(flavor = "multi_thread")]
async fn refusals() {
    let attack = attack();
    let refused = |envelope: ErrorEnvelope| (envelope.code, envelope.field);
    let invalid = |field: &str| (ErrorCode::InvalidInput, Some(field.to_string()));
    async fn loading(db: &Database, name: &str, objects: &[Value]) -> ErrorEnvelope {
        load(db, name, objects)
            .await
            .expect_err("refused")
            .to_envelope()
    }
    async fn removing(db: &Database, name: &str) -> ErrorEnvelope {
        db.remove_intel(name)
            .await
            .expect_err("refused")
            .to_envelope()
    }
    async fn listing(db: &Database) -> ErrorEnvelope {
        db.intel_sources().await.expect_err("refused").to_envelope()
    }

    let missing = runtime(&["cyber"]).database(common::unique("gecko_intel_nowhere"));
    let _none = common::Cleanup(missing.name().into());
    for envelope in [
        loading(&missing, "a", &[]).await,
        removing(&missing, "a").await,
        listing(&missing).await,
    ] {
        assert_eq!(envelope.code, ErrorCode::DatabaseNotFound, "{envelope:?}");
    }
    let databases = common::shared()
        .router(missing.name())
        .list_databases()
        .await;
    assert!(
        !databases
            .expect("databases")
            .iter()
            .any(|d| d == missing.name())
    );

    let (db, _cleanup) = seeded("gecko_intel_refused", &attack.bundle()).await;
    let without = runtime(&[]).database(db.name());
    for envelope in [
        loading(&without, "a", &[]).await,
        removing(&without, "a").await,
        listing(&without).await,
    ] {
        assert_eq!(envelope.code, ErrorCode::ConfigError, "{envelope:?}");
    }

    for name in ["", "..", ".a", "a/b", "a b"] {
        assert_eq!(
            refused(loading(&db, name, &[]).await),
            invalid("source"),
            "{name}"
        );
        assert_eq!(
            refused(removing(&db, name).await),
            invalid("source"),
            "{name}"
        );
    }
    assert_eq!(removing(&db, "a").await.code, ErrorCode::NotFound);
    let not_stix = load(&db, "a", &[json!({ "type": "tool", "id": "tool--1" })]).await;
    assert_eq!(
        refused(not_stix.expect_err("refused").to_envelope()),
        invalid("file")
    );

    // Bundles of documents that have a source's name.
    sync_as(&db, "intel/a", &[("page.md", rule())])
        .await
        .expect("a document");
    let nested = tempfile::tempdir().expect("tempdir");
    std::fs::create_dir(nested.path().join("intel")).expect("a folder");
    std::fs::write(nested.path().join("bundle.json"), r#"{"name":"intel/b"}"#).expect("write");
    std::fs::write(nested.path().join("intel/b.md"), rule()).expect("write");
    db.sync_okf(nested.path())
        .await
        .expect("a document named as a source");
    for name in ["a", "b"] {
        assert_eq!(
            refused(loading(&db, name, &[]).await),
            invalid("source"),
            "{name}"
        );
        assert_eq!(
            refused(removing(&db, name).await),
            invalid("source"),
            "{name}"
        );
    }

    let (plain, _plain) = common::fresh(&runtime(&["cyber"]), "gecko_intel_plain").await;
    assert_eq!(
        refused(loading(&plain, "a", &[]).await),
        invalid("database")
    );
    // A file that is wrong too: the database is what to put right first.
    assert_eq!(
        refused(loading(&plain, "a", &[json!({ "type": "tool", "id": "tool--1" })]).await),
        invalid("database")
    );

    let core = common::unique("gecko_intel_core");
    let _core = common::Cleanup(core.clone());
    let mut router = common::shared().router(&core);
    router.ensure_database().await.expect("a database");
    let schema = gecko_engine::db::CORE_SCHEMA;
    router.apply_schema(schema).await.expect("the core schema");
    let core = runtime(&["cyber"]).database(&core);
    assert_eq!(refused(loading(&core, "a", &[]).await), invalid("database"));
    assert_eq!(removing(&core, "a").await.code, ErrorCode::SchemaMissing);
    assert_eq!(listing(&core).await.code, ErrorCode::SchemaMissing);
}

/// catches: a report loaded as coverage gaps.
#[tokio::test(flavor = "multi_thread")]
async fn sync_stix_refuses_a_report() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_intel_as_stix", &attack.bundle()).await;
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("report.json");
    std::fs::write(&path, file(&on_apt29(&attack))).expect("write the file");
    let before = concepts(&db).await;
    let envelope = db
        .sync_stix(&path, Some("other"))
        .await
        .expect_err("refused")
        .to_envelope();
    assert_eq!(envelope.code, ErrorCode::InvalidInput);
    assert!(
        envelope.message.contains("gecko sync-intel"),
        "{envelope:?}"
    );
    assert_eq!(concepts(&db).await, before);
}
