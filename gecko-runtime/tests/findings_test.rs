//! Threat hunts and what they found, against live TypeDB (`localhost:1729`) beside the
//! walkthrough's ATT&CK. Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use chrono::{Days, Utc};
use common::cyber::{
    claim, claimed, documents, hunt, on, refused, rule, seeded, sync, sync_as, walkthrough,
};
use common::cyber::{procedure, repo, sync_attack, text_of};
use gecko_runtime::{
    Audience, ClaimOpts, ConceptListOpts, Database, DetectionOpts, ErrorCode, FindingFields,
    FindingOutcome, FindingsOpts, MatrixOpts, MemSession, Method, NeighborhoodOpts,
    PlaybookListOpts, ProceduresOpts, PromoteClaimOpts, RecordFindingOpts, RecordFindingReply,
    ReviseFindingOpts, RunOpts, SensorCheck, TelemetryMapOpts,
};
use serde_json::{Value, json};

/// Every stored `hunt-procedure`, as the hunt's id and the procedure's, sorted.
async fn hunted(db: &Database) -> Vec<(String, String)> {
    let text = |v: &Value| v.as_str().expect("a string").to_string();
    let mut out: Vec<_> = documents(
        db,
        "match $r isa hunt-procedure, links (hunt: $h, hunted-procedure: $p); \
         fetch { \"hunt\": $h.concept-id, \"procedure\": $p.concept-id };",
    )
    .await
    .iter()
    .map(|d| (text(&d["hunt"]), text(&d["procedure"])))
    .collect();
    out.sort();
    out
}

fn pairs(of: &[(&str, &str)]) -> Vec<(String, String)> {
    of.iter()
        .map(|(h, p)| (h.to_string(), p.to_string()))
        .collect()
}

const SYSMON: &str = "WinEventLog:Sysmon";
const SECURITY: &str = "WinEventLog:Security";

/// A finding of the hunt `h` on `procedure`, with what its outcome requires.
fn finding(procedure: &str, outcome: FindingOutcome, log_sources: &[&str]) -> RecordFindingOpts {
    let clean = outcome == FindingOutcome::NotObserved;
    let unclear = outcome == FindingOutcome::Inconclusive;
    RecordFindingOpts {
        procedure_id: procedure.into(),
        hunt_id: Some("h".into()),
        fields: FindingFields {
            platform: "Windows".into(),
            outcome,
            from: "2026-11-01".into(),
            to: "2026-11-30".into(),
            location: "production servers".into(),
            log_sources: log_sources.iter().map(|s| s.to_string()).collect(),
            not_examined: clean.then(|| "workstations".into()),
            inconclusive_because: unclear.then(|| "the log was cut".into()),
        },
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: common::tool("cyber_record_finding"),
    }
}

async fn recorded(s: &MemSession, opts: RecordFindingOpts) -> RecordFindingReply {
    s.record_finding(opts).await.expect("a finding").reply
}

/// The refusal of a finding.
async fn refusal(s: &MemSession, opts: RecordFindingOpts) -> gecko_runtime::ErrorEnvelope {
    let what = format!("{opts:?}");
    let refused = s.record_finding(opts).await.map(|o| o.reply);
    refused.expect_err(&what).to_envelope()
}

/// A revision of `belief_id` into `new`, which names a hunt only when `hunt` does.
fn revising(belief_id: &str, hunt: Option<&str>, new: RecordFindingOpts) -> ReviseFindingOpts {
    ReviseFindingOpts {
        belief_id: belief_id.into(),
        hunt_id: hunt.map(str::to_string),
        fields: new.fields,
        method: new.method,
        confidence: new.confidence,
        evidence: new.evidence,
        visibility: None,
        reason: "looked again".into(),
        source: common::tool("cyber_revise_finding"),
    }
}

/// The refusal of a revision.
async fn revision_refusal(s: &MemSession, opts: ReviseFindingOpts) -> gecko_runtime::ErrorEnvelope {
    let what = format!("{opts:?}");
    let refused = s.revise_finding(opts).await.map(|o| o.reply);
    refused.expect_err(&what).to_envelope()
}

/// The hunts that the finding `id` is linked to.
async fn hunts_of(db: &Database, id: &str) -> Value {
    let all = stored(db).await;
    all.iter().find(|f| f["id"] == id).expect("stored")["hunts"].clone()
}

async fn sync_sensor_file(db: &Database, text: &str) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("sensors.yaml");
    std::fs::write(&file, text).expect("write the sensor file");
    db.sync_sensors(&file, None).await.expect("sync sensors");
}

/// Syncs the sample sensors: one on Windows that collects Sysmon and PowerShell, and not
/// Security.
async fn sync_sample_sensors(db: &Database) {
    let sensors = repo("extensions/cyber-gecko/sample-sensors.yaml");
    db.sync_sensors(&sensors, None).await.expect("sync sensors");
}

async fn beliefs(db: &Database) -> usize {
    common::rows(db, "match $b isa belief; select $b;").await
}

/// Every stored finding, whole, as its edges have it, with its lists sorted.
async fn stored(db: &Database) -> Vec<Value> {
    let mut all = documents(
        db,
        "match $f isa procedure-finding, links (finding: $b, examined-procedure: $p); \
         fetch { \"id\": $b.concept-id, \"procedure\": $p.concept-id, \
                 \"outcome\": $f.finding-outcome, \"platform\": $f.platform, \
                 \"from\": $f.searched-from, \"to\": $f.searched-to, \
                 \"location\": $f.searched-location, \"not_examined\": $f.not-examined, \
                 \"because\": $f.inconclusive-because, \"check\": $f.sensor-check, \
                 \"hash\": $f.procedure-hash, \
                 \"sources\": [ match $s isa finding-source, links (sourced-finding: $b), \
                                      has log-source-name $n, has log-source-key $k; \
                                fetch { \"name\": $n, \"key\": $k }; ], \
                 \"techniques\": [ match $t isa finding-technique, links (technique-finding: $b), \
                                         has finding-attack-id $a; \
                                   fetch { \"id\": $a }; ], \
                 \"hunts\": [ match $h isa finding-hunt, links (hunt-finding: $b, searching-hunt: $x); \
                              fetch { \"id\": $x.concept-id }; ] };",
    )
    .await;
    for finding in &mut all {
        for list in ["sources", "techniques", "hunts"] {
            let items = finding[list].as_array_mut().expect("a list");
            items.sort_by_key(Value::to_string);
        }
    }
    all
}

/// The walkthrough's ATT&CK without the technique `attack_id`.
fn attack_without(attack_id: &str) -> String {
    let mut attack: Value = serde_json::from_str(&walkthrough::bundle()).expect("JSON");
    let objects = attack["objects"].as_array_mut().expect("objects");
    let dropped = |o: &Value| o["external_references"][0]["external_id"] == attack_id;
    let gone = objects.iter().find(|o| dropped(o)).expect(attack_id)["id"].clone();
    objects.retain(|o| o["id"] != gone && o["source_ref"] != gone && o["target_ref"] != gone);
    attack.to_string()
}

fn by_procedure(id: &str) -> FindingsOpts {
    FindingsOpts {
        procedure: Some(id.into()),
        ..FindingsOpts::default()
    }
}

fn by_technique(id: &str) -> FindingsOpts {
    FindingsOpts {
        technique: Some(id.into()),
        ..FindingsOpts::default()
    }
}

fn by_hunt(id: &str) -> FindingsOpts {
    FindingsOpts {
        hunt: Some(id.into()),
        ..FindingsOpts::default()
    }
}

/// The findings `opts` selects, as JSON.
async fn read(db: &Database, opts: FindingsOpts) -> Value {
    let what = format!("{opts:?}");
    let out = db.cyber_findings(opts).await.expect(&what);
    serde_json::to_value(out).expect("json")
}

/// The refusal of a read.
async fn read_refusal(db: &Database, opts: FindingsOpts) -> gecko_runtime::ErrorEnvelope {
    let what = format!("{opts:?}");
    let refused = db.cyber_findings(opts).await;
    refused.expect_err(&what).to_envelope()
}

/// The belief ids of the findings in `out`, in its order.
fn listed(out: &Value) -> Vec<&str> {
    let findings = out["findings"].as_array().expect("findings");
    let ids = findings.iter().map(|f| f["belief_id"].as_str());
    ids.map(|id| id.expect("an id")).collect()
}

/// The procedures in `out` without a finding, each with its platforms.
fn lacking(out: &Value) -> Value {
    let lacking = out["without_findings"].as_array().expect("a list");
    let pair = |w: &Value| json!([w["concept_id"], w["platforms"]]);
    lacking.iter().map(pair).collect()
}

/// Every concept's id and file hash, sorted.
async fn concepts(db: &Database) -> Vec<String> {
    let all = "match $c isa concept, has concept-id $i; \
               fetch { \"id\": $i, \"hash\": $c.file-hash, \"retired\": $c.retired-at };";
    let mut out: Vec<_> = documents(db, all)
        .await
        .iter()
        .map(Value::to_string)
        .collect();
    out.sort();
    out
}

/// catches: a first sync refused because the graph lacks the procedure, a stale link kept,
/// and links that pile up.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_syncs_with_its_procedures() {
    let (db, _cleanup) = seeded("gecko_hunts_synced", &walkthrough::bundle()).await;
    let files = |listed: &str| {
        [
            ("h.md", hunt(listed)),
            ("p.md", on("[T1053.005]")),
            ("q.md", on("[T1059.001]")),
        ]
    };
    for _ in 0..2 {
        sync(&db, &files("[p, ' p ']")).await.expect("sync");
        assert_eq!(hunted(&db).await, pairs(&[("h", "p")]));
    }
    let stored = documents(
        &db,
        "match $h isa threat-hunt; fetch { \"id\": $h.concept-id, \"of\": $h.hunt-hypothesis };",
    )
    .await;
    let expected = serde_json::json!({ "id": "h", "of": "Someone persists this way" });
    assert_eq!(stored, [expected]);

    sync(&db, &files("[p, q]")).await.expect("sync with q too");
    assert_eq!(hunted(&db).await, pairs(&[("h", "p"), ("h", "q")]));
    sync(&db, &files("[q]")).await.expect("sync without p");
    assert_eq!(hunted(&db).await, pairs(&[("h", "q")]));
}

/// catches: a filter on the type as the file spells it, one that takes subtypes in, or one
/// that drops another filter.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_is_listed_however_its_file_spells_the_type() {
    let (db, _cleanup) = seeded("gecko_hunts_listed", &walkthrough::bundle()).await;
    let cased = hunt("[p]").replace("type: threat-hunt", "type: Threat-Hunt");
    assert!(cased.contains("Threat-Hunt"), "{cased}");
    let files = [
        ("cased.md", cased),
        ("d.md", rule()),
        ("p.md", on("[T1053.005]")),
        ("plain.md", hunt("[p]")),
    ];
    sync(&db, &files).await.expect("sync");
    let typed = |entity_type: &str, q: Option<&str>| ConceptListOpts {
        entity_type: Some(entity_type.into()),
        q: q.map(String::from),
        ..ConceptListOpts::default()
    };
    for (opts, expected) in [
        (typed("threat-hunt", None), &["cased", "plain"][..]),
        (typed("threat-hunt", Some("CASED")), &["cased"]),
        (typed("Threat-Hunt", None), &[]),
        (typed("no-such-type", None), &[]),
        (typed("concept", None), &["d"]),
    ] {
        let said = format!("{opts:?}");
        let out = db.concept_list(opts).await.expect("a list");
        let ids: Vec<&str> = out.concepts.iter().map(|c| c.concept_id.as_str()).collect();
        assert_eq!(ids, expected, "{said}");
    }
}

/// catches: a hunt accepted that lists a procedure whose file is gone, or another document;
/// and a refused bundle half-written.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_on_a_missing_procedure_is_refused() {
    let (db, _cleanup) = seeded("gecko_hunts_refused", &walkthrough::bundle()).await;
    let ways = [("d.md", rule()), ("gone.md", on("[T1053.005]"))];
    sync(&db, &ways).await.expect("sync");
    let through_gone = ClaimOpts {
        logic_id: "d".into(),
        technique_id: "T1053.005".into(),
        procedure_id: Some("gone".into()),
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: common::tool("cyber_claim"),
    };
    let hunter = common::agent(&db, "hunter");
    hunter.claim(through_gone).await.expect("a claim");
    sync(&db, &ways[..1]).await.expect("sync without `gone`");
    let good = [("h.md", hunt("[mine]")), ("mine.md", on("[T1053.005]"))];
    sync_as(&db, "hunts", &good).await.expect("a good hunt");

    let before = concepts(&db).await;
    let own = || ("mine.md", on("[T1053.005]"));
    for (files, message) in [
        (
            vec![("h.md", hunt("[r]")), ("r.md", rule()), own()],
            "h.md: `procedures`: 'r' is not an attack-procedure",
        ),
        (
            vec![("h.md", hunt("[mine, absent]")), own()],
            "h.md: `procedures`: no procedure 'absent' in this bundle or in another one of this \
             database",
        ),
        (
            vec![("h.md", hunt("[mine]"))],
            "h.md: `procedures`: no procedure 'mine' in this bundle or in another one of this \
             database",
        ),
        (
            vec![("h.md", hunt("[d]")), own()],
            "h.md: `procedures`: 'd' is not an attack-procedure in bundle 'ways'; if its file now \
             says so, sync that bundle first",
        ),
        (
            vec![("h.md", hunt("[gone]")), own()],
            "h.md: `procedures`: 'gone' is retired: its file is gone from bundle 'ways'",
        ),
    ] {
        let envelope = refused(sync_as(&db, "hunts", &files).await);
        assert_eq!(envelope.message, message);
        assert_eq!(concepts(&db).await, before, "{message}");
    }
}

/// catches: links across bundles refused, or lost without a word.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_lists_a_procedure_of_another_bundle() {
    let (db, _cleanup) = seeded("gecko_hunts_across", &walkthrough::bundle()).await;
    let ways = [("p.md", on("[T1053.005]"))];
    let hunts = [("h.md", hunt("[p]"))];
    sync(&db, &ways).await.expect("sync the procedures");
    sync_as(&db, "hunts", &hunts).await.expect("sync the hunts");
    assert_eq!(hunted(&db).await, pairs(&[("h", "p")]));

    sync(&db, &[("p.md", rule())]).await.expect("retype p");
    assert_eq!(hunted(&db).await, pairs(&[]));
    let envelope = refused(sync_as(&db, "hunts", &hunts).await);
    assert!(
        envelope.message.contains("sync that bundle first"),
        "{envelope:?}"
    );

    sync(&db, &ways).await.expect("p is a procedure again");
    let hunter = common::agent(&db, "hunter");
    let stale = finding("p", FindingOutcome::NotObserved, &["WinEventLog:Security"]);
    let envelope = refusal(&hunter, stale.clone()).await;
    let again = "sync the hunt's bundle again";
    assert!(envelope.message.contains(again), "{envelope:?}");

    sync_as(&db, "hunts", &hunts)
        .await
        .expect("sync the hunts again");
    assert_eq!(hunted(&db).await, pairs(&[("h", "p")]));
    recorded(&hunter, stale).await;
}

/// catches: a hunt left out of the playbook reads for being a subtype.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_with_a_program_runs() {
    let (db, _cleanup) = seeded("gecko_hunts_run", &walkthrough::bundle()).await;
    let program = hunt("[p]").replace("title: A search", "title: A search\nengine: quickjs")
        + "\n```javascript\n({ looked: true })\n```\n";
    let files = [("h.md", program), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    assert_eq!(hunted(&db).await, pairs(&[("h", "p")]));
    let run = db
        .run_playbook("h", RunOpts::cli(false))
        .await
        .expect("run");
    assert_eq!(run.execution.output["looked"], true);
    let listed = db
        .playbook_list(PlaybookListOpts::default())
        .await
        .expect("list");
    let ids: Vec<_> = listed.playbooks.iter().map(|p| &p.concept_id).collect();
    assert_eq!(ids, ["h"]);
}

/// catches: a field parsed and not stored, and a text that is not the belief's.
#[tokio::test(flavor = "multi_thread")]
async fn a_finding_keeps_every_field() {
    let (db, _cleanup) = seeded("gecko_findings_stored", &walkthrough::bundle()).await;
    sync_sample_sensors(&db).await;
    let way = procedure(
        "[T1059.001, T1053.005]",
        "[Windows, Linux]",
        "[WinEventLog:Sysmon, WinEventLog:Security, WinEventLog:PowerShell]",
    );
    sync(&db, &[("h.md", hunt("[p]")), ("p.md", way)])
        .await
        .expect("sync");
    let session = common::agent(&db, "hunter");
    let mut opts = finding(
        "p",
        FindingOutcome::NotObserved,
        &[SYSMON, SECURITY, "WINEVENTLOG:sysmon"],
    );
    opts.fields.from = "2026-11-01T02:00:00+02:00".into();
    let reply = recorded(&session, opts).await;
    assert_eq!(reply.sensor_check, Some(SensorCheck::Collected));
    assert_eq!(
        reply.text,
        "Not observed: A way (p, T1053.005, T1059.001) on Windows, production servers, 2026-11-01 \
         to 2026-11-30, in WinEventLog:Sysmon, WinEventLog:Security. Not examined: workstations. \
         Not searched, though it can show this: WinEventLog:PowerShell. Other platforms of this \
         procedure, not covered here: Linux. No sensor is listed as collecting: \
         WinEventLog:Security."
    );
    assert_eq!(text_of(&db, &reply.belief_id).await, reply.text);

    let hash = "match $p isa attack-procedure; fetch { \"hash\": $p.definition-hash };";
    let hash = documents(&db, hash).await[0]["hash"].clone();
    assert_eq!(
        stored(&db).await,
        [json!({
            "id": reply.belief_id, "procedure": "p", "outcome": "not-observed",
            "platform": "Windows",
            "from": "2026-11-01T00:00:00.000000000", "to": "2026-11-30T23:59:59.999000000",
            "location": "production servers", "not_examined": "workstations", "because": null,
            "check": "collected", "hash": hash,
            "sources": [
                { "name": SECURITY, "key": "wineventlog:security" },
                { "name": SYSMON, "key": "wineventlog:sysmon" },
            ],
            "techniques": [{ "id": "T1053.005" }, { "id": "T1059.001" }],
            "hunts": [{ "id": "h" }],
        })]
    );
}

/// catches: a clean finding that could not have seen the behavior, or that no hunt set out
/// to make; and a sighting refused for lacking either.
#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_said_is_refused() {
    use FindingOutcome::{Inconclusive, NotObserved, Observed};
    let (db, _cleanup) = seeded("gecko_findings_refused", &walkthrough::bundle()).await;
    sync_sample_sensors(&db).await;
    let way = || {
        procedure(
            "[T1053.005]",
            "[Windows]",
            "[WinEventLog:Sysmon, WinEventLog:Security]",
        )
    };
    let status = |s: &str| way().replace("title: A way", &format!("title: A way\nstatus: {s}"));
    let lists_all = "[p, draft, old, gone, lost]";
    let files = [
        ("d.md", rule()),
        ("h.md", hunt(lists_all)),
        ("p.md", way()),
        ("q.md", way()),
        ("draft.md", status("draft")),
        ("old.md", status("Deprecated")),
        ("lost.md", on("[T1059.001]")),
        ("gone.md", way()),
        ("past.md", hunt("[p]")),
    ];
    sync(&db, &files).await.expect("sync");
    let session = common::agent(&db, "hunter");
    // What a belief refers to is retired, not deleted, once its file is gone.
    let mut last = finding("gone", Observed, &[SYSMON]);
    last.hunt_id = Some("past".into());
    recorded(&session, last).await;
    let mut kept = files[..7].to_vec();
    kept[1].1 = hunt("[p, draft, old, lost]");
    sync(&db, &kept).await.expect("sync without two files");
    // ATT&CK drops the one technique that `lost` is linked to.
    sync_attack(&db, &attack_without("T1059.001")).await;

    type Edit = fn(&mut RecordFindingOpts);
    let (invalid, missing) = (ErrorCode::InvalidInput, ErrorCode::NotFound);
    let cases: Vec<(FindingOutcome, Edit, ErrorCode, &str, &str)> = vec![
        (
            Observed,
            |f| f.procedure_id = "absent".into(),
            missing,
            "",
            "no procedure 'absent'",
        ),
        (
            Observed,
            |f| f.procedure_id = "d".into(),
            missing,
            "",
            "no procedure 'd'",
        ),
        (
            Observed,
            |f| f.procedure_id = "gone".into(),
            invalid,
            "procedure_id",
            "is retired",
        ),
        (
            Observed,
            |f| f.procedure_id = "draft".into(),
            invalid,
            "procedure_id",
            "is a draft",
        ),
        (
            Observed,
            |f| f.procedure_id = "old".into(),
            invalid,
            "procedure_id",
            "is deprecated",
        ),
        (
            Observed,
            |f| f.procedure_id = "lost".into(),
            invalid,
            "procedure_id",
            "is linked to no technique; sync its bundle again",
        ),
        (
            Observed,
            |f| f.fields.platform = "windows".into(),
            invalid,
            "platform",
            "spelled 'Windows'",
        ),
        (
            Observed,
            |f| f.fields.platform = "macOS".into(),
            invalid,
            "platform",
            "it lists 'Windows'",
        ),
        (
            NotObserved,
            |f| f.hunt_id = None,
            invalid,
            "hunt_id",
            "needs a hunt",
        ),
        (
            Inconclusive,
            |f| f.hunt_id = None,
            invalid,
            "hunt_id",
            "needs a hunt",
        ),
        (
            Observed,
            |f| f.hunt_id = Some("absent".into()),
            missing,
            "",
            "no hunt 'absent'",
        ),
        (
            NotObserved,
            |f| f.hunt_id = Some("d".into()),
            missing,
            "",
            "Sync its bundle first",
        ),
        (
            Observed,
            |f| f.hunt_id = Some("past".into()),
            invalid,
            "hunt_id",
            "is retired",
        ),
        (
            Inconclusive,
            |f| f.procedure_id = "q".into(),
            invalid,
            "hunt_id",
            "hunt 'h' does not list procedure 'q'; it lists 'draft', 'lost', 'old', 'p'. If its \
             file lists 'q', sync the hunt's bundle again",
        ),
        (
            NotObserved,
            |f| f.procedure_id = "q".into(),
            invalid,
            "hunt_id",
            "does not list",
        ),
        (
            NotObserved,
            |f| f.fields.log_sources = vec!["WinEventLog:PowerShell".into()],
            invalid,
            "log_sources",
            "WinEventLog:Security, WinEventLog:Sysmon",
        ),
        (
            NotObserved,
            |f| f.fields.log_sources = vec!["wineventlog:security".into()],
            invalid,
            "log_sources",
            "the sensor file declares Windows, and no live sensor there collects \
             WinEventLog:Security. Record it as inconclusive, or correct the file",
        ),
        (
            NotObserved,
            |f| f.fields.to = "2999-01-01".into(),
            invalid,
            "to",
            "still to come",
        ),
        (
            NotObserved,
            |f| f.confidence = 1.5,
            invalid,
            "confidence",
            "confidence",
        ),
        (
            NotObserved,
            |f| f.procedure_id = " ".into(),
            invalid,
            "procedure_id",
            "blank",
        ),
        (
            NotObserved,
            |f| f.hunt_id = Some(" ".into()),
            invalid,
            "hunt_id",
            "blank",
        ),
    ];
    let before = beliefs(&db).await;
    for (outcome, edit, code, field, part) in cases {
        let mut opts = finding("p", outcome, &[SYSMON]);
        edit(&mut opts);
        let envelope = refusal(&session, opts).await;
        assert_eq!(envelope.code, code, "{part}: {envelope:?}");
        assert!(envelope.message.contains(part), "{part}: {envelope:?}");
        if code == invalid {
            assert_eq!(envelope.field.as_deref(), Some(field), "{envelope:?}");
        }
    }
    assert_eq!(beliefs(&db).await, before);

    // What was seen was seen, whatever a hunt set out to find or the sensors collect.
    for (procedure, hunt, source) in [
        ("p", None, SYSMON),
        ("q", Some("h"), SYSMON),
        ("p", Some("h"), "WinEventLog:PowerShell"),
        ("p", Some("h"), SECURITY),
    ] {
        let mut opts = finding(procedure, Observed, &[source]);
        opts.hunt_id = hunt.map(str::to_string);
        assert_eq!(recorded(&session, opts).await.sensor_check, None);
    }
    // One that can say nothing needs its hunt, and no sensor.
    let unclear = finding("p", Inconclusive, &[SECURITY]);
    assert_eq!(recorded(&session, unclear).await.sensor_check, None);
}

/// catches: a clean finding refused where the sensor file is silent, or accepted without the
/// mark.
#[tokio::test(flavor = "multi_thread")]
async fn a_clean_finding_says_it_was_not_checked() {
    let (db, _cleanup) = seeded("gecko_findings_unchecked", &walkthrough::bundle()).await;
    let files = [("h.md", hunt("[p]")), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    let session = common::agent(&db, "hunter");
    // The fixture's analytics are all on Windows, and `Linux` is a platform no more than that.
    for (sensors, check, words) in [
        (None, SensorCheck::NoSensorFile, "there is no sensor file"),
        (
            Some("platforms: [Linux]\nsensors: []\n"),
            SensorCheck::PlatformNotDeclared,
            "the sensor file does not declare Windows",
        ),
        (
            Some(
                "platforms: [Windows]\nsensors:\n  - name: edr\n    platforms: [Windows]\n    \
                 components: [Process Creation]\n",
            ),
            SensorCheck::ComponentsDeclared,
            "a sensor on Windows declares data components, not log sources",
        ),
    ] {
        if let Some(text) = sensors {
            sync_sensor_file(&db, text).await;
        }
        let clean = finding("p", FindingOutcome::NotObserved, &[SECURITY]);
        let reply = recorded(&session, clean).await;
        assert_eq!(reply.sensor_check, Some(check));
        let mark = format!(" Not checked against sensors: {words}.");
        assert!(reply.text.ends_with(&mark), "{}", reply.text);
        let all = stored(&db).await;
        let kept = all.iter().find(|f| f["id"] == reply.belief_id);
        assert_eq!(kept.expect("stored")["check"], check.as_str());
    }
}

/// catches: an agent's finding with a person's tier, and a person's without a method.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_names_no_method() {
    let (db, _cleanup) = seeded("gecko_findings_method", &walkthrough::bundle()).await;
    let cites = "---\ntype: playbook\ntitle: Cite\nengine: quickjs\n\
                 scopes: [cyber-gecko:procedures, cyber-gecko:record_finding, mem:observations]\n\
                 ---\n```javascript\n\
                 gecko.callExtension(\"cyber-gecko\", \"procedures\", {});\n\
                 const seen = mem.observations()[0].id;\n\
                 gecko.callExtension(\"cyber-gecko\", \"record_finding\", { procedure_id: \"p\", \
                 platform: \"Windows\", outcome: \"observed\", from: \"2026-11-01\", \
                 to: \"2026-11-30\", location: \"servers\", \
                 log_sources: [\"WinEventLog:Security\"], confidence: 0.9, evidence: [seen] })\n\
                 ```\n";
    let files = [("cites.md", cites.to_string()), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    let sighting = |method| {
        let mut opts = finding("p", FindingOutcome::Observed, &[SECURITY]);
        opts.hunt_id = None;
        opts.method = method;
        opts
    };
    let method_of = |id: String| {
        let db = db.clone();
        async move {
            let all =
                "match $b isa belief; fetch { \"id\": $b.concept-id, \"method\": $b.method };";
            let all = documents(&db, all).await;
            all.iter().find(|b| b["id"] == id.as_str()).expect("stored")["method"].clone()
        }
    };

    let agent = common::agent(&db, "bot");
    let named = refusal(&agent, sighting(Some(Method::HumanAssertion))).await;
    assert_eq!(named.field.as_deref(), Some("method"), "{named:?}");
    let person = common::person(&db, "ann");
    let unnamed = refusal(&person, sighting(None)).await;
    assert_eq!(unnamed.field.as_deref(), Some("method"), "{unnamed:?}");

    let said = recorded(&person, sighting(Some(Method::HumanAssertion))).await;
    assert_eq!(method_of(said.belief_id).await, "human-assertion");
    let guessed = recorded(&agent, sighting(None)).await;
    assert_eq!(method_of(guessed.belief_id).await, "llm-synthesis");
    let run = db
        .run_playbook("cites", RunOpts::cli(false))
        .await
        .expect("run");
    let id = run.execution.output["belief_id"].as_str().expect("an id");
    assert_eq!(method_of(id.to_string()).await, "external-tool");
}

/// catches: a revision that loses a log source or the procedure, or that takes the present
/// definition for the one that was searched for.
#[tokio::test(flavor = "multi_thread")]
async fn a_revised_finding_keeps_what_it_was_about() {
    let (db, _cleanup) = seeded("gecko_findings_revised", &walkthrough::bundle()).await;
    let way = |techniques| {
        let visible_in = "[WinEventLog:Sysmon, WinEventLog:Security]";
        procedure(techniques, "[Windows]", visible_in)
    };
    let files = |p: String| [("d.md", rule()), ("h.md", hunt("[p]")), ("p.md", p)];
    sync(&db, &files(way("[T1053.005]"))).await.expect("sync");
    let session = common::agent(&db, "hunter");
    let clean = finding("p", FindingOutcome::NotObserved, &[SYSMON, SECURITY]);
    let old = recorded(&session, clean).await.belief_id;
    let assumed = common::assert(&session, "Auditing is on", &[]).await;
    common::rests_on(&session, &old, &assumed).await;
    let claim = ClaimOpts {
        logic_id: "d".into(),
        technique_id: "T1053.005".into(),
        procedure_id: Some("p".into()),
        method: None,
        confidence: 0.8,
        evidence: vec![old.clone()],
        visibility: Audience::Private,
        source: common::tool("cyber_claim"),
    };
    let claim = session.claim(claim).await.expect("a claim").reply.belief_id;
    let before = stored(&db).await;

    let changed = way("[T1053.005, T1059.001]")
        .replace("What it does.", "What it does now.")
        .replace("title: A way", "title: A better way\nstatus: draft");
    sync(&db, &files(changed)).await.expect("sync a change");
    let seen = finding("p", FindingOutcome::Observed, &[SYSMON]);
    let outcome = session.revise_finding(revising(&old, None, seen)).await;
    let reply = outcome.expect("a revision").reply;
    assert_eq!(reply.replaced, old);
    assert_eq!(reply.sensor_check, None);
    assert_eq!(
        reply.text,
        "Observed: A better way (p, T1053.005) on Windows, production servers, 2026-11-01 to \
         2026-11-30, in WinEventLog:Sysmon. Not searched, though it can show this: \
         WinEventLog:Security."
    );
    assert_eq!(text_of(&db, &reply.belief_id).await, reply.text);

    let all = stored(&db).await;
    let of = |id: &str| all.iter().find(|f| f["id"] == id).expect("stored").clone();
    assert_eq!(of(&old), before[0]);
    let mut expected = before[0].clone();
    for (field, value) in [
        ("id", json!(reply.belief_id)),
        ("outcome", json!("observed")),
        ("not_examined", Value::Null),
        ("check", Value::Null),
        (
            "sources",
            json!([{ "name": SYSMON, "key": "wineventlog:sysmon" }]),
        ),
    ] {
        expected[field] = value;
    }
    assert_eq!(of(&reply.belief_id), expected);

    let rests = "match $r isa rests-on, links (resting: $b, assumption: $a); \
                 fetch { \"resting\": $b.concept-id, \"on\": $a.concept-id };";
    let kept = json!({ "resting": reply.belief_id, "on": assumed });
    assert!(documents(&db, rests).await.contains(&kept));
    let undermined = serde_json::to_value(&reply.undermined).expect("json");
    let listed = undermined["undermined"].as_array().expect("a list");
    let ids: Vec<_> = listed.iter().map(|u| u["id"].clone()).collect();
    assert_eq!(ids, [json!(claim)], "{undermined}");
    assert!(!common::holds(&session, &old).await);
}

/// catches: a clean finding without a hunt, by way of a revision.
#[tokio::test(flavor = "multi_thread")]
async fn a_sighting_becomes_clean_only_with_a_hunt() {
    use FindingOutcome::{Inconclusive, NotObserved, Observed};
    let (db, _cleanup) = seeded("gecko_findings_cleaned", &walkthrough::bundle()).await;
    let files = |h: &str| {
        [
            ("h.md", hunt(h)),
            ("other.md", hunt("[p, q]")),
            ("p.md", on("[T1053.005]")),
            ("q.md", on("[T1053.005]")),
        ]
    };
    sync(&db, &files("[p]")).await.expect("sync");
    let session = common::agent(&db, "hunter");
    let mut seen = finding("p", Observed, &[SECURITY]);
    seen.hunt_id = None;
    let old = recorded(&session, seen).await.belief_id;
    let to = |outcome| finding("p", outcome, &[SECURITY]);
    for outcome in [NotObserved, Inconclusive] {
        let envelope = revision_refusal(&session, revising(&old, None, to(outcome))).await;
        assert_eq!(envelope.field.as_deref(), Some("hunt_id"), "{envelope:?}");
    }
    let absent = revising(&old, Some("absent"), to(Observed));
    let envelope = revision_refusal(&session, absent).await;
    assert_eq!(envelope.code, ErrorCode::NotFound, "{envelope:?}");

    let revised = |id: &str, hunt: Option<&str>, outcome| {
        let session = &session;
        let opts = revising(id, hunt, to(outcome));
        async move {
            session
                .revise_finding(opts)
                .await
                .expect("a revision")
                .reply
        }
    };
    let one = json!([{ "id": "h" }]);
    let clean = revised(&old, Some("h"), NotObserved).await;
    assert_eq!(clean.sensor_check, Some(SensorCheck::NoSensorFile));
    let mut current = clean.belief_id;
    assert_eq!(hunts_of(&db, &current).await, one);

    let swapped = revising(&current, Some("other"), to(NotObserved));
    let envelope = revision_refusal(&session, swapped).await;
    assert_eq!(envelope.field.as_deref(), Some("hunt_id"), "{envelope:?}");
    assert!(envelope.message.contains("hunt 'h'"), "{envelope:?}");
    // Its own hunt, named or not, is kept, and linked once.
    for named in [Some("h"), None] {
        current = revised(&current, named, Inconclusive).await.belief_id;
        assert_eq!(hunts_of(&db, &current).await, one, "{named:?}");
    }

    // A hunt that dropped the procedure, or is gone, bears out no clean finding, and leaves
    // a sighting alone.
    for (files, part) in [
        (files("[q]").to_vec(), "does not list procedure 'p'"),
        (files("[p]")[1..].to_vec(), "hunt 'h' is retired"),
    ] {
        sync(&db, &files).await.expect(part);
        let clean = revising(&current, None, to(NotObserved));
        let envelope = revision_refusal(&session, clean).await;
        assert_eq!(envelope.field.as_deref(), Some("hunt_id"), "{envelope:?}");
        assert!(envelope.message.contains(part), "{envelope:?}");
        for named in [Some("h"), None] {
            current = revised(&current, named, Observed).await.belief_id;
            assert_eq!(hunts_of(&db, &current).await, one, "{part}: {named:?}");
        }
    }
}

/// catches: a hunt that nobody accepted bearing out a finding, new or revised; a retired one
/// added by a revision; and a finding that cannot be corrected once its hunt is a draft again.
#[tokio::test(flavor = "multi_thread")]
async fn a_draft_hunt_makes_no_new_finding() {
    use FindingOutcome::{Inconclusive, NotObserved, Observed};
    let (db, _cleanup) = seeded("gecko_findings_draft_hunt", &walkthrough::bundle()).await;
    let draft = hunt("[p]").replace("title: A search", "title: A search\nstatus: Draft");
    assert!(draft.contains("status: Draft"));
    let files = |h: &str| {
        [
            ("h.md", h.to_string()),
            ("p.md", on("[T1053.005]")),
            ("gone.md", hunt("[p]")),
        ]
    };
    sync(&db, &files(&draft)).await.expect("sync");
    let session = common::agent(&db, "hunter");
    let of = |outcome| finding("p", outcome, &[SECURITY]);
    // A finding refers to `gone`, so a sync without its file retires it.
    let mut of_gone = of(Observed);
    of_gone.hunt_id = Some("gone".into());
    recorded(&session, of_gone).await;
    sync(&db, &files(&draft)[..2])
        .await
        .expect("sync without `gone`");
    let mut alone = of(Observed);
    alone.hunt_id = None;
    let alone = recorded(&session, alone).await.belief_id;

    let before = beliefs(&db).await;
    let mut refused = Vec::new();
    for outcome in [Observed, NotObserved, Inconclusive] {
        refused.push((refusal(&session, of(outcome)).await, "is a draft"));
        for (hunt, why) in [("h", "is a draft"), ("gone", "is retired")] {
            let given = revising(&alone, Some(hunt), of(outcome));
            refused.push((revision_refusal(&session, given).await, why));
        }
    }
    for (envelope, why) in refused {
        assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
        assert_eq!(envelope.field.as_deref(), Some("hunt_id"), "{envelope:?}");
        assert!(envelope.message.contains(why), "{envelope:?}");
    }
    assert_eq!(beliefs(&db).await, before);

    sync(&db, &files(&hunt("[p]"))[..2]).await.expect("accept");
    let clean = recorded(&session, of(NotObserved)).await.belief_id;
    sync(&db, &files(&draft)[..2]).await.expect("a draft again");
    let corrected = revising(&clean, None, of(Inconclusive));
    let corrected = session.revise_finding(corrected).await;
    let id = corrected.expect("a revision").reply.belief_id;
    assert_eq!(hunts_of(&db, &id).await, json!([{ "id": "h" }]));
}

/// catches: a hidden finding given away by the words of a refusal, and an agent that takes
/// back what a person found.
#[tokio::test(flavor = "multi_thread")]
async fn a_finding_that_cannot_be_revised() {
    let (db, _cleanup) = seeded("gecko_findings_fixed", &walkthrough::bundle()).await;
    let files = [
        ("h.md", hunt("[p]")),
        ("p.md", on("[T1053.005]")),
        ("gone.md", on("[T1053.005]")),
    ];
    sync(&db, &files).await.expect("sync");
    let seen = |procedure| finding(procedure, FindingOutcome::Observed, &[SECURITY]);
    let ann = common::person(&db, "ann");
    let bot = common::agent(&db, "bot");
    let mut persons = seen("p");
    persons.method = Some(Method::HumanAssertion);
    let hidden = recorded(&ann, persons.clone()).await.belief_id;
    persons.visibility = Audience::Team;
    let persons = recorded(&ann, persons).await.belief_id;
    let plain = common::assert(&bot, "a plain belief", &[]).await;
    let ended = recorded(&bot, seen("p")).await.belief_id;
    common::end(&bot, &ended).await;
    let stale = recorded(&bot, seen("gone")).await.belief_id;
    let good = recorded(&bot, seen("p")).await.belief_id;
    sync(&db, &files[..2]).await.expect("sync without `gone`");

    let before = beliefs(&db).await;
    let mut absent = Vec::new();
    for id in ["mem/bel/absent", &hidden, &plain] {
        let envelope = revision_refusal(&bot, revising(id, None, seen("p"))).await;
        assert_eq!(envelope.code, ErrorCode::NotFound, "{envelope:?}");
        absent.push(common::shape(envelope, id));
    }
    assert_eq!(absent[0], absent[1]);
    assert_eq!(absent[0], absent[2]);

    let envelope = revision_refusal(&bot, revising(&persons, None, seen("p"))).await;
    assert_eq!(
        envelope.code,
        ErrorCode::EntrenchmentViolation,
        "{envelope:?}"
    );
    let envelope = revision_refusal(&bot, revising(&ended, None, seen("p"))).await;
    assert_eq!(envelope.field.as_deref(), Some("belief_id"), "{envelope:?}");
    let envelope = revision_refusal(&bot, revising(&stale, None, seen("gone"))).await;
    assert_eq!(envelope.field.as_deref(), Some("belief_id"), "{envelope:?}");
    for part in ["procedure 'gone' is retired", "mem.end"] {
        assert!(envelope.message.contains(part), "{envelope:?}");
    }
    let mut blank = revising(&good, None, seen("p"));
    blank.reason = " ".into();
    let envelope = revision_refusal(&bot, blank).await;
    assert_eq!(envelope.field.as_deref(), Some("reason"), "{envelope:?}");
    assert_eq!(beliefs(&db).await, before);
}

/// catches: a filter ignored, a field that shows another's value, and a gap left out.
#[tokio::test(flavor = "multi_thread")]
async fn findings_are_read_by_one_filter() {
    use FindingOutcome::{Inconclusive, NotObserved, Observed};
    let (db, _cleanup) = seeded("gecko_findings_read", &walkthrough::bundle()).await;
    let seen_in = "[WinEventLog:Security]";
    let way = |techniques, platforms| procedure(techniques, platforms, seen_in);
    let r = way("[T1053.005]", "[macOS, Windows]")
        .replace("title: A way", "title: Another way\nstatus: draft");
    let files = [
        ("h.md", hunt("[p, q, r]")),
        ("k.md", hunt("[q]")),
        ("p.md", way("[T1053.005]", "[Windows, Linux]")),
        ("q.md", way("[T1053.005, T1059.001]", "[Windows]")),
        ("r.md", r),
    ];
    sync(&db, &files).await.expect("sync");
    let hunter = common::as_actor(&db, "hunter");
    let session = common::agent(&db, "hunter");
    let clean = finding("p", NotObserved, &[SYSMON, SECURITY]);
    let clean = recorded(&session, clean).await;
    let mut later = finding("p", Observed, &[SECURITY]);
    later.hunt_id = None;
    later.fields.platform = "Linux".into();
    later.fields.to = "2026-12-05".into();
    let later = recorded(&session, later).await.belief_id;
    let mut shorter = finding("p", Observed, &[SECURITY]);
    shorter.hunt_id = None;
    shorter.fields.from = "2026-11-10".into();
    let shorter = recorded(&session, shorter).await.belief_id;
    let mut unclear = finding("q", Inconclusive, &[SECURITY]);
    unclear.hunt_id = Some("k".into());
    let unclear = recorded(&session, unclear).await.belief_id;
    let a = clean.belief_id.as_str();
    let on_p = [later.as_str(), &shorter, a];

    let out = read(&hunter, by_procedure("p")).await;
    assert_eq!(listed(&out), on_p);
    assert_eq!(out["hunt"], Value::Null);
    assert_eq!(out["without_findings"], Value::Null);
    let basis = json!({ "findings": "current", "documents": "current", "attack": "current" });
    assert_eq!(out["basis"], basis);
    assert_eq!(out["actor"], "hunter");
    assert_eq!(out["findings"][0]["hunt"], Value::Null);
    let mut whole = out["findings"][2].clone();
    assert!(whole["age_days"].take().is_i64());
    assert_eq!(
        whole,
        json!({
            "belief_id": a, "text": clean.text,
            "procedure": {
                "concept_id": "p", "title": "A way", "retired": false, "definition_changed": false,
            },
            "techniques": ["T1053.005"], "platform": "Windows", "outcome": "not-observed",
            "hunt": { "concept_id": "h", "title": "A search", "retired": false },
            "from": "2026-11-01T00:00:00Z", "to": "2026-11-30T23:59:59.999Z", "age_days": null,
            "location": "production servers", "log_sources": [SECURITY, SYSMON],
            "not_examined": "workstations", "inconclusive_because": null,
            "sensor_check": "no-sensor-file", "entrenchment": "llm", "confidence": 0.8,
            "visibility": "private", "owners": ["hunter"], "method": "llm-synthesis",
            "ending": null,
        })
    );

    let out = read(&hunter, by_technique("T1053.005")).await;
    assert_eq!(listed(&out), [on_p[0], on_p[1], on_p[2], &unclear]);
    assert_eq!(
        out["findings"][3]["inconclusive_because"],
        "the log was cut"
    );
    assert_eq!(
        out["findings"][3]["techniques"],
        json!(["T1053.005", "T1059.001"])
    );
    let draft = json!({
        "concept_id": "r", "title": "Another way", "status": "draft",
        "platforms": ["Windows", "macOS"],
    });
    assert_eq!(out["without_findings"], json!([draft]));
    let out = read(&hunter, by_technique("T1059.001")).await;
    assert_eq!(listed(&out), [&unclear]);
    assert_eq!(lacking(&out), json!([]));

    let out = read(&hunter, by_hunt("h")).await;
    assert_eq!(listed(&out), [a]);
    let shown = json!({
        "concept_id": "h", "title": "A search", "hypothesis": "Someone persists this way",
        "retired": false,
    });
    assert_eq!(out["hunt"], shown);
    // The sighting on Linux is not this hunt's.
    let gaps = json!([
        ["p", ["Linux"]],
        ["q", ["Windows"]],
        ["r", ["Windows", "macOS"]]
    ]);
    assert_eq!(lacking(&out), gaps);
    let out = read(&hunter, by_hunt("k")).await;
    assert_eq!(listed(&out), [&unclear]);
    assert_eq!(lacking(&out), json!([]));

    let both = FindingsOpts {
        hunt: Some("h".into()),
        ..by_procedure("p")
    };
    for (opts, field) in [
        (FindingsOpts::default(), "procedure"),
        (both, "procedure"),
        (by_technique(" "), "technique"),
        (by_hunt(" "), "hunt"),
    ] {
        let envelope = read_refusal(&hunter, opts).await;
        assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
        assert_eq!(envelope.field.as_deref(), Some(field), "{envelope:?}");
    }
    for opts in [by_procedure("d"), by_technique("T9999"), by_hunt("p")] {
        let envelope = read_refusal(&hunter, opts).await;
        assert_eq!(envelope.code, ErrorCode::NotFound, "{envelope:?}");
    }
}

/// catches: a sighting that leaves its technique with the procedure's file or with ATT&CK, or
/// that covers for a procedure it was not on.
#[tokio::test(flavor = "multi_thread")]
async fn a_sighting_stays_under_its_technique() {
    let (db, _cleanup) = seeded("gecko_findings_moved", &walkthrough::bundle()).await;
    let n = |techniques| ("n.md", on(techniques));
    let files = [n("[T1059.001]"), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    let hunter = common::as_actor(&db, "hunter");
    let session = common::agent(&db, "hunter");
    let sighting = |procedure| {
        let mut opts = finding(procedure, FindingOutcome::Observed, &[SECURITY]);
        opts.hunt_id = None;
        opts
    };
    let seen = recorded(&session, sighting("p")).await.belief_id;
    recorded(&session, sighting("n")).await;

    let both = "[T1059.001, T1053.005]";
    let windows = |id| json!([id, ["Windows"]]);
    for (files, without) in [
        (
            vec![n("[T1059.001]"), ("moved.md", on("[T1053.005]"))],
            json!([windows("moved")]),
        ),
        (vec![n("[T1059.001]")], json!([])),
        (
            vec![n(both), ("other.md", on("[T1053.005]"))],
            json!([windows("n"), windows("other")]),
        ),
    ] {
        sync(&db, &files).await.expect("sync a change");
        let out = read(&hunter, by_technique("T1053.005")).await;
        assert_eq!(listed(&out), [&seen], "{without}");
        let gone = json!({
            "concept_id": "p", "title": null, "retired": true, "definition_changed": false,
        });
        assert_eq!(out["findings"][0]["procedure"], gone);
        assert_eq!(lacking(&out), without);
    }

    sync_attack(&db, &attack_without("T1053.005")).await;
    let out = read(&hunter, by_technique("T1053.005")).await;
    assert_eq!(listed(&out), [&seen]);
    let stranger = common::as_actor(&db, "stranger");
    let envelope = read_refusal(&stranger, by_technique("T1053.005")).await;
    assert_eq!(envelope.code, ErrorCode::NotFound, "{envelope:?}");
}

/// catches: an age counted from the day of the hunt, or in whole days since an instant.
#[tokio::test(flavor = "multi_thread")]
async fn age_counts_from_the_end_of_the_period() {
    let (db, _cleanup) = seeded("gecko_findings_age", &walkthrough::bundle()).await;
    sync(&db, &[("p.md", on("[T1053.005]"))])
        .await
        .expect("sync");
    let today = Utc::now().date_naive();
    let mut old = finding("p", FindingOutcome::Observed, &[SECURITY]);
    old.hunt_id = None;
    old.fields.from = (today - Days::new(50)).to_string();
    old.fields.to = (today - Days::new(40)).to_string();
    recorded(&common::agent(&db, "hunter"), old).await;
    let hunter = common::as_actor(&db, "hunter");
    let tomorrow = today + Days::new(1);
    for (hour, minute) in [(0, 30), (23, 30)] {
        let at = tomorrow.and_hms_opt(hour, minute, 0).expect("a time");
        let mut opts = by_procedure("p");
        opts.as_of = Some(at.and_utc());
        let out = read(&hunter, opts).await;
        assert_eq!(out["findings"][0]["age_days"], 41, "{at}");
    }
}

/// catches: a hidden finding shown, or given away by what a read says it lacks.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_finding_is_not_told() {
    let (db, _cleanup) = seeded("gecko_findings_hidden", &walkthrough::bundle()).await;
    let files = [
        ("d.md", rule()),
        ("h.md", hunt("[p]")),
        ("p.md", on("[T1053.005]")),
    ];
    sync(&db, &files).await.expect("sync");
    let clean = finding("p", FindingOutcome::NotObserved, &[SECURITY]);
    let hidden = recorded(&common::agent(&db, "ann"), clean).await.belief_id;
    let (ann, bob) = (common::as_actor(&db, "ann"), common::as_actor(&db, "bob"));
    let filters = [by_procedure("p"), by_technique("T1053.005"), by_hunt("h")];
    for opts in &filters {
        assert_eq!(listed(&read(&ann, opts.clone()).await), [&hidden]);
        let out = read(&bob, opts.clone()).await;
        assert!(listed(&out).is_empty(), "{out}");
        if opts.procedure.is_none() {
            assert_eq!(lacking(&out), json!([["p", ["Windows"]]]), "{opts:?}");
        }
    }

    sync(&db, &files[..1]).await.expect("sync without them");
    for (opts, absent, id) in [
        (by_procedure("p"), by_procedure("absent"), "'p'"),
        (by_hunt("h"), by_hunt("absent"), "'h'"),
    ] {
        assert_eq!(listed(&read(&ann, opts.clone()).await), [&hidden]);
        let told = read_refusal(&bob, opts).await;
        let absent = read_refusal(&bob, absent).await;
        assert_eq!(told.code, ErrorCode::NotFound, "{told:?}");
        assert_eq!(told.message.replace(id, "'absent'"), absent.message);
        let words = "has its file in a synced bundle";
        assert!(absent.message.contains(words), "{absent:?}");
    }
    let out = read(&ann, by_hunt("h")).await;
    let gone = json!({ "concept_id": "h", "title": null, "hypothesis": null, "retired": true });
    assert_eq!(out["hunt"], gone);
    assert_eq!(lacking(&out), json!([]));
}

/// catches: an argument of a sandbox function read under the wrong name, or not at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_hunt_records_what_it_found() {
    let (db, _cleanup) = seeded("gecko_findings_program", &walkthrough::bundle()).await;
    let program = r#"
```javascript
const cyber = (name, args) => gecko.callExtension("cyber-gecko", name, args);
const tick = () => { const t = Date.now(); while (Date.now() < t + 5) {} };
cyber("procedures", {});
const evidence = [mem.observations()[0].id];
const to = new Date().toISOString();
const search = { platform: "Windows", from: "2026-11-01T06:00:00Z", to, location: "servers",
                 log_sources: ["WinEventLog:Security", "WinEventLog:Sysmon"],
                 not_examined: "workstations", evidence };
const first = cyber("record_finding", { ...search, procedure_id: "p", hunt_id: "h",
                    outcome: "observed", confidence: 0.9, visibility: "private" });
tick();
const between = new Date().toISOString();
tick();
const second = cyber("revise_finding", { ...search, belief_id: first.belief_id, hunt_id: "h",
                     outcome: "inconclusive", inconclusive_because: "the log was cut",
                     confidence: 0.7, visibility: "team", reason: "the log was cut" });
({ to, first, second,
   before: cyber("findings", { procedure: "p", known_at: between }),
   long_ago: cyber("findings", { technique: "T1053.005", as_of: "2026-01-01T00:00:00Z" }),
   now: cyber("findings", { hunt: "h" }) })
```
"#;
    let scopes = "title: A search\nengine: quickjs\nscopes: [cyber-gecko:procedures, \
                  cyber-gecko:record_finding, cyber-gecko:revise_finding, cyber-gecko:findings, \
                  mem:observations]";
    let h = hunt("[p]").replace("title: A search", scopes) + program;
    let files = [("h.md", h), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    let run = db.run_playbook("h", RunOpts::cli(false)).await;
    let out = run.expect("run").execution.output;
    let (first, second) = (&out["first"], &out["second"]);
    let ids = [first, second].map(|f| f["belief_id"].as_str().expect("an id"));
    assert_eq!(second["replaced"], ids[0]);
    assert_eq!(listed(&out["before"]), [ids[0]]);
    assert!(listed(&out["long_ago"]).is_empty());
    assert_eq!(listed(&out["now"]), [ids[1]]);

    let to = out["to"].as_str().expect("a time").trim_end_matches('Z');
    let all = stored(&db).await;
    for (id, reply, read, outcome, because, visibility, confidence) in [
        (
            ids[0],
            first,
            &out["before"],
            "observed",
            Value::Null,
            "private",
            0.9,
        ),
        (
            ids[1],
            second,
            &out["now"],
            "inconclusive",
            json!("the log was cut"),
            "team",
            0.7,
        ),
    ] {
        assert_eq!(text_of(&db, id).await, reply["text"]);
        let kept = all.iter().find(|f| f["id"] == id).expect("stored");
        assert_eq!(kept["procedure"], "p");
        assert_eq!(kept["platform"], "Windows");
        assert_eq!(kept["outcome"], outcome);
        assert_eq!(kept["from"], "2026-11-01T06:00:00.000000000");
        assert!(
            kept["to"].as_str().expect("a time").starts_with(to),
            "{kept}"
        );
        assert_eq!(kept["location"], "servers");
        assert_eq!(kept["not_examined"], "workstations");
        assert_eq!(kept["because"], because);
        assert_eq!(kept["sources"].as_array().expect("a list").len(), 2);
        assert_eq!(kept["hunts"], json!([{ "id": "h" }]));
        let shown = &read["findings"][0];
        assert_eq!(shown["confidence"], confidence);
        assert_eq!(shown["visibility"], visibility);
        // Its evidence is a call that succeeded.
        assert_eq!(shown["method"], "external-tool");
    }
}

/// catches: a time parsed and not passed on, and an ending still to come that is not shown.
#[tokio::test(flavor = "multi_thread")]
async fn findings_as_of_an_earlier_time() {
    let (db, _cleanup) = seeded("gecko_findings_past", &walkthrough::bundle()).await;
    sync(&db, &[("p.md", on("[T1053.005]"))])
        .await
        .expect("sync");
    let session = common::agent(&db, "hunter");
    let hunter = common::as_actor(&db, "hunter");
    let mut seen = finding("p", FindingOutcome::Observed, &[SECURITY]);
    seen.hunt_id = None;
    let ended = recorded(&session, seen.clone()).await.belief_id;
    let before = Utc::now();
    common::end(&session, &ended).await;
    let closing = recorded(&session, seen).await.belief_id;
    let tomorrow = Utc::now() + Days::new(1);
    let mut end = common::end_opts(&closing);
    end.effective_at = Some(tomorrow);
    let edge = session.end(end).await.expect("end").edge_id;

    let out = read(&hunter, by_procedure("p")).await;
    assert_eq!(listed(&out), [&closing]);
    let ending = &out["findings"][0]["ending"];
    assert_eq!(ending["edge_id"], edge.as_str());
    let at = ending["effective_at"].as_str().expect("a time");
    let at: chrono::DateTime<Utc> = at.parse().expect("a time");
    assert!((at - tomorrow).num_milliseconds().abs() < 1, "{at}");

    let mut then = by_procedure("p");
    then.known_at = Some(before);
    let out = read(&hunter, then).await;
    assert_eq!(listed(&out), [&ended]);
    assert_eq!(out["findings"][0]["ending"], Value::Null);
    assert_eq!(out["basis"]["findings"], "as-recorded");
    let mut after = by_procedure("p");
    after.as_of = Some(tomorrow + Days::new(1));
    assert!(listed(&read(&hunter, after).await).is_empty());
}

/// A claim of the rule `d` on T1053.005, through `p` when `procedure` says so.
fn claim_of_d(procedure: Option<&str>) -> ClaimOpts {
    ClaimOpts {
        logic_id: "d".into(),
        technique_id: "T1053.005".into(),
        procedure_id: procedure.map(str::to_string),
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: common::tool("cyber_claim"),
    }
}

/// The procedures, or those of `technique`, as JSON.
async fn procedures(db: &Database, technique: Option<&str>) -> Value {
    let opts = ProceduresOpts {
        technique: technique.map(str::to_string),
        ..ProceduresOpts::default()
    };
    let out = db.cyber_procedures(opts).await.expect("procedures");
    serde_json::to_value(out).expect("json")["procedures"].clone()
}

/// catches: a newer clean finding that hides a sighting, and a hidden one that hides both.
#[tokio::test(flavor = "multi_thread")]
async fn a_newer_clean_finding_leaves_the_sighting() {
    use FindingOutcome::{Inconclusive, NotObserved, Observed};
    let (db, _cleanup) = seeded("gecko_findings_latest", &walkthrough::bundle()).await;
    let way = |techniques| procedure(techniques, "[Windows, Linux]", "[WinEventLog:Security]");
    let files = |p| {
        [
            ("h.md", hunt("[p, q]")),
            ("q.md", on("[T1059.001]")),
            ("p.md", p),
        ]
    };
    sync(&db, &files(way("[T1053.005]"))).await.expect("sync");
    let (ann, bob) = (common::agent(&db, "ann"), common::agent(&db, "bob"));
    let mut ids = Vec::new();
    for (session, platform, outcome, to) in [
        (&ann, "Windows", Observed, "2026-11-02"),
        (&ann, "Windows", NotObserved, "2026-11-20"),
        (&ann, "Windows", NotObserved, "2026-11-10"),
        (&ann, "Windows", Inconclusive, "2026-11-05"),
        (&ann, "Linux", Observed, "2026-11-01"),
        (&bob, "Windows", NotObserved, "2026-11-30"),
        (&bob, "Windows", Observed, "2026-11-30"),
    ] {
        let mut opts = finding("p", outcome, &[SECURITY]);
        opts.fields.platform = platform.into();
        opts.fields.to = to.into();
        ids.push(recorded(session, opts).await.belief_id);
    }
    let latest = |row: &Value| -> Vec<String> {
        let findings = row["latest_findings"].as_array().expect("a list");
        let ids = findings.iter().map(|f| f["belief_id"].as_str());
        ids.map(|id| id.expect("an id").to_string()).collect()
    };
    let expected = [4, 0, 1, 3].map(|i: usize| ids[i].clone());
    let ann = common::as_actor(&db, "ann");
    let all = procedures(&ann, None).await;
    assert_eq!(all[0]["concept_id"], "p");
    assert_eq!(latest(&all[0]), expected);
    assert_eq!(latest(&all[1]), Vec::<String>::new());
    let same = read(&ann, by_procedure("p")).await;
    let whole = same["findings"].as_array().expect("a list").iter();
    let whole = whole.clone().find(|f| f["belief_id"] == ids[1].as_str());
    assert_eq!(Some(&all[0]["latest_findings"][2]), whole);

    // Its findings keep it under the technique they were made on, and in the list once its
    // file is gone.
    sync(&db, &files(way("[T1059.001]")))
        .await
        .expect("p moves");
    let of = procedures(&ann, Some("T1053.005")).await;
    assert_eq!(of.as_array().map(Vec::len), Some(1), "{of}");
    assert_eq!(latest(&of[0]), expected);
    let q = [("q.md", on("[T1059.001]"))];
    sync(&db, &q).await.expect("sync without p");
    sync_attack(&db, &attack_without("T1053.005")).await;
    for technique in [None, Some("T1053.005")] {
        let of = procedures(&ann, technique).await;
        assert_eq!(of[0]["concept_id"], "p", "{technique:?}");
        assert_eq!(of[0]["retired"], true);
        assert_eq!(latest(&of[0]), expected);
    }
    let stranger = common::as_actor(&db, "stranger");
    let left = procedures(&stranger, None).await;
    assert_eq!(left.as_array().map(Vec::len), Some(1), "{left}");
    let opts = ProceduresOpts {
        technique: Some("T1053.005".into()),
        ..ProceduresOpts::default()
    };
    let refused = stranger.cyber_procedures(opts).await.expect_err("hidden");
    assert_eq!(refused.to_envelope().code, ErrorCode::NotFound);
}

/// catches: a technique's history lost to a newer finding on what the file lists now.
#[tokio::test(flavor = "multi_thread")]
async fn an_older_finding_still_ties_its_technique() {
    let (db, _cleanup) = seeded("gecko_findings_older", &walkthrough::bundle()).await;
    let ann = common::agent(&db, "ann");
    let mut ids = Vec::new();
    for (technique, to) in [("[T1053.005]", "2026-11-10"), ("[T1059.001]", "2026-11-20")] {
        let files = [("h.md", hunt("[p]")), ("p.md", on(technique))];
        sync(&db, &files).await.expect("sync");
        let mut opts = finding("p", FindingOutcome::Observed, &[SECURITY]);
        opts.fields.to = to.into();
        ids.push(recorded(&ann, opts).await.belief_id);
    }
    let of = procedures(&common::as_actor(&db, "ann"), Some("T1053.005")).await;
    assert_eq!(of[0]["concept_id"], "p", "{of}");
    let latest = &of[0]["latest_findings"];
    assert_eq!(latest.as_array().map(Vec::len), Some(1), "{latest}");
    assert_eq!(latest[0]["belief_id"], ids[1].as_str());
}

/// catches: a procedure found by one technique without the claims and findings that it has on
/// another, or one that only its file, a claim or a finding ties to the technique missed.
#[tokio::test(flavor = "multi_thread")]
async fn a_technique_lists_its_procedures_as_the_whole_list_has_them() {
    let (db, _cleanup) = seeded("gecko_findings_same", &walkthrough::bundle()).await;
    let first = |by_claim, by_finding| {
        [
            ("d.md", rule()),
            ("h.md", hunt("[by_file, by_finding]")),
            ("by_file.md", on("[T1053.005, T1059.001]")),
            ("by_claim.md", on(by_claim)),
            ("by_finding.md", on(by_finding)),
            ("other.md", on("[T1059.001]")),
        ]
    };
    let before = first("[T1053.005]", "[T1053.005]");
    sync(&db, &before).await.expect("sync");
    for (technique, procedure) in [
        ("T1053.005", Some("by_claim")),
        ("T1059.001", Some("by_file")),
        ("T1053.005", None),
        ("T1059.001", None),
    ] {
        claimed(&db, "ann", claim("d", technique, procedure)).await;
    }
    let ann = common::agent(&db, "ann");
    for procedure in ["by_file", "by_finding"] {
        let found = finding(procedure, FindingOutcome::Observed, &[SECURITY]);
        recorded(&ann, found).await;
    }
    let after = first("[T1059.001]", "[T1059.001]");
    sync(&db, &after).await.expect("two lose the technique");

    let ann = common::as_actor(&db, "ann");
    let all = procedures(&ann, None).await;
    let all = all.as_array().expect("a list");
    for (technique, tied) in [
        ("T1053.005", &["by_claim", "by_file", "by_finding"][..]),
        ("T1059.001", &["by_claim", "by_file", "by_finding", "other"]),
    ] {
        let whole = all.iter().filter(|row| {
            let id = row["concept_id"].as_str().expect("an id");
            tied.contains(&id)
        });
        let whole: Vec<&Value> = whole.collect();
        assert_eq!(whole.len(), tied.len());
        let one = procedures(&ann, Some(technique)).await;
        let one: Vec<&Value> = one.as_array().expect("a list").iter().collect();
        assert_eq!(one, whole, "{technique}");
    }
}

/// catches: an existing write or read that needs the types of hunts and findings on a
/// database last synced by a version without them.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_without_findings_still_works() {
    let (db, _cleanup) = seeded("gecko_findings_earlier", &walkthrough::bundle()).await;
    let files = [("d.md", rule()), ("p.md", on("[T1053.005]"))];
    sync(&db, &files).await.expect("sync");
    let session = common::agent(&db, "hunter");
    let hunter = common::as_actor(&db, "hunter");
    let earlier = "undefine\n\
                   plays procedure-finding:examined-procedure from attack-procedure;\n\
                   plays hunt-procedure:hunted-procedure from attack-procedure;\n\
                   plays procedure-finding:finding from belief;\n\
                   plays finding-source:sourced-finding from belief;\n\
                   plays finding-technique:technique-finding from belief;\n\
                   plays finding-hunt:hunt-finding from belief;\n\
                   procedure-finding; finding-source; finding-technique; finding-hunt;\n\
                   hunt-procedure; threat-hunt; hunt-hypothesis; finding-outcome;\n\
                   searched-from; searched-to; searched-location; not-examined;\n\
                   inconclusive-because; sensor-check; finding-attack-id;";
    let mut router = common::shared().router(db.name());
    let undefined = router.apply_schema(earlier).await;
    undefined.expect("the earlier schema");

    let claim = session.claim(claim_of_d(Some("p"))).await.expect("a claim");
    let promote = PromoteClaimOpts {
        belief_id: claim.reply.belief_id,
        procedure_id: None,
        method: None,
        confidence: 0.9,
        evidence: vec![],
        visibility: None,
        reason: "checked".into(),
        source: common::tool("cyber_promote_claim"),
    };
    session.promote_claim(promote).await.expect("a promotion");
    let detail = hunter.cyber_detection("d", DetectionOpts::default()).await;
    detail.expect("a rule's detail");
    hunter.coverage_gaps().await.expect("coverage");
    let sighting = || {
        let mut opts = finding("p", FindingOutcome::Observed, &[SECURITY]);
        opts.hunt_id = None;
        opts
    };
    let listed = hunter.cyber_procedures(ProceduresOpts::default()).await;
    for (what, result) in [
        ("the procedures", listed.map(drop)),
        (
            "the findings",
            hunter.cyber_findings(by_procedure("p")).await.map(drop),
        ),
        (
            "a finding",
            session.record_finding(sighting()).await.map(drop),
        ),
    ] {
        let envelope = result.expect_err(what).to_envelope();
        assert_eq!(
            envelope.code,
            ErrorCode::SchemaMissing,
            "{what}: {envelope:?}"
        );
    }

    db.schema_init(None).await.expect("schema-init");
    recorded(&session, sighting()).await;
    assert_eq!(
        read(&hunter, by_procedure("p")).await["findings"][0]["platform"],
        "Windows"
    );
    procedures(&hunter, None).await;
}

/// catches: a clean hunt, or a sighting, counted as detection coverage.
#[tokio::test(flavor = "multi_thread")]
async fn findings_leave_coverage_as_it_was() {
    let (db, _cleanup) = seeded("gecko_findings_coverage", &walkthrough::bundle()).await;
    sync_sample_sensors(&db).await;
    let way = |techniques| procedure(techniques, "[Windows]", "[WinEventLog:Sysmon]");
    let files = [
        ("d.md", rule()),
        ("h.md", hunt("[gap, p]")),
        ("p.md", way("[T1053.005]")),
        ("gap.md", way("[T1059.001]")),
    ];
    sync(&db, &files).await.expect("sync");
    let session = common::agent(&db, "hunter");
    let hunter = common::as_actor(&db, "hunter");
    session.claim(claim_of_d(None)).await.expect("a claim");
    let coverage = || async {
        let gaps = hunter.coverage_gaps().await.expect("gaps").report;
        let blinded = hunter.blinded().await.expect("blinded").report;
        let sources = hunter.recommend_sources().await.expect("sources").report;
        let matrix = hunter.cyber_matrix(MatrixOpts::default()).await;
        let map = hunter
            .cyber_telemetry_map(TelemetryMapOpts::default())
            .await;
        let rules = hunter.cyber_detections(DetectionOpts::default()).await;
        let around = hunter
            .cyber_neighborhood("d", NeighborhoodOpts::default())
            .await;
        json!({
            "gaps": gaps, "blinded": blinded, "sources": sources,
            "matrix": matrix.expect("the matrix"), "map": map.expect("the map"),
            "rules": rules.expect("the rules"), "around": around.expect("the neighborhood"),
        })
    };
    let before = coverage().await;
    let gaps = before["gaps"].to_string();
    assert!(gaps.contains("T1059.001"), "{gaps}");
    for procedure in ["gap", "p"] {
        for outcome in FindingOutcome::ALL {
            recorded(&session, finding(procedure, outcome, &[SYSMON])).await;
        }
    }
    let after = coverage().await;
    for (part, was) in before.as_object().expect("an object") {
        assert_eq!(&after[part], was, "{part}");
    }
}
