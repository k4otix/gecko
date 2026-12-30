//! Threat hunts and what they found, against live TypeDB (`localhost:1729`) beside the
//! walkthrough's ATT&CK. Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::cyber::{documents, hunt, on, refused, rule, seeded, sync, sync_as, walkthrough};
use common::cyber::{procedure, repo, sync_attack, text_of};
use gecko_runtime::{
    Audience, ClaimOpts, Database, ErrorCode, FindingFields, FindingOutcome, MemSession, Method,
    PlaybookListOpts, RecordFindingOpts, RecordFindingReply, ReviseFindingOpts, RunOpts,
    SensorCheck,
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
    let mut attack: Value = serde_json::from_str(&walkthrough::bundle()).expect("JSON");
    let objects = attack["objects"].as_array_mut().expect("objects");
    let dropped = |o: &Value| o["external_references"][0]["external_id"] == "T1059.001";
    let gone = objects.iter().find(|o| dropped(o)).expect("T1059.001")["id"].clone();
    objects.retain(|o| o["id"] != gone && o["source_ref"] != gone && o["target_ref"] != gone);
    sync_attack(&db, &attack.to_string()).await;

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
