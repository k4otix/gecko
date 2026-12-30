//! Questions about threat actors, answered against live TypeDB (`localhost:1729`) over a small
//! ATT&CK with one group, its campaigns and its software. Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use common::cyber::{on, rule, seeded, sync, walkthrough};
use common::{agent, as_actor, end_opts};
use gecko_runtime::{
    Audience, ClaimOpts, Database, ErrorCode, ErrorEnvelope, FindingFields, FindingOutcome,
    MatrixOpts, ProceduresOpts, RecordFindingOpts, RunOpts, TelemetryMapOpts, ThreatOpts,
    ThreatOutcome, ThreatsOpts, ThreatsOutcome,
};
use serde_json::{Value, json};

/// A STIX object, its UUID made from `n`.
fn stix(kind: &str, n: u32, attack_id: &str, name: &str) -> Value {
    json!({
        "type": kind,
        "id": format!("{kind}--72000000-0000-4000-8000-{n:012}"),
        "name": name,
        "external_references": [{ "source_name": "mitre-attack", "external_id": attack_id }],
    })
}

fn technique(n: u32, attack_id: &str, name: &str) -> Value {
    let mut t = stix("attack-pattern", n, attack_id, name);
    t["x_mitre_platforms"] = json!(["Windows"]);
    t["kill_chain_phases"] =
        json!([{ "kill_chain_name": "mitre-attack", "phase_name": "execution" }]);
    t
}

/// `object` with `flag` set.
fn flagged(mut object: Value, flag: &str) -> Value {
    object[flag] = json!(true);
    object
}

/// The walkthrough's ATT&CK with a group, G0016, and all that is linked to it.
struct Attack(Vec<Value>);

impl Attack {
    fn new() -> Attack {
        let bundle: Value = serde_json::from_str(&walkthrough::bundle()).expect("JSON");
        let mut attack = Attack(bundle["objects"].as_array().expect("objects").clone());
        let mut group = stix("intrusion-set", 1, "G0016", "APT29");
        group["aliases"] = json!(["APT29", "Cozy Bear"]);
        let old_technique = flagged(technique(9, "T1086", "Old PowerShell"), "revoked");
        let mut collection = json!({
            "type": "x-mitre-collection",
            "id": "x-mitre-collection--72000000-0000-4000-8000-000000000010",
            "name": "Enterprise ATT&CK",
        });
        collection["x_mitre_version"] = json!("20.1");
        attack.add_linux_analytic();
        attack.0.extend([
            collection,
            group,
            stix("campaign", 2, "C0024", "A Compromise"),
            stix("malware", 3, "S0154", "A Beacon"),
            flagged(
                stix("campaign", 4, "C0099", "An Old Campaign"),
                "x_mitre_deprecated",
            ),
            stix("campaign", 5, "C0030", "Another Campaign"),
            flagged(
                stix("tool", 6, "S0999", "An Old Tool"),
                "x_mitre_deprecated",
            ),
            technique(7, "T1105", "Ingress Tool Transfer"),
            technique(8, "T1021", "Remote Services"),
            old_technique,
        ]);
        for (source, relation, target) in [
            ("G0016", "uses", "T1059.001"),
            ("G0016", "uses", "S0154"),
            ("G0016", "uses", "S0999"),
            ("G0016", "uses", "T1086"),
            ("C0024", "attributed-to", "G0016"),
            ("C0024", "uses", "T1053.005"),
            ("C0099", "attributed-to", "G0016"),
            ("C0099", "uses", "T1021"),
            ("C0030", "uses", "T1021"),
            ("S0154", "uses", "T1105"),
            ("S0999", "uses", "T1105"),
            ("T1086", "revoked-by", "T1059.001"),
        ] {
            attack.link(source, relation, target);
        }
        attack
    }

    /// Gives T1059.001, which lists Windows only, an analytic on Linux too.
    fn add_linux_analytic(&mut self) {
        let mut analytic = self.object("AN1252").clone();
        analytic["id"] = json!("x-mitre-analytic--72000000-0000-4000-8000-000000000011");
        analytic["external_references"][0]["external_id"] = json!("AN9999");
        analytic["x_mitre_platforms"] = json!(["Linux"]);
        let id = analytic["id"].clone();
        self.0.push(analytic);
        let strategy = self
            .0
            .iter_mut()
            .find(|o| o["external_references"][0]["external_id"] == "DET0455");
        let analytics = &mut strategy.expect("the strategy")["x_mitre_analytic_refs"];
        analytics.as_array_mut().expect("a list").push(id);
    }

    fn object(&self, attack_id: &str) -> &Value {
        let has = |o: &&Value| o["external_references"][0]["external_id"] == attack_id;
        self.0.iter().find(has).expect(attack_id)
    }

    fn id(&self, attack_id: &str) -> Value {
        self.object(attack_id)["id"].clone()
    }

    /// Adds the relationship `relation` between two objects named by ATT&CK id.
    fn link(&mut self, source: &str, relation: &str, target: &str) {
        let n = self.0.len();
        self.0.push(json!({
            "type": "relationship",
            "id": format!("relationship--72000000-0000-4000-8000-{n:012}"),
            "relationship_type": relation,
            "source_ref": self.id(source),
            "target_ref": self.id(target),
        }));
    }

    fn bundle(&self) -> String {
        json!({
            "type": "bundle",
            "id": "bundle--72000000-0000-4000-8000-000000000000",
            "objects": self.0,
        })
        .to_string()
    }
}

fn by_technique(technique: &str) -> ThreatsOpts {
    ThreatsOpts {
        technique: Some(technique.into()),
        ..ThreatsOpts::default()
    }
}

async fn threats(db: &Database, opts: ThreatsOpts) -> ThreatsOutcome {
    db.cyber_threats(opts).await.expect("threats")
}

async fn refusal(db: &Database, opts: ThreatsOpts) -> ErrorEnvelope {
    let refused = db.cyber_threats(opts).await.expect_err("refused");
    refused.to_envelope()
}

/// Each row's ATT&CK id, whether it uses the technique itself, and by which campaigns.
fn users(outcome: &ThreatsOutcome) -> Vec<(&str, bool, Vec<&str>)> {
    let rows = outcome.threats.threats.iter();
    rows.map(|row| {
        let used = row.used.as_ref().expect("how it uses the technique");
        (
            row.object.attack_id.as_deref().expect("an ATT&CK id"),
            used.direct,
            used.campaigns.iter().map(String::as_str).collect(),
        )
    })
    .collect()
}

/// catches: a group missed through its campaign, or shown for what only its software can do.
#[tokio::test(flavor = "multi_thread")]
async fn a_technique_gives_its_users() {
    let (db, _cleanup) = seeded("gecko_threats_users", &Attack::new().bundle()).await;

    let direct = threats(&db, by_technique("T1059.001")).await;
    assert_eq!(users(&direct), [("G0016", true, vec![])]);
    let through = threats(&db, by_technique("T1053.005")).await;
    assert_eq!(
        users(&through),
        [("G0016", false, vec!["C0024"]), ("C0024", true, vec![])]
    );
    let software = threats(&db, by_technique("T1105")).await;
    assert_eq!(users(&software), [("S0154", true, vec![])]);
    let parent = threats(&db, by_technique("T1059")).await;
    assert_eq!((parent.threats.total, users(&parent)), (0, vec![]));

    let one = ThreatsOpts {
        limit: Some(1),
        ..by_technique("T1053.005")
    };
    let one = threats(&db, one).await;
    assert_eq!((one.threats.total, users(&one).len()), (2, 1));
}

/// catches: a deprecated campaign that still ties its technique to the group.
#[tokio::test(flavor = "multi_thread")]
async fn an_ended_campaign_is_not_a_user() {
    let (db, _cleanup) = seeded("gecko_threats_ended", &Attack::new().bundle()).await;
    let outcome = threats(&db, by_technique("T1021")).await;
    assert_eq!(users(&outcome), [("C0030", true, vec![])]);
}

/// catches: an empty list for a typing error or an id that ATT&CK replaced.
#[tokio::test(flavor = "multi_thread")]
async fn a_technique_that_cannot_be_asked_for() {
    let (db, _cleanup) = seeded("gecko_threats_refused", &Attack::new().bundle()).await;
    let revoked = refusal(&db, by_technique("T1086")).await;
    assert_eq!(revoked.code, ErrorCode::InvalidInput, "{revoked:?}");
    assert_eq!(revoked.field.as_deref(), Some("technique"));
    assert!(revoked.message.contains("'T1059.001'"), "{revoked:?}");
    let unknown = refusal(&db, by_technique("T9999")).await;
    assert_eq!(unknown.code, ErrorCode::NotFound, "{unknown:?}");
}

/// catches: one of the two filters ignored.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_and_a_technique_narrow_together() {
    let (db, _cleanup) = seeded("gecko_threats_both", &Attack::new().bundle()).await;
    let cozy = |technique| ThreatsOpts {
        q: Some("cozy".into()),
        ..by_technique(technique)
    };
    let both = threats(&db, cozy("T1053.005")).await;
    assert_eq!(users(&both), [("G0016", false, vec!["C0024"])]);
    assert_eq!(both.threats.total, 1);
    assert_eq!(
        both.threats.threats[0].object.matched_name.as_deref(),
        Some("Cozy Bear")
    );
    assert_eq!(threats(&db, cozy("T1105")).await.threats.total, 0);
}

/// The concept id of the object with the ATT&CK id `attack_id`.
async fn concept(db: &Database, attack_id: &str) -> String {
    let opts = MatrixOpts::default();
    let cells = db.cyber_matrix(opts).await.expect("matrix").matrix;
    let cell = cells
        .techniques
        .iter()
        .find(|c| c.attack_id.as_deref() == Some(attack_id));
    cell.expect(attack_id).concept_id.clone()
}

fn of(id: &str) -> ThreatOpts {
    ThreatOpts {
        id: id.into(),
        ..ThreatOpts::default()
    }
}

async fn threat(db: &Database, id: &str) -> ThreatOutcome {
    db.cyber_threat(of(id)).await.expect("a threat")
}

/// The listed techniques' ATT&CK ids, in order.
fn listed(outcome: &ThreatOutcome) -> Vec<&str> {
    let techniques = outcome.threat.techniques.iter();
    techniques
        .map(|t| t.attack_id.as_deref().expect("an ATT&CK id"))
        .collect()
}

fn technique_of<'a>(outcome: &'a ThreatOutcome, id: &str) -> &'a gecko_runtime::ThreatTechnique {
    let mut techniques = outcome.threat.techniques.iter();
    let found = techniques.find(|t| t.attack_id.as_deref() == Some(id));
    found.unwrap_or_else(|| panic!("{id} is not listed: {outcome:?}"))
}

fn noted(outcome: &ThreatOutcome, part: &str) -> bool {
    outcome.threat.notes.iter().any(|n| n.contains(part))
}

fn claim(rule: &str, technique: &str, procedure: Option<&str>) -> ClaimOpts {
    ClaimOpts {
        logic_id: rule.into(),
        technique_id: technique.into(),
        procedure_id: procedure.map(str::to_string),
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: common::tool("cyber_claim"),
    }
}

/// Claims as `actor` and returns the belief's id.
async fn claimed(db: &Database, actor: &str, opts: ClaimOpts) -> String {
    let outcome = agent(db, actor).claim(opts).await.expect("a claim");
    outcome.reply.belief_id
}

/// Records as `actor` that a search saw `procedure` on Windows.
async fn sighted(db: &Database, actor: &str, procedure: &str) -> String {
    let opts = RecordFindingOpts {
        procedure_id: procedure.into(),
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
        source: common::tool("cyber_record_finding"),
    };
    let outcome = agent(db, actor).record_finding(opts).await;
    outcome.expect("a finding").reply.belief_id
}

/// Two rules, and three procedures of which `reg` and `seen` list `technique`.
fn documents(technique: &str) -> [(&'static str, String); 5] {
    let draft = on("[T1059.001]").replacen("title:", "status: draft\ntitle:", 1);
    [
        ("rule-a.md", rule()),
        ("rule-b.md", rule()),
        ("reg.md", on(technique)),
        ("seen.md", on(technique)),
        ("draft.md", draft),
    ]
}

/// Declares Windows and Linux, and has the sample's Windows sensor alone.
async fn sync_sensors(db: &Database) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("sensors.yaml");
    let text = "platforms: [Windows, Linux]\nsensors:\n  - name: windows-sysmon\n    \
                platforms: [Windows]\n    \
                log_sources: [WinEventLog:Sysmon, WinEventLog:PowerShell]\n";
    std::fs::write(&file, text).expect("write the sensor file");
    db.sync_sensors(&file, None).await.expect("sync sensors");
}

/// The attack, the documents and the sensors, with nothing believed yet.
async fn prepared(prefix: &str, attack: &Attack) -> (Database, common::Cleanup) {
    let (db, cleanup) = seeded(prefix, &attack.bundle()).await;
    sync(&db, &documents("[T1053.005]")).await.expect("sync");
    sync_sensors(&db).await;
    (as_actor(&db, "ann"), cleanup)
}

fn ids<'a>(all: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    all.into_iter().cloned().collect()
}

/// Compares each technique of `G0016` with the matrix, the map and the procedures at one point.
async fn agrees(db: &Database, as_of: Option<DateTime<Utc>>) -> ThreatOutcome {
    let read = ThreatOpts {
        as_of,
        ..of("G0016")
    };
    let outcome = db.cyber_threat(read).await.expect("a threat");
    let opts = MatrixOpts {
        overlay: Some("G0016".into()),
        as_of,
        ..MatrixOpts::default()
    };
    let matrix = db.cyber_matrix(opts).await.expect("matrix").matrix;
    for t in &outcome.threat.techniques {
        let what = format!("{:?} at {as_of:?}", t.attack_id);
        let cell = matrix
            .techniques
            .iter()
            .find(|c| c.concept_id == t.concept_id);
        let cell = cell.expect("a cell");
        assert_eq!(t.status, cell.status, "{what}");
        let claims: Vec<_> = t.claims.iter().map(|c| c.claim.clone()).collect();
        assert_eq!(claims, cell.claims, "{what}");

        let opts = TelemetryMapOpts {
            platform: Some("Windows".into()),
            start: Some(t.concept_id.clone()),
            as_of,
            known_at: None,
        };
        let map = db.cyber_telemetry_map(opts).await.expect("map").map;
        let there = map.techniques.iter().find(|m| m.concept_id == t.concept_id);
        let shown = t.telemetry.iter().find(|p| p.platform == "Windows");
        assert_eq!(
            shown.expect("Windows").status,
            there.expect("in the map").telemetry.status,
            "{what}"
        );

        let opts = ProceduresOpts {
            technique: t.attack_id.clone(),
            as_of,
            known_at: None,
        };
        let stored = db.cyber_procedures(opts).await.expect("procedures");
        let stored: BTreeMap<_, _> = stored
            .procedures
            .procedures
            .into_iter()
            .map(|p| (p.concept_id, p.latest_findings))
            .collect();
        assert_eq!(ids(&t.procedures), ids(stored.keys()), "{what}");
        for (id, findings) in stored {
            let shown = outcome
                .threat
                .procedures
                .iter()
                .find(|p| p.concept_id == id);
            assert_eq!(shown.expect("listed").latest_findings, findings, "{what}");
        }
    }
    let direct = outcome.threat.techniques.iter().filter(|t| t.used.direct);
    let marked = matrix
        .techniques
        .iter()
        .filter(|c| c.overlay.is_some_and(|o| o.direct));
    assert_eq!(
        ids(direct.map(|t| &t.concept_id)),
        ids(marked.map(|c| &c.concept_id))
    );
    let summary = matrix.overlay.expect("an overlay").direct;
    let counted = outcome.threat.counts.direct;
    assert_eq!(
        [
            counted.live,
            counted.covered,
            counted.blind,
            counted.unassessed,
            counted.undetected
        ],
        [
            summary.techniques,
            summary.covered,
            summary.blind,
            summary.unassessed,
            summary.undetected
        ]
    );
    outcome
}

/// catches: two reads that disagree about one fact; a judgment on the platforms that the
/// technique lists alone; a tie by a finding lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_threat_agrees_with_the_other_reads() {
    use gecko_runtime::{CellStatus, PlatformCheckStatus};
    let (db, _cleanup) = prepared("gecko_threat_agrees", &Attack::new()).await;
    let through = claimed(&db, "ann", claim("rule-a", "T1053.005", Some("reg"))).await;
    let ended = claimed(&db, "ann", claim("rule-b", "T1053.005", None)).await;
    let team = ClaimOpts {
        visibility: Audience::Team,
        ..claim("rule-b", "T1059.001", None)
    };
    claimed(&db, "bob", team).await;
    let finding = sighted(&db, "ann", "seen").await;
    sync(&db, &documents("[T1059.001]"))
        .await
        .expect("they move");
    let ends_at = Utc::now();
    let before = ends_at - TimeDelta::milliseconds(2);
    let mut ending = end_opts(&ended);
    ending.effective_at = Some(ends_at);
    agent(&db, "ann").end(ending).await.expect("end");

    let now = agrees(&db, None).await;
    assert_eq!(listed(&now), ["T1059.001", "T1053.005"]);
    let powershell = technique_of(&now, "T1059.001");
    assert_eq!(powershell.status, CellStatus::Blind);
    let telemetry: Vec<_> = powershell.telemetry.iter().collect();
    assert_eq!(
        telemetry
            .iter()
            .map(|p| (p.platform.as_str(), p.status))
            .collect::<Vec<_>>(),
        [
            ("Linux", PlatformCheckStatus::Blind),
            ("Windows", PlatformCheckStatus::Covered)
        ]
    );
    let task = technique_of(&now, "T1053.005");
    assert_eq!(task.procedures, ["reg", "seen"]);
    let claims = |t: &gecko_runtime::ThreatTechnique| -> BTreeSet<String> {
        ids(t.claims.iter().map(|c| &c.claim.belief_id))
    };
    assert_eq!(claims(task), BTreeSet::from([through.clone()]));
    let seen = now
        .threat
        .procedures
        .iter()
        .find(|p| p.concept_id == "seen");
    assert_eq!(seen.expect("seen").latest_findings[0].belief_id, finding);

    let then = agrees(&db, Some(before)).await;
    let task = technique_of(&then, "T1053.005");
    assert_eq!(claims(task), BTreeSet::from([through, ended]));
}

/// catches: a campaign's act laid at the group's door, and dead objects shown as current.
#[tokio::test(flavor = "multi_thread")]
async fn how_a_technique_is_linked_stays_apart() {
    let mut attack = Attack::new();
    attack.0.push(stix("tool", 12, "S0002", "A Campaign Tool"));
    attack.link("C0024", "uses", "S0002");
    let (db, _cleanup) = seeded("gecko_threat_links", &attack.bundle()).await;
    let outcome = threat(&db, "G0016").await;
    assert_eq!(listed(&outcome), ["T1059.001", "T1053.005"]);
    let used = &technique_of(&outcome, "T1059.001").used;
    assert_eq!((used.direct, used.campaigns.len()), (true, 0));
    let used = &technique_of(&outcome, "T1053.005").used;
    assert!(!used.direct);
    assert_eq!(used.campaigns, ["C0024"]);
    let software: Vec<_> = outcome
        .threat
        .software
        .iter()
        .map(|s| {
            let by = &s.used_by;
            (
                s.software.attack_id.as_deref(),
                by.direct,
                by.campaigns.clone(),
            )
        })
        .collect();
    assert_eq!(
        software,
        [
            (Some("S0002"), false, vec!["C0024".to_string()]),
            (Some("S0154"), true, vec![])
        ]
    );
    let campaigns: Vec<_> = outcome.threat.campaigns.iter().collect();
    assert_eq!(campaigns.len(), 1);
    assert_eq!(campaigns[0].title.as_deref(), Some("A Compromise"));
}

/// catches: a read that works for groups only.
#[tokio::test(flavor = "multi_thread")]
async fn a_campaign_and_a_tool_can_be_asked_about() {
    let (db, _cleanup) = seeded("gecko_threat_kinds", &Attack::new().bundle()).await;
    let campaign = threat(&db, "C0024").await;
    assert_eq!(listed(&campaign), ["T1053.005"]);
    assert!(technique_of(&campaign, "T1053.005").used.direct);
    let of = &campaign.threat.attributed_to;
    assert_eq!(of.len(), 1);
    assert_eq!(of[0].attack_id.as_deref(), Some("G0016"));
    let counted = "listed for G0016 too, under `campaigns`";
    assert!(noted(&campaign, counted), "{:?}", campaign.threat.notes);
    assert!(!noted(&campaign, "not listed for the other"));

    let software = threat(&db, "S0154").await;
    assert_eq!(listed(&software), ["T1105"]);
    assert!(technique_of(&software, "T1105").used.direct);
    assert!(software.threat.software.is_empty() && software.threat.campaigns.is_empty());
}

/// catches: a source that names no publisher, and a claim that seems to see a procedure.
#[tokio::test(flavor = "multi_thread")]
async fn a_reply_names_its_source_and_its_parts_once() {
    let (db, _cleanup) = prepared("gecko_threat_parts", &Attack::new()).await;
    let through = claimed(&db, "ann", claim("rule-a", "T1053.005", Some("reg"))).await;
    claimed(&db, "ann", claim("rule-a", "T1059.001", None)).await;
    let changed = on("[T1053.005]").replacen("What it does.", "Something else.", 1);
    let mut files = documents("[T1053.005]");
    files[2].1 = changed.replacen("[WinEventLog:Security]", "[WinEventLog:Sysmon]", 1);
    sync(&db, &files).await.expect("reg changes");

    let outcome = threat(&db, "G0016").await;
    let source = &outcome.threat.source;
    assert_eq!(source.bundles.len(), 1, "{source:?}");
    let collection = source.collection.as_ref().expect("a collection");
    assert_eq!(collection.name, "Enterprise ATT&CK");
    assert_eq!(collection.version.as_deref(), Some("20.1"));

    let rules: Vec<_> = outcome.threat.rules.iter().collect();
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(rules[0].concept_id, "rule-a");
    assert_eq!(rules[0].title.as_deref(), Some("A rule"));
    let named = &technique_of(&outcome, "T1053.005").claims[0];
    assert_eq!(named.claim.belief_id, through);
    assert_eq!(named.procedure.as_deref(), Some("reg"));
    assert_eq!(named.definition_changed, Some(true));
    let unnamed = &technique_of(&outcome, "T1059.001").claims[0];
    assert_eq!(
        (&unnamed.procedure, unnamed.definition_changed),
        (&None, None)
    );
    assert!(noted(&outcome, "not because the threat uses the procedure"));
    let draft = outcome
        .threat
        .procedures
        .iter()
        .find(|p| p.concept_id == "draft");
    assert_eq!(draft.expect("draft").status.as_deref(), Some("draft"));
}

/// catches: one actor's acts given to another.
#[tokio::test(flavor = "multi_thread")]
async fn an_attribution_between_actors_is_said_and_not_followed() {
    let mut attack = Attack::new();
    attack
        .0
        .push(stix("threat-actor", 13, "A0001", "An Agency"));
    attack.link("G0016", "attributed-to", "A0001");
    attack.link("A0001", "uses", "T1021");
    let (db, _cleanup) = seeded("gecko_threat_attributed", &attack.bundle()).await;
    let group = threat(&db, "G0016").await;
    assert_eq!(listed(&group), ["T1059.001", "T1053.005"]);
    let notes = &group.threat.notes;
    assert!(noted(&group, "this threat and A0001;"), "{notes:?}");
    assert!(!noted(&group, "An Agency"), "a name from a file: {notes:?}");
    let actor = threat(&db, "A0001").await;
    assert_eq!(listed(&actor), ["T1021"]);
    assert!(
        noted(&actor, "this threat and G0016;"),
        "{:?}",
        actor.threat.notes
    );
}

/// catches: a technique listed or counted once for each link.
#[tokio::test(flavor = "multi_thread")]
async fn one_technique_with_every_link_is_listed_once() {
    let mut attack = Attack::new();
    attack
        .0
        .push(stix("campaign", 14, "C0025", "A Second Compromise"));
    attack.link("C0025", "attributed-to", "G0016");
    for user in ["C0024", "C0025", "S0154"] {
        attack.link(user, "uses", "T1059.001");
    }
    attack.link("S0154", "uses", "T1053.005");
    let (db, _cleanup) = seeded("gecko_threat_once", &attack.bundle()).await;
    let outcome = threat(&db, "G0016").await;
    assert_eq!(listed(&outcome), ["T1059.001", "T1053.005"]);
    let used = &technique_of(&outcome, "T1059.001").used;
    assert!(used.direct);
    assert_eq!(used.campaigns, ["C0024", "C0025"]);
    assert_eq!(used.software, ["S0154"]);
    let counts = outcome.threat.counts;
    let live = [
        counts.direct.live,
        counts.campaigns.live,
        counts.software.live,
    ];
    assert_eq!(live, [1, 1, 1]);
}

/// catches: techniques left out without a word.
#[tokio::test(flavor = "multi_thread")]
async fn software_only_techniques_are_counted_and_left_out() {
    let (db, _cleanup) = seeded("gecko_threat_software", &Attack::new().bundle()).await;
    let left_out = threat(&db, "G0016").await;
    assert_eq!(listed(&left_out), ["T1059.001", "T1053.005"]);
    assert_eq!(left_out.threat.counts.software.live, 1);
    assert!(
        noted(&left_out, "1 technique "),
        "{:?}",
        left_out.threat.notes
    );
    let all = ThreatOpts {
        include_software_techniques: true,
        ..of("G0016")
    };
    let all = db.cyber_threat(all).await.expect("a threat");
    assert_eq!(listed(&all), ["T1059.001", "T1053.005", "T1105"]);
    assert_eq!(technique_of(&all, "T1105").used.software, ["S0154"]);
    assert_eq!(all.threat.counts, left_out.threat.counts);
    assert!(!noted(&all, "include_software_techniques"));
}

/// catches: another actor's belief that shows through a status, a count or a list.
#[tokio::test(flavor = "multi_thread")]
async fn another_actors_private_beliefs_change_nothing() {
    let (db, _cleanup) = prepared("gecko_threat_private", &Attack::new()).await;
    let own = claimed(&db, "ann", claim("rule-a", "T1059.001", None)).await;
    let before = threat(&db, "G0016").await;
    let claims = &technique_of(&before, "T1059.001").claims;
    assert_eq!(claims[0].claim.belief_id, own);
    claimed(&db, "bob", claim("rule-b", "T1053.005", Some("reg"))).await;
    sighted(&db, "bob", "seen").await;
    assert_eq!(threat(&db, "G0016").await, before);
}

/// catches: "blind" said of sensors that nobody described.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_sensor_file_nothing_is_assessed() {
    let (db, _cleanup) = seeded("gecko_threat_sensorless", &Attack::new().bundle()).await;
    sync(&db, &documents("[T1053.005]")).await.expect("sync");
    let db = as_actor(&db, "ann");
    claimed(&db, "ann", claim("rule-a", "T1059.001", None)).await;
    let outcome = threat(&db, "G0016").await;
    let technique = technique_of(&outcome, "T1059.001");
    assert_eq!(technique.status, gecko_runtime::CellStatus::Unassessed);
    assert!(technique.telemetry.is_empty());
    assert!(noted(&outcome, "no sensor file is synced"));
}

/// catches: an error, or a made-up part, for a source that says little.
#[tokio::test(flavor = "multi_thread")]
async fn an_adversary_without_links_is_an_empty_reply() {
    let mut actor = stix("threat-actor", 1, "A0001", "Nobody Yet");
    actor["external_references"] = json!([]);
    let stix_id = actor["id"].as_str().expect("an id").to_string();
    let bundle = json!({
        "type": "bundle",
        "id": "bundle--72000000-0000-4000-8000-000000000000",
        "objects": [actor],
    });
    let (db, _cleanup) = seeded("gecko_threat_empty", &bundle.to_string()).await;
    let outcome = threat(&db, &stix_id).await.threat;
    assert_eq!(outcome.threat.title.as_deref(), Some("Nobody Yet"));
    assert_eq!(outcome.threat.stix_id.as_deref(), Some(stix_id.as_str()));
    assert_eq!(outcome.source.collection, None);
    assert!(outcome.techniques.is_empty() && outcome.software.is_empty());
    assert!(outcome.campaigns.is_empty() && outcome.attributed_to.is_empty());
    let last = outcome.notes.last().expect("a note");
    assert!(last.contains("does not say how"), "{last}");
}

/// catches: an id that a search returned and the read refuses.
#[tokio::test(flavor = "multi_thread")]
async fn a_threat_is_found_by_any_of_its_ids() {
    let (db, _cleanup) = seeded("gecko_threat_ids", &Attack::new().bundle()).await;
    let search = ThreatsOpts {
        q: Some("cozy bear".into()),
        ..ThreatsOpts::default()
    };
    let found = threats(&db, search).await.threats.threats.remove(0).object;
    let by_attack_id = threat(&db, "G0016").await;
    assert_eq!(by_attack_id.threat.threat.title.as_deref(), Some("APT29"));
    assert_eq!(by_attack_id.threat.threat.also_known_as, ["Cozy Bear"]);
    assert_eq!(threat(&db, &found.concept_id).await, by_attack_id);
    let stix_id = found.stix_id.expect("a STIX id");
    assert_eq!(threat(&db, &stix_id).await, by_attack_id);
}

/// catches: a wrong or a silent answer for an id that names no adversary.
#[tokio::test(flavor = "multi_thread")]
async fn an_id_that_is_not_a_threat() {
    let mut attack = Attack::new();
    let old = flagged(stix("intrusion-set", 15, "G0099", "An Old Name"), "revoked");
    attack.0.push(old);
    attack.link("G0099", "revoked-by", "G0016");
    let (db, _cleanup) = seeded("gecko_threat_not", &attack.bundle()).await;
    let technique = concept(&db, "T1059.001").await;
    let long = "x".repeat(1025);
    for (id, code, says) in [
        ("T1059.001", ErrorCode::InvalidInput, "attack-pattern"),
        (
            technique.as_str(),
            ErrorCode::InvalidInput,
            "attack-pattern",
        ),
        ("G0099", ErrorCode::InvalidInput, "G0016"),
        ("G9999", ErrorCode::NotFound, "cyber_threats"),
        ("stix/no/such", ErrorCode::NotFound, "cyber_threats"),
        (" ", ErrorCode::InvalidInput, "blank"),
        (long.as_str(), ErrorCode::InvalidInput, "1024"),
    ] {
        let refused = db.cyber_threat(of(id)).await.expect_err(id).to_envelope();
        assert_eq!(refused.code, code, "{id}: {refused:?}");
        assert!(refused.message.contains(says), "{id}: {refused:?}");
        if code == ErrorCode::InvalidInput {
            assert_eq!(refused.field.as_deref(), Some("id"), "{id}");
        }
    }
}

/// catches: a function outside the scope gate, an argument that is not passed on, and a flag
/// that is not a boolean read as false.
#[tokio::test(flavor = "multi_thread")]
async fn a_playbook_asks_about_a_threat() {
    let (db, _cleanup) = seeded("gecko_threats_playbook", &Attack::new().bundle()).await;
    let playbook = |scopes: &str| {
        format!(
            "---\ntype: playbook\ntitle: Ask\nengine: quickjs\nscopes: [{scopes}]\n---\n\
             ```javascript\n\
             const ask = (f, args) => gecko.callExtension(\"cyber-gecko\", f, args);\n\
             const refusal = (f, args) => {{ try {{ ask(f, args); return null }} catch (e) {{ return String(e) }} }};\n\
             const found = ask(\"threats\", {{ q: \"cozy\", kinds: [\"intrusion-set\"], limit: 5 }}).threats;\n\
             const ids = (args) => ask(\"threat\", {{ id: found[0].concept_id, ...args }}).techniques.map((t) => t.attack_id);\n\
             ({{ ids: ids({{}}), all: ids({{ include_software_techniques: true }}),\n\
             flag: refusal(\"threat\", {{ id: \"G0016\", include_software_techniques: \"yes\" }}),\n\
             kinds: refusal(\"threats\", {{ q: \"cozy\", kinds: \"tool\" }}),\n\
             limit: refusal(\"threats\", {{ q: \"cozy\", limit: -1 }}) }})\n```\n"
        )
    };
    let files = [
        (
            "ask.md",
            playbook("cyber-gecko:threats, cyber-gecko:threat"),
        ),
        ("half.md", playbook("cyber-gecko:threats")),
    ];
    sync(&db, &files).await.expect("sync");

    let run = db.run_playbook("ask", RunOpts::cli(false)).await;
    let output = run.expect("run").execution.output;
    assert_eq!(output["ids"], json!(["T1059.001", "T1053.005"]), "{output}");
    let all = json!(["T1059.001", "T1053.005", "T1105"]);
    assert_eq!(output["all"], all, "{output}");
    for (name, said) in [
        ("flag", "'include_software_techniques'"),
        ("kinds", "'kinds'"),
        ("limit", "'limit'"),
    ] {
        let refused = output[name].as_str().expect("refused");
        assert!(refused.contains(said), "{refused}");
    }

    let run = db.run_playbook("half", RunOpts::cli(false)).await;
    let refused = match run {
        Ok(run) => format!("{:?}", run.execution),
        Err(e) => e.to_string(),
    };
    let ungranted = "scope 'cyber-gecko:threat' not granted";
    assert!(refused.contains(ungranted), "{refused}");
}
