//! A technique's parent and sub-techniques, shown beside it and never as it, against live TypeDB
//! (`localhost:1729`). Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use chrono::{DateTime, Utc};
use common::attack::{Attack, flagged, stix, technique};
use common::cyber::{claim, claimed, on, rule, seeded, sync, sync_attack, sync_sensors};
use common::sources::{id, loaded, marked, object, repeated, report as report_on, states};
use common::{Cleanup, as_actor};
use gecko_runtime::{
    CellStatus, Database, Link, Marking, MatrixOpts, RelatedTechnique, Relation, ReportOpts,
    ReportTechnique, RuleRef, SourceReport, Surface, Threat, ThreatObject, ThreatOpts,
    ThreatTechnique, Threats, ThreatsOpts,
};
use serde_json::Value;

const NOT_THE_ONE_NAMED: &str = "is the parent or a sub-technique of the one in the row";
const ASK_THREATS: &str = "`threats` with the technique shows who";

/// The fixture's ATT&CK, in which T1059 has a second sub-technique, T1059.003.
fn attack() -> Attack {
    let mut attack = Attack::new();
    attack
        .0
        .push(technique(12, "T1059.003", "Windows Command Shell"));
    attack.link("T1059.003", "subtechnique-of", "T1059");
    attack
}

/// `attack` and `files`, read as ann.
async fn prepared(prefix: &str, attack: &Attack, files: &[(&str, String)]) -> (Database, Cleanup) {
    let (db, cleanup) = seeded(prefix, &attack.bundle()).await;
    sync(&db, files).await.expect("sync");
    (as_actor(&db, "ann"), cleanup)
}

fn documents() -> [(&'static str, String); 2] {
    [("rule-a.md", rule()), ("reg.md", on("[T1059.001]"))]
}

async fn report_at(db: &Database, source: &str, as_of: Option<DateTime<Utc>>) -> SourceReport {
    let opts = ReportOpts {
        source: source.into(),
        as_of,
        known_at: None,
    };
    let outcome = db.cyber_report(Surface::Http, opts).await;
    outcome.expect("a report").report
}

async fn report(db: &Database, source: &str) -> SourceReport {
    report_at(db, source, None).await
}

async fn threat(db: &Database, id: &str) -> Threat {
    let opts = ThreatOpts {
        id: id.into(),
        ..ThreatOpts::default()
    };
    let outcome = db.cyber_threat(Surface::Http, opts).await;
    outcome.expect("a threat").threat
}

fn named<'a>(report: &'a SourceReport, attack_id: &str) -> &'a ReportTechnique {
    let mut rows = report.techniques.iter();
    rows.find(|t| t.held.attack_id.as_deref() == Some(attack_id))
        .expect(attack_id)
}

fn used<'a>(threat: &'a Threat, attack_id: &str) -> &'a ThreatTechnique {
    let mut rows = threat.techniques.iter();
    rows.find(|t| t.held.attack_id.as_deref() == Some(attack_id))
        .expect(attack_id)
}

/// The related techniques of a report's row, by ATT&CK id.
fn related(row: &ReportTechnique) -> Vec<(&str, Relation)> {
    let all = row.related_techniques.iter().map(|r| &r.related);
    all.map(|r| (r.attack_id.as_deref().expect("an id"), r.relation))
        .collect()
}

fn rules(related: &RelatedTechnique) -> Vec<&str> {
    related
        .rules
        .iter()
        .map(|r| r.concept_id.as_str())
        .collect()
}

fn noted(notes: &[String], part: &str) -> bool {
    notes.iter().any(|n| n.contains(part))
}

/// catches: a rule for a sub-technique that counts for its parent, or that is not shown there; a
/// rule listed once for each of its claims.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_on_a_sub_technique_is_related_and_not_coverage() {
    let attack = attack();
    let (db, _cleanup) = prepared("gecko_related_sub", &attack, &documents()).await;
    loaded(&db, "acme", &[repeated(&attack, "T1059")]).await;
    claimed(&db, "ann", claim("rule-a", "T1059.001", Some("reg"))).await;
    claimed(&db, "ann", claim("rule-a", "T1059.001", None)).await;

    let found = report(&db, "acme").await;
    let row = named(&found, "T1059");
    assert_eq!(row.held.status, CellStatus::Undetected);
    assert!(row.held.claims.is_empty() && row.held.procedures.is_empty());
    assert_eq!(related(row), [("T1059.001", Relation::SubTechnique)]);
    let sub = &row.related_techniques[0];
    let rule = RuleRef {
        concept_id: "rule-a".into(),
        title: Some("A rule".into()),
    };
    assert_eq!(
        (&sub.related.rules, sub.related.rules_more),
        (&vec![rule], 0)
    );
    let procedures: Vec<_> = sub.related.procedures.iter().collect();
    assert_eq!(procedures.len(), 1);
    assert_eq!(
        (
            procedures[0].concept_id.as_str(),
            procedures[0].title.as_deref()
        ),
        ("reg", Some("A way"))
    );
    assert_eq!(sub.also_in, Vec::<String>::new());
    let counts = &found.counts.techniques;
    assert_eq!((counts.live, counts.undetected), (1, 1));
    assert!(found.rules.is_empty() && found.procedures.is_empty());
    assert!(noted(&found.notes, NOT_THE_ONE_NAMED));
}

/// catches: a relation told the wrong way round; a count moved by a claim on a related technique.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_on_the_parent_is_related_as_parent() {
    let (db, _cleanup) = prepared("gecko_related_parent", &attack(), &documents()).await;
    let before = threat(&db, "G0016").await;
    assert_eq!(used(&before, "T1059.001").related_techniques, []);
    assert!(!noted(&before.notes, NOT_THE_ONE_NAMED));
    claimed(&db, "ann", claim("rule-a", "T1059", None)).await;

    let after = threat(&db, "G0016").await;
    let row = used(&after, "T1059.001");
    assert_eq!(row.held.status, CellStatus::Undetected);
    let [parent] = row.related_techniques.as_slice() else {
        panic!("one related technique: {row:?}");
    };
    assert_eq!(
        (parent.attack_id.as_deref(), parent.relation),
        (Some("T1059"), Relation::Parent)
    );
    assert_eq!(rules(parent), ["rule-a"]);
    assert_eq!(after.counts, before.counts);
    assert_eq!(after.rules, []);
    assert!(noted(&after.notes, NOT_THE_ONE_NAMED));
}

/// catches: telemetry judged only for the techniques that have a row.
#[tokio::test(flavor = "multi_thread")]
async fn a_related_technique_is_judged_by_the_sensors() {
    let attack = attack();
    let (db, _cleanup) = prepared("gecko_related_sensors", &attack, &documents()).await;
    loaded(&db, "acme", &[repeated(&attack, "T1059")]).await;
    claimed(&db, "ann", claim("rule-a", "T1059.001", None)).await;
    let status = async || {
        let found = report(&db, "acme").await;
        let related = &named(&found, "T1059").related_techniques;
        related.first().map(|r| r.related.status)
    };
    let cell = async || {
        let matrix = db.cyber_matrix(MatrixOpts::default()).await;
        let cells = matrix.expect("a matrix").matrix.techniques;
        let mut cells = cells.iter();
        let cell = cells.find(|c| c.attack_id.as_deref() == Some("T1059.001"));
        cell.map(|c| c.status)
    };
    assert_eq!(status().await, Some(CellStatus::Unassessed));

    // Linux is declared and has no sensor.
    sync_sensors(&db).await;
    assert_eq!(status().await, Some(CellStatus::Blind));
    assert_eq!(cell().await, Some(CellStatus::Blind));

    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("sensors.yaml");
    let text = "platforms: [Windows]\nsensors:\n  - name: windows-sysmon\n    \
                platforms: [Windows]\n    \
                log_sources: [WinEventLog:Sysmon, WinEventLog:PowerShell]\n";
    std::fs::write(&file, text).expect("write the sensor file");
    db.sync_sensors(&file, None).await.expect("sync sensors");
    assert_eq!(status().await, Some(CellStatus::Covered));
    assert_eq!(cell().await, Some(CellStatus::Covered));
}

/// catches: claims that only the first of two rows has; a rule that claims both lost from one.
#[tokio::test(flavor = "multi_thread")]
async fn a_related_technique_with_its_own_row_is_the_same_twice() {
    let attack = attack();
    let (db, _cleanup) = prepared("gecko_related_twice", &attack, &documents()).await;
    let both = ["T1059", "T1059.001"].map(|id| repeated(&attack, id));
    loaded(&db, "acme", &both).await;
    sync_sensors(&db).await;
    for technique in ["T1059", "T1059.001"] {
        claimed(&db, "ann", claim("rule-a", technique, None)).await;
    }

    let found = report(&db, "acme").await;
    let (parent, sub) = (named(&found, "T1059"), named(&found, "T1059.001"));
    for (row, other) in [(parent, sub), (sub, parent)] {
        assert_eq!(row.held.claims.len(), 1);
        let shown = &row.related_techniques[0].related;
        assert_eq!(shown.concept_id, other.held.concept_id);
        assert_eq!(shown.status, other.held.status);
        assert_eq!(rules(shown), ["rule-a"]);
    }
    assert_eq!(sub.held.status, CellStatus::Blind);
}

/// catches: nothing said when nothing is held, so that a reader takes the technique for unused.
#[tokio::test(flavor = "multi_thread")]
async fn nothing_held_leaves_a_pointer() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_related_none", &attack.bundle()).await;
    loaded(&db, "acme", &[repeated(&attack, "T1059")]).await;
    loaded(&db, "other", &[repeated(&attack, "T1105")]).await;

    let found = report(&db, "acme").await;
    let row = serde_json::to_value(named(&found, "T1059")).expect("JSON");
    assert_eq!(row.get("related_techniques"), None);
    assert!(noted(&found.notes, ASK_THREATS));
    assert!(!noted(&found.notes, NOT_THE_ONE_NAMED));
    // T1105 has no parent and no sub-technique.
    let found = report(&db, "other").await;
    assert!(!noted(&found.notes, ASK_THREATS));
}

/// catches: `attack` or the report's own source among those that also have it, or a source
/// without its marking.
#[tokio::test(flavor = "multi_thread")]
async fn who_else_names_a_related_technique() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_related_also_in", &attack.bundle()).await;
    let own = ["T1059", "T1059.003"].map(|id| repeated(&attack, id));
    loaded(&db, "acme", &own).await;
    let theirs = marked(repeated(&attack, "T1059.001"), "tlp:green");
    loaded(&db, "other", &[theirs]).await;

    let found = report(&db, "acme").await;
    let row = named(&found, "T1059");
    assert_eq!(related(row), [("T1059.001", Relation::SubTechnique)]);
    assert_eq!(row.related_techniques[0].also_in, ["intel/other"]);
    assert_eq!(
        rules(&row.related_techniques[0].related),
        Vec::<&str>::new()
    );
    let other = found.sources.iter().find(|s| s.id == "intel/other");
    assert_eq!(other.expect("other").marking, Some(Marking::Green));
}

/// catches: another actor's private claim shown, or a time that does not reach related claims.
#[tokio::test(flavor = "multi_thread")]
async fn only_visible_claims_of_the_time_are_related() {
    let attack = attack();
    let files = [("rule-a.md", rule())];
    let (db, _cleanup) = prepared("gecko_related_visible", &attack, &files).await;
    loaded(&db, "acme", &[repeated(&attack, "T1059")]).await;
    claimed(&db, "bob", claim("rule-a", "T1059.001", None)).await;
    let before = Utc::now();
    assert_eq!(related(named(&report(&db, "acme").await, "T1059")), []);

    claimed(&db, "ann", claim("rule-a", "T1059.001", None)).await;
    let now = report(&db, "acme").await;
    assert_eq!(related(named(&now, "T1059")).len(), 1);
    let then = report_at(&db, "acme", Some(before)).await;
    assert_eq!(related(named(&then, "T1059")), []);
}

/// catches: a draft or a removed procedure that reads as one in use.
#[tokio::test(flavor = "multi_thread")]
async fn a_draft_or_retired_procedure_says_so() {
    let attack = attack();
    let draft = on("[T1059.001]").replacen("title:", "status: draft\ntitle:", 1);
    let kept = [("rule-a.md", rule()), ("draft.md", draft)];
    let mut files = kept.to_vec();
    files.push(("old.md", on("[T1059.001]")));
    let (db, _cleanup) = prepared("gecko_related_draft", &attack, &files).await;
    loaded(&db, "acme", &[repeated(&attack, "T1059")]).await;
    claimed(&db, "ann", claim("rule-a", "T1059.001", Some("old"))).await;
    sync(&db, &kept).await.expect("one is removed");

    let found = report(&db, "acme").await;
    let related = &named(&found, "T1059").related_techniques;
    let procedures = related.iter().flat_map(|r| &r.related.procedures);
    let procedures: Vec<_> = procedures
        .map(|p| (p.concept_id.as_str(), p.status.as_deref(), p.retired))
        .collect();
    assert_eq!(
        procedures,
        [("draft", Some("draft"), false), ("old", None, true)]
    );
}

/// catches: a list cut without a word on how much is left out.
#[tokio::test(flavor = "multi_thread")]
async fn long_lists_are_cut_and_counted() {
    let attack = attack();
    let names: Vec<(String, String)> = (0..12)
        .map(|n| (format!("rule-{n:02}"), format!("way-{n:02}")))
        .collect();
    let paths: Vec<(String, String)> = names
        .iter()
        .flat_map(|(r, w)| {
            [
                (format!("{r}.md"), rule()),
                (format!("{w}.md"), on("[T1059.001]")),
            ]
        })
        .collect();
    let files: Vec<(&str, String)> = paths.iter().map(|(p, t)| (p.as_str(), t.clone())).collect();
    let (db, _cleanup) = prepared("gecko_related_cut", &attack, &files).await;
    loaded(&db, "acme", &[repeated(&attack, "T1059")]).await;
    for (rule, _) in &names {
        claimed(&db, "ann", claim(rule, "T1059.001", None)).await;
    }

    let found = report(&db, "acme").await;
    let related = &named(&found, "T1059").related_techniques;
    let cut: Vec<_> = related
        .iter()
        .map(|r| &r.related)
        .map(|r| {
            (
                r.rules.len(),
                r.rules_more,
                r.procedures.len(),
                r.procedures_more,
            )
        })
        .collect();
    assert_eq!(cut, [(10, 2, 10, 2)]);
}

/// catches: a sibling taken for a relative; a retired technique that is still one, or that makes
/// the read fail.
#[tokio::test(flavor = "multi_thread")]
async fn siblings_and_retired_ones_are_not_related() {
    let mut attack = attack();
    let files = [("rule-a.md", rule())];
    let (db, _cleanup) = prepared("gecko_related_live", &attack, &files).await;
    let both = ["T1059", "T1059.001"].map(|id| repeated(&attack, id));
    loaded(&db, "acme", &both).await;
    for technique in ["T1059.001", "T1059.003"] {
        claimed(&db, "ann", claim("rule-a", technique, None)).await;
    }
    let subs = [
        ("T1059.001", Relation::SubTechnique),
        ("T1059.003", Relation::SubTechnique),
    ];
    let found = report(&db, "acme").await;
    assert_eq!(related(named(&found, "T1059")), subs);
    assert_eq!(related(named(&found, "T1059.001")), []);

    let mut deprecate = |attack_id: &str| {
        let id = attack.id(attack_id);
        for object in attack.0.iter_mut().filter(|o| o["id"] == id) {
            *object = flagged(object.clone(), "x_mitre_deprecated");
        }
        attack.bundle()
    };
    sync_attack(&db, &deprecate("T1059.003")).await;
    let found = report(&db, "acme").await;
    assert_eq!(related(named(&found, "T1059")), subs[..1]);

    sync_attack(&db, &deprecate("T1059")).await;
    let found = report(&db, "acme").await;
    let sub = named(&found, "T1059.001");
    assert_eq!((&sub.held.parent, related(sub)), (&None, vec![]));
}

fn using(technique: &str) -> ThreatsOpts {
    ThreatsOpts {
        technique: Some(technique.into()),
        ..ThreatsOpts::default()
    }
}

/// `opts` with those that are only named together with a technique.
fn with_named(opts: ThreatsOpts) -> ThreatsOpts {
    ThreatsOpts {
        include_named_together: true,
        ..opts
    }
}

async fn threats(db: &Database, opts: ThreatsOpts) -> Threats {
    let outcome = db.cyber_threats(Surface::Http, opts).await;
    outcome.expect("threats").threats
}

fn title(object: &ThreatObject) -> &str {
    object.title.as_deref().expect("a title")
}

fn listed(found: &Threats) -> Vec<&str> {
    found.threats.iter().map(|t| title(&t.object)).collect()
}

fn listed_by_related(found: &Threats) -> Vec<&str> {
    let rows = found.threats_by_related_technique.iter();
    rows.map(|t| title(&t.object)).collect()
}

/// The related techniques of the row `name`, by ATT&CK id, and whether it uses each.
fn via<'a>(found: &'a Threats, name: &str) -> Vec<(&'a str, Relation, bool)> {
    let mut rows = found.threats_by_related_technique.iter();
    let row = rows.find(|t| title(&t.object) == name).expect(name);
    let via = row.via.iter();
    via.map(|v| {
        let id = v.attack_id.as_deref().expect("an id");
        (id, v.relation, v.used.is_some())
    })
    .collect()
}

/// A source's actor `n` that uses `techniques`, with the statements.
fn actor(attack: &Attack, n: usize, name: &str, techniques: &[&str]) -> Vec<Value> {
    let actor = object("threat-actor", n, name);
    let uses = techniques
        .iter()
        .enumerate()
        .map(|(i, t)| states(n * 100 + i, &actor["id"], "uses", &attack.id(t)));
    let uses: Vec<Value> = uses.collect();
    [vec![actor], uses].concat()
}

/// A report that names the actor `n` and `techniques`.
fn names(attack: &Attack, n: usize, techniques: &[&str]) -> Value {
    let mut ids = vec![id("threat-actor", n)];
    let techniques = techniques.iter().map(|t| attack.id(t));
    ids.extend(techniques.map(|id| id.as_str().expect("an id").to_string()));
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    report_on(n, &ids)
}

const SUB: Relation = Relation::SubTechnique;

/// catches: users of a sub-technique listed as users of the technique; a reversed relation; a
/// sibling taken for a relative; a source that only holds such a user without its marking.
#[tokio::test(flavor = "multi_thread")]
async fn users_of_a_sub_technique_are_listed_apart() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_related_users", &attack.bundle()).await;
    let found = threats(&db, using("T1059")).await;
    assert_eq!((found.total, listed(&found)), (0, vec![]));
    assert_eq!(listed_by_related(&found), ["APT29"]);
    assert_eq!(via(&found, "APT29"), [("T1059.001", SUB, true)]);
    let used = found.threats_by_related_technique[0].via[0].used.as_ref();
    let direct = used.and_then(|u| u.direct.as_ref()).expect("used directly");
    let says: Vec<&str> = direct.said.iter().map(|s| s.source.as_str()).collect();
    assert_eq!(says, ["attack"]);
    assert_eq!(found.related_total, Some(1));

    let objects = [
        actor(&attack, 1, "Of the parent", &["T1059"]),
        actor(&attack, 2, "Of a sibling", &["T1059.003"]),
    ];
    loaded(&db, "acme", &objects.concat()).await;
    loaded(&db, "holds", &[repeated(&attack, "G0016")]).await;
    let found = threats(&db, using("T1059")).await;
    let rows = &found.threats_by_related_technique;
    let group = rows.iter().find(|t| title(&t.object) == "APT29");
    let held_by = &group.expect("APT29").object.sources;
    assert_eq!(held_by, &["attack", "intel/holds"]);
    assert!(found.sources.iter().any(|s| s.id == "intel/holds"));

    let found = threats(&db, using("T1059.001")).await;
    assert_eq!(listed(&found), ["APT29"]);
    assert_eq!(listed_by_related(&found), ["Of the parent"]);
    let parent = [("T1059", Relation::Parent, true)];
    assert_eq!(via(&found, "Of the parent"), parent);
    assert_eq!(found.related_total, Some(1));
}

/// catches: a threat that is counted nowhere, or twice; one that a source names with both told
/// as a user of a related one.
#[tokio::test(flavor = "multi_thread")]
async fn each_threat_is_placed_by_what_it_does() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_related_placed", &attack.bundle()).await;
    let (parent, sub) = ("T1059", "T1059.001");
    let mut objects = [
        actor(&attack, 1, "A1", &[parent]),
        actor(&attack, 2, "A2", &[sub]),
        actor(&attack, 3, "A3", &[sub]),
        actor(&attack, 4, "A4", &[]),
        // Sorts first by name and by id.
        actor(&attack, 0, "A 5", &[]),
        actor(&attack, 6, "A6", &[parent, sub]),
    ]
    .concat();
    objects.extend([
        names(&attack, 3, &[parent]),
        names(&attack, 4, &[parent, sub]),
        names(&attack, 0, &[sub]),
    ]);
    loaded(&db, "acme", &objects).await;

    let found = threats(&db, using(parent)).await;
    assert_eq!(listed(&found), ["A1", "A6"]);
    assert_eq!((found.total, found.named_together_only), (2, Some(2)));
    assert_eq!(listed_by_related(&found), ["APT29", "A2", "A3"]);
    let related = (found.related_total, found.related_named_together_only);
    assert_eq!(related, (Some(3), Some(1)));

    let found = threats(&db, with_named(using(parent))).await;
    assert_eq!(listed(&found), ["A1", "A6", "A3", "A4"]);
    assert_eq!((found.total, found.named_together_only), (4, Some(2)));
    assert_eq!(listed_by_related(&found), ["APT29", "A2", "A3", "A 5"]);
    let related = (found.related_total, found.related_named_together_only);
    assert_eq!(related, (Some(4), Some(1)));
    let a3 = found.threats.iter().find(|t| title(&t.object) == "A3");
    let a3 = a3.expect("A3");
    assert_eq!((&a3.used, a3.named_together.len()), (&None, 1));
    assert_eq!(via(&found, "A3"), [(sub, SUB, true)]);
    assert_eq!(via(&found, "A 5"), [(sub, SUB, false)]);
}

/// catches: the numbers for the technique itself moved by who uses a related one.
#[tokio::test(flavor = "multi_thread")]
async fn the_numbers_of_the_technique_itself_do_not_move() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_related_exact", &attack.bundle()).await;
    loaded(&db, "acme", &actor(&attack, 1, "A1", &["T1059"])).await;
    let exact = async || {
        let found = threats(&db, using("T1059")).await;
        (found.total, found.named_together_only, found.threats)
    };
    let before = exact().await;
    assert_eq!(before.0, 1);
    let mut objects = actor(&attack, 2, "A2", &["T1059.001"]);
    objects.extend(actor(&attack, 3, "A3", &[]));
    objects.push(names(&attack, 3, &["T1059.001"]));
    loaded(&db, "beta", &objects).await;
    assert_eq!(exact().await, before);
}

/// catches: a mention told as a use.
#[tokio::test(flavor = "multi_thread")]
async fn via_has_mentions_only_when_asked() {
    let attack = attack();
    let (db, _cleanup) = seeded("gecko_related_mention", &attack.bundle()).await;
    let mut objects = actor(&attack, 1, "A1", &["T1059.001"]);
    objects.push(names(&attack, 1, &["T1059.003"]));
    loaded(&db, "acme", &objects).await;
    let found = threats(&db, using("T1059")).await;
    assert_eq!(via(&found, "A1"), [("T1059.001", SUB, true)]);
    let found = threats(&db, with_named(using("T1059"))).await;
    let both = [("T1059.001", SUB, true), ("T1059.003", SUB, false)];
    assert_eq!(via(&found, "A1"), both);
}

/// catches: use through a campaign lost, or told as the threat's own.
#[tokio::test(flavor = "multi_thread")]
async fn a_campaigns_use_keeps_its_hops() {
    let mut attack = attack();
    attack.link("C0030", "uses", "T1059.003");
    let (db, _cleanup) = seeded("gecko_related_campaign", &attack.bundle()).await;
    let (campaign, group) = (attack.id("C0030"), attack.id("G0016"));
    let attributed = states(1, &campaign, "attributed-to", &group);
    loaded(&db, "acme", &[attributed]).await;

    let found = threats(&db, using("T1059")).await;
    let rows = &found.threats_by_related_technique;
    let row = rows.iter().find(|t| title(&t.object) == "APT29");
    let uses = row.expect("APT29").via.iter().map(|v| {
        let used = v.used.as_ref().expect("used");
        let campaigns = used.campaigns.iter().map(|c| {
            let says = |link: &Link| -> Vec<String> {
                link.said.iter().map(|s| s.source.clone()).collect()
            };
            (c.attack_id.as_deref(), says(&c.link), says(&c.attributed))
        });
        let campaigns: Vec<_> = campaigns.collect();
        (v.attack_id.as_deref(), used.direct.is_some(), campaigns)
    });
    let says = |source: &str| vec![source.to_string()];
    let through = (Some("C0030"), says("attack"), says("intel/acme"));
    assert_eq!(
        uses.collect::<Vec<_>>(),
        [
            (Some("T1059.001"), true, vec![]),
            (Some("T1059.003"), false, vec![through])
        ]
    );
    assert!(found.sources.iter().any(|s| s.id == "intel/acme"));
}

/// catches: one limit for both lists, or a total that a filter or the limit does not reach, or
/// reaches wrongly.
#[tokio::test(flavor = "multi_thread")]
async fn the_filters_and_the_limit_apply_to_each_list() {
    let mut attack = attack();
    let ended = stix("intrusion-set", 20, "G0020", "An Old Group");
    attack.0.push(flagged(ended, "x_mitre_deprecated"));
    attack.link("G0020", "uses", "T1059.001");
    let (db, _cleanup) = seeded("gecko_related_filters", &attack.bundle()).await;
    let objects = [
        actor(&attack, 1, "Exact 1", &["T1059"]),
        actor(&attack, 2, "Exact 2", &["T1059"]),
        actor(&attack, 3, "Exact 3", &["T1059"]),
        actor(&attack, 4, "Related 4", &["T1059.001"]),
        actor(&attack, 5, "Related 5", &["T1059.001"]),
    ];
    loaded(&db, "acme", &objects.concat()).await;

    let opts = ThreatsOpts {
        limit: Some(2),
        ..using("T1059")
    };
    let found = threats(&db, opts).await;
    assert_eq!(listed(&found), ["Exact 1", "Exact 2"]);
    assert_eq!(listed_by_related(&found), ["APT29", "Related 4"]);
    assert_eq!((found.total, found.related_total), (3, Some(3)));

    let opts = ThreatsOpts {
        q: Some("related 5".into()),
        ..using("T1059")
    };
    let found = threats(&db, opts).await;
    assert_eq!(listed_by_related(&found), ["Related 5"]);
    assert_eq!((found.total, found.related_total), (0, Some(1)));

    let opts = ThreatsOpts {
        kinds: Some(vec!["campaign".into()]),
        ..using("T1059")
    };
    let found = threats(&db, opts).await;
    assert_eq!(listed_by_related(&found), Vec::<&str>::new());
    assert_eq!(found.related_total, Some(0));

    let opts = ThreatsOpts {
        include_retired: true,
        ..using("T1059")
    };
    let found = threats(&db, opts).await;
    assert!(listed_by_related(&found).contains(&"An Old Group"));
    assert_eq!(found.related_total, Some(4));
}

/// catches: a 0 that says nobody where nothing was asked, or null where nobody was found.
#[tokio::test(flavor = "multi_thread")]
async fn without_a_technique_there_is_no_related_list() {
    let (db, _cleanup) = seeded("gecko_related_no_technique", &attack().bundle()).await;
    let numbers = |found: &Threats| {
        let listed = found.threats_by_related_technique.len();
        (
            listed,
            found.related_total,
            found.related_named_together_only,
        )
    };
    let by_name = ThreatsOpts {
        q: Some("apt29".into()),
        ..ThreatsOpts::default()
    };
    assert_eq!(numbers(&threats(&db, by_name).await), (0, None, None));
    let alone = threats(&db, using("T1105")).await;
    assert_eq!(numbers(&alone), (0, Some(0), Some(0)));
}
