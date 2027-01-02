//! Finding and reading one intelligence source, against live TypeDB (`localhost:1729`). Each
//! test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::attack::{Attack, stix};
use common::cyber::{on, rule, seeded, sync, sync_sensors};
use common::sources::{id, loaded, marked, named, object, repeated, report, states, theirs};
use common::store;
use cyber_gecko::intel::read::{Access, Intel, ThingKind};
use gecko_runtime::{
    Audience, ClaimOpts, Database, ErrorCode, Marking, MatchedKind, ReportOpts, ReportsOpts,
    SourceCounts, SourceReport, SourceReports, Surface, ThreatOpts,
};
use serde_json::{Value, json};

/// ATT&CK as `attack` has it, with `more` in the same file.
fn attack_and(attack: &Attack, more: &[Value]) -> String {
    let mut bundle: Value = serde_json::from_str(&attack.bundle()).expect("a bundle");
    let objects = bundle["objects"].as_array_mut().expect("objects");
    objects.extend_from_slice(more);
    bundle.to_string()
}

/// A vulnerability that has a CVE id in a reference alone.
fn toolshell(n: usize) -> Value {
    let mut cited = object("vulnerability", n, "ToolShell");
    cited["external_references"] =
        json!([{ "source_name": "cve", "external_id": "CVE-2025-49704" }]);
    cited
}

/// catches: one CVE id in two cases read as two; a vulnerability that an earlier `sync-stix`
/// loaded taken for ATT&CK's, which splits it from the same CVE in another source.
#[tokio::test(flavor = "multi_thread")]
async fn one_cve_in_two_sources_is_one_thing() {
    let attack = Attack::new();
    let known = object("vulnerability", 1, "cve-2025-49704");
    let stix = attack_and(&attack, std::slice::from_ref(&known));
    let (db, _cleanup) = seeded("gecko_reports_cve", &stix).await;
    loaded(&db, "acme", &[known]).await;
    loaded(&db, "beta", &[toolshell(2)]).await;

    let read = Intel::read(&store(db.name()).await, Access::Unrestricted).await;
    let intel = read.expect("what the sources say");
    let found: Vec<_> = intel
        .things
        .values()
        .map(|t| (t.kind(), t.concept_id.is_some(), t.sources()))
        .collect();
    let both = ["intel/acme", "intel/beta"].into();
    assert_eq!(found, [(ThingKind::Vulnerability, false, both)]);
}

/// What an agent reads.
async fn reports(db: &Database, q: Option<&str>, limit: Option<usize>) -> SourceReports {
    let q = q.map(String::from);
    let outcome = db.cyber_reports(Surface::Mcp, ReportsOpts { q, limit });
    outcome.await.expect("sources").reports
}

fn indicator(n: usize, pattern: &str) -> Value {
    let mut indicator = object("indicator", n, "A bad thing");
    indicator["pattern"] = json!(pattern);
    indicator["pattern_type"] = json!("stix");
    indicator["valid_from"] = json!("2026-01-01T00:00:00Z");
    indicator
}

fn domain(n: usize, value: &str) -> Value {
    json!({ "type": "domain-name", "id": id("domain-name", n), "value": value })
}

/// catches: one kind of text that is not searched, a match that is not named, or one that is
/// shown as the caller wrote it.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_is_found_by_what_it_holds() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_reports_found", &attack.bundle()).await;
    let mut actor = object("threat-actor", 1, "Earth Lamia");
    actor["aliases"] = json!(["Operation Marten"]);
    let hash = "d41d8cd98f00b204e9800998ecf8427e";
    let title = named(report(1, &[&id("threat-actor", 1)]), "Under the Hood");
    let objects = [
        marked(title, "tlp:amber"),
        actor,
        repeated(&attack, "G0016"),
        theirs("attack-pattern", 2, "T1059.001"),
        theirs("attack-pattern", 3, "T1086"),
        toolshell(4),
        indicator(5, &format!("[file:hashes.MD5 = '{hash}']")),
        domain(6, "evil.example"),
    ];
    loaded(&db, "acme", &objects).await;
    let other = named(report(7, &[&id("malware", 8)]), "Another");
    loaded(&db, "beta", &[other]).await;

    for (q, kind, text) in [
        ("acme", MatchedKind::Source, "intel/acme"),
        ("intel/ACME", MatchedKind::Source, "intel/acme"),
        ("the hood", MatchedKind::Title, "Under the Hood"),
        ("marten", MatchedKind::OtherName, "Operation Marten"),
        ("t1059.001", MatchedKind::AttackId, "T1059.001"),
        ("t1086", MatchedKind::AttackId, "T1086"),
        ("g0016", MatchedKind::AttackId, "G0016"),
        ("cve-2025-49704", MatchedKind::CveId, "CVE-2025-49704"),
        (&hash.to_uppercase(), MatchedKind::Value, hash),
        ("evil[.]example", MatchedKind::Value, "evil.example"),
    ] {
        let found = reports(&db, Some(q), None).await;
        let sources: Vec<&str> = found.reports.iter().map(|r| r.source.as_str()).collect();
        assert_eq!((found.total, sources), (1, vec!["intel/acme"]), "{q}");
        let row = &found.reports[0];
        assert_eq!(row.marking, Some(Marking::Amber));
        let matched = row.matched.as_ref().expect(q);
        assert_eq!((matched.kind, matched.text.as_str()), (kind, text), "{q}");
    }
    assert_eq!(reports(&db, Some("nothing"), None).await.total, 0);
}

/// catches: a total of the page alone, an exact match below a partial one, or a count of
/// objects where the list has one row for several.
#[tokio::test(flavor = "multi_thread")]
async fn the_list_is_counted_and_ordered() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_reports_list", &attack.bundle()).await;
    let (group, own) = (attack.id("G0016"), json!(id("malware", 4)));
    let objects = [
        named(report(1, &[&id("malware", 4)]), "acme"),
        repeated(&attack, "G0016"),
        object("campaign", 2, "A Campaign"),
        object("threat-actor", 3, "An Actor"),
        object("malware", 4, "A Loader"),
        theirs("attack-pattern", 5, "T1059.001"),
        theirs("attack-pattern", 6, "T1086"),
        theirs("attack-pattern", 7, "T9999"),
        object("vulnerability", 8, "CVE-2025-49704"),
        indicator(9, "[domain-name:value = 'evil.example']"),
        domain(10, "evil.example"),
        object("identity", 11, "Someone"),
        object("infrastructure", 12, "A Server"),
        object("location", 13, "Somewhere"),
        states(14, &group, "uses", &own),
        states(15, &own, "targets", &json!(id("identity", 11))),
    ];
    loaded(&db, "acme", &objects).await;
    let of_beta = [
        named(report(16, &[&id("malware", 4)]), "On acme"),
        object("identity", 18, "A Victim"),
        object("identity", 19, "Another Victim"),
        states(
            20,
            &json!(id("identity", 18)),
            "related-to",
            &json!(id("identity", 19)),
        ),
    ];
    loaded(&db, "beta", &of_beta).await;
    let of_gamma = named(report(17, &[&id("malware", 4)]), "Other");
    loaded(&db, "gamma", &[of_gamma]).await;

    let all = reports(&db, None, Some(1)).await;
    let first = &all.reports[0];
    assert_eq!((all.total, all.reports.len()), (3, 1));
    let newest = (first.source.as_str(), &first.matched);
    assert_eq!(newest, ("intel/gamma", &None));
    assert_eq!(first.titles, ["Other"]);

    let found = reports(&db, Some("acme"), None).await;
    let order: Vec<_> = found
        .reports
        .iter()
        .map(|r| (r.source.as_str(), r.matched.as_ref().map(|m| m.kind)))
        .collect();
    let (source, title) = (Some(MatchedKind::Source), Some(MatchedKind::Title));
    assert_eq!(order, [("intel/acme", source), ("intel/beta", title)]);
    let counts = SourceCounts {
        reports: 1,
        threats: 3,
        software: 1,
        techniques: 1,
        other_techniques: 1,
        vulnerabilities: 1,
        indicators: 2,
        others: 3,
        statements: 2,
        ..SourceCounts::default()
    };
    assert_eq!(found.reports[0].counts, counts);
    assert_eq!(found.reports[1].counts.statements, 1);
}

/// What a person reads of the source `source`.
async fn report_of(db: &Database, source: &str) -> SourceReport {
    let opts = ReportOpts {
        source: source.into(),
        ..ReportOpts::default()
    };
    let outcome = db.cyber_report(Surface::Http, opts).await;
    outcome.expect("a report").report
}

/// The concept id of ATT&CK's `attack_id`.
fn ours(attack: &Attack, attack_id: &str) -> String {
    let id = attack.id(attack_id);
    let (kind, uuid) = id
        .as_str()
        .and_then(|id| id.split_once("--"))
        .expect("an id");
    format!("stix/{kind}/{uuid}")
}

fn labelled(mut object: Value, labels: &[&str]) -> Value {
    object["labels"] = json!(labels);
    object
}

fn noted(report: &SourceReport, part: &str) -> bool {
    report.notes.iter().any(|note| note.contains(part))
}

const ONLY_NAMED: &str = "only named";

/// catches: something loaded that no one can see, or that is shown twice.
#[tokio::test(flavor = "multi_thread")]
async fn every_object_of_a_file_is_in_its_report() {
    let mut attack = Attack::new();
    attack
        .0
        .push(stix("course-of-action", 20, "M1042", "Disable It"));
    let (db, _cleanup) = seeded("gecko_report_all", &attack.bundle()).await;
    let others = [
        "identity",
        "incident",
        "infrastructure",
        "location",
        "malware-analysis",
        "note",
        "observed-data",
        "opinion",
    ];
    let observables = [
        "artifact",
        "autonomous-system",
        "directory",
        "domain-name",
        "email-addr",
        "email-message",
        "file",
        "ipv4-addr",
        "ipv6-addr",
        "mac-addr",
        "mutex",
        "network-traffic",
        "process",
        "software",
        "url",
        "user-account",
        "windows-registry-key",
        "x509-certificate",
    ];
    let mut objects = vec![
        labelled(
            report(1, &[&id("malware", 7)]),
            &[r#"misp-galaxy:threat-actor="Axiom""#],
        ),
        report(2, &[&id("campaign", 4)]),
        object("grouping", 3, "A Group of Things"),
        repeated(&attack, "G0016"),
        object("campaign", 4, "A Campaign"),
        object("threat-actor", 5, "An Actor"),
        object("tool", 6, "A Tool"),
        theirs("attack-pattern", 8, "T1059.001"),
        theirs("attack-pattern", 9, "T9999"),
        object("vulnerability", 10, "A Hole"),
        indicator(11, "[domain-name:value = 'evil.example']"),
        theirs("course-of-action", 12, "M1042"),
        theirs("course-of-action", 13, "M1042"),
        states(1, &attack.id("G0016"), "uses", &json!(id("tool", 6))),
        states(
            2,
            &json!(id("campaign", 4)),
            "attributed-to",
            &json!(id("threat-actor", 5)),
        ),
        states(
            3,
            &json!(id("threat-actor", 5)),
            "targets",
            &json!(id("identity", 14)),
        ),
    ];
    let observed = others.iter().chain(&observables);
    objects.extend(observed.map(|kind| object(kind, 14, "Another")));
    loaded(&db, "acme", &objects).await;

    let found = report_of(&db, "acme").await;
    let expect = |what: &str, found: Vec<&String>, count: usize, ids: Vec<String>| {
        assert_eq!(found, ids.iter().collect::<Vec<_>>(), "{what}");
        assert_eq!(count, ids.len(), "{what}");
    };
    let held = found.counts.held;
    let of_each = |kinds: &[&str]| kinds.iter().map(|k| id(k, 14)).collect::<Vec<_>>();
    let ids = found.reports.iter().map(|r| &r.id).collect();
    let all = vec![id("grouping", 3), id("report", 1), id("report", 2)];
    expect("reports", ids, held.reports, all);
    let ids = found.threats.iter().map(|t| &t.threat.id).collect();
    let all = vec![
        ours(&attack, "G0016"),
        "acme:galaxy:threat-actor:Axiom".into(),
        id("campaign", 4),
        id("threat-actor", 5),
    ];
    expect("threats", ids, held.threats, all);
    let ids = found.software.iter().map(|t| &t.threat.id).collect();
    let all = vec![id("malware", 7), id("tool", 6)];
    expect("software", ids, held.software, all);
    let ids = found.techniques.iter().map(|t| &t.held.concept_id);
    let all = vec![ours(&attack, "T1059.001")];
    expect("techniques", ids.collect(), held.techniques, all);
    let ids = found.other_techniques.iter().map(|t| &t.id).collect();
    let all = vec![id("attack-pattern", 9)];
    expect("other techniques", ids, held.other_techniques, all);
    let ids = found.vulnerabilities.iter().map(|v| &v.id).collect();
    let all = vec![id("vulnerability", 10)];
    expect("vulnerabilities", ids, held.vulnerabilities, all);
    let ids = found.indicators.iter().map(|i| &i.id).collect();
    let all = [vec![id("indicator", 11)], of_each(&observables)].concat();
    expect("indicators", ids, held.indicators, all);
    let ids = found.others.iter().map(|o| &o.id).collect();
    let all = [vec![ours(&attack, "M1042")], of_each(&others)].concat();
    expect("others", ids, held.others, all);
    let stated = found.statements.iter();
    let stated: Vec<_> = stated
        .map(|s| (s.subject.as_str(), s.verb.as_str(), s.object.as_str()))
        .collect();
    let (group, tool) = (ours(&attack, "G0016"), id("tool", 6));
    let (campaign, actor) = (id("campaign", 4), id("threat-actor", 5));
    let victim = id("identity", 14);
    let all = [
        (group.as_str(), "uses", tool.as_str()),
        (&campaign, "attributed-to", &actor),
        (&actor, "targets", &victim),
    ];
    assert_eq!(stated, all);
    assert_eq!(held.statements, all.len());
}

/// catches: who else has a thing, half of the question, left unanswered.
#[tokio::test(flavor = "multi_thread")]
async fn a_report_says_who_else_has_a_thing() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_also", &attack.bundle()).await;
    let shared = [
        repeated(&attack, "G0016"),
        repeated(&attack, "T1059.001"),
        object("threat-actor", 1, "An Actor"),
    ];
    let title = marked(
        named(report(9, &[&id("threat-actor", 1)]), "Theirs"),
        "tlp:green",
    );
    for (name, cve) in [
        ("acme", object("vulnerability", 2, "cve-2025-49704")),
        ("beta", toolshell(3)),
    ] {
        let objects = [&shared[..], &[title.clone(), cve]].concat();
        loaded(&db, name, &objects).await;
    }

    let found = report_of(&db, "acme").await;
    let [group, actor] = &found.threats[..] else {
        panic!("two threats: {found:?}");
    };
    assert_eq!(group.also_in, ["attack", "intel/beta"]);
    assert_eq!(actor.also_in, ["intel/beta"]);
    assert_eq!(found.techniques[0].also_in, ["attack", "intel/beta"]);
    assert_eq!(found.vulnerabilities[0].also_in, ["intel/beta"]);
    let sources = found.sources.iter().map(|s| (s.id.as_str(), s.marking));
    let green = Some(Marking::Green);
    let all = [
        ("attack", None),
        ("intel/acme", green),
        ("intel/beta", green),
    ];
    assert_eq!(sources.collect::<Vec<_>>(), all);
}

/// catches: a reply that grows with every source that has the same things.
#[tokio::test(flavor = "multi_thread")]
async fn a_report_names_ten_of_those_that_have_a_thing() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_also_cap", &attack.bundle()).await;
    let objects = [
        repeated(&attack, "G0016"),
        object("threat-actor", 1, "An Actor"),
    ];
    for n in 0..12 {
        loaded(&db, &format!("s{n:02}"), &objects).await;
    }

    let found = report_of(&db, "s00").await;
    let [group, actor] = &found.threats[..] else {
        panic!("two threats: {found:?}");
    };
    let others: Vec<String> = (1..12).map(|n| format!("intel/s{n:02}")).collect();
    assert_eq!(group.also_in[0], "attack");
    assert_eq!(group.also_in[1..], others[..9]);
    assert_eq!(group.also_in_more, 2);
    assert_eq!(actor.also_in, others[..10]);
    assert_eq!(actor.also_in_more, 1);
    let sources: Vec<&str> = found.sources.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(sources.len(), 12, "only those named: {sources:?}");
}

/// catches: another source quoted in this one's report.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_is_this_sources_word() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_link", &attack.bundle()).await;
    for name in ["acme", "beta"] {
        let mut uses = states(1, &attack.id("G0016"), "uses", &attack.id("T1059.001"));
        uses["description"] = json!(format!("{name} says so"));
        loaded(&db, name, &[uses]).await;
    }

    let found = report_of(&db, "acme").await;
    let [user] = &found.techniques[0].used_by[..] else {
        panic!("one user: {found:?}");
    };
    assert_eq!((&user.id, user.link.more), (&ours(&attack, "G0016"), 0));
    let said = user.link.said.iter();
    let said: Vec<_> = said
        .map(|s| (s.source.as_str(), s.quote.as_deref()))
        .collect();
    assert_eq!(said, [("intel/acme", Some("acme says so"))]);
    assert_eq!(found.statements[0].said, user.link.said[0]);
    assert!(!noted(&found, ONLY_NAMED));
}

/// catches: a mention shown as a use, or the id that the file has lost behind ATT&CK's.
#[tokio::test(flavor = "multi_thread")]
async fn naming_is_not_using() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_named", &attack.bundle()).await;
    let itself = attack.id("T1059.001");
    let labels = [
        r#"misp-galaxy:mitre-intrusion-set="APT29 - G0016""#,
        r#"misp-galaxy:mitre-attack-pattern="Old PowerShell - T1086""#,
    ];
    let one = labelled(report(1, &[itself.as_str().expect("an id")]), &labels);
    loaded(&db, "acme", &[one]).await;

    let found = report_of(&db, "acme").await;
    let [powershell] = &found.techniques[..] else {
        panic!("one technique: {found:?}");
    };
    assert_eq!(powershell.held.attack_id.as_deref(), Some("T1059.001"));
    assert_eq!(powershell.replaced_ids, ["T1086"]);
    assert_eq!(powershell.used_by, []);
    let by = (
        &powershell.named.named_by[..],
        powershell.named.named_by_more,
    );
    assert_eq!(by, (&[id("report", 1)][..], 0));
    assert_eq!(found.threats[0].named.named_by, [id("report", 1)]);
    assert!(noted(&found, ONLY_NAMED), "{:?}", found.notes);
}

/// catches: a technique that ATT&CK lacks read as one that somebody used.
#[tokio::test(flavor = "multi_thread")]
async fn naming_an_unknown_technique_is_not_using() {
    let (db, _cleanup) = seeded("gecko_report_unknown", &Attack::new().bundle()).await;
    let label = r#"misp-galaxy:mitre-attack-pattern="Made Up - T9999""#;
    loaded(&db, "acme", &[labelled(report(1, &[]), &[label])]).await;

    let found = report_of(&db, "acme").await;
    assert_eq!(
        (found.techniques.len(), found.other_techniques.len()),
        (0, 1)
    );
    assert!(noted(&found, ONLY_NAMED), "{:?}", found.notes);
}

/// catches: two answers for one technique, or a time that does not reach the claims.
#[tokio::test(flavor = "multi_thread")]
async fn a_technique_is_judged_as_in_a_threat() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_judged", &attack.bundle()).await;
    let files = [("rule.md", rule()), ("way.md", on("[T1059.001]"))];
    sync(&db, &files).await.expect("a rule and a procedure");
    sync_sensors(&db).await;
    loaded(&db, "acme", &[repeated(&attack, "T1059.001")]).await;
    let before = chrono::Utc::now();
    let claim = ClaimOpts {
        logic_id: "rule".into(),
        technique_id: "T1059.001".into(),
        procedure_id: None,
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Team,
        source: common::tool("cyber_claim"),
    };
    let ann = common::agent(&db, "ann");
    ann.claim(claim).await.expect("a claim");

    let found = report_of(&db, "acme").await;
    let opts = ThreatOpts {
        id: "G0016".into(),
        ..ThreatOpts::default()
    };
    let threat = db.cyber_threat(Surface::Http, opts).await;
    let threat = threat.expect("a threat").threat;
    let held = &found.techniques[0].held;
    assert_eq!(*held, threat.techniques[0].held);
    assert_eq!((held.claims.len(), held.procedures.len()), (1, 1));
    assert_eq!(found.rules, threat.rules);
    assert_eq!(found.procedures, threat.procedures);
    assert_eq!(found.counts.techniques, threat.counts.attack.direct);

    let opts = ReportOpts {
        source: "acme".into(),
        as_of: Some(before),
        known_at: None,
    };
    let then = db
        .cyber_report(Surface::Http, opts)
        .await
        .expect("a report");
    assert_eq!(then.report.techniques[0].held.claims, []);
    assert_eq!(then.report.rules, []);
}

/// catches: another source's word under this one's name.
#[tokio::test(flavor = "multi_thread")]
async fn words_come_from_attack_or_this_source() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_words", &attack.bundle()).await;
    let acme = [
        theirs("threat-actor", 1, "G9999"),
        object("threat-actor", 2, "Ours"),
        object("vulnerability", 3, "A Hole"),
        named(repeated(&attack, "G0016"), "Not Its Name"),
    ];
    let beta = [
        named(theirs("threat-actor", 1, "G9999"), "Theirs"),
        theirs("threat-actor", 2, "G8888"),
        toolshell(3),
    ];
    loaded(&db, "acme", &acme).await;
    loaded(&db, "beta", &beta).await;

    let found = report_of(&db, "acme").await;
    let threats = found.threats.iter().map(|t| &t.threat);
    let words: Vec<_> = threats
        .map(|t| (t.attack_id.as_deref(), t.title.as_deref()))
        .collect();
    let all = [
        (Some("G0016"), Some("APT29")),
        (Some("G9999"), None),
        (None, Some("Ours")),
    ];
    assert_eq!(words, all);
    let hole = &found.vulnerabilities[0];
    assert_eq!(
        (&hole.cve_id, hole.title.as_deref()),
        (&None, Some("A Hole"))
    );
    assert_eq!(hole.also_in, ["intel/beta"]);
}

/// catches: ATT&CK taken for a source, or a source that opens by one of its names alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_is_asked_for_by_either_name() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_name", &attack.bundle()).await;
    loaded(&db, "acme", &[report(1, &[&id("malware", 2)])]).await;
    let refusal = async |source: &str| {
        let opts = ReportOpts {
            source: source.into(),
            ..ReportOpts::default()
        };
        let refused = db.cyber_report(Surface::Http, opts).await;
        refused.expect_err(source).to_envelope()
    };

    let found = report_of(&db, "acme").await;
    assert_eq!(found.source, "intel/acme");
    assert_eq!(found, report_of(&db, "intel/acme").await);
    assert_eq!(refusal("attack").await.code, ErrorCode::NotFound);
    let path = refusal("../x").await;
    assert_eq!(
        (path.code, path.field.as_deref()),
        (ErrorCode::InvalidInput, Some("source"))
    );
    loaded(&db, "attack", &[report(1, &[&id("malware", 2)])]).await;
    assert_eq!(report_of(&db, "attack").await.source, "intel/attack");
}

/// catches: a failure, or a word on coverage, for a file that names nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_report_of_nothing_known() {
    let (db, _cleanup) = seeded("gecko_report_bare", &Attack::new().bundle()).await;
    let mut one = object("report", 1, "Bare");
    one["description"] = json!("Little is known.");
    one["published"] = json!("2026-10-01T00:00:00Z");
    loaded(&db, "acme", &[one]).await;

    let found = report_of(&db, "acme").await;
    let [bare] = &found.reports[..] else {
        panic!("one report: {found:?}");
    };
    assert_eq!(bare.title.as_deref(), Some("Bare"));
    assert_eq!(bare.quote.as_deref(), Some("Little is known."));
    assert!(bare.published.is_some());
    assert_eq!((found.techniques.len(), found.statements.len()), (0, 0));
    assert_eq!(found.notes, Vec::<String>::new());
}

/// catches: a list cut in silence, or a report that names a thing lost among indicators.
#[tokio::test(flavor = "multi_thread")]
async fn lists_that_are_cut_say_so() {
    let (db, _cleanup) = seeded("gecko_report_cut", &Attack::new().bundle()).await;
    let label = [r#"misp-galaxy:mitre-malware="A Beacon - S0154""#];
    let mut objects = vec![labelled(object("report", 1, "Many"), &label)];
    let pattern = "[domain-name:value = 'evil.example']";
    objects.extend((0..201).map(|n| labelled(indicator(n, pattern), &label)));
    loaded(&db, "acme", &objects).await;

    let found = report_of(&db, "acme").await;
    assert_eq!(found.indicators.len(), 200);
    assert_eq!(found.counts.held.indicators, 201);
    assert!(
        noted(&found, "1 indicator is not listed"),
        "{:?}",
        found.notes
    );
    let named = &found.software[0].named;
    assert_eq!((named.named_by.len(), named.named_by_more), (10, 192));
    assert_eq!(named.named_by[0], id("report", 1));
}

/// catches: a cut inside a character, which panics, or a rule of megabytes in a reply.
#[tokio::test(flavor = "multi_thread")]
async fn long_text_of_a_source_is_cut() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_long", &attack.bundle()).await;
    let mut hole = object("vulnerability", 1, &"é".repeat(201));
    hole["description"] = json!("é".repeat(501));
    let mut uses = states(1, &attack.id("G0016"), "uses", &attack.id("T1059.001"));
    uses["description"] = json!("é".repeat(501));
    let mut long = indicator(2, &format!("[file:name = '{}']", "é".repeat(2000)));
    long["valid_until"] = json!("2027-01-01T00:00:00Z");
    let short = indicator(3, "[file:name = 'a']");
    let other = states(
        2,
        &attack.id("G0016"),
        &"é".repeat(201),
        &attack.id("T1059.001"),
    );
    let objects = [hole, uses, other, long, short, domain(4, "evil.example")];
    loaded(&db, "acme", &objects).await;

    let found = report_of(&db, "acme").await;
    let length = |text: &Option<String>| text.as_ref().map(|t| t.chars().count());
    let hole = &found.vulnerabilities[0];
    assert_eq!(
        (length(&hole.title), length(&hole.quote)),
        (Some(200), Some(500))
    );
    let [uses, other] = &found.statements[..] else {
        panic!("two statements: {found:?}");
    };
    assert_eq!(length(&uses.said.quote), Some(500));
    assert_eq!(other.verb.chars().count(), 200);
    let [long, short, domain] = &found.indicators[..] else {
        panic!("three indicators: {found:?}");
    };
    assert_eq!(length(&long.pattern), Some(2000));
    assert!(long.valid_until.is_some());
    assert_eq!(short.pattern.as_deref(), Some("[file:name = 'a']"));
    assert_eq!(domain.value.as_deref(), Some("evil.example"));
    assert!(
        noted(&found, "1 listed indicator is cut"),
        "{:?}",
        found.notes
    );
}
