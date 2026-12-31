//! Finding and reading one intelligence source, against live TypeDB (`localhost:1729`). Each
//! test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::attack::Attack;
use common::cyber::seeded;
use common::sources::{id, loaded, marked, named, object, repeated, report, states, theirs};
use common::store;
use cyber_gecko::intel::read::{Access, Intel, ThingKind};
use gecko_runtime::{
    Database, Marking, MatchedKind, ReportsOpts, SourceCounts, SourceReports, Surface,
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
    for (name, n, title) in [("beta", 16, "On acme"), ("gamma", 17, "Other")] {
        let report = named(report(n, &[&id("malware", 4)]), title);
        loaded(&db, name, &[report]).await;
    }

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
    };
    assert_eq!(found.reports[0].counts, counts);
}
