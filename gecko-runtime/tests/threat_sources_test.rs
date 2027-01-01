//! Threats as ATT&CK and several intelligence sources have them, against live TypeDB
//! (`localhost:1729`). Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::attack::{Attack, concept, flagged, stix, technique as technique_of};
use common::cyber::{before_section, claim, claimed, rule, seeded, sync, sync_attack};
use common::sources::{
    id, loaded, marked, named, object, removed, repeated, report, states, theirs, verdict_on,
};
use common::{agent, store};
use cyber_gecko::detect::{self, ReportRequest, ReportsRequest, ThreatRequest, ThreatsRequest};
use cyber_gecko::intel::read::{Access, Intel, Thing};
use gecko_extension_api::{ActorId, BitemporalPoint, EpistemicError, GraphReader, GraphValue};
use gecko_runtime::{
    Audience, CellStatus, ClaimOpts, Database, ErrorCode, ErrorEnvelope, Link, Marking, ReportOpts,
    ReportsOpts, Surface, Threat, ThreatOpts, ThreatTechnique, Threats, ThreatsOpts,
};
use serde_json::{Value, json};

async fn intel(db: &Database, access: Access) -> Intel {
    let read = Intel::read(&store(db.name()).await, access).await;
    read.expect("what the sources say")
}

/// catches: a retired object that is not counted as its replacement, or that is taken for one
/// ATT&CK lacks; an id of another kind of object taken for a match; a source's own words lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_is_read_as_things() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_threat_things", &attack.bundle()).await;
    let (group, own) = (attack.id("G0016"), json!(id("malware", 9)));
    let mut uses = states(8, &group, "uses", &own);
    uses["description"] = json!("they ran it");
    uses["confidence"] = json!(70);
    let objects = [
        repeated(&attack, "G0016"),
        theirs("attack-pattern", 1, "T1086"),
        theirs("tool", 2, "S0999"),
        theirs("course-of-action", 3, "T1105"),
        json!({ "type": "malware", "id": own, "name": "Beacon", "description": "a loader" }),
        report(5, &[group.as_str().expect("an id"), &id("malware", 9)]),
        uses,
        states(10, &group, "targets", &own),
    ];
    loaded(&db, "acme", &objects).await;

    let graph = store(db.name()).await;
    let intel = intel(&db, Access::Unrestricted).await;
    let of = |stix_id: String| -> &Thing {
        let key = format!("acme:{stix_id}");
        intel.thing_of(&key).unwrap_or_else(|| panic!("no {key}"))
    };
    let concept_of = |attack_id: &str| {
        let stix_id = attack.id(attack_id);
        let stix_id = stix_id.as_str().expect("an id");
        format!("stix/{}", stix_id.replacen("--", "/", 1))
    };
    let replaced = of(id("attack-pattern", 1));
    assert_eq!(replaced.concept_id, Some(concept_of("T1059.001")));
    assert_eq!(replaced.records[0].replaced_id(), Some("T1086"));
    let retired = of(id("tool", 2));
    assert_eq!(retired.concept_id, Some(concept_of("S0999")));
    assert_eq!(retired.records[0].replaced_id(), None);
    assert_eq!(of(id("course-of-action", 3)).concept_id, None);
    assert_eq!(of(id("malware", 9)).id, id("malware", 9));

    let together = intel.named_with(&concept_of("G0016"));
    assert_eq!(together.keys().collect::<Vec<_>>(), [&id("malware", 9)]);
    assert_eq!(
        together.values().next().expect("one")[0].id(),
        id("report", 5)
    );

    let verbs: Vec<&str> = intel.statements.iter().map(|s| s.verb.as_str()).collect();
    assert_eq!(verbs, ["uses", "targets"]);
    let key = intel.statements[0].key.as_str();
    let said = intel.said(&graph, &[key].into()).await.expect("details");
    assert_eq!(said[key].text.as_deref(), Some("they ran it"));
    assert_eq!(said[key].confidence, Some(70));
    let key = format!("acme:{}", id("malware", 9));
    let described = intel.described(&graph, &[key.as_str()].into()).await;
    let described = described.expect("details");
    assert_eq!(described[&key].description.as_deref(), Some("a loader"));
}

/// catches: a source removed while a belief refers to it that is still named or counted; a
/// restricted one that is read, or not counted.
#[tokio::test(flavor = "multi_thread")]
async fn a_retired_source_is_none_and_a_restricted_one_is_withheld() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_threat_withheld", &attack.bundle()).await;
    for (n, (name, label)) in [
        ("open", "tlp:amber"),
        ("strict", "tlp:amber+strict"),
        ("red", "tlp:red"),
        ("gone", "tlp:red"),
    ]
    .into_iter()
    .enumerate()
    {
        let report = report(n + 1, &[&id("malware", n + 1)]);
        loaded(&db, name, &[marked(report, label)]).await;
    }
    let verdict = agent(&db, "ann")
        .disposition(verdict_on("intel/gone"))
        .await;
    verdict.expect("a verdict");
    assert!(removed(&db, "gone").await, "it is retired");

    let agents = intel(&db, Access::Unrestricted).await;
    assert_eq!(agents.sources.keys().collect::<Vec<_>>(), ["intel/open"]);
    assert_eq!(agents.sources["intel/open"].marking, Some(Marking::Amber));
    assert_eq!((agents.withheld, agents.things.len()), (2, 1));
    let all = intel(&db, Access::All).await;
    assert_eq!(
        (all.withheld, all.sources.len(), all.things.len()),
        (0, 3, 3)
    );
}

fn by_technique(technique: &str) -> ThreatsOpts {
    ThreatsOpts {
        technique: Some(technique.into()),
        ..ThreatsOpts::default()
    }
}

fn by_name(q: &str) -> ThreatsOpts {
    ThreatsOpts {
        q: Some(q.into()),
        ..ThreatsOpts::default()
    }
}

/// What a person reads.
async fn threats(db: &Database, opts: ThreatsOpts) -> Threats {
    let outcome = db.cyber_threats(Surface::Http, opts).await;
    outcome.expect("threats").threats
}

/// Who says so, with each one's own text.
fn said(link: &Link) -> Vec<(&str, Option<&str>)> {
    let said = link.said.iter();
    said.map(|s| (s.source.as_str(), s.quote.as_deref()))
        .collect()
}

/// The ids of the rows, in order.
fn ids(threats: &Threats) -> Vec<&str> {
    threats
        .threats
        .iter()
        .map(|t| t.object.id.as_str())
        .collect()
}

/// The ids of every source that `reply` names outside its list of sources.
fn sources_in(reply: &Value) -> BTreeSet<String> {
    match reply {
        Value::Object(fields) => {
            let mut found = BTreeSet::new();
            for (name, value) in fields {
                match (name.as_str(), value) {
                    ("source" | "matched_in", Value::String(id)) => {
                        found.insert(id.clone());
                    }
                    ("sources", Value::Array(ids)) => {
                        found.extend(ids.iter().filter_map(Value::as_str).map(String::from));
                    }
                    (_, value) => found.extend(sources_in(value)),
                }
            }
            found
        }
        Value::Array(values) => values.iter().flat_map(sources_in).collect(),
        _ => BTreeSet::new(),
    }
}

/// `acme` says that APT29 and an actor of its own ran PowerShell; `beta` says the first too.
async fn two_sources(prefix: &str, acme_first: bool) -> (Database, common::Cleanup) {
    let attack = Attack::new();
    let (db, cleanup) = seeded(prefix, &attack.bundle()).await;
    let group = attack.id("G0016");
    let powershell = json!(id("attack-pattern", 1));
    let mut uses = states(2, &group, "uses", &powershell);
    uses["description"] = json!("they ran PowerShell");
    uses["confidence"] = json!(70);
    uses["start_time"] = json!("2026-10-01T00:00:00Z");
    let acme = [
        marked(
            named(repeated(&attack, "G0016"), "Operation X"),
            "tlp:amber",
        ),
        theirs("attack-pattern", 1, "T1059.001"),
        uses,
        named(theirs("intrusion-set", 3, "G9001"), "Newcomer"),
        states(4, &json!(id("intrusion-set", 3)), "uses", &powershell),
    ];
    let beta = [
        repeated(&attack, "G0016"),
        theirs("attack-pattern", 11, "T1059.001"),
        states(12, &group, "uses", &json!(id("attack-pattern", 11))),
        named(theirs("threat-actor", 13, "G9001"), "Upstart"),
    ];
    let files = [("acme", &acme[..]), ("beta", &beta[..])];
    let order = if acme_first { [0, 1] } else { [1, 0] };
    for n in order {
        loaded(&db, files[n].0, files[n].1).await;
    }
    (db, cleanup)
}

/// catches: a source lost, or its words given to another; a source quoted without its marking;
/// a group of records of two kinds that one of the kinds does not find.
#[tokio::test(flavor = "multi_thread")]
async fn a_technique_gives_its_users_from_every_source() {
    let (db, _cleanup) = two_sources("gecko_sources_users", true).await;
    let found = threats(&db, by_technique("T1059.001")).await;
    let newcomer = id("intrusion-set", 3);
    assert_eq!(ids(&found), [&concept("intrusion-set", 1), &newcomer]);

    let apt29 = &found.threats[0];
    let direct = apt29.used.as_ref().expect("a use").direct.as_ref();
    let direct = direct.expect("itself");
    assert_eq!(
        said(direct),
        [
            ("attack", None),
            ("intel/acme", Some("they ran PowerShell")),
            ("intel/beta", None)
        ]
    );
    let acme = &direct.said[1];
    assert_eq!(acme.confidence, Some(70));
    let from = acme.from.expect("a time").to_rfc3339();
    assert_eq!(
        (from.as_str(), acme.until),
        ("2026-10-01T00:00:00+00:00", None)
    );
    assert_eq!(apt29.object.sources, ["attack", "intel/acme", "intel/beta"]);

    let new = &found.threats[1];
    assert_eq!((&new.object.concept_id, new.object.live), (&None, true));
    assert_eq!(new.object.title.as_deref(), Some("Newcomer"));
    assert_eq!(new.object.also_known_as, ["Upstart"]);
    for kind in ["intrusion-set", "threat-actor"] {
        let opts = ThreatsOpts {
            kinds: Some(vec![kind.into()]),
            ..by_name("newcomer")
        };
        assert_eq!(ids(&threats(&db, opts).await), [&newcomer], "{kind}");
    }

    let listed: BTreeSet<String> = found.sources.iter().map(|s| s.id.clone()).collect();
    let reply = serde_json::to_value(&found.threats).expect("JSON");
    assert_eq!(listed, sources_in(&reply));
    let acme = found.sources.iter().find(|s| s.id == "intel/acme");
    let acme = acme.expect("acme");
    assert_eq!(acme.marking, Some(Marking::Amber));
    assert!(acme.imported_at.is_some());
}

/// catches: an id or a title that depends on which source was loaded first.
#[tokio::test(flavor = "multi_thread")]
async fn the_order_of_loading_changes_nothing() {
    let (one, _one) = two_sources("gecko_sources_order", true).await;
    let (other, _other) = two_sources("gecko_sources_order", false).await;
    for opts in [by_technique("T1059.001"), by_name("up"), by_name("x")] {
        let rows = threats(&one, opts.clone()).await.threats;
        assert!(!rows.is_empty(), "{opts:?}");
        assert_eq!(rows, threats(&other, opts).await.threats);
    }
}

/// catches: a name that only a source uses not found, or shown as ATT&CK's; two sources' actors
/// made one by their name; a row that ATT&CK has listed after one it lacks.
#[tokio::test(flavor = "multi_thread")]
async fn a_threat_is_found_by_any_sources_name() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_sources_names", &attack.bundle()).await;
    let axiom = |n| {
        named(
            json!({ "type": "intrusion-set", "id": id("intrusion-set", n) }),
            "Axiom",
        )
    };
    let mut apt29 = theirs("intrusion-set", 1, "G0016");
    apt29["aliases"] = json!(["Operation X"]);
    loaded(&db, "acme", &[named(apt29, "Axiom"), axiom(2)]).await;
    loaded(&db, "beta", &[axiom(3)]).await;

    let found = threats(&db, by_name("operation x")).await;
    let [row] = &found.threats[..] else {
        panic!("one row: {found:?}");
    };
    assert_eq!(row.object.id, concept("intrusion-set", 1));
    assert_eq!(row.matched_name.as_deref(), Some("Operation X"));
    assert_eq!(row.matched_in.as_deref(), Some("intel/acme"));
    assert_eq!(row.object.also_known_as, ["Cozy Bear"]);
    let own = threats(&db, by_name("cozy")).await;
    assert_eq!(own.threats[0].matched_name.as_deref(), Some("Cozy Bear"));
    assert_eq!(own.threats[0].matched_in, None);

    let found = threats(&db, by_name("axiom")).await;
    let want = [
        concept("intrusion-set", 1),
        id("intrusion-set", 2),
        id("intrusion-set", 3),
    ];
    assert_eq!(
        (found.total, ids(&found)),
        (3, want.iter().map(|i| i.as_str()).collect())
    );
    // The STIX id that acme gives APT29, which ATT&CK does not have.
    let by_id = threats(&db, by_name(&id("intrusion-set", 1))).await;
    assert_eq!(ids(&by_id), [&want[0]]);
}

/// catches: "named in one report" shown as a use, or lost without a word.
#[tokio::test(flavor = "multi_thread")]
async fn named_together_is_not_a_use() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_sources_together", &attack.bundle()).await;
    let (group, tool) = (attack.id("G0016"), attack.id("T1105"));
    let (group, tool) = (
        group.as_str().expect("an id"),
        tool.as_str().expect("an id"),
    );
    let powershell = attack.id("T1059.001");
    let names = [group, tool, powershell.as_str().expect("an id")];
    let report = named(report(1, &names), "A report");
    let uses = states(2, &attack.id("G0016"), "uses", &powershell);
    loaded(&db, "acme", &[report, uses]).await;

    let found = threats(&db, by_technique("T1105")).await;
    assert_eq!((found.total, found.named_together_only), (1, Some(1)));
    assert_eq!(ids(&found), [&concept("malware", 3)]);
    let asked = ThreatsOpts {
        include_named_together: true,
        ..by_technique("T1105")
    };
    let found = threats(&db, asked).await;
    assert_eq!((found.total, found.named_together_only), (2, Some(1)));
    assert_eq!(ids(&found)[1], concept("intrusion-set", 1));
    let row = &found.threats[1];
    assert_eq!(row.used, None);
    let [together] = &row.named_together[..] else {
        panic!("one report: {row:?}");
    };
    assert_eq!(together.source, "intel/acme");
    assert_eq!(together.id, id("report", 1));
    assert_eq!(together.title.as_deref(), Some("A report"));

    // The source that states the use says more than its report does.
    let found = threats(&db, by_technique("T1059.001")).await;
    assert!(found.threats[0].used.is_some());
    assert_eq!(found.threats[0].named_together, []);
}

/// catches: a use laid at ATT&CK's door that another source made by its attribution; a hop
/// followed through one source alone.
#[tokio::test(flavor = "multi_thread")]
async fn each_hop_of_a_row_names_its_own_source() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_sources_hops", &attack.bundle()).await;
    let attributed = states(1, &attack.id("C0030"), "attributed-to", &attack.id("G0016"));
    loaded(&db, "acme", &[attributed]).await;

    let found = threats(&db, by_technique("T1021")).await;
    assert_eq!(
        ids(&found),
        [&concept("intrusion-set", 1), &concept("campaign", 5)]
    );
    let used = found.threats[0].used.as_ref().expect("a use");
    assert_eq!(used.direct, None);
    let [campaign] = &used.campaigns[..] else {
        panic!("one campaign: {used:?}");
    };
    assert_eq!(campaign.id, concept("campaign", 5));
    assert_eq!(said(&campaign.link), [("attack", None)]);
    assert_eq!(said(&campaign.attributed), [("intel/acme", None)]);
}

/// catches: a campaign that the reply gives an id alone, which nothing else in it can name.
#[tokio::test(flavor = "multi_thread")]
async fn a_row_names_the_campaigns_it_goes_through() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_sources_campaigns", &attack.bundle()).await;
    let (group, task) = (attack.id("G0016"), attack.id("T1053.005"));
    let mut objects = vec![
        named(theirs("campaign", 1, "C9001"), &"é".repeat(201)),
        json!({ "type": "campaign", "id": id("campaign", 2) }),
        // ATT&CK's own title stands, whatever a source calls it.
        named(repeated(&attack, "C0024"), "Another name"),
    ];
    for n in [1, 2] {
        let campaign = json!(id("campaign", n));
        objects.push(states(10 + n, &campaign, "attributed-to", &group));
        objects.push(states(20 + n, &campaign, "uses", &task));
    }
    loaded(&db, "acme", &objects).await;

    let opts = ThreatsOpts {
        kinds: Some(vec!["intrusion-set".into()]),
        ..by_technique("T1053.005")
    };
    let found = threats(&db, opts).await;
    assert_eq!(ids(&found), [&concept("intrusion-set", 1)]);
    let used = found.threats[0].used.as_ref().expect("a use");
    let campaigns: Vec<_> = used
        .campaigns
        .iter()
        .map(|c| (c.id.clone(), c.attack_id.as_deref(), c.title.clone()))
        .collect();
    assert_eq!(
        campaigns,
        [
            (id("campaign", 1), Some("C9001"), Some("é".repeat(200))),
            (id("campaign", 2), None, None),
            (
                concept("campaign", 2),
                Some("C0024"),
                Some("A Compromise".into())
            ),
        ]
    );
}

/// catches: a link that hides one of the two ids that ATT&CK has replaced.
#[tokio::test(flavor = "multi_thread")]
async fn both_replaced_ends_are_named() {
    let mut attack = Attack::new();
    let old = flagged(stix("intrusion-set", 15, "G0099", "An Old Name"), "revoked");
    attack.0.push(old);
    attack.link("G0099", "revoked-by", "G0016");
    let (db, _cleanup) = seeded("gecko_sources_replaced", &attack.bundle()).await;
    let (group, technique) = (id("intrusion-set", 1), id("attack-pattern", 2));
    let objects = [
        theirs("intrusion-set", 1, "G0099"),
        theirs("attack-pattern", 2, "T1086"),
        states(3, &json!(group), "uses", &json!(technique)),
    ];
    loaded(&db, "acme", &objects).await;
    let found = threats(&db, by_technique("T1059.001")).await;
    let direct = found.threats[0]
        .used
        .as_ref()
        .and_then(|u| u.direct.as_ref());
    let as_written = direct.expect("a use").said[1].given_as.as_ref();
    let as_written = as_written.expect("the old ids");
    assert_eq!(as_written.subject.as_deref(), Some("G0099"));
    assert_eq!(as_written.object.as_deref(), Some("T1086"));
}

/// Where the schema's section on sources begins.
const SOURCES: &str = "  # ── what intelligence sources say ──";

/// catches: `SCHEMA_MISSING` from a database that answered before there were sources.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_older_than_sources_answers() {
    let attack = Attack::new();
    let (old, _old) = before_section("gecko_sources_before", &attack, SOURCES).await;
    let (new, _new) = seeded("gecko_sources_none", &attack.bundle()).await;
    for opts in [by_technique("T1053.005"), by_name("cozy")] {
        let mut answer = threats(&old, opts.clone()).await;
        let current = threats(&new, opts).await;
        answer.sources.clone_from(&current.sources);
        assert_eq!(answer, current);
    }
    let mut answer = threat(&old, all_of("G0016")).await;
    let current = threat(&new, all_of("G0016")).await;
    answer.sources.clone_from(&current.sources);
    assert_eq!(answer, current);
    let unknown = refusal(&old, "G9999").await;
    assert_eq!(unknown.code, ErrorCode::NotFound, "{unknown:?}");
    for q in [None, Some("cozy".to_string())] {
        let opts = ReportsOpts { q, limit: None };
        let none = old.cyber_reports(Surface::Http, opts).await;
        assert_eq!(none.expect("no sources").reports.total, 0);
    }
    let opts = ReportOpts {
        source: "acme".into(),
        ..ReportOpts::default()
    };
    let none = old.cyber_report(Surface::Http, opts).await;
    let none = none.expect_err("no source").to_envelope();
    assert_eq!(none.code, ErrorCode::NotFound, "{none:?}");
}

/// Counts the queries it sends on; one over many rows is one.
struct Counting<'a> {
    graph: &'a dyn GraphReader,
    queries: AtomicUsize,
}

#[async_trait::async_trait]
impl GraphReader for Counting<'_> {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        self.graph.read(query, vars, row).await
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.queries.fetch_add(1, Ordering::Relaxed);
        self.graph.read_rows(query, vars, rows).await
    }
}

/// A flow of `length` actions, one after the other, each with an asset.
fn chain(length: usize) -> Vec<Value> {
    let step = |n| id("attack-action", n);
    let mut whole = object("attack-flow", 1, "A chain");
    whole["start_refs"] = json!([step(1)]);
    let mut objects = vec![whole];
    for n in 1..=length {
        let mut action = object("attack-action", n, "A step");
        action["technique_id"] = json!("T1021");
        action["asset_refs"] = json!([id("attack-asset", n)]);
        if n < length {
            action["effect_refs"] = json!([step(n + 1)]);
        }
        objects.extend([action, object("attack-asset", n, "A host")]);
    }
    objects
}

/// catches: a query for each source, user, campaign, statement or step.
#[tokio::test(flavor = "multi_thread")]
async fn the_queries_do_not_grow() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_sources_queries", &attack.bundle()).await;
    let powershell = json!(id("attack-pattern", 1));
    let mut counts = Vec::new();
    for source in 1..5 {
        let mut objects = vec![theirs("attack-pattern", 1, "T1059.001")];
        for n in 10 * source..10 * source + 4 {
            let actor = json!({ "type": "intrusion-set", "id": id("intrusion-set", n) });
            objects.push(named(actor, "An actor"));
            let mut uses = states(n, &json!(id("intrusion-set", n)), "uses", &powershell);
            uses["description"] = json!("they ran PowerShell");
            objects.push(uses);
            let tool = json!(id("malware", n));
            objects.push(object("malware", n, "A tool"));
            objects.push(states(100 + n, &attack.id("G0016"), "uses", &tool));
            objects.push(states(200 + n, &tool, "uses", &attack.id("T1021")));
        }
        let group = attack.id("G0016");
        if let Some(campaign) = ["C0030", "C0024"].get(source - 1).map(|c| attack.id(c)) {
            objects.push(states(300, &campaign, "attributed-to", &group));
            objects.push(states(301, &campaign, "uses", &attack.id("T1059.001")));
        }
        objects.push(report(source, &[group.as_str().expect("an id")]));
        objects.extend(chain(5 * source));
        loaded(&db, &format!("s{source}"), &objects).await;
        let store = store(db.name()).await;
        let graph = Counting {
            graph: &store,
            queries: AtomicUsize::new(0),
        };
        let technique = Some("T1059.001".to_string());
        let kinds = ["intrusion-set".to_string()];
        let req = ThreatsRequest::new(None, technique, Some(&kinds), false, false, None);
        let found = detect::threats(&graph, Access::All, &req.expect("a request")).await;
        let found = found.expect("threats");
        assert_eq!(found.total, 1 + 4 * source as u64);
        let used = &found.threats[1].used;
        let direct = used.as_ref().and_then(|u| u.direct.as_ref());
        assert!(direct.expect("a use").said[0].quote.is_some());
        let one = graph.queries.swap(0, Ordering::Relaxed);

        let req = ThreatRequest::new("G0016".into(), true, true).expect("a request");
        let now = chrono::Utc::now();
        let (ann, point) = (ActorId::new("ann"), BitemporalPoint::Present { now });
        let found = detect::threat(&graph, Access::All, &ann, &point, &req).await;
        let found = found.expect("a threat");
        assert_eq!(found.software.len(), 1 + 4 * source);
        // The flow of each names all that its file holds, as its report does.
        assert_eq!(found.reports.len(), 2 * source);
        let mut queries = vec![one, graph.queries.swap(0, Ordering::Relaxed)];

        for q in [None, Some("an actor")] {
            let req = ReportsRequest::new(q, None).expect("a request");
            let found = detect::reports(&graph, Access::All, &req).await;
            assert_eq!(found.expect("sources").total, source as u64);
            queries.push(graph.queries.swap(0, Ordering::Relaxed));
        }

        let req = ReportRequest::new("s1".into()).expect("a request");
        let found = detect::report(&graph, Access::All, &ann, &point, &req).await;
        assert_eq!(found.expect("a report").sources.len(), 1 + source);
        queries.push(graph.queries.swap(0, Ordering::Relaxed));

        let req = ReportRequest::new(format!("s{source}")).expect("a request");
        let found = detect::flow(&graph, Access::All, &ann, &point, &req).await;
        assert_eq!(found.expect("a flow").steps.len(), 5 * source);
        queries.push(graph.queries.swap(0, Ordering::Relaxed));
        counts.push(queries);
    }
    assert_eq!(counts, vec![counts[0].clone(); 4]);
}

/// catches: a query for each row of the source.
#[tokio::test(flavor = "multi_thread")]
async fn a_larger_report_takes_as_many_queries() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_report_queries", &attack.bundle()).await;
    let techniques = ["T1059.001", "T1053.005", "T1105", "T1021", "T1059"];
    let mut counts = Vec::new();
    for rows in [1, 5] {
        let mut objects = Vec::new();
        for (n, technique) in techniques.iter().take(rows).enumerate() {
            let tool = json!(id("tool", n));
            let mut indicator = object("indicator", n, "A bad thing");
            indicator["pattern"] = json!("[domain-name:value = 'evil.example']");
            objects.extend([
                object("report", n, "A report"),
                object("tool", n, "A tool"),
                object("vulnerability", n, "A hole"),
                indicator,
                states(n, &tool, "uses", &attack.id(technique)),
            ]);
        }
        let name = format!("s{rows}");
        loaded(&db, &name, &objects).await;
        let store = store(db.name()).await;
        let graph = Counting {
            graph: &store,
            queries: AtomicUsize::new(0),
        };
        let req = ReportRequest::new(name).expect("a request");
        let now = chrono::Utc::now();
        let (ann, point) = (ActorId::new("ann"), BitemporalPoint::Present { now });
        let found = detect::report(&graph, Access::All, &ann, &point, &req).await;
        let found = found.expect("a report");
        let used = found.techniques.iter().filter(|t| !t.used_by.is_empty());
        assert_eq!((used.count(), found.indicators.len()), (rows, rows));
        counts.push(graph.queries.into_inner());
    }
    assert_eq!(counts[0], counts[1]);
}

/// catches: users of a related technique missing, or `SCHEMA_MISSING`, before there were sources.
#[tokio::test(flavor = "multi_thread")]
async fn related_users_need_no_sources() {
    let attack = Attack::new();
    let (old, _cleanup) = before_section("gecko_related_before", &attack, SOURCES).await;
    let found = threats(&old, by_technique("T1059")).await;
    assert_eq!((found.total, found.related_total), (0, Some(1)));
}

/// catches: a query for each parent or sub-technique.
#[tokio::test(flavor = "multi_thread")]
async fn related_techniques_take_no_more_queries() {
    let mut attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_related_queries", &attack.bundle()).await;
    sync(&db, &[("rule.md", rule())]).await.expect("a rule");
    let (group, parent) = (attack.id("G0016"), attack.id("T1059"));
    loaded(&db, "acme", &[states(1, &group, "uses", &parent)]).await;
    claimed(&db, "ann", claim("rule", "T1059.001", None)).await;
    let mut counts = Vec::new();
    for subs in [1, 6] {
        for n in 2..=subs {
            let id = format!("T1059.0{:02}", 10 + n);
            attack.0.push(technique_of(100 + n, &id, "Another shell"));
            attack.link(&id, "subtechnique-of", "T1059");
        }
        sync_attack(&db, &attack.bundle()).await;
        for n in 2..=subs {
            let id = format!("T1059.0{:02}", 10 + n);
            claimed(&db, "ann", claim("rule", &id, None)).await;
        }
        let store = store(db.name()).await;
        let graph = Counting {
            graph: &store,
            queries: AtomicUsize::new(0),
        };
        let now = chrono::Utc::now();
        let (ann, point) = (ActorId::new("ann"), BitemporalPoint::Present { now });
        let req = ThreatRequest::new("G0016".into(), true, true).expect("a request");
        let found = detect::threat(&graph, Access::All, &ann, &point, &req).await;
        let found = found.expect("a threat");
        let related = &listed(&found, "T1059").related_techniques;
        assert_eq!(related.len(), subs as usize);
        let mut queries = vec![graph.queries.swap(0, Ordering::Relaxed)];

        let req = ReportRequest::new("acme".into()).expect("a request");
        let found = detect::report(&graph, Access::All, &ann, &point, &req).await;
        let found = found.expect("a report");
        assert_eq!(found.techniques[0].related_techniques.len(), subs as usize);
        queries.push(graph.queries.swap(0, Ordering::Relaxed));

        // A user of each, so that there is something to read for each.
        let users = (1..=subs as usize).flat_map(|n| {
            let id = match n {
                1 => "T1059.001".to_string(),
                n => format!("T1059.0{:02}", 10 + n),
            };
            let actor = object("threat-actor", n, "An actor");
            let uses = states(100 + n, &actor["id"], "uses", &attack.id(&id));
            [actor, uses]
        });
        loaded(&db, "users", &users.collect::<Vec<_>>()).await;
        let technique = Some("T1059".to_string());
        let req = ThreatsRequest::new(None, technique, None, false, false, None);
        let req = req.expect("a request");
        graph.queries.store(0, Ordering::Relaxed);
        let found = detect::threats(&graph, Access::All, &req).await;
        // G0016 is not one of them: `acme` says that it uses T1059 itself.
        assert_eq!(found.expect("threats").related_total, Some(subs as u64));
        queries.push(graph.queries.swap(0, Ordering::Relaxed));
        counts.push(queries);
    }
    assert_eq!(counts[0], counts[1]);
}

fn of(id: &str) -> ThreatOpts {
    ThreatOpts {
        id: id.into(),
        ..ThreatOpts::default()
    }
}

/// With every technique listed.
fn all_of(id: &str) -> ThreatOpts {
    ThreatOpts {
        include_software_techniques: true,
        include_named_together: true,
        ..of(id)
    }
}

/// What a person reads.
async fn threat(db: &Database, opts: ThreatOpts) -> Threat {
    let outcome = db.cyber_threat(Surface::Http, opts).await;
    outcome.expect("a threat").threat
}

async fn refusal(db: &Database, id: &str) -> ErrorEnvelope {
    let refused = db.cyber_threat(Surface::Http, of(id)).await;
    refused.expect_err(id).to_envelope()
}

fn technique<'a>(threat: &'a Threat, attack_id: &str) -> Option<&'a ThreatTechnique> {
    let mut all = threat.techniques.iter();
    all.find(|t| t.held.attack_id.as_deref() == Some(attack_id))
}

fn listed<'a>(threat: &'a Threat, attack_id: &str) -> &'a ThreatTechnique {
    technique(threat, attack_id).unwrap_or_else(|| panic!("{attack_id}: {threat:?}"))
}

fn noted(threat: &Threat, part: &str) -> bool {
    threat.notes.iter().any(|note| note.contains(part))
}

const TWO_SOURCES: &str = "no source says";
const TOGETHER: &str = "named in the same report";

/// catches: a source's word counted as ATT&CK's, or a technique counted twice when two sources
/// link it at different distances.
#[tokio::test(flavor = "multi_thread")]
async fn sources_do_not_move_attacks_counts() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_threat_counts", &attack.bundle()).await;
    let before = threat(&db, of("G0016")).await;
    let gaps = db.coverage_gaps().await.expect("gaps");
    assert!(technique(&before, "T1105").is_none());
    let mut uses = states(1, &attack.id("G0016"), "uses", &attack.id("T1105"));
    let mut again = uses.clone();
    uses["description"] = json!("they fetched a tool");
    again["id"] = json!(id("relationship", 2));
    loaded(&db, "acme", &[uses, again]).await;

    let after = threat(&db, of("G0016")).await;
    assert_eq!(after.counts.attack, before.counts.attack);
    assert_eq!(db.coverage_gaps().await.expect("gaps"), gaps);
    let (was, is) = (
        before.counts.all_sources.links,
        after.counts.all_sources.links,
    );
    assert_eq!(is.direct.live, was.direct.live + 1);
    assert_eq!(is.software.live, was.software.live - 1);
    let direct = listed(&after, "T1105").used.direct.as_ref();
    assert_eq!(
        said(direct.expect("a direct use")),
        [
            ("intel/acme", Some("they fetched a tool")),
            ("intel/acme", None)
        ]
    );
}

/// catches: one source credited with a chain that takes two; a hop lost because a source and
/// not ATT&CK made it.
#[tokio::test(flavor = "multi_thread")]
async fn each_hop_of_a_threat_names_its_own_source() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_threat_hops", &attack.bundle()).await;
    let before = threat(&db, all_of("G0016")).await;
    assert!(!noted(&before, TWO_SOURCES));
    let (group, tool) = (attack.id("G0016"), json!(id("malware", 9)));
    let acme = [
        object("malware", 9, "Loader"),
        states(1, &group, "uses", &tool),
        states(2, &attack.id("C0030"), "attributed-to", &group),
    ];
    loaded(&db, "acme", &acme).await;
    loaded(
        &db,
        "beta",
        &[states(3, &tool, "uses", &attack.id("T1059"))],
    )
    .await;

    let after = threat(&db, all_of("G0016")).await;
    assert_eq!(after.counts.attack, before.counts.attack);
    let loader = after
        .software
        .iter()
        .find(|s| s.software.id == id("malware", 9));
    let loader = loader.expect("the loader");
    assert_eq!(loader.software.concept_id, None);
    assert_eq!(loader.software.title.as_deref(), Some("Loader"));
    let direct = loader.used_by.direct.as_ref().expect("its user");
    assert_eq!(said(direct), [("intel/acme", None)]);
    let [through] = &listed(&after, "T1059").used.software[..] else {
        panic!("one way: {after:?}");
    };
    assert_eq!(through.id, id("malware", 9));
    assert_eq!(said(&through.link), [("intel/beta", None)]);

    let c0030 = concept("campaign", 5);
    let campaign = after.campaigns.iter().find(|c| c.threat.id == c0030);
    let campaign = campaign.expect("C0030");
    assert_eq!(campaign.threat.title.as_deref(), Some("Another Campaign"));
    assert_eq!(said(&campaign.link), [("intel/acme", None)]);
    let used = &listed(&after, "T1021").used;
    assert_eq!((used.direct.is_none(), used.campaigns.len()), (true, 1));
    assert_eq!(said(&used.campaigns[0].link), [("attack", None)]);
    assert!(noted(&after, TWO_SOURCES), "{:?}", after.notes);

    let listed: BTreeSet<String> = after.sources.iter().map(|s| s.source.id.clone()).collect();
    let mut reply = serde_json::to_value(&after).expect("JSON");
    reply["sources"] = Value::Null;
    assert_eq!(listed, sources_in(&reply));
}

/// catches: a threat that is listed and leads nowhere; a source's names lost.
#[tokio::test(flavor = "multi_thread")]
async fn a_threat_that_only_a_source_has() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_threat_theirs", &attack.bundle()).await;
    let mut actor = object("threat-actor", 1, "Newcomer");
    actor["aliases"] = json!(["Upstart"]);
    actor["description"] = json!("a new one");
    let mut report = named(report(2, &[&id("threat-actor", 1)]), "A report");
    report["published"] = json!("2026-10-01T00:00:00Z");
    let uses = states(
        3,
        &json!(id("threat-actor", 1)),
        "uses",
        &attack.id("T1059.001"),
    );
    let its = states(
        4,
        &json!(id("campaign", 5)),
        "attributed-to",
        &json!(id("threat-actor", 1)),
    );
    let campaign = object("campaign", 5, "Its campaign");
    loaded(&db, "acme", &[actor, report, uses, its, campaign]).await;

    let found = threat(&db, of(&id("threat-actor", 1))).await;
    let key = format!("acme:{}", id("threat-actor", 1));
    assert_eq!(found, threat(&db, of(&key)).await);
    assert_eq!((&found.threat.concept_id, found.threat.live), (&None, true));
    assert_eq!(found.threat.title.as_deref(), Some("Newcomer"));
    let powershell = listed(&found, "T1059.001");
    assert_eq!(powershell.held.status, CellStatus::Undetected);
    sync(&db, &[("rule.md", rule())]).await.expect("a rule");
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
    agent(&db, "ann").claim(claim).await.expect("a claim");
    let found = threat(&db, of(&id("threat-actor", 1))).await;
    let powershell = listed(&found, "T1059.001");
    assert_eq!(powershell.held.status, CellStatus::Unassessed);
    assert_eq!(powershell.held.claims.len(), 1);
    assert_eq!(found.rules[0].concept_id, "rule");
    assert_eq!(found.counts.all_sources.links.direct.live, 1);
    assert_eq!(found.counts.attack, Default::default());
    let says = found.sources.iter().find_map(|s| s.says.as_ref());
    let says = says.expect("what acme calls it");
    assert_eq!(says.kind, "threat-actor");
    assert_eq!(says.also_known_as, ["Upstart"]);
    assert_eq!(says.quote.as_deref(), Some("a new one"));
    let [one] = &found.reports[..] else {
        panic!("one report: {found:?}");
    };
    assert_eq!(
        (one.source.as_str(), one.title.as_deref()),
        ("intel/acme", Some("A report"))
    );
    assert!(one.published.is_some());

    let campaign = threat(&db, of(&id("campaign", 5))).await;
    assert_eq!(campaign.attributed_to[0].threat.id, id("threat-actor", 1));
    let technique = refusal(&db, "T1059.001").await;
    assert_eq!(technique.code, ErrorCode::InvalidInput, "{technique:?}");
}

/// catches: a technique that no claim can name shown as a gap, or not at all.
#[tokio::test(flavor = "multi_thread")]
async fn a_technique_that_attack_lacks_is_apart() {
    let mut attack = Attack::new();
    let old = flagged(
        common::attack::technique(16, "T8888", "Gone"),
        "x_mitre_deprecated",
    );
    attack.0.push(old);
    let (db, _cleanup) = seeded("gecko_threat_other", &attack.bundle()).await;
    let before = threat(&db, of("G0016")).await;
    let group = attack.id("G0016");
    let objects = [
        named(theirs("attack-pattern", 1, "T9999"), "Something new"),
        theirs("attack-pattern", 2, "T8888"),
        states(3, &group, "uses", &json!(id("attack-pattern", 1))),
        states(4, &group, "uses", &json!(id("attack-pattern", 2))),
    ];
    loaded(&db, "acme", &objects).await;

    let found = threat(&db, of("G0016")).await;
    assert_eq!(found.techniques, before.techniques);
    assert_eq!(
        found.counts.all_sources.links,
        before.counts.all_sources.links
    );
    assert_eq!(found.counts.all_sources.other_techniques.direct, 2);
    let other: Vec<_> = found
        .other_techniques
        .iter()
        .map(|t| (t.attack_id.as_deref(), t.name.as_deref(), t.retired))
        .collect();
    assert_eq!(
        other,
        [
            (Some("T8888"), Some("Gone"), true),
            (Some("T9999"), Some("Something new"), false)
        ]
    );
    assert!(found.other_techniques[0].used.direct.is_some());
}

/// catches: "named in one report" shown as a use, or lost without a word.
#[tokio::test(flavor = "multi_thread")]
async fn named_together_in_a_threat() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_threat_together", &attack.bundle()).await;
    let refs = ["G0016", "T1021", "T1059.001"].map(|a| attack.id(a));
    let refs: Vec<&str> = refs.iter().map(|r| r.as_str().expect("an id")).collect();
    let new = named(theirs("attack-pattern", 1, "T9999"), "Something new");
    let theirs = id("attack-pattern", 1);
    let names = [&refs[..], &[theirs.as_str()]].concat();
    let uses = states(2, &attack.id("G0016"), "uses", &attack.id("T1059.001"));
    loaded(
        &db,
        "acme",
        &[new, named(report(1, &names), "A report"), uses],
    )
    .await;
    loaded(&db, "beta", &[report(3, &refs)]).await;

    let found = threat(&db, of("G0016")).await;
    let counts = found.counts.all_sources;
    assert_eq!(
        (
            counts.named_together.live,
            counts.other_techniques.named_together
        ),
        (1, 1)
    );
    assert!(technique(&found, "T1021").is_none());
    assert_eq!(found.other_techniques, []);
    // Listed for its use, it shows the source that does not state one.
    let together = &listed(&found, "T1059.001").named_together;
    assert_eq!(
        together.iter().map(|n| &n.source).collect::<Vec<_>>(),
        ["intel/beta"]
    );

    let asked = ThreatOpts {
        include_named_together: true,
        ..of("G0016")
    };
    let found = threat(&db, asked).await;
    let last = found.techniques.last().expect("techniques");
    assert_eq!(last.held.attack_id.as_deref(), Some("T1021"));
    assert_eq!(
        (last.used.clone(), last.named_together.len()),
        (Default::default(), 2)
    );
    assert_eq!(found.other_techniques.len(), 1);
    assert!(noted(&found, TOGETHER), "{:?}", found.notes);
}

/// catches: a statement that nobody is told of, or a file's text in a note.
#[tokio::test(flavor = "multi_thread")]
async fn other_statements_are_counted() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_threat_verbs", &attack.bundle()).await;
    let victim = object("identity", 1, "A victim");
    let targets = |n| states(n, &attack.id("G0016"), "targets", &victim["id"]);
    let objects = [victim.clone(), targets(2), targets(3)];
    loaded(&db, "acme", &objects).await;
    let found = threat(&db, of("G0016")).await;
    let note = found.notes.iter().find(|n| n.contains("2 statements"));
    let note = note.unwrap_or_else(|| panic!("{:?}", found.notes));
    assert!(
        !note.contains("targets") && !note.contains("acme"),
        "{note}"
    );

    let (group, beacon) = (attack.id("G0016"), attack.id("S0154"));
    let own = object("tool", 4, "Their tool");
    let uses = [
        states(5, &group, "uses", &beacon),
        states(6, &beacon, "uses", &own["id"]),
        states(7, &beacon, "uses", &attack.id("T1059.001")),
        own,
    ];
    loaded(&db, "beta", &uses).await;
    let software = threat(&db, of("S0154")).await;
    listed(&software, "T1059.001");
    // Who uses a piece of software, and what software it uses, are nowhere in its reply.
    let notes = &software.notes;
    assert!(
        notes.iter().any(|n| n.contains("2 statements")),
        "{notes:?}"
    );
}

/// catches: a row that leads nowhere; an id that one source gives an ATT&CK object, opened as
/// that object.
#[tokio::test(flavor = "multi_thread")]
async fn every_live_row_opens() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_threat_opens", &attack.bundle()).await;
    let x = id("intrusion-set", 1);
    loaded(&db, "r", &[theirs("intrusion-set", 1, "G0016")]).await;
    assert_eq!(
        ids(&threats(&db, by_name(&x)).await),
        [&concept("intrusion-set", 1)]
    );
    let unknown = refusal(&db, &x).await;
    assert_eq!(unknown.code, ErrorCode::NotFound, "{unknown:?}");

    loaded(&db, "s", &[object("intrusion-set", 1, "Another group")]).await;
    let opened = threat(&db, of(&x)).await;
    assert_eq!(opened.threat.title.as_deref(), Some("Another group"));
    let opened = threat(&db, of(&format!("r:{x}"))).await;
    assert_eq!(opened.threat.attack_id.as_deref(), Some("G0016"));
    let every = threats(&db, by_name("--")).await;
    assert!(every.total > 4, "{every:?}");
    for row in &every.threats {
        assert_eq!(
            threat(&db, of(&row.object.id)).await.threat.id,
            row.object.id
        );
    }
}
