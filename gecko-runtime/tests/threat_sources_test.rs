//! Threats as ATT&CK and several intelligence sources have them, against live TypeDB
//! (`localhost:1729`). Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::attack::{Attack, concept, flagged, stix};
use common::cyber::seeded;
use common::sources::{id, loaded, removed, repeated, report, theirs, verdict_on};
use common::{agent, store};
use cyber_gecko::detect::{self, ThreatsRequest};
use cyber_gecko::intel::read::{Access, Intel, Thing};
use gecko_extension_api::{EpistemicError, GraphReader, GraphValue};
use gecko_runtime::{Database, Link, Marking, Surface, Threats, ThreatsOpts};
use serde_json::{Value, json};

async fn intel(db: &Database, access: Access) -> Intel {
    let read = Intel::read(&store(db.name()).await, access).await;
    read.expect("what the sources say")
}

/// `from` `verb` `to`, by STIX id, as a source's relationship.
fn states(n: usize, from: &Value, verb: &str, to: &Value) -> Value {
    json!({
        "type": "relationship", "id": id("relationship", n), "relationship_type": verb,
        "source_ref": from, "target_ref": to,
    })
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
    let marked = |n: usize, label: &str| {
        let mut report = report(n, &[&id("malware", n)]);
        report["labels"] = json!([label]);
        [report]
    };
    for (n, (name, label)) in [
        ("open", "tlp:amber"),
        ("strict", "tlp:amber+strict"),
        ("red", "tlp:red"),
        ("gone", "tlp:red"),
    ]
    .into_iter()
    .enumerate()
    {
        loaded(&db, name, &marked(n + 1, label)).await;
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

/// `object` with a name.
fn named(mut object: Value, name: &str) -> Value {
    object["name"] = json!(name);
    object
}

/// `object` of a file marked `label`.
fn marked(mut object: Value, label: &str) -> Value {
    object["labels"] = json!([label]);
    object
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

/// A database whose schema is cyber's without the types of intelligence sources.
async fn before_sources(prefix: &str, attack: &Attack) -> (Database, common::Cleanup) {
    use cyber_gecko::stix::{cyber_post_sync, to_okf};
    use gecko_extension_api::GeckoExtension;
    let name = common::unique(prefix);
    let cleanup = common::Cleanup(name.clone());
    let bare = common::cyber::runtime(&[]).database(&name);
    bare.schema_init(None).await.expect("memory's schema");
    let mut router = common::shared().router(&name);
    let cyber = cyber_gecko::CyberGecko::new().schema().to_string();
    let (before, _) = cyber
        .split_once("  # ── what intelligence sources say ──")
        .expect("the schema's last section");
    router.apply_schema(before).await.expect("apply a schema");
    let (bundle, relationships) = to_okf(&attack.bundle()).expect("ATT&CK");
    let writes = cyber_post_sync(&relationships);
    let roots = gecko_ledger::TIER_ROOTS;
    let synced = gecko_engine::syncer::bundle::sync_bundle(&mut router, &bundle, &writes, roots);
    synced.await.expect("sync ATT&CK");
    (common::cyber::runtime(&["cyber"]).database(&name), cleanup)
}

/// catches: `SCHEMA_MISSING` from a database that answered before there were sources.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_older_than_sources_answers() {
    let attack = Attack::new();
    let (old, _old) = before_sources("gecko_sources_before", &attack).await;
    let (new, _new) = seeded("gecko_sources_none", &attack.bundle()).await;
    for opts in [by_technique("T1053.005"), by_name("cozy")] {
        let mut answer = threats(&old, opts.clone()).await;
        let current = threats(&new, opts).await;
        answer.sources.clone_from(&current.sources);
        assert_eq!(answer, current);
    }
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

/// catches: a query for each source, user or statement.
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
        }
        loaded(&db, &format!("s{source}"), &objects).await;
        let store = store(db.name()).await;
        let graph = Counting {
            graph: &store,
            queries: AtomicUsize::new(0),
        };
        let technique = Some("T1059.001".to_string());
        let req = ThreatsRequest::new(None, technique, None, false, false, None);
        let found = detect::threats(&graph, Access::All, &req.expect("a request")).await;
        let found = found.expect("threats");
        assert_eq!(found.total, 1 + 4 * source as u64);
        let used = &found.threats[1].used;
        let direct = used.as_ref().and_then(|u| u.direct.as_ref());
        assert!(direct.expect("a use").said[0].quote.is_some());
        counts.push(graph.queries.into_inner());
    }
    assert_eq!(counts, [counts[0]; 4]);
}
