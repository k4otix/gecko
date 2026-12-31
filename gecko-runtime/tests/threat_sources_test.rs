//! Threats as ATT&CK and several intelligence sources have them, against live TypeDB
//! (`localhost:1729`). Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::attack::Attack;
use common::cyber::seeded;
use common::sources::{id, loaded, removed, repeated, report, theirs, verdict_on};
use common::{agent, store};
use cyber_gecko::intel::read::{Access, Intel, Thing};
use gecko_runtime::{Database, Marking};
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
    let concept = |attack_id: &str| {
        let stix_id = attack.id(attack_id);
        let stix_id = stix_id.as_str().expect("an id");
        format!("stix/{}", stix_id.replacen("--", "/", 1))
    };
    let replaced = of(id("attack-pattern", 1));
    assert_eq!(replaced.concept_id, Some(concept("T1059.001")));
    assert_eq!(replaced.records[0].replaced_id(), Some("T1086"));
    let retired = of(id("tool", 2));
    assert_eq!(retired.concept_id, Some(concept("S0999")));
    assert_eq!(retired.records[0].replaced_id(), None);
    assert_eq!(of(id("course-of-action", 3)).concept_id, None);
    assert_eq!(of(id("malware", 9)).id, id("malware", 9));

    let together = intel.named_with(&concept("G0016"));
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
