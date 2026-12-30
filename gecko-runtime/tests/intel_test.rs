//! What several intelligence sources say, beside ATT&CK, against live TypeDB
//! (`localhost:1729`). Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use std::collections::BTreeMap;

use common::attack::{Attack, flagged, stix, technique};
use common::cyber::{documents, seeded};
use common::store;
use cyber_gecko::intel::convert::convert;
use cyber_gecko::intel::resolve::{
    How, Listed, Match, OnlyHere, Recognised, RetiredId, recognised, resolve,
};
use cyber_gecko::intel::write::import_writes;
use cyber_gecko::intel::{Content, to_okf};
use gecko_runtime::Database;
use serde_json::{Value, json};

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

async fn import(db: &Database, name: &str, content: &Content) {
    let manifest = to_okf(name, content, "test", chrono::Utc::now());
    let writes = import_writes(name, content);
    let mut router = common::shared().router(db.name());
    let synced = gecko_engine::syncer::bundle::sync_bundle(
        &mut router,
        &manifest,
        &writes,
        gecko_ledger::TIER_ROOTS,
    );
    synced.await.expect("import");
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
                replaced_by: (attack_id == "T1086").then(|| "T1059.001".into()),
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
    let first = content(&[
        named("malware", 1),
        theirs("intrusion-set", 2, "G9001"),
        theirs("attack-pattern", 3, "T9001"),
        named("campaign", 4),
    ]);
    import(&db, "a", &first).await;

    let second = content(&[
        named("malware", 1),
        // The same actor by its id; not the same technique, which is a mitigation here.
        theirs("threat-actor", 12, "G9001"),
        theirs("course-of-action", 13, "T9001"),
        theirs("attack-pattern", 14, "T9002"),
    ]);
    let graph = store(db.name()).await;
    let only_here = async |name: &str, content: &Content| {
        let figures = recognised(&graph, name, content).await;
        figures.expect("figures").only_here
    };
    let of_second = OnlyHere {
        techniques: 1,
        ..OnlyHere::default()
    };
    assert_eq!(only_here("b", &second).await, of_second);
    import(&db, "b", &second).await;
    let of_first = OnlyHere {
        campaigns: 1,
        techniques: 1,
        ..OnlyHere::default()
    };
    assert_eq!(only_here("a", &first).await, of_first);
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
