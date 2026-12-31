//! Finding and reading one intelligence source, against live TypeDB (`localhost:1729`). Each
//! test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::attack::Attack;
use common::cyber::seeded;
use common::sources::{loaded, object};
use common::store;
use cyber_gecko::intel::read::{Access, Intel, ThingKind};
use serde_json::{Value, json};

/// ATT&CK as `attack` has it, with `more` in the same file.
fn attack_and(attack: &Attack, more: &[Value]) -> String {
    let mut bundle: Value = serde_json::from_str(&attack.bundle()).expect("a bundle");
    let objects = bundle["objects"].as_array_mut().expect("objects");
    objects.extend_from_slice(more);
    bundle.to_string()
}

/// catches: one CVE id in two cases read as two; a vulnerability that an earlier `sync-stix`
/// loaded taken for ATT&CK's, which splits it from the same CVE in another source.
#[tokio::test(flavor = "multi_thread")]
async fn one_cve_in_two_sources_is_one_thing() {
    let attack = Attack::new();
    let known = object("vulnerability", 1, "cve-2025-49704");
    let stix = attack_and(&attack, std::slice::from_ref(&known));
    let (db, _cleanup) = seeded("gecko_reports_cve", &stix).await;
    let mut cited = object("vulnerability", 2, "ToolShell");
    cited["external_references"] =
        json!([{ "source_name": "cve", "external_id": "CVE-2025-49704" }]);
    loaded(&db, "acme", &[known]).await;
    loaded(&db, "beta", &[cited]).await;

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
