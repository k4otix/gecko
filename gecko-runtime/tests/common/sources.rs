//! Files of intelligence sources, written on the spot and loaded, for the live tests that
//! read them.

use gecko_runtime::{
    Audience, Database, DetectionVerdict, DispositionOpts, RuntimeError, SyncIntelOutcome,
};
use serde_json::{Value, json};

use super::attack::Attack;

/// The id of a source's own object, which ATT&CK does not have.
pub fn id(kind: &str, n: usize) -> String {
    format!("{kind}--99000000-0000-4000-8000-{n:012x}")
}

/// A source's own object that cites `attack_id`.
pub fn theirs(kind: &str, n: usize, attack_id: &str) -> Value {
    json!({
        "type": kind,
        "id": id(kind, n),
        "external_references": [{ "source_name": "mitre-attack", "external_id": attack_id }],
    })
}

/// An object of ATT&CK's as a source without its references repeats it.
pub fn repeated(attack: &Attack, attack_id: &str) -> Value {
    let object = attack.object(attack_id);
    json!({ "type": object["type"], "id": object["id"] })
}

/// A report on `named`.
pub fn report(n: usize, named: &[&str]) -> Value {
    json!({ "type": "report", "id": id("report", n), "object_refs": named })
}

/// `from` `verb` `to`, by STIX id, as a source's relationship.
pub fn states(n: usize, from: &Value, verb: &str, to: &Value) -> Value {
    json!({
        "type": "relationship", "id": id("relationship", n), "relationship_type": verb,
        "source_ref": from, "target_ref": to,
    })
}

/// `object` with a name.
pub fn named(mut object: Value, name: &str) -> Value {
    object["name"] = json!(name);
    object
}

/// `object` of a file marked `label`.
pub fn marked(mut object: Value, label: &str) -> Value {
    object["labels"] = json!([label]);
    object
}

pub fn object(kind: &str, n: usize, name: &str) -> Value {
    json!({ "type": kind, "id": id(kind, n), "name": name })
}

pub fn file(objects: &[Value]) -> String {
    json!({ "type": "bundle", "id": id("bundle", 0), "objects": objects }).to_string()
}

/// Loads `objects` as the source `name`.
pub async fn load(
    db: &Database,
    name: &str,
    objects: &[Value],
) -> Result<SyncIntelOutcome, RuntimeError> {
    let tmp = tempfile::tempdir().expect("tempdir");
    let path = tmp.path().join("file.json");
    std::fs::write(&path, file(objects)).expect("write the file");
    db.sync_intel(&path, name).await
}

pub async fn loaded(db: &Database, name: &str, objects: &[Value]) -> SyncIntelOutcome {
    load(db, name, objects).await.expect("load a source")
}

pub async fn removed(db: &Database, name: &str) -> bool {
    let outcome = db.remove_intel(name).await.expect("remove a source");
    assert_eq!(
        (outcome.database.as_str(), outcome.source.as_str()),
        (db.name(), name)
    );
    outcome.retired
}

pub fn verdict_on(logic: &str) -> DispositionOpts {
    DispositionOpts {
        logic_id: logic.into(),
        verdict: DetectionVerdict::TruePositive,
        method: None,
        evidence: vec![],
        visibility: Audience::Private,
        source: super::tool("test"),
    }
}
