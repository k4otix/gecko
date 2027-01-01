//! An Attack Flow of our own, and a database from before there were any.

use cyber_gecko::intel::convert::convert;
use cyber_gecko::intel::to_okf;
use cyber_gecko::intel::write::import_writes;
use gecko_runtime::Database;
use serde_json::{Value, json};

use super::Cleanup;
use super::attack::Attack;
use super::cyber::before_section;
use super::sources::{file, id, object, states};

/// The actions of [`flow`], by id.
const ACTIONS: [&str; 6] = ["A", "B", "C", "E", "E2", "F"];

/// The id of a step of [`flow`]: an action, the condition `D` or the operator `AND`.
pub fn step(name: &str) -> String {
    match name {
        "D" => id("attack-condition", 1),
        "AND" => id("attack-operator", 1),
        _ => {
            let at = ACTIONS.iter().position(|action| *action == name);
            id("attack-action", 1 + at.expect("a step"))
        }
    }
}

/// What a step of [`flow`] does next: the field of its arrows, and the steps.
fn then(field: &str, steps: &[&str]) -> (String, Value) {
    let steps: Vec<String> = steps.iter().map(|name| step(name)).collect();
    (field.to_string(), json!(steps))
}

fn with(mut object: Value, fields: impl IntoIterator<Item = (String, Value)>) -> Value {
    object.as_object_mut().expect("an object").extend(fields);
    object
}

/// A campaign's flow:
///
/// ```text
/// A (T1021) ──┐                          ┌ true ── E (AML.T0051.000) ── E2 (T1105)
///             AND ── B (T1059.001) ── D ─┤
/// C ──────────┘                          └ false ─ F (T1086, now T1059.001)
/// ```
///
/// and an actor that nothing else is said of, a tool related to B, and an asset of A. A
/// technique is named in each way there is: by ATT&CK's reference, by another with the id, by
/// the id alone, and by an id that ATT&CK does not have. No name here contains "and".
pub fn flow(attack: &Attack) -> Vec<Value> {
    let action = |name: &str, title: &str, more: Value| {
        let n = step(name).rsplit_once('-').map(|(_, n)| n.parse());
        let n = n.expect("a number").expect("a number");
        let more = more.as_object().expect("fields").clone();
        with(object("attack-action", n, title), more)
    };
    let ours = id("attack-pattern", 1);
    let mut whole = object("attack-flow", 1, "A Made-up Flow");
    whole["scope"] = json!("campaign");
    whole["description"] = json!("How they got in.");
    vec![
        with(whole, [then("start_refs", &["A", "C"])]),
        action(
            "A",
            "Reach the next host",
            json!({ "technique_ref": attack.id("T1021"), "tactic_id": "TA0008", "confidence": 70,
                    "description": "By remote desktop.",
                    "execution_start": "1970-01-01T01:00:00Z",
                    "execution_end": "1970-01-01T02:00:00Z",
                    "asset_refs": [id("attack-asset", 1)], "effect_refs": [step("AND")] }),
        ),
        action(
            "B",
            "Run a script",
            json!({ "technique_ref": ours, "technique_id": "T1059.001",
                    "effect_refs": [step("D")] }),
        ),
        action(
            "C",
            "Wait for a login",
            json!({ "effect_refs": [step("AND")] }),
        ),
        action(
            "E",
            "Fool the assistant",
            json!({ "technique_ref": id("attack-pattern", 2), "technique_id": "AML.T0051.000",
                    "effect_refs": [step("E2")] }),
        ),
        action("E2", "Fetch a tool", json!({ "technique_id": "T1105" })),
        action("F", "Run it once more", json!({ "technique_id": "T1086" })),
        with(
            json!({ "type": "attack-condition", "id": step("D"), "description": "Is an assistant there?" }),
            [then("on_true_refs", &["E"]), then("on_false_refs", &["F"])],
        ),
        with(
            json!({ "type": "attack-operator", "id": step("AND"), "operator": "AND" }),
            [then("effect_refs", &["B"])],
        ),
        object("threat-actor", 1, "Some Actor"),
        object("tool", 1, "Some Tool"),
        object("attack-asset", 1, "A file server"),
        states(1, &json!(id("tool", 1)), "related-to", &json!(step("B"))),
    ]
}

/// A throwaway database as a version before Attack Flows left it: its schema, ATT&CK, and
/// the source `name` with `objects`.
pub async fn before_flows(
    prefix: &str,
    attack: &Attack,
    name: &str,
    objects: &[Value],
) -> (Database, Cleanup) {
    let heading = "  # ── the steps of an Attack Flow ──";
    let (db, cleanup) = before_section(prefix, attack, heading).await;
    let content = convert(&file(objects)).expect("a source");
    let source = to_okf(name, &content, "the-file", chrono::Utc::now());
    let mut writes = import_writes(name, &content);
    writes.retain(|write| !write.query.contains("intel-next"));
    let mut router = super::shared().router(db.name());
    let roots = gecko_ledger::TIER_ROOTS;
    let synced = gecko_engine::syncer::bundle::sync_bundle(&mut router, &source, &writes, roots);
    synced.await.expect("sync a source");
    (db, cleanup)
}

/// A flow of `length` actions, one after the other, each with an asset.
pub fn chain(length: usize) -> Vec<Value> {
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
