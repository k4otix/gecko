//! Questions about threat actors, answered against live TypeDB (`localhost:1729`) over a small
//! ATT&CK with one group, its campaigns and its software. Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::cyber::{seeded, walkthrough};
use gecko_runtime::{Database, ErrorCode, ErrorEnvelope, ThreatsOpts, ThreatsOutcome};
use serde_json::{Value, json};

/// A STIX object, its UUID made from `n`.
fn stix(kind: &str, n: u32, attack_id: &str, name: &str) -> Value {
    json!({
        "type": kind,
        "id": format!("{kind}--72000000-0000-4000-8000-{n:012}"),
        "name": name,
        "external_references": [{ "source_name": "mitre-attack", "external_id": attack_id }],
    })
}

fn technique(n: u32, attack_id: &str, name: &str) -> Value {
    let mut t = stix("attack-pattern", n, attack_id, name);
    t["x_mitre_platforms"] = json!(["Windows"]);
    t["kill_chain_phases"] =
        json!([{ "kill_chain_name": "mitre-attack", "phase_name": "execution" }]);
    t
}

/// `object` with `flag` set.
fn flagged(mut object: Value, flag: &str) -> Value {
    object[flag] = json!(true);
    object
}

/// The walkthrough's ATT&CK with a group, G0016, and all that is linked to it.
struct Attack(Vec<Value>);

impl Attack {
    fn new() -> Attack {
        let bundle: Value = serde_json::from_str(&walkthrough::bundle()).expect("JSON");
        let mut attack = Attack(bundle["objects"].as_array().expect("objects").clone());
        let mut group = stix("intrusion-set", 1, "G0016", "APT29");
        group["aliases"] = json!(["APT29", "Cozy Bear"]);
        let old_technique = flagged(technique(9, "T1086", "Old PowerShell"), "revoked");
        attack.0.extend([
            group,
            stix("campaign", 2, "C0024", "A Compromise"),
            stix("malware", 3, "S0154", "A Beacon"),
            flagged(
                stix("campaign", 4, "C0099", "An Old Campaign"),
                "x_mitre_deprecated",
            ),
            stix("campaign", 5, "C0030", "Another Campaign"),
            flagged(
                stix("tool", 6, "S0999", "An Old Tool"),
                "x_mitre_deprecated",
            ),
            technique(7, "T1105", "Ingress Tool Transfer"),
            technique(8, "T1021", "Remote Services"),
            old_technique,
        ]);
        for (source, relation, target) in [
            ("G0016", "uses", "T1059.001"),
            ("G0016", "uses", "S0154"),
            ("G0016", "uses", "S0999"),
            ("G0016", "uses", "T1086"),
            ("C0024", "attributed-to", "G0016"),
            ("C0024", "uses", "T1053.005"),
            ("C0099", "attributed-to", "G0016"),
            ("C0099", "uses", "T1021"),
            ("C0030", "uses", "T1021"),
            ("S0154", "uses", "T1105"),
            ("S0999", "uses", "T1105"),
            ("T1086", "revoked-by", "T1059.001"),
        ] {
            attack.link(source, relation, target);
        }
        attack
    }

    fn id(&self, attack_id: &str) -> Value {
        let has = |o: &&Value| o["external_references"][0]["external_id"] == attack_id;
        self.0.iter().find(has).expect(attack_id)["id"].clone()
    }

    /// Adds the relationship `relation` between two objects named by ATT&CK id.
    fn link(&mut self, source: &str, relation: &str, target: &str) {
        let n = self.0.len();
        self.0.push(json!({
            "type": "relationship",
            "id": format!("relationship--72000000-0000-4000-8000-{n:012}"),
            "relationship_type": relation,
            "source_ref": self.id(source),
            "target_ref": self.id(target),
        }));
    }

    fn bundle(&self) -> String {
        json!({
            "type": "bundle",
            "id": "bundle--72000000-0000-4000-8000-000000000000",
            "objects": self.0,
        })
        .to_string()
    }
}

fn by_technique(technique: &str) -> ThreatsOpts {
    ThreatsOpts {
        technique: Some(technique.into()),
        ..ThreatsOpts::default()
    }
}

async fn threats(db: &Database, opts: ThreatsOpts) -> ThreatsOutcome {
    db.cyber_threats(opts).await.expect("threats")
}

async fn refusal(db: &Database, opts: ThreatsOpts) -> ErrorEnvelope {
    let refused = db.cyber_threats(opts).await.expect_err("refused");
    refused.to_envelope()
}

/// Each row's ATT&CK id, whether it uses the technique itself, and by which campaigns.
fn users(outcome: &ThreatsOutcome) -> Vec<(&str, bool, Vec<&str>)> {
    let rows = outcome.threats.threats.iter();
    rows.map(|row| {
        let used = row.used.as_ref().expect("how it uses the technique");
        (
            row.object.attack_id.as_deref().expect("an ATT&CK id"),
            used.direct,
            used.campaigns.iter().map(String::as_str).collect(),
        )
    })
    .collect()
}

/// catches: a group missed through its campaign, or shown for what only its software can do.
#[tokio::test(flavor = "multi_thread")]
async fn a_technique_gives_its_users() {
    let (db, _cleanup) = seeded("gecko_threats_users", &Attack::new().bundle()).await;

    let direct = threats(&db, by_technique("T1059.001")).await;
    assert_eq!(users(&direct), [("G0016", true, vec![])]);
    let through = threats(&db, by_technique("T1053.005")).await;
    assert_eq!(
        users(&through),
        [("G0016", false, vec!["C0024"]), ("C0024", true, vec![])]
    );
    let software = threats(&db, by_technique("T1105")).await;
    assert_eq!(users(&software), [("S0154", true, vec![])]);
    let parent = threats(&db, by_technique("T1059")).await;
    assert_eq!((parent.threats.total, users(&parent)), (0, vec![]));

    let one = ThreatsOpts {
        limit: Some(1),
        ..by_technique("T1053.005")
    };
    let one = threats(&db, one).await;
    assert_eq!((one.threats.total, users(&one).len()), (2, 1));
}

/// catches: a deprecated campaign that still ties its technique to the group.
#[tokio::test(flavor = "multi_thread")]
async fn an_ended_campaign_is_not_a_user() {
    let (db, _cleanup) = seeded("gecko_threats_ended", &Attack::new().bundle()).await;
    let outcome = threats(&db, by_technique("T1021")).await;
    assert_eq!(users(&outcome), [("C0030", true, vec![])]);
}

/// catches: an empty list for a typing error or an id that ATT&CK replaced.
#[tokio::test(flavor = "multi_thread")]
async fn a_technique_that_cannot_be_asked_for() {
    let (db, _cleanup) = seeded("gecko_threats_refused", &Attack::new().bundle()).await;
    let revoked = refusal(&db, by_technique("T1086")).await;
    assert_eq!(revoked.code, ErrorCode::InvalidInput, "{revoked:?}");
    assert_eq!(revoked.field.as_deref(), Some("technique"));
    assert!(revoked.message.contains("'T1059.001'"), "{revoked:?}");
    let unknown = refusal(&db, by_technique("T9999")).await;
    assert_eq!(unknown.code, ErrorCode::NotFound, "{unknown:?}");
}

/// catches: one of the two filters ignored.
#[tokio::test(flavor = "multi_thread")]
async fn a_name_and_a_technique_narrow_together() {
    let (db, _cleanup) = seeded("gecko_threats_both", &Attack::new().bundle()).await;
    let cozy = |technique| ThreatsOpts {
        q: Some("cozy".into()),
        ..by_technique(technique)
    };
    let both = threats(&db, cozy("T1053.005")).await;
    assert_eq!(users(&both), [("G0016", false, vec!["C0024"])]);
    assert_eq!(both.threats.total, 1);
    assert_eq!(
        both.threats.threats[0].object.matched_name.as_deref(),
        Some("Cozy Bear")
    );
    assert_eq!(threats(&db, cozy("T1105")).await.threats.total, 0);
}
