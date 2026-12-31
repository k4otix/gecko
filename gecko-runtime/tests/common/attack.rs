//! A small ATT&CK with one group, its campaigns and its software, for the live tests of
//! threats and of intelligence sources.

use serde_json::{Value, json};

use super::cyber::walkthrough;

/// A STIX object, its UUID made from `n`.
pub fn stix(kind: &str, n: u32, attack_id: &str, name: &str) -> Value {
    json!({
        "type": kind,
        "id": format!("{kind}--72000000-0000-4000-8000-{n:012}"),
        "name": name,
        "external_references": [{ "source_name": "mitre-attack", "external_id": attack_id }],
    })
}

/// The concept id of the object that [`stix`] makes.
pub fn concept(kind: &str, n: u32) -> String {
    format!("stix/{kind}/72000000-0000-4000-8000-{n:012}")
}

pub fn technique(n: u32, attack_id: &str, name: &str) -> Value {
    let mut t = stix("attack-pattern", n, attack_id, name);
    t["x_mitre_platforms"] = json!(["Windows"]);
    t["kill_chain_phases"] =
        json!([{ "kill_chain_name": "mitre-attack", "phase_name": "execution" }]);
    t
}

/// `object` with `flag` set.
pub fn flagged(mut object: Value, flag: &str) -> Value {
    object[flag] = json!(true);
    object
}

/// The walkthrough's ATT&CK with a group, G0016, and all that is linked to it.
pub struct Attack(pub Vec<Value>);

impl Attack {
    pub fn new() -> Attack {
        let bundle: Value = serde_json::from_str(&walkthrough::bundle()).expect("JSON");
        let mut attack = Attack(bundle["objects"].as_array().expect("objects").clone());
        let mut group = stix("intrusion-set", 1, "G0016", "APT29");
        group["aliases"] = json!(["APT29", "Cozy Bear"]);
        let old_technique = flagged(technique(9, "T1086", "Old PowerShell"), "revoked");
        let mut collection = json!({
            "type": "x-mitre-collection",
            "id": "x-mitre-collection--72000000-0000-4000-8000-000000000010",
            "name": "Enterprise ATT&CK",
        });
        collection["x_mitre_version"] = json!("20.1");
        attack.add_linux_analytic();
        attack.0.extend([
            collection,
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

    /// Gives T1059.001, which lists Windows only, an analytic on Linux too.
    fn add_linux_analytic(&mut self) {
        let mut analytic = self.object("AN1252").clone();
        analytic["id"] = json!("x-mitre-analytic--72000000-0000-4000-8000-000000000011");
        analytic["external_references"][0]["external_id"] = json!("AN9999");
        analytic["x_mitre_platforms"] = json!(["Linux"]);
        let id = analytic["id"].clone();
        self.0.push(analytic);
        let strategy = self
            .0
            .iter_mut()
            .find(|o| o["external_references"][0]["external_id"] == "DET0455");
        let analytics = &mut strategy.expect("the strategy")["x_mitre_analytic_refs"];
        analytics.as_array_mut().expect("a list").push(id);
    }

    pub fn object(&self, attack_id: &str) -> &Value {
        let has = |o: &&Value| o["external_references"][0]["external_id"] == attack_id;
        self.0.iter().find(has).expect(attack_id)
    }

    pub fn id(&self, attack_id: &str) -> Value {
        self.object(attack_id)["id"].clone()
    }

    /// Adds the relationship `relation` between two objects named by ATT&CK id.
    pub fn link(&mut self, source: &str, relation: &str, target: &str) {
        let n = self.0.len();
        self.0.push(json!({
            "type": "relationship",
            "id": format!("relationship--72000000-0000-4000-8000-{n:012}"),
            "relationship_type": relation,
            "source_ref": self.id(source),
            "target_ref": self.id(target),
        }));
    }

    pub fn bundle(&self) -> String {
        json!({
            "type": "bundle",
            "id": "bundle--72000000-0000-4000-8000-000000000000",
            "objects": self.0,
        })
        .to_string()
    }
}
