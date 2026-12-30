//! With whom a file may be shared: the most restrictive marking anywhere in it.

use std::collections::{BTreeSet, HashMap, HashSet};

use serde_json::Value;

use super::Marking;
use crate::stix::get_str;

/// The marking definitions that have one id everywhere: TLP 1, from the STIX 2.1 standard,
/// and TLP 2.0, from OASIS's common objects. A file may refer to them without holding them.
const KNOWN: [(&str, Marking); 9] = [
    ("613f2e26-407d-48c7-9eca-b8e91df99dc9", Marking::Clear),
    ("34098fce-860f-48ae-8e50-ebd3cc5e41da", Marking::Green),
    ("f88d31f6-486f-44da-b317-01333bde0b82", Marking::Amber),
    ("5e57c739-391a-4eb3-b6be-7d15ca92d5ed", Marking::Red),
    ("94868c89-83c2-464b-929b-a1a8aa3c8487", Marking::Clear),
    ("bab4a63c-aed9-4cf5-a766-dfca5abac2bb", Marking::Green),
    ("55d920b0-5e8b-4f79-9ee9-91f868d9b421", Marking::Amber),
    ("939a9414-2ddd-4d32-a0cd-375ea402b003", Marking::AmberStrict),
    ("e828b379-4e03-4974-9ac4-e53a884c97c1", Marking::Red),
];
/// MITRE's copyright statement, which feeds refer to without holding it.
const MITRE_STATEMENT: &str = "marking-definition--fa42a846-8d90-4e51-bc29-71d5b4802168";
/// The extension that gives a definition a TLP 2.0 level.
const TLP_2: &str = "extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d";
/// The longest part of an id or label that is repeated to the person.
const MAX_SHOWN: usize = 100;

/// The most restrictive marking of any of `objects`, `None` when they have none, and the ids
/// and labels that could not be read. One of those makes the marking at least `Unknown`.
pub(crate) fn marking(objects: &[Value]) -> (Option<Marking>, BTreeSet<String>) {
    let mut found = Found::default();
    let mut definitions: Definitions<'_> = HashMap::new();
    for obj in objects {
        if get_str(obj, "type") == Some("marking-definition")
            && let Some(id) = get_str(obj, "id")
        {
            definitions.entry(id).or_default().push(obj);
        }
    }
    for obj in objects {
        match obj.get("object_marking_refs") {
            None | Some(Value::Null) => {}
            Some(Value::Array(refs)) => {
                for reference in refs {
                    found.reference(&definitions, reference);
                }
            }
            Some(_) => found.unread("object_marking_refs"),
        }
        match obj.get("granular_markings") {
            None | Some(Value::Null) => {}
            Some(Value::Array(entries)) => {
                for entry in entries {
                    match entry.get("marking_ref") {
                        Some(reference) => found.reference(&definitions, reference),
                        // An entry may give the language of a part of the object instead.
                        None if entry.get("lang").is_some() => {}
                        None => found.unread("granular_markings"),
                    }
                }
            }
            Some(_) => found.unread("granular_markings"),
        }
        let labels = obj.get("labels").and_then(Value::as_array);
        for label in labels.into_iter().flatten().filter_map(Value::as_str) {
            let is_tlp = label
                .get(..4)
                .is_some_and(|start| start.eq_ignore_ascii_case("tlp:"));
            if is_tlp {
                match level(&label[4..]) {
                    Some(level) => found.level(level),
                    None => found.unread(label),
                }
            }
        }
    }
    (found.highest, found.unread)
}

/// The marking definitions a file holds, by id.
type Definitions<'a> = HashMap<&'a str, Vec<&'a Value>>;

#[derive(Default)]
struct Found<'a> {
    /// The references that were read already: one says the same each time.
    read: HashSet<&'a str>,
    highest: Option<Marking>,
    unread: BTreeSet<String>,
}

impl<'a> Found<'a> {
    fn level(&mut self, level: Marking) {
        self.highest = self.highest.max(Some(level));
    }

    fn unread(&mut self, what: &str) {
        self.level(Marking::Unknown);
        self.unread.insert(what.chars().take(MAX_SHOWN).collect());
    }

    /// Reads a reference to a marking definition: a known one, or one that the file holds.
    fn reference(&mut self, held: &Definitions<'_>, reference: &'a Value) {
        let Some(id) = reference.as_str() else {
            return self.unread("a reference that is not text");
        };
        if id == MITRE_STATEMENT || !self.read.insert(id) {
            return;
        }
        let uuid = id.strip_prefix("marking-definition--");
        if let Some((_, level)) = KNOWN.iter().find(|(known, _)| uuid == Some(known)) {
            return self.level(*level);
        }
        let Some(definitions) = held.get(id) else {
            return self.unread(id);
        };
        for definition in definitions {
            match defined(definition) {
                Defined::Level(level) => self.level(level),
                Defined::Statement => {}
                Defined::Other => self.unread(id),
            }
        }
    }
}

enum Defined {
    Level(Marking),
    /// A text such as a copyright, which says nothing of sharing.
    Statement,
    Other,
}

fn defined(definition: &Value) -> Defined {
    let extension = definition.get("extensions").and_then(|e| e.get(TLP_2));
    let tlp = match (extension, get_str(definition, "definition_type")) {
        (Some(extension), _) => get_str(extension, "tlp_2_0"),
        (None, Some("tlp")) => definition.get("definition").and_then(|d| get_str(d, "tlp")),
        (None, Some("statement")) => return Defined::Statement,
        _ => None,
    };
    tlp.and_then(level).map_or(Defined::Other, Defined::Level)
}

/// The level of a TLP 1 or 2 name, in any case.
fn level(name: &str) -> Option<Marking> {
    Some(match name.to_ascii_lowercase().as_str() {
        "white" | "clear" => Marking::Clear,
        "green" => Marking::Green,
        "amber" => Marking::Amber,
        "amber+strict" => Marking::AmberStrict,
        "red" => Marking::Red,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const AMBER: &str = "marking-definition--f88d31f6-486f-44da-b317-01333bde0b82";
    const RED: &str = "marking-definition--5e57c739-391a-4eb3-b6be-7d15ca92d5ed";
    const OWN: &str = "marking-definition--00000000-0000-4000-8000-000000000001";
    const NOBODY: &str = "marking-definition--00000000-0000-4000-8000-000000000002";

    fn marked(refs: &[&str]) -> Value {
        json!({ "type": "report", "object_marking_refs": refs })
    }

    /// A report marked with the file's own definition, and the definition.
    fn own(definition: Value) -> Vec<Value> {
        let mut object = json!({ "type": "marking-definition", "id": OWN });
        let fields = object.as_object_mut().unwrap();
        fields.extend(definition.as_object().unwrap().clone());
        vec![marked(&[OWN]), object]
    }

    fn tlp_1(value: &str) -> Value {
        json!({ "definition_type": "tlp", "definition": { "tlp": value } })
    }

    fn tlp_2(value: &str) -> Value {
        json!({ "extensions": { TLP_2: { "extension_type": "property-extension", "tlp_2_0": value } } })
    }

    /// catches: a restricted file stored as unrestricted.
    #[test]
    fn markings() {
        use Marking::*;
        let label = |label: &str| vec![json!({ "type": "report", "labels": [label] })];
        let granular =
            |entry: Value| vec![json!({ "type": "report", "granular_markings": [entry] })];
        let undefined = &[NOBODY][..];
        let mut cases: Vec<(Vec<Value>, Option<Marking>, &[&str])> = vec![
            (vec![], None, &[]),
            (vec![json!({ "type": "report" })], None, &[]),
            // The most restrictive wins, whatever the order.
            (
                [own(tlp_1("white")), own(tlp_2("clear"))].concat(),
                Some(Clear),
                &[],
            ),
            (
                [label("tlp:green"), vec![marked(&[RED])]].concat(),
                Some(Red),
                &[],
            ),
            (
                [vec![marked(&[RED])], label("tlp:green")].concat(),
                Some(Red),
                &[],
            ),
            (vec![marked(&[AMBER, NOBODY])], Some(Unknown), undefined),
            (vec![marked(&[NOBODY, RED])], Some(Red), undefined),
            (
                [label("tlp:amber+strict"), vec![marked(undefined)]].concat(),
                Some(AmberStrict),
                undefined,
            ),
            // Two definitions with one id: both count.
            (
                [own(tlp_1("white")), own(tlp_1("red"))].concat(),
                Some(Red),
                &[],
            ),
            // Statements say nothing of sharing.
            (
                own(
                    json!({ "definition_type": "statement", "definition": { "statement": "(c)" } }),
                ),
                None,
                &[],
            ),
            (vec![marked(&[MITRE_STATEMENT])], None, &[]),
            // Definitions that are not understood, and one nobody refers to.
            (
                own(json!({ "definition_type": "PAP", "definition": { "pap": "red" } })),
                Some(Unknown),
                &[OWN],
            ),
            (own(tlp_1("purple")), Some(Unknown), &[OWN]),
            (own(tlp_2("purple")), Some(Unknown), &[OWN]),
            (
                own(json!({ "extensions": { "extension-definition--x": { "tlp_2_0": "clear" } } })),
                Some(Unknown),
                &[OWN],
            ),
            (own(tlp_1("red"))[1..].to_vec(), None, &[]),
            // A known id decides before the file's own definition of it.
            (
                vec![
                    marked(&[RED]),
                    json!({ "type": "marking-definition", "id": RED,
                "definition_type": "tlp", "definition": { "tlp": "white" } }),
                ],
                Some(Red),
                &[],
            ),
            (label("tlp:amber+strict"), Some(AmberStrict), &[]),
            (label("TLP:RED"), Some(Red), &[]),
            (label("tlp:ex:chr"), Some(Unknown), &["tlp:ex:chr"]),
            (label("é"), None, &[]),
            (
                granular(json!({ "marking_ref": RED, "selectors": ["name"] })),
                Some(Red),
                &[],
            ),
            (
                granular(json!({ "lang": "de", "selectors": ["name"] })),
                None,
                &[],
            ),
            (
                granular(json!({ "selectors": ["name"] })),
                Some(Unknown),
                &["granular_markings"],
            ),
            // An object that is not stored counts as well.
            (
                vec![json!({ "type": "misp-object", "object_marking_refs": [AMBER] })],
                Some(Amber),
                &[],
            ),
            (
                vec![json!({ "type": "report", "object_marking_refs": RED })],
                Some(Unknown),
                &["object_marking_refs"],
            ),
        ];
        for (value, level) in [
            ("WHITE", Clear),
            ("green", Green),
            ("Amber", Amber),
            ("red", Red),
        ] {
            cases.push((own(tlp_1(value)), Some(level), &[]));
        }
        for level in [Clear, Green, Amber, AmberStrict, Red] {
            cases.push((own(tlp_2(level.as_str())), Some(level), &[]));
        }
        for (objects, level, unread) in cases {
            let unread: BTreeSet<String> = unread.iter().map(|s| s.to_string()).collect();
            assert_eq!(marking(&objects), (level, unread), "{objects:?}");
        }

        let long = format!("tlp:{}", "é".repeat(200));
        let (_, unread) = marking(&label(&long));
        assert_eq!(unread.first().unwrap().chars().count(), MAX_SHOWN);
    }

    /// The ids as the standards print them, so that a slip in [`KNOWN`] is caught.
    /// catches: a RED id read as another level.
    #[test]
    fn the_known_ids() {
        let level = |id: &str| marking(&[marked(&[&format!("marking-definition--{id}")])]).0;
        for (id, want) in [
            ("613f2e26-407d-48c7-9eca-b8e91df99dc9", "clear"),
            ("34098fce-860f-48ae-8e50-ebd3cc5e41da", "green"),
            ("f88d31f6-486f-44da-b317-01333bde0b82", "amber"),
            ("5e57c739-391a-4eb3-b6be-7d15ca92d5ed", "red"),
            ("94868c89-83c2-464b-929b-a1a8aa3c8487", "clear"),
            ("bab4a63c-aed9-4cf5-a766-dfca5abac2bb", "green"),
            ("55d920b0-5e8b-4f79-9ee9-91f868d9b421", "amber"),
            ("939a9414-2ddd-4d32-a0cd-375ea402b003", "amber+strict"),
            ("e828b379-4e03-4974-9ac4-e53a884c97c1", "red"),
        ] {
            assert_eq!(level(id).map(Marking::as_str), Some(want), "{id}");
        }
    }
}
