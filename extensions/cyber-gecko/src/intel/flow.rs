//! The steps of a file's Attack Flow, what they name, and the order the flow gives them.
//!
//! A mention does not say what it is, so a step names only what can be told apart by its
//! type: an `attack-pattern` is the technique of the step, an `attack-asset` its asset, and a
//! `process` its command.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use super::convert::{File, confidence, date, flag, kind_of, strings, text};
use super::labels::is_technique_id;
use super::{FLOW, MAX_NEXT, Record, When, is_step};

/// The types that come with an Attack Flow: the flow, its steps and its assets.
pub(super) const KINDS: [&str; 5] = [
    FLOW,
    "attack-action",
    "attack-asset",
    "attack-condition",
    "attack-operator",
];

/// Whether the file holds an Attack Flow that is not withdrawn. Refuses more than one.
pub(super) fn is_held(held: &BTreeMap<&str, &Value>) -> Result<bool, String> {
    let is_flow = |(id, obj): &(&&str, &&Value)| kind_of(id) == Some(FLOW) && !flag(obj, "revoked");
    match held.iter().filter(is_flow).count() {
        0 => Ok(false),
        1 => Ok(true),
        n => Err(format!(
            "the file holds {n} Attack Flows, and a source is one: split it, and load each \
             under its own name"
        )),
    }
}

/// Adds to `record` what only a flow or a step has.
pub(super) fn describe(record: &mut Record, obj: &Value, id: &str) -> Result<(), String> {
    match record.kind.as_str() {
        FLOW => record.scope = text(obj, id, "scope")?,
        "attack-action" => {
            record.tactic = text(obj, id, "tactic_id")?;
            record.step_confidence = confidence(obj, id)?;
            record.began = date(obj, id, "execution_start")?;
            record.ended = date(obj, id, "execution_end")?;
        }
        "attack-operator" if !matches!(record.title.as_deref(), Some("AND" | "OR")) => {
            return Err(format!("{id} has an `operator` that is neither AND nor OR"));
        }
        _ => {}
    }
    Ok(())
}

/// Whether the reference `field` of an object of `kind` is read here.
pub(super) fn reads(kind: &str, field: &str) -> bool {
    let other = match kind {
        "attack-action" => matches!(
            field,
            "technique_ref" | "tactic_ref" | "asset_refs" | "command_ref"
        ),
        "attack-asset" => field == "object_ref",
        _ => false,
    };
    other || arrows(kind).iter().any(|(name, _)| *name == field)
}

/// The fields of `kind` that lead to the steps after it.
fn arrows(kind: &str) -> &'static [(&'static str, When)] {
    match kind {
        FLOW => &[("start_refs", When::Start)],
        "attack-action" | "attack-operator" => &[("effect_refs", When::Then)],
        "attack-condition" => &[("on_true_refs", When::True), ("on_false_refs", When::False)],
        _ => &[],
    }
}

impl File<'_> {
    /// The arrows of the flow, and what its steps and assets name. Comes before the labels,
    /// which look for a record with the ATT&CK id that a step gives its technique.
    pub(super) fn steps(&mut self, held: &BTreeMap<&str, &Value>) -> Result<(), String> {
        let stored: Vec<(&str, &Value)> = held
            .iter()
            .map(|(&id, &obj)| (id, obj))
            .filter(|(id, _)| self.content.records.contains_key(*id))
            .collect();
        // What the steps call the technique behind each reference.
        let mut called: BTreeMap<&str, BTreeSet<Option<String>>> = BTreeMap::new();
        for &(id, obj) in &stored {
            let kind = kind_of(id).unwrap_or_default();
            for &(field, when) in arrows(kind) {
                for after in strings(obj, id, field)? {
                    self.arrow(id, after, field, when)?;
                }
            }
            match kind {
                "attack-action" => {
                    if let Some((technique, given)) = self.technique(held, id, obj)? {
                        called.entry(technique).or_default().insert(given);
                    }
                    for asset in strings(obj, id, "asset_refs")? {
                        self.tie(held, id, &asset, "asset_refs", Some("attack-asset"))?;
                    }
                    if let Some(command) = text(obj, id, "command_ref")? {
                        self.tie(held, id, &command, "command_ref", Some("process"))?;
                    }
                    if present(obj, "tactic_ref") && !present(obj, "tactic_id") {
                        self.left_out("reference: ", "tactic_ref");
                    }
                }
                "attack-asset" => {
                    if let Some(named) = text(obj, id, "object_ref")? {
                        self.tie(held, id, &named, "object_ref", None)?;
                    }
                }
                _ => {}
            }
        }
        for (technique, given) in called {
            let mut given = given.into_iter();
            if let (Some(Some(only)), None) = (given.next(), given.next())
                && let Some(record) = self.content.records.get_mut(technique)
                && record.stub
            {
                match is_technique_id(&only) {
                    true => record.attack_id = Some(only),
                    false => record.title = Some(only),
                }
            }
        }
        Ok(())
    }

    /// The flow names every record of its file but its steps, which are its own. Comes after
    /// all that makes records.
    pub(super) fn flow_names(&mut self) {
        let records = &self.content.records;
        let flow = records.values().find(|record| record.kind == FLOW);
        let Some(flow) = flow.and_then(|flow| flow.stix_id.clone()) else {
            return;
        };
        let named = records
            .iter()
            .filter(|(_, record)| record.kind != FLOW && !is_step(&record.kind))
            .map(|(key, _)| (flow.clone(), key.clone()));
        self.content.mentions.extend(named);
    }

    fn arrow(
        &mut self,
        before: &str,
        after: String,
        field: &str,
        when: When,
    ) -> Result<(), String> {
        let is_a_step = kind_of(&after).is_some_and(is_step);
        if !is_a_step || !self.content.records.contains_key(&after) {
            self.left_out("reference: ", field);
            return Ok(());
        }
        self.content.next.insert((before.to_string(), after, when));
        // Checked at each, so that a tangle is refused before all of it is kept.
        if self.content.next.len() > MAX_NEXT {
            return Err(format!(
                "the flow has more than {MAX_NEXT} arrows, which is the most one source may have"
            ));
        }
        Ok(())
    }

    /// Ties the step `id` to its technique. One that it refers to is returned, with the id it
    /// gives it; one that it gives only an id is a record by that id.
    fn technique<'o>(
        &mut self,
        held: &BTreeMap<&str, &Value>,
        id: &str,
        obj: &'o Value,
    ) -> Result<Option<(&'o str, Option<String>)>, String> {
        let given = text(obj, id, "technique_id")?.filter(|given| !given.trim().is_empty());
        if text(obj, id, "technique_ref")?.is_some()
            && let Some(technique) = obj["technique_ref"].as_str()
            && self.tie(held, id, technique, "technique_ref", Some("attack-pattern"))?
        {
            return Ok(Some((technique, given)));
        }
        if let Some(given) = given {
            let is_attack = is_technique_id(&given);
            let key = match is_attack {
                true => format!("attack-pattern:{given}"),
                false => format!("technique:{given}"),
            };
            let record = Record {
                kind: "attack-pattern".to_string(),
                attack_id: is_attack.then(|| given.clone()),
                title: (!is_attack).then_some(given),
                ..Record::default()
            };
            self.content.records.entry(key.clone()).or_insert(record);
            self.content.mentions.insert((id.to_string(), key));
            self.check_size()?;
        }
        Ok(None)
    }

    /// Stores that `id` names the object `named`, or counts the reference `field` when that
    /// is not of `kind` or is never stored. Returns whether it was stored.
    fn tie(
        &mut self,
        held: &BTreeMap<&str, &Value>,
        id: &str,
        named: &str,
        field: &str,
        kind: Option<&str>,
    ) -> Result<bool, String> {
        let fits = kind.is_none_or(|kind| kind_of(named) == Some(kind));
        if !fits || !self.can_name(held, named) {
            self.left_out("reference: ", field);
            return Ok(false);
        }
        self.name(named);
        self.content
            .mentions
            .insert((id.to_string(), named.to_string()));
        self.check_size()?;
        Ok(true)
    }
}

fn present(obj: &Value, field: &str) -> bool {
    obj.get(field).is_some_and(|value| !value.is_null())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::super::convert::convert;
    use super::super::{Content, Record, Statement, When};
    use super::*;

    fn id(kind: &str, n: usize) -> String {
        format!("{kind}--00000000-0000-4000-8000-{n:012x}")
    }

    fn obj(kind: &str, n: usize, more: Value) -> Value {
        let mut obj = json!({ "type": kind, "id": id(kind, n) });
        let fields = obj.as_object_mut().unwrap();
        fields.extend(more.as_object().unwrap().clone());
        obj
    }

    fn action(n: usize, more: Value) -> Value {
        obj("attack-action", n, more)
    }

    fn rel(n: usize, from: &str, to: &str) -> Value {
        let ends =
            json!({ "source_ref": from, "relationship_type": "related-to", "target_ref": to });
        obj("relationship", n, ends)
    }

    fn convert_all(objects: &[Value]) -> Result<Content, String> {
        convert(&json!({ "type": "bundle", "objects": objects }).to_string())
    }

    /// What a file with an empty flow and `objects` says.
    fn in_flow(objects: &[Value]) -> Content {
        let flow = obj("attack-flow", 1, json!({}));
        convert_all(&[&[flow], objects].concat()).expect("the file converts")
    }

    fn left_out(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
        pairs.iter().map(|(k, n)| (k.to_string(), *n)).collect()
    }

    fn named_by<'a>(content: &'a Content, naming: &str) -> Vec<&'a str> {
        let mentions = content.mentions.iter();
        let by = mentions.filter(|(by, _)| by == naming);
        by.map(|(_, named)| named.as_str()).collect()
    }

    /// catches: a field or an arrow of a flow dropped.
    #[test]
    fn every_field_of_a_flow_is_read() {
        let (flow, author) = (id("attack-flow", 1), id("identity", 2));
        let (first, second) = (id("attack-action", 3), id("attack-action", 4));
        let (condition, operator) = (id("attack-condition", 5), id("attack-operator", 6));
        let (asset, tool) = (id("attack-asset", 7), id("tool", 8));
        let (command, technique) = (id("process", 9), id("attack-pattern", 10));
        let got = convert_all(&[
            obj(
                "attack-flow",
                1,
                json!({ "name": "A Flow", "description": "What they did.", "scope": "campaign",
                        "created_by_ref": author, "start_refs": [first] }),
            ),
            obj("identity", 2, json!({ "name": "Acme" })),
            action(
                3,
                json!({ "name": "Get in", "description": "By mail.", "tactic_id": "TA0001",
                        "tactic_ref": id("x-mitre-tactic", 1), "technique_ref": technique,
                        "technique_id": "T1566", "confidence": 70,
                        "execution_start": "2026-01-01T00:00:00Z",
                        "execution_end": "2026-01-02T00:00:00Z",
                        "asset_refs": [asset], "command_ref": command,
                        "effect_refs": [operator] }),
            ),
            action(4, json!({ "name": "Go on" })),
            obj(
                "attack-condition",
                5,
                json!({ "description": "Is it there?", "on_true_refs": [second],
                        "on_false_refs": [first] }),
            ),
            obj(
                "attack-operator",
                6,
                json!({ "operator": "AND", "effect_refs": [condition] }),
            ),
            obj(
                "attack-asset",
                7,
                json!({ "name": "Mail server", "description": "Old.", "object_ref": tool }),
            ),
            obj("tool", 8, json!({ "name": "A Tool" })),
            obj("process", 9, json!({})),
            rel(11, &second, &tool),
        ])
        .expect("the file converts");

        let some = |s: &str| Some(s.to_string());
        let record = |id: &String| Record {
            kind: id.split_once("--").unwrap().0.into(),
            stix_id: Some(id.clone()),
            ..Record::default()
        };
        let records = [
            Record {
                title: some("A Flow"),
                description: some("What they did."),
                scope: some("campaign"),
                author: some("Acme"),
                ..record(&flow)
            },
            Record {
                title: some("Acme"),
                ..record(&author)
            },
            Record {
                title: some("Get in"),
                description: some("By mail."),
                tactic: some("TA0001"),
                step_confidence: Some(70),
                began: Some("2026-01-01T00:00:00Z".parse().unwrap()),
                ended: Some("2026-01-02T00:00:00Z".parse().unwrap()),
                ..record(&first)
            },
            Record {
                title: some("Go on"),
                ..record(&second)
            },
            Record {
                description: some("Is it there?"),
                ..record(&condition)
            },
            Record {
                title: some("AND"),
                ..record(&operator)
            },
            Record {
                title: some("Mail server"),
                description: some("Old."),
                ..record(&asset)
            },
            Record {
                title: some("A Tool"),
                ..record(&tool)
            },
            record(&command),
            Record {
                stub: true,
                attack_id: some("T1566"),
                ..record(&technique)
            },
        ];
        let statement = Statement {
            subject: second.clone(),
            object: tool.clone(),
            verb: "related-to".into(),
            text: None,
            confidence: None,
            start: None,
            stop: None,
        };
        let pair = |a: &String, b: &String| (a.clone(), b.clone());
        let arrow = |a: &String, b: &String, when| (a.clone(), b.clone(), when);
        let want = Content {
            records: records
                .into_iter()
                .map(|r| (r.stix_id.clone().unwrap(), r))
                .collect(),
            statements: [(id("relationship", 11), statement)].into(),
            mentions: [
                pair(&first, &technique),
                pair(&first, &asset),
                pair(&first, &command),
                pair(&asset, &tool),
                pair(&flow, &author),
                pair(&flow, &asset),
                pair(&flow, &tool),
                pair(&flow, &command),
                pair(&flow, &technique),
            ]
            .into(),
            next: [
                arrow(&flow, &first, When::Start),
                arrow(&first, &operator, When::Then),
                arrow(&operator, &condition, When::Then),
                arrow(&condition, &second, When::True),
                arrow(&condition, &first, When::False),
            ]
            .into(),
            left_out: left_out(&[("value: process", 1)]),
            objects: 10,
            ..Content::default()
        };
        assert_eq!(got, want);
    }

    /// catches: an ATLAS technique without a name; an id that depends on the order of steps.
    #[test]
    fn a_technique_is_known_by_its_ref_or_its_id() {
        let technique = id("attack-pattern", 9);
        let told = "[ATL] AML.T0095.000 Code Repos";
        let (by_id, by_text) = ("attack-pattern:T1190", format!("technique:{told}"));
        let ref_and = |given: &str| json!({ "technique_ref": technique, "technique_id": given });
        // The steps, then the technique's key, whether it is a stub, its ATT&CK id and title.
        let cases = [
            (
                vec![ref_and("T1190")],
                &technique,
                true,
                Some("T1190"),
                None,
            ),
            (
                vec![ref_and("AML.T0051.000")],
                &technique,
                true,
                None,
                Some("AML.T0051.000"),
            ),
            (
                vec![ref_and("T1190"), ref_and("T1191")],
                &technique,
                true,
                None,
                None,
            ),
            (
                vec![json!({ "technique_ref": technique })],
                &technique,
                true,
                None,
                None,
            ),
            (
                vec![json!({ "technique_id": "T1190" })],
                &by_id.to_string(),
                false,
                Some("T1190"),
                None,
            ),
            (
                vec![json!({ "technique_id": told })],
                &by_text,
                false,
                None,
                Some(told),
            ),
        ];
        for (steps, key, stub, attack_id, title) in cases {
            let steps: Vec<Value> = (1..).zip(steps).map(|(n, s)| action(n, s)).collect();
            let got = in_flow(&steps);
            let want = Record {
                kind: "attack-pattern".into(),
                stub,
                stix_id: stub.then(|| key.clone()),
                attack_id: attack_id.map(String::from),
                title: title.map(String::from),
                ..Record::default()
            };
            assert_eq!(got.records.get(key), Some(&want), "{steps:?}");
            for n in 1..=steps.len() {
                let named = named_by(&got, &id("attack-action", n));
                assert_eq!(named, [key.as_str()], "{steps:?}");
            }
            assert_eq!(got.left_out, left_out(&[]), "{steps:?}");
        }

        let wrong = json!({ "technique_ref": id("malware", 9), "technique_id": "T1190" });
        let got = in_flow(&[action(1, wrong)]);
        assert_eq!(named_by(&got, &id("attack-action", 1)), [by_id]);
        assert_eq!(got.left_out, left_out(&[("reference: technique_ref", 1)]));
    }

    /// catches: a tactic counted as lost when its id is kept.
    #[test]
    fn a_tactic_is_lost_only_without_its_id() {
        let tactic = id("x-mitre-tactic", 1);
        let lost = in_flow(&[action(1, json!({ "tactic_ref": tactic }))]);
        assert_eq!(lost.left_out, left_out(&[("reference: tactic_ref", 1)]));
        let both = json!({ "tactic_ref": tactic, "tactic_id": "TA0001" });
        assert_eq!(in_flow(&[action(1, both)]).left_out, left_out(&[]));
    }

    /// catches: a step that no one wrote; a step with two techniques, or with an actor as its
    /// asset.
    #[test]
    fn a_reference_leads_only_where_it_may() {
        let (step, tool) = (id("attack-action", 1), id("tool", 2));
        let absent = id("attack-action", 9);
        let other = id("attack-pattern", 3);
        let label = r#"misp-galaxy:mitre-attack-pattern="Phishing - T1566""#;
        let cases = [
            (json!({ "effect_refs": [tool, absent] }), "effect_refs", 2),
            (json!({ "asset_refs": [other] }), "asset_refs", 1),
            (json!({ "command_ref": tool }), "command_ref", 1),
            (json!({ "object_refs": [tool] }), "object_refs", 1),
        ];
        for (fields, field, count) in cases {
            let got = in_flow(&[action(1, fields), obj("tool", 2, json!({}))]);
            let key = format!("reference: {field}");
            assert_eq!(got.left_out, left_out(&[(&key, count)]));
            assert_eq!(named_by(&got, &step), Vec::<&str>::new(), "{field}");
            assert!(got.next.is_empty(), "{field}");
            assert_eq!(got.records.len(), 3, "{field}: no record of what is absent");
        }
        let got = in_flow(&[action(1, json!({ "labels": [label] }))]);
        assert_eq!(named_by(&got, &step), Vec::<&str>::new());
        let key = "galaxy: mitre-attack-pattern";
        assert_eq!(got.left_out, left_out(&[(key, 1)]));
    }

    /// catches: a technique that the file lacks given an id that only some of its steps give.
    #[test]
    fn an_absent_technique_has_the_id_that_all_its_steps_give() {
        let technique = id("attack-pattern", 9);
        let given = |ids: [Value; 2]| {
            let steps = ids.map(|id| json!({ "technique_ref": technique, "technique_id": id }));
            let [first, second] = steps;
            let got = in_flow(&[action(1, first), action(2, second)]);
            got.records[&technique].attack_id.clone()
        };
        assert_eq!(
            given([json!("T1190"), json!("T1190")]),
            Some("T1190".into())
        );
        assert_eq!(given([json!("T1190"), Value::Null]), None);
    }

    /// catches: the name that a label gives lost, when a step made the record with its id.
    #[test]
    fn a_label_names_the_technique_that_a_step_gives_by_id() {
        let label = r#"misp-galaxy:mitre-attack-pattern="Exploit It - T1190""#;
        let report = obj("report", 2, json!({ "labels": [label] }));
        let by_id = json!({ "technique_id": "T1190" });
        let technique = id("attack-pattern", 9);
        let by_reference = json!({ "technique_ref": technique, "technique_id": "T1190" });
        for (step, key) in [
            (by_id, "attack-pattern:T1190"),
            (by_reference, technique.as_str()),
        ] {
            let got = in_flow(&[action(1, step), report.clone()]);
            assert_eq!(
                got.records[key].title.as_deref(),
                Some("Exploit It"),
                "{key}"
            );
        }
    }

    /// catches: the same, by a relationship or a report.
    #[test]
    fn a_step_that_the_file_lacks_is_no_record() {
        let (action, flow) = (id("attack-action", 9), id("attack-flow", 9));
        let tool = id("tool", 2);
        let got = convert_all(&[
            obj("tool", 2, json!({})),
            obj("report", 3, json!({ "object_refs": [action, flow] })),
            rel(4, &action, &tool),
        ])
        .expect("the file converts");
        let want = [
            ("reference: object_refs", 2),
            ("relationship: related-to", 1),
        ];
        assert_eq!(got.left_out, left_out(&want));
        assert_eq!(got.records.len(), 2);
    }

    /// catches: steps that no read shows, and advice to load the file again that cannot help.
    #[test]
    fn steps_without_a_flow_are_left_out() {
        let steps = [
            action(1, json!({ "effect_refs": [id("attack-operator", 2)] })),
            obj("attack-operator", 2, json!({ "operator": "AND" })),
            obj("attack-condition", 3, json!({})),
            obj("attack-asset", 4, json!({})),
        ];
        let counted = [
            ("attack-action", 1),
            ("attack-asset", 1),
            ("attack-condition", 1),
            ("attack-operator", 1),
        ];
        let revoked = obj("attack-flow", 1, json!({ "revoked": true }));
        for flow in [None, Some(revoked)] {
            let mut want = left_out(&counted);
            if flow.is_some() {
                want.insert("revoked: attack-flow".into(), 1);
            }
            let objects: Vec<Value> = steps.iter().cloned().chain(flow).collect();
            let got = convert_all(&objects).expect("the file converts");
            assert_eq!(got.left_out, want);
            assert!(got.records.is_empty() && got.next.is_empty());
        }
    }

    /// catches: an actor that nothing ties to the flow of its own file.
    #[test]
    fn a_flow_names_all_but_its_steps() {
        let label = r#"misp-galaxy:threat-actor="Axiom""#;
        let got = in_flow(&[
            action(2, json!({ "technique_id": "T1190" })),
            obj("attack-condition", 3, json!({})),
            obj("attack-operator", 4, json!({ "operator": "OR" })),
            obj("threat-actor", 5, json!({})),
            obj("tool", 6, json!({ "labels": [label] })),
        ]);
        let want = [
            "attack-pattern:T1190",
            "galaxy:threat-actor:Axiom",
            &id("threat-actor", 5),
            &id("tool", 6),
        ];
        assert_eq!(named_by(&got, &id("attack-flow", 1)), want);
    }

    /// catches: half of a wrong file loaded.
    #[test]
    fn what_a_flow_may_not_be() {
        let flow = |more: Value| obj("attack-flow", 1, more);
        let operator = |more: Value| obj("attack-operator", 2, more);
        let (it, step) = (id("attack-operator", 2), id("attack-action", 2));
        let bad = format!("{it} has an `operator` that is neither AND nor OR");
        let all: Vec<String> = (1..=150).map(|n| id("attack-action", n)).collect();
        let everywhere = json!({ "effect_refs": all });
        let mut tangle: Vec<Value> = (1..=150).map(|n| action(n, everywhere.clone())).collect();
        tangle.push(flow(json!({})));
        let cases = [
            (
                vec![flow(json!({})), obj("attack-flow", 2, json!({}))],
                "the file holds 2 Attack Flows, and a source is one: split it, and load each \
                 under its own name"
                    .to_string(),
            ),
            (
                vec![flow(json!({})), operator(json!({ "operator": "XOR" }))],
                bad.clone(),
            ),
            (vec![flow(json!({})), operator(json!({}))], bad),
            (
                vec![flow(json!({})), action(2, json!({ "confidence": 101 }))],
                format!("{step} has a `confidence` that is not a whole number from 0 to 100"),
            ),
            (
                tangle,
                "the flow has more than 20000 arrows, which is the most one source may have".into(),
            ),
        ];
        for (objects, want) in cases {
            assert_eq!(convert_all(&objects).expect_err("refused"), want);
        }
    }

    /// catches: a pattern that no one writes yet, searched as an indicator's.
    #[test]
    fn a_condition_loses_its_pattern() {
        let given = json!({ "pattern": "[url:value = 'x']", "description": "Up?" });
        let got = in_flow(&[obj("attack-condition", 2, given)]);
        assert_eq!(got.records[&id("attack-condition", 2)].pattern, None);
        assert_eq!(got.left_out, left_out(&[("value: attack-condition", 1)]));
    }
}
