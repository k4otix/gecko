//! A STIX file as [`Content`]: what is stored, and a count of all that is not.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::labels::{Named, attack_id, cve_id, galaxy_label, id_kind};
use super::marking::marking;
use super::{Content, FLOW, MAX_MENTIONS, MAX_OBJECTS, Record, Statement, flow, is_step};
use crate::stix::{get_str, sco_ioc};

/// STIX 2.1's domain objects, which become records.
const DOMAIN_KINDS: [&str; 19] = [
    "attack-pattern",
    "campaign",
    "course-of-action",
    "grouping",
    "identity",
    "incident",
    "indicator",
    "infrastructure",
    "intrusion-set",
    "location",
    "malware",
    "malware-analysis",
    "note",
    "observed-data",
    "opinion",
    "report",
    "threat-actor",
    "tool",
    "vulnerability",
];

/// STIX 2.1's observables, which become records too.
pub(crate) const OBSERVABLE_KINDS: [&str; 18] = [
    "artifact",
    "autonomous-system",
    "directory",
    "domain-name",
    "email-addr",
    "email-message",
    "file",
    "ipv4-addr",
    "ipv6-addr",
    "mac-addr",
    "mutex",
    "network-traffic",
    "process",
    "software",
    "url",
    "user-account",
    "windows-registry-key",
    "x509-certificate",
];

/// ATT&CK's own structure and detection model, which only ATT&CK's sync stores.
const ATTACK_VERBS: [&str; 3] = ["subtechnique-of", "revoked-by", "detects"];

/// The longest name from a file that is used as written in a key of `left_out`.
const MAX_NAME: usize = 64;
/// The most keys of `left_out` that name what they count. What comes after is counted under
/// `(others)`, so that a file cannot fill the reply with names of its own.
const MAX_LEFT_OUT: usize = 100;

/// What the STIX file `json` says. An error names an object by its id or, when that is
/// malformed, by its position, and holds nothing else from the file.
pub fn convert(json: &str) -> Result<Content, String> {
    let bundle: Value =
        serde_json::from_str(json).map_err(|e| format!("the file is not JSON: {e}"))?;
    if get_str(&bundle, "type") != Some("bundle") {
        return Err("the file is not a STIX bundle: its `type` is not `bundle`".into());
    }
    let objects = bundle
        .get("objects")
        .and_then(Value::as_array)
        .ok_or("the STIX bundle has no list of `objects`")?;
    if objects.len() > MAX_OBJECTS {
        return Err(format!(
            "the file holds {} objects, more than the {MAX_OBJECTS} one source may have",
            objects.len()
        ));
    }
    let (marking, unread_markings) = marking(objects);
    let mut file = File {
        content: Content {
            objects: objects.len(),
            marking,
            unread_markings,
            ..Content::default()
        },
        held: BTreeMap::new(),
    };
    file.choose(objects)?;
    let held = std::mem::take(&mut file.held);
    file.records(&held)?;
    file.statements(&held)?;
    file.steps(&held)?;
    file.references(&held)?;
    file.labels(&held)?;
    file.flow_names();
    file.check_size()?;
    Ok(file.content)
}

pub(super) struct File<'a> {
    pub(super) content: Content,
    /// The one object kept for each STIX id.
    held: BTreeMap<&'a str, &'a Value>,
}

impl<'a> File<'a> {
    /// Checks each object's id and keeps one object for each: the latest `modified`, or the
    /// later in the file when either has none.
    fn choose(&mut self, objects: &'a [Value]) -> Result<(), String> {
        for (at, obj) in objects.iter().enumerate() {
            let id = get_str(obj, "id")
                .filter(|id| {
                    let kind = kind_of(id);
                    kind.is_some() && kind == get_str(obj, "type")
                })
                .ok_or_else(|| {
                    format!(
                        "object {at} of `objects` has no valid STIX id: `<type>--<uuid>`, with \
                         the object's own type"
                    )
                })?;
            let modified = date(obj, id, "modified")?;
            if let Some(&earlier) = self.held.get(id) {
                self.left_out("repeated: ", kind_of(id).unwrap_or_default());
                if let (Some(old), Some(new)) = (date(earlier, id, "modified")?, modified)
                    && old > new
                {
                    continue;
                }
            }
            self.held.insert(id, obj);
        }
        Ok(())
    }

    fn records(&mut self, held: &BTreeMap<&str, &Value>) -> Result<(), String> {
        let has_flow = flow::is_held(held)?;
        for (&id, &obj) in held {
            let kind = kind_of(id).unwrap_or_default();
            if kind == "relationship" {
                continue;
            }
            // A step or an asset says nothing without the flow that it belongs to.
            let in_a_flow = flow::KINDS.contains(&kind) && (has_flow || kind == FLOW);
            if !is_record_kind(kind) && !in_a_flow {
                self.left_out("", kind);
                continue;
            }
            let attack_id = attack_id(obj);
            // ATT&CK says what replaced a revoked object of its own; any other was withdrawn.
            if flag(obj, "revoked") && attack_id.is_none() {
                self.left_out("revoked: ", kind);
                continue;
            }
            let (title, description) = match kind {
                "note" => ("abstract", "content"),
                "opinion" => ("name", "explanation"),
                "attack-operator" => ("operator", "description"),
                _ => ("name", "description"),
            };
            let mut other_names = strings(obj, id, "aliases")?;
            other_names.extend(strings(obj, id, "x_mitre_aliases")?);
            let observable = sco_ioc(kind, obj);
            if observable.is_none() && OBSERVABLE_KINDS.contains(&kind) {
                self.left_out("value: ", kind);
            }
            let pattern = text(obj, id, "pattern")?;
            let is_condition = kind == "attack-condition";
            if is_condition && pattern.is_some() {
                self.left_out("value: ", kind);
            }
            let mut record = Record {
                kind: kind.to_string(),
                stub: false,
                stix_id: Some(id.to_string()),
                attack_id,
                cve_id: cve_id(obj),
                title: text(obj, id, title)?,
                description: text(obj, id, description)?,
                other_names,
                pattern: pattern.filter(|_| !is_condition),
                valid_until: date(obj, id, "valid_until")?,
                observable,
                author: None,
                published: date(obj, id, "published")?,
                ..Record::default()
            };
            flow::describe(&mut record, obj, id)?;
            self.content.records.insert(id.to_string(), record);
        }
        Ok(())
    }

    fn statements(&mut self, held: &BTreeMap<&str, &Value>) -> Result<(), String> {
        for (&id, &obj) in held {
            if kind_of(id) != Some("relationship") {
                continue;
            }
            let end = |field: &str| {
                get_str(obj, field)
                    .filter(|end| kind_of(end).is_some())
                    .ok_or_else(|| format!("{id} has no valid `{field}`"))
            };
            let (subject, object) = (end("source_ref")?, end("target_ref")?);
            let verb = text(obj, id, "relationship_type")?
                .ok_or_else(|| format!("{id} has no `relationship_type`"))?;
            let statement = Statement {
                subject: subject.to_string(),
                object: object.to_string(),
                text: text(obj, id, "description")?,
                confidence: confidence(obj, id)?,
                start: date(obj, id, "start_time")?,
                stop: date(obj, id, "stop_time")?,
                verb,
            };
            let withdrawn = flag(obj, "revoked") || flag(obj, "x_mitre_deprecated");
            if withdrawn
                || ATTACK_VERBS.contains(&statement.verb.as_str())
                || !self.can_name(held, subject)
                || !self.can_name(held, object)
            {
                self.left_out("relationship: ", &statement.verb);
                continue;
            }
            self.name(subject);
            self.name(object);
            self.content.statements.insert(id.to_string(), statement);
        }
        Ok(())
    }

    /// The other references of what is stored: `object_refs` as mentions, a report's author
    /// by name, and a count of the rest.
    fn references(&mut self, held: &BTreeMap<&str, &Value>) -> Result<(), String> {
        for (&id, &obj) in held {
            let is_statement = self.content.statements.contains_key(id);
            let kind = kind_of(id).unwrap_or_default();
            if !is_statement && !self.content.records.contains_key(id) {
                continue;
            }
            for (field, value) in obj.as_object().into_iter().flatten() {
                match field.as_str() {
                    "object_marking_refs" => {}
                    _ if value.is_null() => {}
                    _ if flow::reads(kind, field) => {}
                    "source_ref" | "target_ref" if is_statement => {}
                    "object_refs" if !is_statement && !is_step(kind) => {
                        for named in strings(obj, id, field)? {
                            self.mention(held, id, &named)?;
                        }
                    }
                    "created_by_ref" if kind == "report" || kind == FLOW => {
                        let author = value
                            .as_str()
                            .filter(|author| kind_of(author) == Some("identity"))
                            .and_then(|author| self.content.records.get(author)?.title.clone());
                        match author {
                            None => self.left_out("reference: ", field),
                            name => {
                                if let Some(report) = self.content.records.get_mut(id) {
                                    report.author = name;
                                }
                            }
                        }
                    }
                    _ if field.ends_with("_ref") => {
                        self.left_out("reference: ", field);
                    }
                    _ if field.ends_with("_refs") => {
                        for _ in value.as_array().into_iter().flatten() {
                            self.left_out("reference: ", field);
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// What the galaxy labels of each object name. A label on a record is a mention by it,
    /// so the one on an attribute of an event is tied to that attribute; any other label has
    /// no record to name from, and is counted, as is one on a step of a flow, which names its
    /// technique otherwise.
    fn labels(&mut self, held: &BTreeMap<&str, &Value>) -> Result<(), String> {
        // The keys of the records with an ATT&CK id, by that id and its [`id_kind`].
        let mut with_id: HashMap<(String, Option<&str>), Vec<String>> = HashMap::new();
        for (key, record) in &self.content.records {
            if let Some(attack_id) = &record.attack_id {
                let named = (attack_id.clone(), id_kind(&record.kind));
                with_id.entry(named).or_default().push(key.clone());
            }
        }
        for (&id, &obj) in held {
            let is_step = kind_of(id).is_some_and(is_step);
            let is_record = self.content.records.contains_key(id) && !is_step;
            // Labels that differ only in the name beside an id name the same records.
            let mut ids_named = HashSet::new();
            for label in strings(obj, id, "labels")? {
                let keys = match galaxy_label(&label) {
                    None => continue,
                    Some(named) if !is_record => {
                        self.left_out("galaxy: ", named.galaxy());
                        continue;
                    }
                    Some(Named::LeftOut { galaxy }) => {
                        self.left_out("galaxy: ", &galaxy);
                        continue;
                    }
                    Some(Named::Id {
                        kind,
                        attack_id,
                        name,
                        ..
                    }) => {
                        let named = (attack_id.clone(), id_kind(kind));
                        if !ids_named.insert(named.clone()) {
                            continue;
                        }
                        let new = || {
                            let key = format!("{kind}:{attack_id}");
                            let record = Record {
                                kind: kind.to_string(),
                                attack_id: Some(attack_id),
                                ..Record::default()
                            };
                            self.content.records.insert(key.clone(), record);
                            vec![key]
                        };
                        let keys = with_id.entry(named).or_insert_with(new).clone();
                        for key in &keys {
                            // An object that the file ships has the name that it has there.
                            if let Some(record) = self.content.records.get_mut(key)
                                && (record.stub || record.stix_id.is_none())
                            {
                                record.title.get_or_insert_with(|| name.clone());
                            }
                        }
                        keys
                    }
                    Some(Named::Name { kind, galaxy, name }) => {
                        let key = format!("galaxy:{galaxy}:{name}");
                        self.content
                            .records
                            .entry(key.clone())
                            .or_insert_with(|| Record {
                                kind: kind.to_string(),
                                title: Some(name),
                                ..Record::default()
                            });
                        vec![key]
                    }
                };
                let mentions = keys.into_iter().map(|key| (id.to_string(), key));
                self.content.mentions.extend(mentions);
                self.check_size()?;
            }
        }
        Ok(())
    }

    /// Stores that the record `id` names the object `named`, unless that is a relationship
    /// that is stored: a statement says more than a mention.
    fn mention(
        &mut self,
        held: &BTreeMap<&str, &Value>,
        id: &str,
        named: &str,
    ) -> Result<(), String> {
        if kind_of(named).is_none() {
            return Err(format!(
                "{id} has an entry in `object_refs` that is no STIX id"
            ));
        }
        if self.content.statements.contains_key(named) {
            return Ok(());
        }
        if self.can_name(held, named) {
            self.name(named);
            self.content
                .mentions
                .insert((id.to_string(), named.to_string()));
            // Checked at each, so that a long list is refused before all of it is kept.
            self.check_size()?;
        } else {
            self.left_out("reference: ", "object_refs");
        }
        Ok(())
    }

    /// Refuses a file that names more than one source may have: what it only names is stored
    /// too.
    pub(super) fn check_size(&self) -> Result<(), String> {
        if self.content.records.len() > MAX_OBJECTS {
            return Err(format!(
                "the file holds and names more than {MAX_OBJECTS} objects, which is the most one \
                 source may have"
            ));
        }
        if self.content.mentions.len() > MAX_MENTIONS {
            return Err(format!(
                "the file's objects name others more than {MAX_MENTIONS} times, which is the \
                 most one source may have"
            ));
        }
        Ok(())
    }

    /// Whether the object `id` is a record, or can be a stub: the file does not hold it, and
    /// its type is one that is stored.
    pub(super) fn can_name(&self, held: &BTreeMap<&str, &Value>, id: &str) -> bool {
        self.content.records.contains_key(id)
            || (!held.contains_key(id) && kind_of(id).is_some_and(is_record_kind))
    }

    /// Adds a stub for `id` unless it is a record already.
    pub(super) fn name(&mut self, id: &str) {
        self.content
            .records
            .entry(id.to_string())
            .or_insert_with(|| Record {
                kind: kind_of(id).unwrap_or_default().to_string(),
                stub: true,
                stix_id: Some(id.to_string()),
                ..Record::default()
            });
    }

    pub(super) fn left_out(&mut self, what: &str, name: &str) {
        count(&mut self.content.left_out, what, name);
    }
}

/// Adds one to what was left out under `<what><name>`. A name that is long or has unusual
/// characters is not repeated: the count is shown to people and kept with a job.
pub(super) fn count(left_out: &mut BTreeMap<String, usize>, what: &str, name: &str) {
    let plain = (1..=MAX_NAME).contains(&name.len())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'));
    let name = if plain { name } else { "(unreadable name)" };
    let mut key = format!("{what}{name}");
    if left_out.len() >= MAX_LEFT_OUT && !left_out.contains_key(&key) {
        key = format!("{what}(others)");
    }
    *left_out.entry(key).or_default() += 1;
}

fn is_record_kind(kind: &str) -> bool {
    DOMAIN_KINDS.contains(&kind) || OBSERVABLE_KINDS.contains(&kind)
}

/// The type of a STIX id, `<type>--<uuid>`, or `None` when it is not one.
pub(super) fn kind_of(id: &str) -> Option<&str> {
    let (kind, uuid) = id.split_once("--")?;
    let kind_ok = (3..=250).contains(&kind.len())
        && kind
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let uuid_ok = uuid.split('-').map(str::len).eq([8, 4, 4, 4, 12])
        && uuid.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-');
    (kind_ok && uuid_ok).then_some(kind)
}

pub(super) fn flag(obj: &Value, field: &str) -> bool {
    obj.get(field).and_then(Value::as_bool) == Some(true)
}

/// The text in `field` of the object `id`, or `None` when it has none.
pub(super) fn text(obj: &Value, id: &str, field: &str) -> Result<Option<String>, String> {
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(format!("{id} has a `{field}` that is not text")),
    }
}

/// The texts in the list `field` of the object `id`, none when it has no such list.
pub(super) fn strings(obj: &Value, id: &str, field: &str) -> Result<BTreeSet<String>, String> {
    let wrong = || format!("{id} has a `{field}` that is not a list of texts");
    match obj.get(field) {
        None | Some(Value::Null) => Ok(BTreeSet::new()),
        Some(list) => list
            .as_array()
            .ok_or_else(wrong)?
            .iter()
            .map(|v| v.as_str().map(String::from).ok_or_else(wrong))
            .collect(),
    }
}

/// How sure the source is of the object `id`, or `None` when it does not say.
pub(super) fn confidence(obj: &Value, id: &str) -> Result<Option<i64>, String> {
    match obj.get("confidence") {
        None | Some(Value::Null) => Ok(None),
        Some(value) => value
            .as_i64()
            .filter(|n| (0..=100).contains(n))
            .map(Some)
            .ok_or_else(|| {
                format!("{id} has a `confidence` that is not a whole number from 0 to 100")
            }),
    }
}

pub(super) fn date(obj: &Value, id: &str, field: &str) -> Result<Option<DateTime<Utc>>, String> {
    let wrong = || format!("{id} has a `{field}` that is not an RFC 3339 time");
    match obj.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => DateTime::parse_from_rfc3339(value.as_str().ok_or_else(wrong)?)
            .map(|at| Some(at.with_timezone(&Utc)))
            .map_err(|_| wrong()),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    /// The id of an object of type `kind`, one for each `n`.
    fn id(kind: &str, n: usize) -> String {
        format!("{kind}--00000000-0000-4000-8000-{n:012x}")
    }

    /// An object with an id and `more` fields.
    fn obj(kind: &str, n: usize, more: Value) -> Value {
        let mut obj = json!({ "type": kind, "id": id(kind, n) });
        let fields = obj.as_object_mut().unwrap();
        fields.extend(more.as_object().unwrap().clone());
        obj
    }

    fn rel(n: usize, from: &str, verb: &str, to: &str) -> Value {
        let ends = json!({ "source_ref": from, "relationship_type": verb, "target_ref": to });
        obj("relationship", n, ends)
    }

    fn with(mut obj: Value, field: &str, value: Value) -> Value {
        obj[field] = value;
        obj
    }

    fn attack(id: &str) -> Value {
        json!([{ "source_name": "mitre-attack", "external_id": id }])
    }

    fn file(objects: &[Value]) -> String {
        json!({ "type": "bundle", "id": id("bundle", 0), "objects": objects }).to_string()
    }

    fn read(objects: &[Value]) -> Content {
        convert(&file(objects)).expect("the file converts")
    }

    fn left_out(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
        pairs.iter().map(|(k, n)| (k.to_string(), *n)).collect()
    }

    fn at(text: &str) -> Option<DateTime<Utc>> {
        Some(text.parse().unwrap())
    }

    /// catches: a field read as none, which no other test here would see.
    #[test]
    fn every_field_is_read() {
        let group = id("intrusion-set", 1);
        let malware = id("malware", 2);
        let got = read(&[
            obj(
                "intrusion-set",
                1,
                json!({ "name": "APT29", "description": "A group.", "aliases": ["Cozy Bear", "APT29"],
                        "external_references": attack("G0016") }),
            ),
            obj(
                "malware",
                2,
                json!({ "name": "Amadey", "x_mitre_aliases": ["Amadey Bot"] }),
            ),
            obj(
                "note",
                3,
                json!({ "abstract": "Short", "content": "Long", "object_refs": [malware] }),
            ),
            obj(
                "opinion",
                4,
                json!({ "opinion": "agree", "explanation": "Same tools.", "object_refs": [] }),
            ),
            obj(
                "indicator",
                5,
                json!({ "name": "C2", "pattern": "[url:value = 'x']", "valid_until": "2026-05-06T07:08:09Z" }),
            ),
            obj(
                "file",
                6,
                json!({ "name": "a.exe", "hashes": { "MD5": "ABCD" } }),
            ),
            obj("network-traffic", 7, json!({ "protocols": ["tcp"] })),
            obj("identity", 8, json!({ "name": "Acme" })),
            obj(
                "report",
                9,
                json!({ "name": "Winter", "published": "2026-01-02T03:04:05.5+01:00",
                        "created_by_ref": id("identity", 8), "object_refs": [group] }),
            ),
            obj("vulnerability", 10, json!({ "name": "cve-2025-53770" })),
            obj(
                "relationship",
                11,
                json!({ "source_ref": group, "relationship_type": "uses", "target_ref": malware,
                        "description": "Seen twice.", "confidence": 80,
                        "start_time": "2026-01-01T00:00:00Z", "stop_time": "2026-02-01T00:00:00Z" }),
            ),
        ]);
        let some = |s: &str| Some(s.to_string());
        let record = |kind: &str, n: usize| Record {
            kind: kind.into(),
            stix_id: Some(id(kind, n)),
            ..Record::default()
        };
        let records = [
            Record {
                attack_id: some("G0016"),
                title: some("APT29"),
                description: some("A group."),
                other_names: ["APT29", "Cozy Bear"].map(String::from).into(),
                ..record("intrusion-set", 1)
            },
            Record {
                title: some("Amadey"),
                other_names: ["Amadey Bot".to_string()].into(),
                ..record("malware", 2)
            },
            Record {
                title: some("Short"),
                description: some("Long"),
                ..record("note", 3)
            },
            Record {
                description: some("Same tools."),
                ..record("opinion", 4)
            },
            Record {
                title: some("C2"),
                pattern: some("[url:value = 'x']"),
                valid_until: at("2026-05-06T07:08:09Z"),
                ..record("indicator", 5)
            },
            Record {
                title: some("a.exe"),
                observable: Some(("file-md5", "abcd".into())),
                ..record("file", 6)
            },
            record("network-traffic", 7),
            Record {
                title: some("Acme"),
                ..record("identity", 8)
            },
            Record {
                title: some("Winter"),
                author: some("Acme"),
                published: at("2026-01-02T02:04:05.5Z"),
                ..record("report", 9)
            },
            Record {
                title: some("cve-2025-53770"),
                cve_id: some("CVE-2025-53770"),
                ..record("vulnerability", 10)
            },
        ];
        let statement = Statement {
            subject: group.clone(),
            object: malware.clone(),
            verb: "uses".into(),
            text: some("Seen twice."),
            confidence: Some(80),
            start: at("2026-01-01T00:00:00Z"),
            stop: at("2026-02-01T00:00:00Z"),
        };
        let want = Content {
            records: records
                .into_iter()
                .map(|r| (r.stix_id.clone().unwrap(), r))
                .collect(),
            statements: [(id("relationship", 11), statement)].into(),
            mentions: [(id("note", 3), malware), (id("report", 9), group)].into(),
            left_out: left_out(&[("value: network-traffic", 1)]),
            objects: 11,
            ..Content::default()
        };
        assert_eq!(got, want);
    }

    /// catches: a type dropped without a count.
    #[test]
    fn what_becomes_a_record_and_what_is_counted() {
        for kind in [
            "misp-object",
            "language-content",
            "x-mitre-tactic",
            "sighting",
            "marking-definition",
            "extension-definition",
        ] {
            let got = read(&[obj(kind, 1, json!({}))]);
            assert_eq!(got.left_out, left_out(&[(kind, 1)]));
            assert!(got.records.is_empty(), "{kind}");
        }
        for kind in DOMAIN_KINDS.into_iter().chain(OBSERVABLE_KINDS) {
            let given = json!({ "value": "x", "name": "x", "key": "x", "hashes": { "MD5": "x" } });
            assert_eq!(
                read(&[obj(kind, 1, given)]).records[&id(kind, 1)].kind,
                kind
            );
        }
    }

    /// catches: an observable said to be stored when its value is not.
    #[test]
    fn an_observable_without_its_value_is_counted() {
        for (kind, given, lost) in [
            ("ipv4-addr", json!({ "value": "192.0.2.1" }), false),
            ("ipv4-addr", json!({}), true),
            ("mac-addr", json!({ "value": "00:00:5e:00:53:01" }), true),
            ("file", json!({ "hashes": { "MD5": "ABCD" } }), false),
            (
                "file",
                json!({ "name": "a.exe", "hashes": { "SSDEEP": "3:a:b" } }),
                true,
            ),
            ("x509-certificate", json!({ "serial_number": "1" }), true),
            ("tool", json!({}), false),
        ] {
            let got = read(&[obj(kind, 1, given)]);
            assert!(got.records.contains_key(&id(kind, 1)), "{kind}");
            let key = format!("value: {kind}");
            let want = if lost {
                left_out(&[(&key, 1)])
            } else {
                left_out(&[])
            };
            assert_eq!(got.left_out, want, "{kind}");
        }
    }

    /// catches: the key refused, or an old version winning.
    #[test]
    fn a_repeated_id_keeps_the_latest() {
        let version = |name: &str, modified: Option<&str>| {
            obj("tool", 1, json!({ "name": name, "modified": modified }))
        };
        let (old, new) = (Some("2026-01-01T00:00:00Z"), Some("2026-01-01T00:00:00.5Z"));
        for (first, second, kept) in [
            (old, new, "second"),
            (new, old, "first"),
            (new, new, "second"),
            (None, None, "second"),
            (new, None, "second"),
        ] {
            let got = read(&[version("first", first), version("second", second)]);
            let title = got.records[&id("tool", 1)].title.as_deref();
            assert_eq!(title, Some(kept), "{first:?} then {second:?}");
            assert_eq!(got.left_out, left_out(&[("repeated: tool", 1)]));
        }
    }

    /// catches: withdrawn indicators shown as current.
    #[test]
    fn a_revoked_object_is_left_out_unless_attack_knows_it() {
        let revoked = json!({ "revoked": true });
        let got = read(&[
            obj("indicator", 1, revoked.clone()),
            with(
                obj("attack-pattern", 2, revoked),
                "external_references",
                attack("T1086"),
            ),
        ]);
        assert_eq!(got.left_out, left_out(&[("revoked: indicator", 1)]));
        let kept: Vec<&String> = got.records.keys().collect();
        assert_eq!(kept, [&id("attack-pattern", 2)]);
    }

    /// catches: a statement lost because its end is not in the file.
    #[test]
    fn relationships() {
        let (a, b) = (id("malware", 1), id("tool", 2));
        let held = [
            obj("malware", 1, json!({})),
            obj("tool", 2, json!({})),
            obj("x-mitre-tactic", 3, json!({})),
            obj("indicator", 4, json!({ "revoked": true })),
        ];
        let base = [("revoked: indicator", 1), ("x-mitre-tactic", 1)];
        let missing = id("campaign", 9);
        // The relationship, and what it is counted under when it is not stored.
        let cases = [
            (rel(1, &a, "drops", &b), None),
            (rel(1, &a, "made-up-verb", &a), None),
            (rel(1, &missing, "uses", &a), None),
            (rel(1, &a, "subtechnique-of", &b), Some("subtechnique-of")),
            (rel(1, &a, "revoked-by", &b), Some("revoked-by")),
            (rel(1, &a, "detects", &b), Some("detects")),
            (rel(1, &a, "uses", &id("x-mitre-tactic", 3)), Some("uses")),
            (
                rel(1, &id("indicator", 4), "indicates", &a),
                Some("indicates"),
            ),
            (rel(1, &a, "uses", &id("sighting", 9)), Some("uses")),
            (
                with(rel(1, &a, "uses", &b), "revoked", json!(true)),
                Some("uses"),
            ),
            (
                with(rel(1, &a, "uses", &b), "x_mitre_deprecated", json!(true)),
                Some("uses"),
            ),
        ];
        for (relationship, counted) in cases {
            let got = read(&[&held[..], std::slice::from_ref(&relationship)].concat());
            let mut want = left_out(&base);
            want.extend(counted.map(|verb| (format!("relationship: {verb}"), 1)));
            assert_eq!(got.left_out, want, "{relationship}");
            assert_eq!(got.statements.len(), usize::from(counted.is_none()));
        }

        let got = read(&[
            obj("malware", 1, json!({})),
            rel(1, &missing, "uses", &a),
            rel(2, &missing, "uses", &a),
        ]);
        assert_eq!(got.statements.len(), 2, "two alike are both kept");
        let stub = Record {
            kind: "campaign".into(),
            stub: true,
            stix_id: Some(missing.clone()),
            ..Record::default()
        };
        assert_eq!(got.records[&missing], stub);
    }

    /// catches: the link from a sighting of a file to its hash lost.
    #[test]
    fn object_refs_are_mentions() {
        let (held, missing) = (id("file", 1), id("url", 2));
        for kind in ["report", "grouping", "note", "opinion", "observed-data"] {
            let refs = json!({ "object_refs": [
                held,
                missing,
                id("relationship", 1),
                id("relationship", 2),
                id("relationship", 3),
                id("sighting", 4),
                id("misp-object", 5),
            ] });
            let got = read(&[
                obj(kind, 9, refs),
                obj("file", 1, json!({})),
                rel(1, &held, "related-to", &held),
                rel(2, &held, "detects", &held),
                obj("misp-object", 5, json!({})),
            ]);
            let by = id(kind, 9);
            assert_eq!(
                got.mentions,
                [(by.clone(), held.clone()), (by, missing.clone())].into(),
                "{kind}"
            );
            assert!(got.records[&missing].stub && !got.records[&held].stub);
            assert_eq!(got.records.len(), 3, "no stub of what is never stored");
            // The relationship left out, the two not in the file, and the object of another type.
            let want = [
                ("misp-object", 1),
                ("reference: object_refs", 4),
                ("relationship: detects", 1),
                ("value: file", 1),
            ];
            assert_eq!(got.left_out, left_out(&want), "{kind}");
        }
    }

    /// catches: a reference dropped without a count.
    #[test]
    fn other_references_are_counted() {
        let ident = id("identity", 1);
        let traffic = json!({ "src_ref": id("ipv4-addr", 2), "dst_ref": null,
                              "encapsulates_refs": [id("file", 3), id("file", 4)],
                              "created_by_ref": ident,
                              "object_marking_refs": [id("marking-definition", 5)] });
        let got = read(&[
            obj("network-traffic", 1, traffic.clone()),
            obj("misp-object", 2, traffic),
            with(
                rel(3, &ident, "related-to", &ident),
                "created_by_ref",
                json!(ident),
            ),
        ]);
        let want = [
            ("misp-object", 1),
            ("reference: created_by_ref", 2),
            ("reference: encapsulates_refs", 2),
            ("reference: src_ref", 1),
            ("value: network-traffic", 1),
        ];
        assert_eq!(got.left_out, left_out(&want));

        let report = |identity: Option<Value>| {
            let mut objects = vec![obj("report", 9, json!({ "created_by_ref": ident }))];
            objects.extend(identity);
            read(&objects)
        };
        let named = report(Some(obj("identity", 1, json!({ "name": "Acme" }))));
        assert_eq!(
            named.records[&id("report", 9)].author.as_deref(),
            Some("Acme")
        );
        assert!(named.left_out.is_empty(), "{:?}", named.left_out);
        let revoked = obj("identity", 1, json!({ "name": "Acme", "revoked": true }));
        for identity in [None, Some(obj("identity", 1, json!({}))), Some(revoked)] {
            let got = report(identity.clone());
            assert_eq!(got.records[&id("report", 9)].author, None);
            assert_eq!(got.left_out["reference: created_by_ref"], 1, "{identity:?}");
        }
    }

    /// catches: a file that restyles the terminal, or fills the reply with its own text.
    #[test]
    fn an_unusual_name_is_counted_and_not_repeated() {
        let (long, a) = (format!("{}_ref", "x".repeat(61)), id("tool", 1));
        let got = read(&[
            obj("tool", 1, json!({ "\u{1b}[2J_ref": "x", long: "x" })),
            with(rel(2, &a, "red\u{1b}[31m", &a), "revoked", json!(true)),
        ]);
        let want = [
            ("reference: (unreadable name)", 2),
            ("relationship: (unreadable name)", 1),
        ];
        assert_eq!(got.left_out, left_out(&want));
    }

    /// catches: a reference that is not there counted as one left out.
    #[test]
    fn a_reference_that_is_null_is_none() {
        let fields = json!({ "created_by_ref": null, "sample_refs": null, "object_refs": null });
        assert_eq!(read(&[obj("report", 1, fields)]).left_out, left_out(&[]));
    }

    /// catches: a file that fills the reply with names that are each unlike the others.
    #[test]
    fn the_names_past_the_first_hundred_are_counted_together() {
        let fields: serde_json::Map<String, Value> = (0..300)
            .map(|n| (format!("x{n}_ref"), json!("x")))
            .collect();
        let got = read(&[obj("tool", 1, Value::Object(fields))]);
        assert_eq!(got.left_out.len(), 101);
        assert_eq!(got.left_out["reference: (others)"], 200);
    }

    /// catches: a report taken for the technique it cites.
    #[test]
    fn where_an_attack_id_comes_from() {
        for (kind, cited, found) in [
            ("attack-pattern", "T1059", true),
            ("attack-pattern", "T1059.001", true),
            ("attack-pattern", "T1059.01", false),
            ("attack-pattern", "T105", false),
            ("attack-pattern", "AML.T0000", false),
            ("attack-pattern", "G0016", false),
            ("intrusion-set", "G0016", true),
            ("threat-actor", "G0016", true),
            ("threat-actor", "S0016", false),
            ("malware", "S0154", true),
            ("tool", "S0002", true),
            ("campaign", "C0024", true),
            ("campaign", "G0016", false),
            ("course-of-action", "M1013", true),
            ("course-of-action", "T1212", true),
            ("course-of-action", "S0002", false),
            ("report", "T1059", false),
            ("indicator", "T1059", false),
        ] {
            let refs = json!([
                { "source_name": "capec", "external_id": cited },
                { "source_name": "mitre-attack", "url": "https://example.org" },
                { "source_name": "mitre-attack", "external_id": cited },
            ]);
            let got = read(&[obj(kind, 1, json!({ "external_references": refs }))]);
            let want = found.then_some(cited);
            assert_eq!(
                got.records[&id(kind, 1)].attack_id.as_deref(),
                want,
                "{kind} {cited}"
            );
        }
        let elsewhere = json!([{ "source_name": "capec", "external_id": "T1059" }]);
        let got = read(&[obj(
            "attack-pattern",
            1,
            json!({ "external_references": elsewhere }),
        )]);
        assert_eq!(got.records[&id("attack-pattern", 1)].attack_id, None);
    }

    /// catches: an id guessed out of a longer name.
    #[test]
    fn where_a_cve_id_comes_from() {
        let cve = |id: &str| json!([{ "source_name": "cve", "external_id": id }]);
        for (kind, name, refs, want) in [
            (
                "vulnerability",
                "ToolShell",
                cve("CVE-2025-53770"),
                Some("CVE-2025-53770"),
            ),
            (
                "vulnerability",
                "CVE-2024-0001",
                cve("cve-2025-53770"),
                Some("CVE-2025-53770"),
            ),
            (
                "vulnerability",
                "cve-2025-53770",
                json!([]),
                Some("CVE-2025-53770"),
            ),
            (
                "vulnerability",
                "CVE-2025-1234567",
                json!([]),
                Some("CVE-2025-1234567"),
            ),
            (
                "vulnerability",
                "CVE-2025-53770 in SharePoint",
                json!([]),
                None,
            ),
            ("vulnerability", "CVE-25-53770", json!([]), None),
            ("vulnerability", "CVE-2025-123", json!([]), None),
            ("malware", "CVE-2025-53770", cve("CVE-2025-53770"), None),
        ] {
            let fields = json!({ "name": name, "external_references": refs });
            let got = read(&[obj(kind, 1, fields)]);
            assert_eq!(
                got.records[&id(kind, 1)].cve_id.as_deref(),
                want,
                "{kind} {name}"
            );
        }
    }

    /// catches: one report whose list of names fills the database with stubs.
    #[test]
    fn what_a_file_names_counts_towards_its_limits() {
        let naming = |kind: &str, n: usize, urls: std::ops::Range<usize>| {
            let refs: Vec<String> = urls.map(|n| id("url", n)).collect();
            obj(kind, n, json!({ "object_refs": refs }))
        };
        let most = read(&[naming("report", 1, 1..MAX_OBJECTS)]);
        assert_eq!(most.records.len(), MAX_OBJECTS);
        let err = convert(&file(&[naming("report", 1, 0..MAX_OBJECTS)])).unwrap_err();
        assert!(
            err.contains("holds and names more than 5000 objects"),
            "{err}"
        );

        let reports = |n: usize| -> Vec<Value> {
            let each = |n| naming("report", n, 0..MAX_MENTIONS / 10);
            (0..n).map(each).collect()
        };
        assert_eq!(read(&reports(10)).mentions.len(), MAX_MENTIONS);
        let err = convert(&file(&reports(11))).unwrap_err();
        assert!(err.contains("more than 20000 times"), "{err}");
    }

    /// catches: a bad value stored as none, or a file's own text in an error.
    #[test]
    fn refusals() {
        let a = id("tool", 1);
        let tool = |more: Value| file(&[obj("tool", 1, more)]);
        let odd = |field: &str, value: Value| file(&[with(rel(2, &a, "uses", &a), field, value)]);
        let many = |n: usize| -> Vec<Value> { (0..n).map(|i| obj("url", i, json!({}))).collect() };
        assert_eq!(read(&many(MAX_OBJECTS)).records.len(), MAX_OBJECTS);

        let position = "object 1 of `objects` has no valid STIX id";
        let at_second = |second: Value| file(&[obj("tool", 1, json!({})), second]);
        let r = id("relationship", 2);
        for (json, message) in [
            ("{".to_string(), "not JSON".to_string()),
            (
                json!({ "type": "report" }).to_string(),
                "not a STIX bundle".into(),
            ),
            (json!([]).to_string(), "not a STIX bundle".into()),
            (
                json!({ "type": "bundle" }).to_string(),
                "no list of `objects`".into(),
            ),
            (file(&many(MAX_OBJECTS + 1)), "5001 objects".into()),
            (at_second(json!({ "type": "tool" })), position.into()),
            (
                at_second(json!({ "type": "tool", "id": "SECRET" })),
                position.into(),
            ),
            (
                at_second(json!({ "type": "tool", "id": id("SECRET", 1) })),
                position.into(),
            ),
            (
                at_second(json!({ "type": "SECRET", "id": id("SECRET", 1) })),
                position.into(),
            ),
            (
                at_second(json!({ "type": "tool", "id": "tool--1" })),
                position.into(),
            ),
            (at_second(json!({ "id": a })), position.into()),
            (at_second(json!("SECRET")), position.into()),
            (
                odd("confidence", json!(101)),
                format!("{r} has a `confidence`"),
            ),
            (
                odd("confidence", json!(-1)),
                format!("{r} has a `confidence`"),
            ),
            (
                odd("confidence", json!("SECRET")),
                format!("{r} has a `confidence`"),
            ),
            (
                odd("start_time", json!("SECRET")),
                format!("{r} has a `start_time`"),
            ),
            (odd("stop_time", json!(5)), format!("{r} has a `stop_time`")),
            (
                odd("source_ref", json!("SECRET")),
                format!("{r} has no valid `source_ref`"),
            ),
            (
                odd("target_ref", json!(null)),
                format!("{r} has no valid `target_ref`"),
            ),
            (
                odd("relationship_type", json!(null)),
                format!("{r} has no `relationship_type`"),
            ),
            (
                tool(json!({ "valid_until": "SECRET" })),
                format!("{a} has a `valid_until`"),
            ),
            (
                tool(json!({ "published": "2026-01-01" })),
                format!("{a} has a `published`"),
            ),
            (
                tool(json!({ "name": ["SECRET"] })),
                format!("{a} has a `name`"),
            ),
            (
                tool(json!({ "aliases": "SECRET" })),
                format!("{a} has a `aliases`"),
            ),
            (
                tool(json!({ "object_refs": ["SECRET"] })),
                format!("{a} has an entry in `object_refs`"),
            ),
        ] {
            let err = convert(&json).expect_err(&message);
            assert!(err.contains(&message), "{message}: {err}");
            assert!(!err.contains("SECRET"), "{err}");
        }
    }

    fn labelled(kind: &str, n: usize, labels: &[&str]) -> Value {
        let labels: Vec<String> = labels.iter().map(|l| format!("misp-galaxy:{l}")).collect();
        obj(kind, n, json!({ "labels": labels }))
    }

    /// catches: one group stored twice; a tool's name taken for another's id.
    #[test]
    fn labels_name_records() {
        let report = id("report", 1);
        let got = read(&[labelled(
            "report",
            1,
            &[
                r#"mitre-enterprise-attack-intrusion-set="DragonOK - G0017""#,
                r#"mitre-intrusion-set="DragonOK - G0017""#,
                r#"mitre-tool="Mimikatz - S0002""#,
                r#"tool="S0002""#,
                r#"producer="Microsoft""#,
            ],
        )]);
        let some = |s: &str| Some(s.to_string());
        let by_id = |kind: &str, attack_id: &str, title: &str| Record {
            kind: kind.into(),
            attack_id: some(attack_id),
            title: some(title),
            ..Record::default()
        };
        let by_name = Record {
            kind: "tool".into(),
            title: some("S0002"),
            ..Record::default()
        };
        let mut records = got.records.clone();
        records.remove(&report);
        let want = [
            (
                "intrusion-set:G0017",
                by_id("intrusion-set", "G0017", "DragonOK"),
            ),
            ("tool:S0002", by_id("tool", "S0002", "Mimikatz")),
            ("galaxy:tool:S0002", by_name),
        ];
        assert_eq!(records, want.map(|(k, r)| (k.to_string(), r)).into());
        let named = ["intrusion-set:G0017", "tool:S0002", "galaxy:tool:S0002"];
        assert_eq!(
            got.mentions,
            named.map(|k| (report.clone(), k.to_string())).into()
        );
        assert_eq!(got.left_out, left_out(&[("galaxy: producer", 1)]));
    }

    /// catches: a second record beside the object the file ships.
    #[test]
    fn a_label_names_the_object_the_file_ships() {
        let malware = |n| {
            obj(
                "malware",
                n,
                json!({ "external_references": attack("S1025") }),
            )
        };
        let got = read(&[
            labelled("report", 1, &[r#"mitre-tool="Amadey - S1025""#]),
            malware(2),
            malware(3),
        ]);
        assert_eq!(got.records.len(), 3);
        let by = |n| (id("report", 1), id("malware", n));
        assert_eq!(got.mentions, [by(2), by(3)].into());
    }

    /// catches: software named only on an event's attributes lost.
    #[test]
    fn a_label_on_an_attribute_ties_it_to_its_file() {
        let mut seen = labelled("observed-data", 2, &[r#"mitre-malware="Amadey - S1025""#]);
        seen["object_refs"] = json!([id("file", 3)]);
        let got = read(&[
            obj(
                "report",
                1,
                json!({ "object_refs": [id("observed-data", 2)] }),
            ),
            seen,
            obj("file", 3, json!({})),
        ]);
        let seen = id("observed-data", 2);
        let want = [
            (id("report", 1), seen.clone()),
            (seen.clone(), "malware:S1025".into()),
            (seen, id("file", 3)),
        ];
        assert_eq!(got.mentions, want.into());
    }

    /// catches: a silent loss.
    #[test]
    fn a_label_on_an_object_that_is_left_out_is_counted() {
        let label = &[r#"threat-actor="Axiom""#];
        let mut verb = labelled("relationship", 2, label);
        let a = id("tool", 3);
        verb["source_ref"] = json!(a);
        verb["target_ref"] = json!(a);
        verb["relationship_type"] = json!("uses");
        let got = read(&[
            labelled("misp-object", 1, label),
            verb,
            obj("tool", 3, json!({})),
        ]);
        assert_eq!(got.records.len(), 1);
        assert_eq!(got.statements.len(), 1);
        let want = [("galaxy: threat-actor", 2), ("misp-object", 1)];
        assert_eq!(got.left_out, left_out(&want));
    }

    mod everything {
        use proptest::prelude::*;

        use super::*;
        use crate::prop::prop_config;

        /// The types objects are made of, stored and not, few enough that ids meet.
        const KINDS: [&str; 7] = [
            "report",
            "observed-data",
            "malware",
            "indicator",
            "misp-object",
            "sighting",
            "file",
        ];
        const LABELS: [&str; 5] = [
            r#"misp-galaxy:mitre-malware="Amadey - S1025""#,
            r#"misp-galaxy:mitre-malware="no id""#,
            r#"misp-galaxy:threat-actor="Axiom""#,
            r#"misp-galaxy:producer="Microsoft""#,
            "osint:certainty=\"50\"",
        ];

        fn any_id() -> impl Strategy<Value = String> {
            let relationship = (0..4usize).prop_map(|n| id("relationship", n));
            let object = (prop::sample::select(&KINDS[..]), 0..3usize);
            prop_oneof![4 => object.prop_map(|(k, n)| id(k, n)), 1 => relationship]
        }

        fn any_object() -> impl Strategy<Value = Value> {
            let labels = prop::sample::subsequence(&LABELS[..], 0..=3);
            let ordinary = (
                prop::sample::select(&KINDS[..]),
                0..3usize,
                prop::collection::vec(any_id(), 0..4),
                any::<bool>(),
                labels.clone(),
            )
                .prop_map(|(kind, n, refs, revoked, labels)| {
                    let fields =
                        json!({ "object_refs": refs, "revoked": revoked, "labels": labels });
                    obj(kind, n, fields)
                });
            let relationship = (
                0..4usize,
                any_id(),
                prop::sample::select(vec!["uses", "detects", "drops"]),
                any_id(),
                any::<bool>(),
                labels,
            )
                .prop_map(|(n, from, verb, to, revoked, labels)| {
                    let r = with(rel(n, &from, verb, &to), "revoked", json!(revoked));
                    with(r, "labels", json!(labels))
                });
            prop_oneof![3 => ordinary, 2 => relationship]
        }

        proptest! {
            #![proptest_config(prop_config(256))]

            /// catches: an object, a reference or a galaxy label that is dropped without a count.
            #[test]
            fn everything_is_stored_or_counted(objects in prop::collection::vec(any_object(), 0..30)) {
                let got = read(&objects);
                let of_objects: usize = got.left_out.iter()
                    .filter(|(k, _)| !k.contains(": ")
                        || ["relationship: ", "revoked: ", "repeated: "].iter().any(|p| k.starts_with(p)))
                    .map(|(_, n)| n)
                    .sum();
                let stored = got.records.values().filter(|r| !r.stub && r.stix_id.is_some()).count();
                prop_assert_eq!(objects.len(), stored + got.statements.len() + of_objects);

                // Of each id, the last object stands: none here has a `modified`.
                let held: BTreeMap<&str, &Value> =
                    objects.iter().map(|o| (o["id"].as_str().unwrap(), o)).collect();
                let (mut refs, mut labels) = (0, 0);
                for (id, obj) in &held {
                    let is_record = got.records.get(*id).is_some_and(|r| !r.stub);
                    let named: BTreeSet<&str> = obj.get("object_refs").and_then(Value::as_array)
                        .into_iter().flatten().filter_map(Value::as_str).collect();
                    for named in named.into_iter().filter(|_| is_record) {
                        let mentioned = got.mentions.contains(&(id.to_string(), named.to_string()));
                        if !mentioned && !got.statements.contains_key(named) {
                            refs += 1;
                        }
                    }
                    for label in obj["labels"].as_array().unwrap().iter().filter_map(Value::as_str) {
                        let names = |key: &str| got.mentions.contains(&(id.to_string(), key.to_string()));
                        let stored = is_record && match label {
                            l if l == LABELS[0] => names("malware:S1025"),
                            l if l == LABELS[2] => names("galaxy:threat-actor:Axiom"),
                            _ => false,
                        };
                        labels += usize::from(!stored && label.starts_with("misp-galaxy:"));
                    }
                }
                let counted = |prefix: &str| -> usize {
                    got.left_out.iter().filter(|(k, _)| k.starts_with(prefix)).map(|(_, n)| n).sum()
                };
                prop_assert_eq!(refs, counted("reference: object_refs"));
                prop_assert_eq!(labels, counted("galaxy: "));
                for key in got.statements.values().flat_map(|s| [&s.subject, &s.object])
                    .chain(got.mentions.iter().flat_map(|(a, b)| [a, b])) {
                    prop_assert!(got.records.contains_key(key), "no record {}", key);
                }
            }
        }
    }
}
