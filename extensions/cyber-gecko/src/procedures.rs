//! Procedures: OKF documents that each describe one observable way to perform an ATT&CK
//! technique.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::okf::{OkfBundle, OkfConcept};
use gecko_extension_api::{
    DocumentCheck, EpistemicError, GraphReader, GraphValue, GraphWrite, SyncHook, TypedDocument,
};
use sha2::{Digest, Sha256};

use crate::detect::{DetectError, live, live_replacements};
use crate::sensors::{
    Named, analytic_log_source_keys, live_platforms, read_strings, spelling_error, str_attr,
};

/// The `type` of a procedure's file, compared without regard to case, and the entity it is
/// stored as.
pub const PROCEDURE_TYPE: &str = "attack-procedure";

/// The refusal of a bundle with procedures when the target database holds no technique.
const NO_TECHNIQUES: &str = "the database holds no ATT&CK techniques; \
     sync into the database that holds them, or sync the ATT&CK bundle into this one first";

/// What a procedure's frontmatter says, each list without repeats and in file order.
struct Fields {
    /// ATT&CK ids.
    techniques: Vec<String>,
    platforms: Vec<String>,
    /// The log sources that can show it.
    visible_in: Vec<Named>,
}

pub(crate) fn is_procedure(doc: &OkfConcept) -> bool {
    doc.concept_type.trim().eq_ignore_ascii_case(PROCEDURE_TYPE)
}

/// `doc`'s required list `field`, trimmed and without repeats. `example` is shown when it is
/// missing or of another shape. The parser keeps a list as its JSON text.
pub(crate) fn list(doc: &OkfConcept, field: &str, example: &str) -> Result<Vec<String>, String> {
    let Some(written) = doc.extra_metadata.get(field) else {
        return Err(format!("`{field}` is missing, a list such as {example}"));
    };
    let items: Vec<String> = serde_json::from_str(written)
        .map_err(|_| format!("`{field}` must be a list of strings, such as {example}"))?;
    let mut out: Vec<String> = Vec::new();
    for item in &items {
        let item = item.trim();
        if item.is_empty() {
            return Err(format!("`{field}` has a blank entry"));
        }
        if !out.iter().any(|o| o == item) {
            out.push(item.to_string());
        }
    }
    if out.is_empty() {
        return Err(format!("`{field}` is empty, and needs at least one entry"));
    }
    Ok(out)
}

/// A procedure's fields, or everything that is wrong with them.
fn fields(doc: &OkfConcept) -> Result<Fields, String> {
    let techniques = list(doc, "techniques", "[T1053.005]");
    let platforms = list(doc, "platforms", "[Windows]");
    let visible_in = list(doc, "visible_in", "[WinEventLog:Security]");
    match (techniques, platforms, visible_in) {
        (Ok(techniques), Ok(platforms), Ok(names)) => {
            let mut visible_in: Vec<Named> = Vec::new();
            for source in names.into_iter().map(Named::from) {
                if !visible_in.iter().any(|n| n.key == source.key) {
                    visible_in.push(source);
                }
            }
            Ok(Fields {
                techniques,
                platforms,
                visible_in,
            })
        }
        (t, p, v) => {
            let wrong: Vec<String> = [t.err(), p.err(), v.err()].into_iter().flatten().collect();
            Err(wrong.join("; "))
        }
    }
}

/// What identifies a procedure's definition: SHA-256, in hex, of the compact JSON array
/// `[title or null, techniques, platforms, visible_in keys, body]`, its lists sorted and its
/// body trimmed with LF line ends. Beliefs keep copies of it, so its form cannot change
/// without every one of them reading as made against another definition.
fn definition_hash(doc: &OkfConcept, fields: &Fields) -> String {
    let techniques: BTreeSet<&String> = fields.techniques.iter().collect();
    let platforms: BTreeSet<&String> = fields.platforms.iter().collect();
    let visible_in: BTreeSet<&String> = fields.visible_in.iter().map(|n| &n.key).collect();
    let body = doc.body.replace("\r\n", "\n");
    let definition =
        serde_json::json!([doc.title, techniques, platforms, visible_in, body.trim()]).to_string();
    Sha256::digest(definition.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The procedure `doc` is, or `None` when its `type` is another.
pub(crate) fn document_type(doc: &OkfConcept) -> Result<Option<TypedDocument>, String> {
    if !is_procedure(doc) {
        return Ok(None);
    }
    let fields = fields(doc)?;
    let mut attrs = vec![str_attr("definition-hash", &definition_hash(doc, &fields))];
    attrs.extend(fields.platforms.iter().map(|p| str_attr("platform", p)));
    for source in &fields.visible_in {
        attrs.push(str_attr("log-source-name", &source.name));
        attrs.push(str_attr("log-source-key", &source.key));
    }
    Ok(Some(TypedDocument {
        type_hint: PROCEDURE_TYPE.to_string(),
        typed_attributes: attrs,
        warnings: Vec::new(),
    }))
}

/// The procedures of a typed `bundle`, whose typing refused every malformed one.
fn procedures(bundle: &OkfBundle) -> impl Iterator<Item = (&OkfConcept, Fields)> {
    bundle
        .concepts
        .iter()
        .filter(|doc| is_procedure(doc))
        .filter_map(|doc| Some((doc, fields(doc).ok()?)))
}

/// The techniques an ATT&CK id stands for.
pub(crate) struct Resolved {
    /// Whether it is the id of a live technique, which is then the only one.
    pub(crate) live: bool,
    pub(crate) concept_ids: BTreeSet<String>,
}

/// Each of the ATT&CK `ids` with its techniques: the live one, or every retired one that
/// had it. An unknown id is absent.
pub(crate) async fn resolve_techniques(
    graph: &dyn GraphReader,
    ids: &BTreeSet<String>,
) -> Result<BTreeMap<String, Resolved>, EpistemicError> {
    let rows: Vec<Vec<GraphValue>> = ids.iter().map(|id| vec![id.as_str().into()]).collect();
    let mut out: BTreeMap<String, Resolved> = BTreeMap::new();
    for (attribute, live) in [("attack-id", true), ("retired-attack-id", false)] {
        let query = format!(
            "given $id: string; \
             match $t isa attack-pattern, has concept-id $c, has {attribute} $a; $a == $id; \
             fetch {{ \"attack_id\": $a, \"concept_id\": $c }};"
        );
        for row in graph.read_rows(&query, &["id".to_string()], &rows).await? {
            let text = |name: &str| {
                row[name].as_str().map(str::to_string).ok_or_else(|| {
                    EpistemicError::Storage(format!("a graph row has no string `{name}`: {row}"))
                })
            };
            let resolved = out.entry(text("attack_id")?).or_insert_with(|| Resolved {
                live,
                concept_ids: BTreeSet::new(),
            });
            if resolved.live == live {
                resolved.concept_ids.insert(text("concept_id")?);
            }
        }
    }
    Ok(out)
}

/// What the graph knows that a procedure's fields are compared with.
struct Known {
    techniques: BTreeMap<String, Resolved>,
    /// The ATT&CK id that replaces a retired technique, by its concept id.
    replacements: BTreeMap<String, String>,
    platforms: BTreeSet<String>,
    log_source_keys: BTreeSet<String>,
}

impl Known {
    async fn read(graph: &dyn GraphReader, ids: &BTreeSet<String>) -> Result<Self, EpistemicError> {
        let techniques = resolve_techniques(graph, ids).await?;
        let retired: BTreeSet<String> = techniques
            .values()
            .filter(|t| !t.live)
            .flat_map(|t| t.concept_ids.iter().cloned())
            .collect();
        let replacements = if retired.is_empty() {
            BTreeMap::new()
        } else {
            live_replacements(graph, &retired, "attack-pattern")
                .await
                .map_err(|e| match e {
                    DetectError::Epistemic(e) => e,
                    other => EpistemicError::Storage(other.to_string()),
                })?
        };

        // ATT&CK's techniques name platforms too, so one without analytics still checks.
        let mut platforms = live_platforms(graph).await?;
        let of_techniques = format!(
            "match $t isa attack-pattern, has platform $p; {} fetch {{ \"platform\": $p }};",
            live("t")
        );
        platforms.extend(read_strings(graph, &of_techniques, "platform").await?);

        let mut log_source_keys = analytic_log_source_keys(graph).await?;
        let of_sensors = format!(
            "match $s isa sensor, has log-source-key $k; {} fetch {{ \"key\": $k }};",
            live("s")
        );
        log_source_keys.extend(read_strings(graph, &of_sensors, "key").await?);

        Ok(Known {
            techniques,
            replacements,
            platforms,
            log_source_keys,
        })
    }

    /// Adds what is wrong with, or doubtful about, the procedure in the file `path`.
    fn compare(&self, path: &str, fields: &Fields, found: &mut DocumentCheck) {
        for id in &fields.techniques {
            match self.techniques.get(id) {
                None => found.refusals.push(format!(
                    "{path}: `techniques`: the database holds no ATT&CK technique '{id}'"
                )),
                Some(technique) if !technique.live => {
                    let by: BTreeSet<&str> = technique
                        .concept_ids
                        .iter()
                        .filter_map(|c| self.replacements.get(c))
                        .map(String::as_str)
                        .collect();
                    let replaced = if by.is_empty() {
                        String::new()
                    } else {
                        let by: Vec<&str> = by.into_iter().collect();
                        format!(", which replaces it with '{}'", by.join("' or '"))
                    };
                    found.warnings.push(format!(
                        "{path}: `techniques`: '{id}' is retired in ATT&CK{replaced}"
                    ));
                }
                Some(_) => {}
            }
        }
        for platform in &fields.platforms {
            if let Some(misspelt) = spelling_error(&self.platforms, platform) {
                found
                    .refusals
                    .push(format!("{path}: `platforms`: {misspelt}"));
            } else if !self.platforms.contains(platform) {
                found.warnings.push(format!(
                    "{path}: `platforms`: no live ATT&CK technique or analytic names '{platform}'"
                ));
            }
        }
        for source in &fields.visible_in {
            if !self.log_source_keys.contains(&source.key) {
                found.warnings.push(format!(
                    "{path}: `visible_in`: no live ATT&CK analytic reads '{}', and no sensor \
                     collects it",
                    source.name
                ));
            }
        }
    }
}

/// Compares the bundle's procedures with the ATT&CK data and the sensors in `graph`.
pub(crate) async fn check(
    bundle: &OkfBundle,
    graph: &dyn GraphReader,
) -> Result<DocumentCheck, EpistemicError> {
    let mut found = DocumentCheck::default();
    let procedures: Vec<_> = procedures(bundle).collect();
    if procedures.is_empty() {
        return Ok(found);
    }
    let any = "match $t isa attack-pattern, has concept-id $c; limit 1; fetch { \"id\": $c };";
    if graph.read(any, &[], &[]).await?.is_empty() {
        found.refusals.push(NO_TECHNIQUES.to_string());
        return Ok(found);
    }
    let ids = procedures
        .iter()
        .flat_map(|(_, fields)| fields.techniques.iter().cloned())
        .collect();
    let known = Known::read(graph, &ids).await?;
    for (doc, fields) in &procedures {
        known.compare(&doc.source_path, fields, &mut found);
    }
    Ok(found)
}

/// The hook that links the bundle's procedures to their techniques, or `None` when it has
/// no procedure.
pub(crate) fn hook(bundle: &OkfBundle) -> Option<Box<dyn SyncHook>> {
    let techniques: BTreeMap<String, Vec<String>> = procedures(bundle)
        .map(|(doc, fields)| (doc.concept_id.clone(), fields.techniques))
        .collect();
    (!techniques.is_empty()).then(|| Box::new(TechniqueLinks(techniques)) as Box<dyn SyncHook>)
}

/// Replaces the technique links of each procedure, by concept id, with ones to the ATT&CK
/// ids it lists.
struct TechniqueLinks(BTreeMap<String, Vec<String>>);

#[async_trait::async_trait]
impl SyncHook for TechniqueLinks {
    async fn writes(&self, graph: &dyn GraphReader) -> Result<Vec<GraphWrite>, EpistemicError> {
        let ids = self.0.values().flatten().cloned().collect();
        let resolved = resolve_techniques(graph, &ids).await?;
        let links = self
            .0
            .iter()
            .flat_map(|(procedure, ids)| ids.iter().map(move |id| (procedure, id)))
            .filter_map(|(procedure, id)| Some((procedure, resolved.get(id)?)))
            .flat_map(|(procedure, technique)| {
                technique
                    .concept_ids
                    .iter()
                    .map(move |t| vec![procedure.as_str().into(), t.as_str().into()])
            })
            .collect();
        Ok(vec![
            GraphWrite {
                query: "given $pid: string; \
                        match $p isa attack-procedure, has concept-id $c; $c == $pid; \
                              $r isa procedure-of, links (procedure: $p); \
                        delete $r;"
                    .into(),
                vars: vec!["pid".into()],
                rows: self.0.keys().map(|p| vec![p.as_str().into()]).collect(),
                expect_rows: None,
            },
            GraphWrite {
                query: "given $pid: string, $tid: string; \
                        match $pc isa concept-id; $pc == $pid; \
                              $tc isa concept-id; $tc == $tid; \
                        match $p isa attack-procedure, has $pc; \
                              $t isa attack-pattern, has $tc; \
                        insert $r isa procedure-of, links (procedure: $p, technique: $t);"
                    .into(),
                vars: vec!["pid".into(), "tid".into()],
                rows: links,
                expect_rows: None,
            },
        ])
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use gecko_extension_api::okf::TypedAttrValue;

    use super::*;

    const BODY: &str = "What the adversary does.";

    /// A file of `ty` with `fields`, its extra keys as the parser keeps them.
    pub(crate) fn doc(ty: &str, fields: &[(&str, &str)]) -> OkfConcept {
        OkfConcept {
            concept_id: "procedures/p".into(),
            concept_type: ty.into(),
            type_hint: None,
            title: Some("Scheduled task created with schtasks.exe".into()),
            description: None,
            resource_uri: None,
            tags: vec![],
            timestamp: None,
            body: BODY.into(),
            program: None,
            extra_metadata: fields
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<HashMap<_, _>>(),
            typed_attributes: vec![],
            file_hash: "h".into(),
            source_path: "procedures/p.md".into(),
            engine: None,
            scopes: vec![],
            timeout_ms: None,
            provenance: Default::default(),
        }
    }

    const GOOD: [(&str, &str); 3] = [
        ("techniques", r#"["T1053.005"]"#),
        ("platforms", r#"["Windows"]"#),
        (
            "visible_in",
            r#"["WinEventLog:Sysmon","WinEventLog:Security"]"#,
        ),
    ];

    fn procedure() -> OkfConcept {
        doc(PROCEDURE_TYPE, &GOOD)
    }

    fn typed(doc: &OkfConcept) -> TypedDocument {
        document_type(doc).expect("accepted").expect("a procedure")
    }

    fn values(doc: &OkfConcept, name: &str) -> Vec<String> {
        typed(doc)
            .typed_attributes
            .into_iter()
            .filter(|a| a.name == name)
            .map(|a| match a.value {
                TypedAttrValue::String(s) => s,
                other => panic!("expected a string, got {other:?}"),
            })
            .collect()
    }

    fn hash(doc: &OkfConcept) -> String {
        values(doc, "definition-hash").remove(0)
    }

    /// catches: a wrong shape taken as empty, or one problem told at a time.
    #[test]
    fn a_wrongly_shaped_field_is_refused_by_name() {
        for (field, _) in GOOD {
            // Absent, a scalar, empty, a blank item, a number, null and a mapping.
            for written in [
                None,
                Some("T1053.005"),
                Some("[]"),
                Some(r#"["ok"," "]"#),
                Some("[1053]"),
                Some("null"),
                Some(r#"{"a":"b"}"#),
            ] {
                let mut bad = procedure();
                bad.extra_metadata.remove(field);
                if let Some(written) = written {
                    bad.extra_metadata.insert(field.into(), written.into());
                }
                let err = document_type(&bad).expect_err(field);
                assert!(err.contains(&format!("`{field}`")), "{written:?}: {err}");
                assert!(!err.contains(';'), "only `{field}` is wrong: {err}");
            }
        }
        let err = document_type(&doc(PROCEDURE_TYPE, &[])).expect_err("nothing is there");
        for (field, _) in GOOD {
            assert!(err.contains(&format!("`{field}`")), "{err}");
        }
    }

    /// catches: a team's runbook refused for calling itself a procedure.
    #[test]
    fn only_the_type_makes_a_procedure() {
        for ty in ["procedure", "playbook", "attack-pattern"] {
            assert_eq!(document_type(&doc(ty, &[])), Ok(None), "{ty}");
        }
        assert_eq!(
            typed(&doc("Attack-Procedure", &GOOD)).type_hint,
            "attack-procedure"
        );
    }

    /// catches: a log source stored without the key that sensors are matched on, or twice.
    #[test]
    fn fields_become_typed_attributes() {
        let mut p = procedure();
        p.extra_metadata.insert(
            "visible_in".into(),
            r#"[" WinEventLog:Sysmon","WinEventLog:Sysmon"]"#.into(),
        );
        assert_eq!(values(&p, "platform"), ["Windows"]);
        assert_eq!(values(&p, "log-source-name"), ["WinEventLog:Sysmon"]);
        assert_eq!(values(&p, "log-source-key"), ["wineventlog:sysmon"]);
        assert_eq!(values(&p, "definition-hash").len(), 1);
    }

    /// catches: a release, a reordered list or a status that marks every definition as
    /// changed, and a change of the definition that does not.
    #[test]
    fn the_definition_hash_is_pinned() {
        // Computed outside this code, from the array the hash is documented to be of.
        const PINNED: &str = "b96f308a443ac22ac361e0d8d10120d351a5ba757855d7c19346c1c5aa7583f0";
        assert_eq!(hash(&procedure()), PINNED);

        let set = |field: &str, value: &str| {
            let mut p = procedure();
            p.extra_metadata.insert(field.into(), value.into());
            p
        };
        let mut reworded = procedure();
        reworded.body = format!("\r\n{BODY}\r\n");
        reworded.provenance.status = Some("deprecated".into());
        reworded.file_hash = "another".into();
        for same in [
            reworded,
            set(
                "visible_in",
                r#"["WinEventLog:Security","WinEventLog:Sysmon"]"#,
            ),
        ] {
            assert_eq!(hash(&same), PINNED);
        }
        let lines = |body: &str| {
            let mut p = procedure();
            p.body = body.into();
            hash(&p)
        };
        assert_eq!(lines("one\r\ntwo"), lines("one\ntwo"));

        let (mut title, mut body) = (procedure(), procedure());
        title.title = None;
        body.body = "What else.".into();
        for changed in [
            title,
            body,
            set("techniques", r#"["T1053"]"#),
            set("platforms", r#"["Linux"]"#),
            set("visible_in", r#"["WinEventLog:Security"]"#),
        ] {
            assert_ne!(hash(&changed), PINNED, "{changed:?}");
        }
    }
}
