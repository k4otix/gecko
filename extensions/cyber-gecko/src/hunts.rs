//! Threat hunts: OKF documents that each state a hypothesis and the procedures to look for.

use std::collections::{BTreeMap, BTreeSet};

use gecko_extension_api::okf::{OkfBundle, OkfConcept};
use gecko_extension_api::{
    DocumentCheck, EpistemicError, GraphReader, GraphValue, GraphWrite, SyncHook, TypedDocument,
};
use serde_json::Value;

use crate::procedures::{is_procedure, list};
use crate::sensors::str_attr;

/// The `type` of a hunt's file, compared without regard to case, and the entity it is
/// stored as.
pub const HUNT_TYPE: &str = "threat-hunt";

/// What a hunt's frontmatter says.
struct Fields {
    hypothesis: String,
    /// The concept ids of its procedures, without repeats and in file order.
    procedures: Vec<String>,
}

fn is_hunt(doc: &OkfConcept) -> bool {
    doc.concept_type.trim().eq_ignore_ascii_case(HUNT_TYPE)
}

/// `doc`'s hypothesis, trimmed. The parser keeps a value that is not text as its JSON, so
/// what reads as JSON other than a string was not text.
fn hypothesis(doc: &OkfConcept) -> Result<String, String> {
    let Some(written) = doc.extra_metadata.get("hypothesis") else {
        return Err("`hypothesis` is missing: one sentence that the hunt tests".into());
    };
    if serde_json::from_str::<Value>(written).is_ok_and(|v| !v.is_string()) {
        return Err("`hypothesis` must be text".into());
    }
    match written.trim() {
        "" => Err("`hypothesis` is blank, and needs one sentence that the hunt tests".into()),
        text => Ok(text.to_string()),
    }
}

/// A hunt's fields, or everything that is wrong with them.
fn fields(doc: &OkfConcept) -> Result<Fields, String> {
    let procedures = list(doc, "procedures", "[procedures/schtasks_create]");
    match (hypothesis(doc), procedures) {
        (Ok(hypothesis), Ok(procedures)) => Ok(Fields {
            hypothesis,
            procedures,
        }),
        (h, p) => {
            let wrong: Vec<String> = [h.err(), p.err()].into_iter().flatten().collect();
            Err(wrong.join("; "))
        }
    }
}

/// The hunt `doc` is, or `None` when its `type` is another.
pub(crate) fn document_type(doc: &OkfConcept) -> Result<Option<TypedDocument>, String> {
    if !is_hunt(doc) {
        return Ok(None);
    }
    let fields = fields(doc)?;
    Ok(Some(TypedDocument {
        type_hint: HUNT_TYPE.to_string(),
        typed_attributes: vec![str_attr("hunt-hypothesis", &fields.hypothesis)],
        warnings: Vec::new(),
    }))
}

/// The hunts of a typed `bundle`, whose typing refused every malformed one, each with the
/// procedures it lists.
fn hunts(bundle: &OkfBundle) -> impl Iterator<Item = (&OkfConcept, Vec<String>)> {
    bundle
        .concepts
        .iter()
        .filter(|doc| is_hunt(doc))
        .filter_map(|doc| Some((doc, fields(doc).ok()?.procedures)))
}

/// A document that another bundle of the database contains.
struct Elsewhere {
    bundle: String,
    procedure: bool,
    retired: bool,
}

/// Those of `ids` that a bundle other than `bundle` contains.
async fn elsewhere(
    graph: &dyn GraphReader,
    bundle: &str,
    ids: &BTreeSet<&str>,
) -> Result<BTreeMap<String, Elsewhere>, EpistemicError> {
    let rows: Vec<Vec<GraphValue>> = ids
        .iter()
        .map(|id| vec![(*id).into(), bundle.into()])
        .collect();
    let found = graph
        .read_rows(
            "given $id: string, $own: string; \
             match $c isa concept, has concept-id $i; $i == $id; \
                   $m isa containment, links (container: $b, member: $c); \
                   $b isa bundle, has bundle-name $n; $n != $own; \
             fetch { \"id\": $i, \"bundle\": $n, \"retired_at\": $c.retired-at, \
                     \"procedures\": [ match $c isa attack-procedure, has concept-id $p; \
                                       fetch { \"id\": $p }; ] };",
            &["id".to_string(), "own".to_string()],
            &rows,
        )
        .await?;
    let mut out = BTreeMap::new();
    for row in found {
        let text = |name: &str| {
            row[name].as_str().map(str::to_string).ok_or_else(|| {
                EpistemicError::Storage(format!("a graph row has no string `{name}`: {row}"))
            })
        };
        let procedure = row["procedures"].as_array().is_some_and(|p| !p.is_empty());
        let document = Elsewhere {
            bundle: text("bundle")?,
            procedure,
            retired: !row["retired_at"].is_null(),
        };
        out.insert(text("id")?, document);
    }
    Ok(out)
}

/// Refuses each procedure that a hunt of the bundle lists and that is not there. The
/// bundle's own files decide first, and the graph answers only for other bundles, since it
/// still holds a document whose file this sync removes.
pub(crate) async fn check(
    bundle: &OkfBundle,
    graph: &dyn GraphReader,
) -> Result<DocumentCheck, EpistemicError> {
    let mut found = DocumentCheck::default();
    let hunts: Vec<_> = hunts(bundle).collect();
    let own: BTreeMap<&str, bool> = bundle
        .concepts
        .iter()
        .map(|doc| (doc.concept_id.as_str(), is_procedure(doc)))
        .collect();
    let others: BTreeSet<&str> = hunts
        .iter()
        .flat_map(|(_, ids)| ids.iter().map(String::as_str))
        .filter(|id| !own.contains_key(id))
        .collect();
    let elsewhere = if others.is_empty() {
        BTreeMap::new()
    } else {
        elsewhere(graph, &bundle.bundle_name, &others).await?
    };
    for (doc, ids) in &hunts {
        for id in ids {
            let wrong = match (own.get(id.as_str()), elsewhere.get(id)) {
                (Some(true), _) => continue,
                (Some(false), _) => format!("'{id}' is not an attack-procedure"),
                (None, None) => {
                    format!("no procedure '{id}' in this bundle or in another one of this database")
                }
                (None, Some(o)) if !o.procedure => format!(
                    "'{id}' is not an attack-procedure in bundle '{}'; if its file now says so, \
                     sync that bundle first",
                    o.bundle
                ),
                (None, Some(o)) if o.retired => format!(
                    "'{id}' is retired: its file is gone from bundle '{}'",
                    o.bundle
                ),
                (None, Some(_)) => continue,
            };
            found
                .refusals
                .push(format!("{}: `procedures`: {wrong}", doc.source_path));
        }
    }
    Ok(found)
}

/// The hook that links the bundle's hunts to their procedures, or `None` when it has no
/// hunt.
pub(crate) fn hook(bundle: &OkfBundle) -> Option<Box<dyn SyncHook>> {
    let procedures: BTreeMap<String, Vec<String>> = hunts(bundle)
        .map(|(doc, procedures)| (doc.concept_id.clone(), procedures))
        .collect();
    (!procedures.is_empty()).then(|| Box::new(ProcedureLinks(procedures)) as Box<dyn SyncHook>)
}

/// Replaces the procedure links of each hunt, by concept id, with ones to those it lists.
struct ProcedureLinks(BTreeMap<String, Vec<String>>);

#[async_trait::async_trait]
impl SyncHook for ProcedureLinks {
    async fn writes(&self, _graph: &dyn GraphReader) -> Result<Vec<GraphWrite>, EpistemicError> {
        let links = self
            .0
            .iter()
            .flat_map(|(hunt, ids)| ids.iter().map(move |id| (hunt, id)))
            .map(|(hunt, id)| vec![hunt.as_str().into(), id.as_str().into()])
            .collect();
        Ok(vec![
            GraphWrite {
                query: "given $hid: string; \
                        match $h isa threat-hunt, has concept-id $c; $c == $hid; \
                              $r isa hunt-procedure, links (hunt: $h); \
                        delete $r;"
                    .into(),
                vars: vec!["hid".into()],
                rows: self.0.keys().map(|h| vec![h.as_str().into()]).collect(),
                expect_rows: None,
            },
            GraphWrite {
                query: "given $hid: string, $pid: string; \
                        match $hc isa concept-id; $hc == $hid; \
                              $pc isa concept-id; $pc == $pid; \
                        match $h isa threat-hunt, has $hc; \
                              $p isa attack-procedure, has $pc; \
                        insert $r isa hunt-procedure, links (hunt: $h, hunted-procedure: $p);"
                    .into(),
                vars: vec!["hid".into(), "pid".into()],
                rows: links,
                expect_rows: None,
            },
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procedures::tests::doc;

    const GOOD: [(&str, &str); 2] = [
        ("hypothesis", "An intruder persists with scheduled tasks"),
        ("procedures", r#"["procedures/p"]"#),
    ];

    /// catches: a wrongly shaped field taken as empty, or as text.
    #[test]
    fn a_malformed_hunt_is_refused_by_field() {
        for (field, written) in [
            ("hypothesis", None),
            ("hypothesis", Some(" ")),
            ("hypothesis", Some(r#"["one","two"]"#)),
            ("hypothesis", Some("null")),
            ("procedures", None),
            ("procedures", Some("[]")),
            ("procedures", Some(r#"["procedures/p",3]"#)),
        ] {
            let mut bad = doc(HUNT_TYPE, &GOOD);
            bad.extra_metadata.remove(field);
            if let Some(written) = written {
                bad.extra_metadata.insert(field.into(), written.into());
            }
            let typed = document_type(&bad);
            let err = typed.expect_err(&format!("{field}: {written:?}"));
            assert!(err.contains(&format!("`{field}`")), "{written:?}: {err}");
            assert!(!err.contains(';'), "only `{field}` is wrong: {err}");
        }
        let err = document_type(&doc(HUNT_TYPE, &[])).expect_err("nothing is there");
        assert!(
            err.contains("`hypothesis`") && err.contains("`procedures`"),
            "{err}"
        );
    }

    /// catches: a type matched by its case, or another document taken for a hunt.
    #[test]
    fn only_the_type_makes_a_hunt() {
        let typed = document_type(&doc("Threat-Hunt", &GOOD)).expect("accepted");
        assert_eq!(typed.expect("a hunt").type_hint, "threat-hunt");
        assert_eq!(document_type(&doc("hunt", &[])), Ok(None));
    }
}
