//! The documents of an OKF bundle that the loaded extensions define the type of: typed
//! before the sync, checked against the graph, and linked in its transaction.

use gecko_engine::okf::types::{OkfBundle, OkfConcept};
use gecko_extension_api::{
    DocumentCheck, EpistemicError, GeckoExtension, GraphReader, GraphWrite, SyncHook,
};

use crate::error::RuntimeError;

/// Gives each document of `bundle` the type one of `extensions` defines for it, and
/// returns the warnings, each with its file. Refuses the bundle, naming every file at
/// fault, when a document is malformed or two extensions claim it.
pub(crate) fn type_documents(
    bundle: &mut OkfBundle,
    extensions: &[Box<dyn GeckoExtension>],
) -> Result<Vec<String>, RuntimeError> {
    let mut said = DocumentCheck::default();
    for doc in &mut bundle.concepts {
        type_document(doc, extensions, &mut said);
    }
    refuse(said.refusals)?;
    Ok(said.warnings)
}

/// [`type_documents`] for one document, which adds to `said` what is wrong with it.
pub(crate) fn type_document(
    doc: &mut OkfConcept,
    extensions: &[Box<dyn GeckoExtension>],
    said: &mut DocumentCheck,
) {
    let mut claimed = None;
    for ext in extensions {
        match ext.document_type(doc) {
            Ok(None) => {}
            Err(problem) => said
                .refusals
                .push(format!("{}: {problem}", doc.source_path)),
            Ok(Some(typed)) => match claimed {
                None => claimed = Some((ext.name(), typed)),
                Some((first, _)) => said.refusals.push(format!(
                    "{}: both '{first}' and '{}' define the type '{}'",
                    doc.source_path,
                    ext.name(),
                    doc.concept_type
                )),
            },
        }
    }
    if let Some((_, typed)) = claimed {
        doc.type_hint = Some(typed.type_hint);
        doc.typed_attributes = typed.typed_attributes;
        said.warnings.extend(
            typed
                .warnings
                .iter()
                .map(|w| format!("{}: {w}", doc.source_path)),
        );
    }
}

/// Every extension's check of `bundle` against `graph`, as one.
pub(crate) async fn check_documents(
    bundle: &OkfBundle,
    extensions: &[Box<dyn GeckoExtension>],
    graph: &dyn GraphReader,
) -> Result<DocumentCheck, EpistemicError> {
    let mut all = DocumentCheck::default();
    for ext in extensions {
        let found = ext.check_documents(bundle, graph).await?;
        all.refusals.extend(found.refusals);
        all.warnings.extend(found.warnings);
    }
    Ok(all)
}

/// Refuses the bundle for `refusals` when there are any.
pub(crate) fn refuse(refusals: Vec<String>) -> Result<(), RuntimeError> {
    if refusals.is_empty() {
        return Ok(());
    }
    Err(refusal(refusals))
}

/// The refusal of a bundle for `refusals`, sorted.
pub(crate) fn refusal(mut refusals: Vec<String>) -> RuntimeError {
    refusals.sort();
    RuntimeError::InvalidInput {
        field: "bundle_path".to_string(),
        message: refusals.join("; "),
    }
}

/// The document hooks of a sync's extensions, as the one hook a sync runs. Each reads the
/// transaction before any of them has written.
pub(crate) struct DocumentHooks(Vec<Box<dyn SyncHook>>);

impl DocumentHooks {
    pub(crate) fn of(bundle: &OkfBundle, extensions: &[Box<dyn GeckoExtension>]) -> Self {
        DocumentHooks(
            extensions
                .iter()
                .filter_map(|ext| ext.document_hook(bundle))
                .collect(),
        )
    }
}

#[async_trait::async_trait]
impl SyncHook for DocumentHooks {
    async fn writes(&self, graph: &dyn GraphReader) -> Result<Vec<GraphWrite>, EpistemicError> {
        let mut writes = Vec::new();
        for hook in &self.0 {
            writes.extend(hook.writes(graph).await?);
        }
        Ok(writes)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use gecko_extension_api::okf::{OkfConcept, TypedAttrValue, TypedAttribute};
    use gecko_extension_api::{HostImportDef, TypedDocument};

    use super::*;

    /// Types the documents whose `type` is its key, by what their body says.
    struct Notes {
        name: &'static str,
        key: &'static str,
    }

    impl GeckoExtension for Notes {
        fn name(&self) -> &str {
            self.name
        }

        fn schema(&self) -> &str {
            ""
        }

        fn host_imports(&self) -> Vec<HostImportDef> {
            vec![]
        }

        fn document_type(&self, doc: &OkfConcept) -> Result<Option<TypedDocument>, String> {
            if !doc.concept_type.starts_with(self.key) {
                return Ok(None);
            }
            if let Some(problem) = doc.body.trim().strip_prefix("bad ") {
                return Err(problem.to_string());
            }
            Ok(Some(TypedDocument {
                type_hint: format!("{}-note", self.key),
                typed_attributes: vec![TypedAttribute {
                    name: "mark".into(),
                    value: TypedAttrValue::String("m".into()),
                }],
                warnings: vec!["w".into()],
            }))
        }
    }

    fn extensions() -> Vec<Box<dyn GeckoExtension>> {
        let notes = |name, key| Box::new(Notes { name, key }) as Box<dyn GeckoExtension>;
        vec![notes("first-ext", "x"), notes("second-ext", "xy")]
    }

    /// The bundle of `files`, each a name, a `type` and a body.
    fn bundle(files: &[(&str, &str, &str)]) -> OkfBundle {
        let dir = tempfile::tempdir().expect("tempdir");
        for (file, ty, body) in files {
            std::fs::write(
                dir.path().join(file),
                format!("---\ntype: {ty}\n---\n{body}\n"),
            )
            .expect("write a file");
        }
        gecko_engine::okf::parser::parse_bundle(Path::new(dir.path())).expect("parse")
    }

    fn refusal(files: &[(&str, &str, &str)]) -> String {
        match type_documents(&mut bundle(files), &extensions()) {
            Err(RuntimeError::InvalidInput { field, message }) => {
                assert_eq!(field, "bundle_path");
                message
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    /// catches: one error at a time, or an error that does not say which file.
    #[test]
    fn every_bad_file_is_named_in_one_refusal() {
        assert_eq!(
            refusal(&[("b.md", "x", "bad x"), ("a.md", "x", "bad y")]),
            "a.md: y; b.md: x"
        );
    }

    /// catches: the last extension silently winning.
    #[test]
    fn two_extensions_on_one_document_are_refused() {
        let message = refusal(&[("a.md", "xy", "fine")]);
        for part in ["a.md", "first-ext", "second-ext"] {
            assert!(message.contains(part), "{message}");
        }
    }

    /// catches: a plain document changed by an extension, or a warning without its file.
    #[test]
    fn an_unclaimed_document_is_left_alone() {
        let mut bundle = bundle(&[("a.md", "x", "fine"), ("b.md", "other", "fine")]);
        let before = serde_json::to_value(&bundle.concepts[1]).expect("json");
        let warnings = type_documents(&mut bundle, &extensions()).expect("typed");

        assert_eq!(warnings, ["a.md: w"]);
        assert_eq!(bundle.concepts[0].type_hint.as_deref(), Some("x-note"));
        assert_eq!(bundle.concepts[0].typed_attributes[0].name, "mark");
        assert_eq!(
            serde_json::to_value(&bundle.concepts[1]).expect("json"),
            before
        );
    }
}
