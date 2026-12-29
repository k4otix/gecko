//! A document type an extension defines, synced against live TypeDB (`localhost:1729`):
//! each file is typed before the database is touched, the bundle is checked before the
//! transaction, and the extension's hook writes inside it. Each test uses a throwaway
//! database.

mod common;

use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{Cleanup, LIVE, conn, rows, unique};
use gecko_extension_api::okf::{OkfBundle, OkfConcept, TypedAttrValue, TypedAttribute};
use gecko_extension_api::{
    DocumentCheck, EpistemicError, GeckoExtension, GraphReader, GraphValue, GraphWrite,
    HostImportDef, SyncHook, TypedDocument,
};
use gecko_runtime::config::ExtSel;
use gecko_runtime::{
    ErrorCode, GeckoConfig, GeckoRuntime, Observer, RuntimeError, RuntimeEvent, SyncOkfOutcome,
};

const SCHEMA: &str = "define
  attribute note-mark value string;
  attribute note-link value string;
  entity test-note sub concept @doc(\"A note the test extension types.\"),
    owns note-mark @card(1),
    owns note-link @card(0..1);";

/// An extension that types `type: test-note` and does what words of a note's body say:
/// `bad` and `absent` are refused, by the file and by the graph check; `doubtful` and `odd`
/// warned about, likewise; and `misfit` makes the hook write what the schema lacks.
struct Notes(&'static str);

/// The bundle's notes whose body holds `word`.
fn notes<'a>(bundle: &'a OkfBundle, word: &'a str) -> impl Iterator<Item = &'a OkfConcept> {
    bundle
        .concepts
        .iter()
        .filter(move |c| c.type_hint.as_deref() == Some("test-note") && c.body.contains(word))
}

#[async_trait::async_trait]
impl GeckoExtension for Notes {
    fn name(&self) -> &str {
        "notes-ext"
    }

    fn schema(&self) -> &str {
        self.0
    }

    fn host_imports(&self) -> Vec<HostImportDef> {
        vec![]
    }

    fn document_type(&self, doc: &OkfConcept) -> Result<Option<TypedDocument>, String> {
        if doc.concept_type != "test-note" {
            return Ok(None);
        }
        if doc.body.contains("bad") {
            return Err("bad".into());
        }
        Ok(Some(TypedDocument {
            type_hint: "test-note".into(),
            typed_attributes: vec![TypedAttribute {
                name: "note-mark".into(),
                value: TypedAttrValue::String("typed".into()),
            }],
            warnings: Vec::from_iter(doc.body.contains("doubtful").then(|| "doubtful".into())),
        }))
    }

    async fn check_documents(
        &self,
        bundle: &OkfBundle,
        _graph: &dyn GraphReader,
    ) -> Result<DocumentCheck, EpistemicError> {
        let named = |word| {
            notes(bundle, word)
                .map(|c| format!("{}: {word}", c.source_path))
                .collect()
        };
        Ok(DocumentCheck {
            refusals: named("absent"),
            warnings: named("odd"),
        })
    }

    fn document_hook(&self, bundle: &OkfBundle) -> Option<Box<dyn SyncHook>> {
        let rows = |word| {
            notes(bundle, word)
                .map(|c| vec![GraphValue::from(c.concept_id.as_str())])
                .collect::<Vec<_>>()
        };
        let misfit = !rows("misfit").is_empty();
        Some(Box::new(Link {
            attribute: if misfit { "no-such-link" } else { "note-link" },
            rows: rows(""),
        }))
    }
}

/// Gives each note in `rows` one more attribute.
struct Link {
    attribute: &'static str,
    rows: Vec<Vec<GraphValue>>,
}

#[async_trait::async_trait]
impl SyncHook for Link {
    async fn writes(&self, _graph: &dyn GraphReader) -> Result<Vec<GraphWrite>, EpistemicError> {
        Ok(vec![GraphWrite {
            query: format!(
                "given $id: string; \
                 match $c isa test-note, has concept-id $cid; $cid == $id; \
                       not {{ $c has note-link $l; }}; \
                 insert $c has {} \"linked\";",
                self.attribute
            ),
            vars: vec!["id".into()],
            rows: self.rows.clone(),
            expect_rows: None,
        }])
    }
}

/// The messages of the bundle warnings it is told of.
#[derive(Default)]
struct Warnings(Mutex<Vec<String>>);

impl Observer for Warnings {
    fn event(&self, event: RuntimeEvent) {
        if let RuntimeEvent::BundleWarning { message } = event {
            self.0.lock().unwrap().push(message);
        }
    }
}

fn runtime(schema: &'static str) -> GeckoRuntime {
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: vec!["notes".to_string()],
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::builder(cfg, conn(LIVE))
        .with_extension("notes", move || Box::new(Notes(schema)))
        .build()
}

/// Syncs a bundle of the notes `files`, each a name and a body, into `name`.
async fn sync(
    rt: &GeckoRuntime,
    name: &str,
    files: &[(&str, &str)],
) -> Result<SyncOkfOutcome, RuntimeError> {
    let dir = tempfile::tempdir().expect("tempdir");
    let write = |file: &str, text: String| {
        std::fs::write(Path::new(dir.path()).join(file), text).expect("write a file")
    };
    write("bundle.json", r#"{"name":"notes"}"#.into());
    for (file, body) in files {
        write(file, format!("---\ntype: test-note\n---\n{body}\n"));
    }
    rt.database(name).sync_okf(dir.path()).await
}

fn refused(result: Result<SyncOkfOutcome, RuntimeError>) -> String {
    let envelope = result.expect_err("refused").to_envelope();
    assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
    assert_eq!(envelope.field.as_deref(), Some("bundle_path"));
    envelope.message
}

/// catches: a file judged only once the schema is applied.
#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_document_creates_no_database() {
    let rt = runtime(SCHEMA);
    let name = unique("gecko_documents_bad");
    let _cleanup = Cleanup(name.clone());

    assert_eq!(
        refused(sync(&rt, &name, &[("a.md", "bad")]).await),
        "a.md: bad"
    );
    let held = rt.databases().await.expect("databases").databases;
    assert!(!held.contains(&name), "{held:?}");
}

/// catches: a check that runs after the write.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_refusal_writes_nothing() {
    let rt = runtime(SCHEMA);
    let name = unique("gecko_documents_check");
    let _cleanup = Cleanup(name.clone());
    sync(&rt, &name, &[("a.md", "first")]).await.expect("sync");

    let files = [("a.md", "second"), ("c.md", "absent"), ("b.md", "absent")];
    assert_eq!(
        refused(sync(&rt, &name, &files).await),
        "b.md: absent; c.md: absent"
    );
    let detail = rt.database(&name).concept("a").await.expect("the note");
    let body = serde_json::to_value(&detail).expect("json").to_string();
    assert!(body.contains("first") && !body.contains("second"), "{body}");
}

/// catches: a warning dropped, or told twice.
#[tokio::test(flavor = "multi_thread")]
async fn warnings_reach_the_outcome_and_the_observer() {
    let seen = Arc::new(Warnings::default());
    let rt = runtime(SCHEMA).with_observer(seen.clone());
    let name = unique("gecko_documents_warn");
    let _cleanup = Cleanup(name.clone());

    // The parser warns about the title.
    let body = "doubtful and odd";
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        dir.path().join("a.md"),
        format!("---\ntype: test-note\ntitle: [not, a, title]\n---\n{body}\n"),
    )
    .expect("write a file");
    let outcome = rt.database(&name).sync_okf(dir.path()).await.expect("sync");

    let count = |of: &dyn Fn(&str) -> bool| outcome.warnings.iter().filter(|w| of(w)).count();
    assert_eq!(count(&|w| w == "a.md: doubtful"), 1, "{outcome:?}");
    assert_eq!(count(&|w| w == "a.md: odd"), 1, "{outcome:?}");
    assert_eq!(count(&|w| w.contains("title")), 1, "{outcome:?}");
    assert_eq!(*seen.0.lock().unwrap(), outcome.warnings);
}

/// catches: a hook wired to nothing, or run outside the sync's transaction.
#[tokio::test(flavor = "multi_thread")]
async fn a_hook_writes_in_the_syncs_transaction() {
    let rt = runtime(SCHEMA);
    let name = unique("gecko_documents_hook");
    let _cleanup = Cleanup(name.clone());
    let db = rt.database(&name);
    sync(&rt, &name, &[("a.md", "fine")]).await.expect("sync");
    let linked = "match $c isa test-note, has note-mark \"typed\", has note-link \"linked\"; \
                  select $c;";
    assert_eq!(rows(&db, linked).await, 1);

    sync(&rt, &name, &[("a.md", "fine"), ("b.md", "misfit")])
        .await
        .expect_err("the hook's write is refused");
    assert_eq!(rows(&db, "match $c isa test-note; select $c;").await, 1);
}

/// catches: the step's name lost from the error.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_schema_names_the_step() {
    let rt = runtime("define entity note-thing @doc(\"A test entity.\"), owns no-such-attribute;");
    let name = unique("gecko_documents_schema");
    let _cleanup = Cleanup(name.clone());
    let err = sync(&rt, &name, &[("a.md", "fine")])
        .await
        .expect_err("TypeDB refuses the schema");
    assert_eq!(err.to_envelope().code, ErrorCode::SchemaError, "{err}");
    assert!(
        err.to_string()
            .starts_with("Failed to ensure database schema"),
        "{err}"
    );
}
