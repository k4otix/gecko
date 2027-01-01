//! What `check_sync` says against live TypeDB (`localhost:1729`), beside what the sync of the
//! same bundle then does. Each test uses a throwaway database and a bundle `rig` of its own.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use common::{Cleanup, LIVE, assert, conn, earlier_memory, person, schema_of, shared, unique};
use gecko_extension_api::okf::{OkfBundle, OkfConcept};
use gecko_extension_api::{
    DocumentCheck, EpistemicError, GeckoExtension, GraphReader, HostImportDef, TypedDocument,
};
use gecko_runtime::config::ExtSel;
use gecko_runtime::{
    CheckedConcept, Database, ErrorCode, ErrorEnvelope, GeckoConfig, GeckoRuntime, Observer,
    RuntimeError, RuntimeEvent, SyncCheckOutcome, SyncOkfOutcome,
};
use serde_json::Value;

/// Types `type: test-note`. A word of its text makes the typing refuse it (`bad`) or warn
/// (`odd`), and the check against the graph refuse it (`absent`) or warn (`doubtful`).
struct Notes;

#[async_trait::async_trait]
impl GeckoExtension for Notes {
    fn name(&self) -> &str {
        "notes-ext"
    }

    fn schema(&self) -> &str {
        "define entity test-note sub concept @doc(\"A note the test extension types.\");"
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
            typed_attributes: vec![],
            warnings: Vec::from_iter(doc.body.contains("odd").then(|| "odd".into())),
        }))
    }

    async fn check_documents(
        &self,
        bundle: &OkfBundle,
        _graph: &dyn GraphReader,
    ) -> Result<DocumentCheck, EpistemicError> {
        let saying = |word: &str| {
            let typed = bundle.concepts.iter().filter(|c| c.type_hint.is_some());
            typed
                .filter(|c| c.body.contains(word))
                .map(|c| format!("{}: {word}", c.source_path))
                .collect()
        };
        Ok(DocumentCheck {
            refusals: saying("absent"),
            warnings: saying("doubtful"),
        })
    }
}

/// Keeps the warnings that it is told of.
#[derive(Default)]
struct Told(Mutex<Vec<String>>);

impl Observer for Told {
    fn event(&self, event: RuntimeEvent) {
        if let RuntimeEvent::BundleWarning { message } = event {
            self.0.lock().unwrap().push(message);
        }
    }
}

struct Rig {
    told: Arc<Told>,
    tmp: tempfile::TempDir,
    rt: GeckoRuntime,
    db: Database,
    _cleanup: Cleanup,
}

fn runtime(notes: bool) -> GeckoRuntime {
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: Vec::from_iter(notes.then(|| "notes".to_string())),
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::builder(cfg, conn(LIVE))
        .with_extension("notes", || Box::new(Notes))
        .build()
}

fn note(body: &str) -> String {
    format!("---\ntype: Note\ntitle: N\n---\n\n{body}\n")
}

fn typed(body: &str) -> String {
    format!("---\ntype: test-note\ntitle: N\n---\n\n{body}\n")
}

impl Rig {
    fn new(prefix: &str) -> Rig {
        let name = unique(prefix);
        Rig::on(name.clone(), Cleanup(name))
    }

    fn on(name: String, cleanup: Cleanup) -> Rig {
        let rt = runtime(true);
        let told = Arc::new(Told::default());
        let rig = Rig {
            tmp: tempfile::tempdir().unwrap(),
            db: rt.database(&name).with_observer(told.clone()),
            rt,
            told,
            _cleanup: cleanup,
        };
        rig.write("bundle.json", r#"{"name":"rig"}"#);
        rig
    }

    fn at(&self, file: &str) -> PathBuf {
        self.tmp.path().join("rig").join(file)
    }

    fn write(&self, file: &str, text: &str) {
        std::fs::create_dir_all(self.at("")).unwrap();
        std::fs::write(self.at(file), text).unwrap();
    }

    fn remove(&self, file: &str) {
        std::fs::remove_file(self.at(file)).unwrap();
    }

    /// The warnings that the observer was told of since it was last asked.
    fn warned(&self) -> Vec<String> {
        std::mem::take(&mut *self.told.0.lock().unwrap())
    }

    async fn check(&self) -> Result<SyncCheckOutcome, RuntimeError> {
        let prepared = self.rt.prepare_okf_sync(&self.at("")).await;
        self.db
            .check_sync(prepared.expect("the bundle parses"))
            .await
    }

    async fn sync(&self) -> Result<SyncOkfOutcome, RuntimeError> {
        self.db.sync_okf(&self.at("")).await
    }

    async fn raw(&self, query: &str) {
        let mut router = shared().router(self.db.name());
        let tx = router.begin_write().await.expect("begin write");
        tx.query(query).await.expect("raw write");
        tx.commit().await.expect("commit");
    }

    /// Lets a new belief refer to the concept `id`.
    async fn cite(&self, id: &str) {
        let belief = assert(&person(&self.db, "eve"), id, &[]).await;
        self.raw(&format!(
            r#"match $b isa belief, has concept-id "{belief}"; $c isa concept, has concept-id "{id}";
               insert source-link (memory: $b, origin: $c);"#
        ))
        .await;
    }

    /// Lets the bundle `other` hold the concept `id` too.
    async fn share(&self, id: &str) {
        self.raw(&format!(
            r#"match $c isa concept, has concept-id "{id}";
               insert $b isa bundle, has bundle-name "other";
                      $r isa containment, links (container: $b, member: $c);"#
        ))
        .await;
    }

    /// Every document of the database by its id.
    async fn stored(&self) -> BTreeMap<String, Stored> {
        let reader = common::store(self.db.name()).await;
        let docs = reader
            .read(
                r#"match $c isa! $t, has concept-id $id; $t sub concept;
                   fetch { "id": $id, "type": $t, "hash": [ $c.file-hash ],
                           "code": [ $c.code-block ], "retired": [ $c.retired-at ],
                           "bundles": [ match $r isa containment, links (container: $b, member: $c);
                                        $b has bundle-name $n; return { $n }; ] };"#,
                &[],
                &[],
            )
            .await
            .expect("the documents");
        let first = |v: &Value| v.as_array().and_then(|a| a.first()).cloned();
        docs.iter()
            .map(|d| {
                let stored = Stored {
                    concept_type: d["type"]["label"].as_str().unwrap().to_string(),
                    hash: first(&d["hash"]),
                    program: first(&d["code"]).map(|c| c.as_str().unwrap().to_string()),
                    retired: first(&d["retired"]).is_some(),
                    here: d["bundles"].as_array().unwrap().contains(&"rig".into()),
                };
                (d["id"].as_str().unwrap().to_string(), stored)
            })
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Stored {
    concept_type: String,
    hash: Option<Value>,
    program: Option<String>,
    retired: bool,
    here: bool,
}

fn ids(concepts: &[CheckedConcept]) -> Vec<&str> {
    concepts.iter().map(|c| c.id.as_str()).collect()
}

fn envelope<T: std::fmt::Debug>(what: &str, got: Result<T, RuntimeError>) -> ErrorEnvelope {
    match got {
        Err(e) => e.to_envelope(),
        Ok(it) => panic!("{what}: not refused: {it:?}"),
    }
}

/// catches: a kind of change that the check leaves out or takes for another; a source of
/// warnings dropped; a second code block that a run would execute and the check does not show.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_check_tells_what_the_sync_then_does() {
    let rig = Rig::new("gecko_check_lists");
    for id in ["same", "changed", "retyped", "dropped", "cited", "shared"] {
        rig.write(&format!("{id}.md"), &note("A note."));
    }
    rig.sync().await.expect("the first sync");
    rig.cite("cited").await;
    rig.share("shared").await;

    let program = "---\ntype: playbook\ntitle: P\nengine: quickjs\n---\n\n\
                   ```javascript\n1\n```\n\n```javascript\n2\n```\n";
    rig.write("new.md", program);
    rig.write("changed.md", &note("Another note."));
    rig.write("retyped.md", &typed("odd and doubtful"));
    for file in ["dropped.md", "cited.md", "shared.md"] {
        rig.remove(file);
    }
    std::os::unix::fs::symlink("/absent.md", rig.at("link.md")).unwrap();

    rig.warned();
    let told = rig.check().await.expect("the check");
    assert_eq!(rig.warned(), told.warnings);
    let before = rig.stored().await;
    let synced = rig.sync().await.expect("the sync");
    let after = rig.stored().await;

    assert_eq!(ids(&told.added), ["new"]);
    assert_eq!(ids(&told.updated), ["changed", "retyped"]);
    assert_eq!(told.deleted, ["dropped"]);
    assert_eq!(told.retired, ["cited"]);
    assert_eq!(told.released, ["shared"]);
    assert_eq!(told.unchanged, 1);

    for concept in told.added.iter().chain(&told.updated) {
        let stored = &after[&concept.id];
        assert_ne!(before.get(&concept.id), Some(stored), "{}", concept.id);
        assert_eq!(concept.concept_type, stored.concept_type, "{}", concept.id);
        assert_eq!(concept.program, stored.program, "{}", concept.id);
    }
    assert!(told.added[0].program.as_ref().unwrap().contains('2'));
    assert!(!after.contains_key("dropped"));
    assert!(after["cited"].retired);
    assert!(!after["shared"].here && !after["shared"].retired);
    assert_eq!(after["same"], before["same"]);

    assert_eq!(told.warnings, synced.warnings);
    assert_eq!(told.warnings.len(), 3, "{:?}", told.warnings);
    assert_eq!(told.concepts_found, synced.concepts_found);
    assert_eq!(told.bundle_name, synced.bundle_name);
}

/// catches: a schema applied, or a concept or the bundle's record written, by looking.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_writes_nothing() {
    let rig = Rig::new("gecko_check_reads");
    rig.write("changed.md", &note("A note."));
    rig.write("dropped.md", &note("A note."));
    runtime(false)
        .database(rig.db.name())
        .sync_okf(&rig.at(""))
        .await
        .expect("a sync without the extension");
    let state = async || {
        (
            rig.stored().await,
            schema_of(rig.db.name()).await,
            rig.db.watermark().await.expect("watermark"),
        )
    };
    let before = state().await;

    rig.write("changed.md", &note("Another note."));
    rig.write("new.md", &note("A note."));
    rig.remove("dropped.md");
    let told = rig.check().await.expect("the check");
    assert_eq!(ids(&told.added), ["new"]);
    assert_eq!(state().await, before);

    rig.write("new.md", &typed("A type that the schema lacks."));
    envelope("a schema to add to", rig.check().await);
    assert_eq!(state().await, before);
}

/// catches: rules of the check's own, or the sync's in other words.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_refuses_what_the_sync_refuses() {
    for (what, text, code) in [
        ("typing", typed("bad"), ErrorCode::InvalidInput),
        ("check", typed("absent"), ErrorCode::InvalidInput),
        ("cited", typed("retyped"), ErrorCode::TypeChangeReferenced),
        ("shared", typed("retyped"), ErrorCode::TypeChangeShared),
        ("taken", note("A note."), ErrorCode::ConceptIdCollision),
    ] {
        let rig = Rig::new("gecko_check_refusals");
        rig.write("p.md", &note("A note."));
        rig.sync().await.expect("the first sync");
        match what {
            "cited" => rig.cite("p").await,
            "shared" => rig.share("p").await,
            "taken" => rig.write("bundle.json", r#"{"name":"another"}"#),
            _ => {}
        }
        rig.write("p.md", &text);
        let told = envelope(what, rig.check().await);
        assert_eq!(told, envelope(what, rig.sync().await), "{what}");
        assert_eq!(told.code, code, "{what}");
    }
}

/// catches: a database made by a check, or a guess in the place of an error.
#[tokio::test(flavor = "multi_thread")]
async fn a_check_needs_a_database_with_the_schema() {
    let exists = async |name: &str| {
        let databases = shared().router(name).list_databases().await;
        databases.expect("databases").contains(&name.to_string())
    };
    let absent = Rig::new("gecko_check_absent");
    absent.write("p.md", &typed("A note."));
    let told = envelope("absent", absent.check().await);
    assert_eq!(told.code, ErrorCode::DatabaseNotFound);
    absent.write("p.md", &typed("bad"));
    let told = envelope("absent and malformed", absent.check().await);
    assert_eq!(told.code, ErrorCode::InvalidInput);
    assert!(!exists(absent.db.name()).await);

    let empty = Rig::new("gecko_check_empty");
    let mut router = shared().router(empty.db.name());
    router.ensure_database().await.expect("a database");
    let plain = Rig::new("gecko_check_plain");
    let plain_db = runtime(false).database(plain.db.name());
    plain_db.schema_init(None).await.expect("the schema");
    let (name, cleanup) = earlier_memory("gecko_check_earlier").await;
    let earlier = Rig::on(name, cleanup);
    for (what, rig, part) in [
        ("empty", &empty, "gecko schema-init --database"),
        ("without the extension's", &plain, "`test-note`"),
        ("earlier", &earlier, "gecko-ledger-import"),
    ] {
        rig.write("p.md", &typed("A note."));
        let told = envelope(what, rig.check().await);
        assert_eq!(told.code, ErrorCode::SchemaMissing, "{what}");
        assert!(told.message.contains(part), "{what}: {}", told.message);
    }
}
