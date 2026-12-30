//! Editing a playbook's file against live TypeDB (`localhost:1729`) and real directories: what a
//! preview says and a sync then does, and what a save refuses. Each test uses a throwaway
//! database and a bundle `rig` of its own.
#![cfg(unix)]

mod common;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use common::{Cleanup, LIVE, assert, conn, person, schema_of, shared, unique};
use gecko_extension_api::okf::{OkfBundle, OkfConcept};
use gecko_extension_api::{
    DocumentCheck, EpistemicError, GeckoExtension, GraphReader, HostImportDef, TypedDocument,
};
use gecko_runtime::config::ExtSel;
use gecko_runtime::policy::{AllowedRoots, EditableRoots};
use gecko_runtime::{
    Database, ErrorEnvelope, FileEdit, FilePreview, GeckoConfig, GeckoRuntime, OwnerFiles,
    PermissionReason, RuntimeError, SyncForecast,
};
use serde_json::{Value, json};

/// Types `type: test-note`, and refuses what a word of its text says: `bad` in the file alone,
/// `absent` in the check against the graph, and `nothing` there too, for the bundle as a whole.
/// With `typeless` that check reads a type that the database lacks.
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
        let has = |c: &&OkfConcept, word| c.type_hint.is_some() && c.body.contains(word);
        let concepts = bundle.concepts.iter();
        if concepts.clone().any(|c| has(&c, "typeless")) {
            return Err(EpistemicError::SchemaMismatch {
                label: Some("test-thing".into()),
                message: "no type `test-thing`".into(),
            });
        }
        let mut refusals: Vec<String> = concepts
            .clone()
            .filter(|c| has(c, "absent"))
            .map(|c| format!("{}: absent", c.source_path))
            .collect();
        if concepts.clone().any(|c| has(&c, "nothing")) {
            refusals.push("the database holds nothing".into());
        }
        Ok(DocumentCheck {
            refusals,
            warnings: vec![],
        })
    }
}

/// A person's computer: a bundle `rig` in an editable directory, and a database.
struct Desk {
    tmp: tempfile::TempDir,
    root: PathBuf,
    roots: EditableRoots,
    db: Database,
    _cleanup: Cleanup,
}

/// A playbook of the scopes `scopes` whose program is `code`.
fn playbook(scopes: &str, code: &str) -> String {
    typed("playbook", scopes, code)
}

fn typed(ty: &str, scopes: &str, code: &str) -> String {
    format!(
        "---\ntype: {ty}\ntitle: P\nengine: quickjs\nscopes: [{scopes}]\n---\n\n\
         ```javascript\n{code}\n```\n"
    )
}

const NOTE: &str = "---\ntype: Note\ntitle: N\n---\n\nA note.\n";
const BROKEN: &str = "---\ntype: playbook\nengine: cobol\n---\n";

impl Desk {
    fn new(prefix: &str) -> Desk {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap().join("mine");
        std::fs::create_dir(&root).unwrap();
        let allowed = AllowedRoots::new("allowed", std::slice::from_ref(&root)).unwrap();
        let roots = EditableRoots::new("editable", std::slice::from_ref(&root), &allowed).unwrap();
        let name = unique(prefix);
        let cfg = GeckoConfig {
            extensions: ExtSel {
                enabled: vec!["notes".to_string()],
            },
            ..GeckoConfig::default()
        };
        let db = GeckoRuntime::builder(cfg, conn(LIVE))
            .with_extension("notes", || Box::new(Notes))
            .with_owner_files(OwnerFiles::Files {
                config: tmp.path().join("gecko.toml"),
                dir: Ok(tmp.path().join("own")),
            })
            .build()
            .database(&name);
        let desk = Desk {
            tmp,
            root,
            roots,
            db,
            _cleanup: Cleanup(name),
        };
        desk.write("bundle.json", r#"{"name":"rig"}"#);
        desk
    }

    /// The path of `file` in the bundle.
    fn at(&self, file: &str) -> PathBuf {
        self.root.join("rig").join(file)
    }

    fn write(&self, file: &str, text: &str) {
        std::fs::create_dir_all(self.at(file).parent().unwrap()).unwrap();
        std::fs::write(self.at(file), text).unwrap();
    }

    fn remove(&self, file: &str) {
        std::fs::remove_file(self.at(file)).unwrap();
    }

    async fn sync(&self) {
        self.try_sync().await.expect("sync");
    }

    async fn try_sync(&self) -> Result<(), RuntimeError> {
        self.db.sync_okf(&self.root.join("rig")).await.map(drop)
    }

    /// An edit of the file of `id` as it is now, or a new one when it is not there.
    async fn edit(&self, id: &str, text: &str) -> FileEdit {
        let read = self.db.concept_file(&self.roots, "rig", id).await;
        let revision = match read {
            Ok(file) => Some(file.revision),
            Err(RuntimeError::NotFound { .. }) => None,
            Err(e) => panic!("{id}: {e:?}"),
        };
        FileEdit {
            bundle: "rig".into(),
            concept_id: id.into(),
            text: text.into(),
            revision,
        }
    }

    async fn preview(&self, id: &str, text: &str) -> FilePreview {
        let edit = self.edit(id, text).await;
        let preview = self.db.preview_file(&self.roots, &edit).await;
        preview.unwrap_or_else(|e| panic!("{id}: {e:?}"))
    }

    async fn save(&self, id: &str, text: &str) {
        let edit = self.edit(id, text).await;
        let saved = self.db.save_file(&self.roots, &edit).await;
        saved.unwrap_or_else(|e| panic!("{id}: {e:?}"));
    }

    /// Both answers to `edit`, which must be the same refusal, with nothing written.
    async fn refused(&self, what: &str, edit: &FileEdit) -> ErrorEnvelope {
        let there = || {
            let file = self.at(&format!("{}.md", edit.concept_id));
            (std::fs::read(file).ok(), self.entries())
        };
        let before = there();
        let previewed = match self.db.preview_file(&self.roots, edit).await {
            Err(e) => e.to_envelope(),
            Ok(it) => panic!("{what}: previewed {it:?}"),
        };
        let saved = match self.db.save_file(&self.roots, edit).await {
            Err(e) => e.to_envelope(),
            Ok(it) => panic!("{what}: saved {it:?}"),
        };
        assert_eq!(previewed, saved, "{what}");
        assert_eq!(there(), before, "{what}");
        saved
    }

    /// Every path in the bundle.
    fn entries(&self) -> Vec<PathBuf> {
        fn walk(dir: PathBuf, found: &mut Vec<PathBuf>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    walk(path.clone(), found);
                }
                found.push(path);
            }
        }
        let mut found = Vec::new();
        walk(self.root.join("rig"), &mut found);
        found.sort();
        found
    }

    /// Runs `queries` as one write.
    async fn raw(&self, queries: &[&str]) {
        let mut router = shared().router(self.db.name());
        let tx = router.begin_write().await.expect("begin write");
        for query in queries {
            tx.query(*query).await.expect("raw write");
        }
        tx.commit().await.expect("commit");
    }

    /// Links the belief `belief` to the concept `id` it came from, which a sync then keeps.
    async fn source(&self, belief: &str, id: &str) {
        let insert = format!(
            r#"match $b isa belief, has concept-id "{belief}"; $c isa concept, has concept-id "{id}";
               insert source-link (memory: $b, origin: $c);"#
        );
        self.raw(&[&insert]).await;
    }

    /// Records the bundle `name` at `path`, which a sync did not do.
    async fn record(&self, name: &str, path: &str) {
        let insert =
            format!(r#"insert $b isa bundle, has bundle-name "{name}", has bundle-path "{path}";"#);
        self.raw(&[&insert]).await;
    }
}

fn refusal(preview: &FilePreview) -> (Option<bool>, &str) {
    match &preview.forecast {
        SyncForecast::Refused { message, this_file } => (*this_file, message),
        other => panic!("not refused: {other:?}"),
    }
}

/// The lists of a known forecast: added, updated, removed, each id with whether it is a playbook.
fn lists(preview: &FilePreview) -> [Vec<(&str, bool)>; 3] {
    match &preview.forecast {
        SyncForecast::Known {
            added,
            updated,
            removed,
            more: 0,
        } => [added, updated, removed]
            .map(|list| list.iter().map(|c| (c.id.as_str(), c.playbook)).collect()),
        other => panic!("not known: {other:?}"),
    }
}

/// catches: a dialog that says off for what will be on, or on for what will be off.
#[tokio::test(flavor = "multi_thread")]
async fn the_preview_says_what_get_playbook_says_later() {
    let desk = Desk::new("gecko_editor_permissions");
    std::fs::write(
        desk.tmp.path().join("gecko.toml"),
        "[connection.web]\nurl = \"https://a.example/\"\n",
    )
    .unwrap();
    let first = playbook("http:web, mem:recall", "1");
    desk.write("playbooks/p.md", &first);
    desk.sync().await;
    let set = async |scope: &str, on: bool| {
        let shown = desk
            .db
            .playbook("playbooks/p")
            .await
            .expect("open")
            .permissions;
        let review = shown.into_iter().find(|p| p.scope == scope).unwrap().review;
        let set = desk
            .db
            .set_playbook_permission("playbooks/p", scope, on, review.as_deref());
        set.await.expect("set");
    };
    set("http:web", true).await;
    set("mem:recall", false).await;

    let (on, off) = ((true, None), (false, None));
    let changed = (false, Some(PermissionReason::Changed));
    for (what, text, expected) in [
        (
            "a new scope, and the program changed",
            playbook("mem:recall, http:web, mem:assert, mem:recall", "2"),
            vec![
                ("http:web", changed),
                ("mem:assert", on),
                ("mem:recall", off),
            ],
        ),
        (
            "the approved text again",
            first,
            vec![("http:web", on), ("mem:recall", off)],
        ),
    ] {
        let previewed = desk.preview("playbooks/p", &text).await.permissions;
        desk.save("playbooks/p", &text).await;
        desk.sync().await;
        let later = desk.db.playbook("playbooks/p").await.expect("open");
        let previewed: Vec<_> = previewed
            .iter()
            .map(|p| (p.scope.as_str(), (p.allowed, p.reason)))
            .collect();
        let later: Vec<_> = later
            .permissions
            .iter()
            .map(|p| (p.scope.as_str(), (p.allowed, p.reason)))
            .collect();
        assert_eq!(previewed, expected, "{what}");
        assert_eq!(later, expected, "{what}");
    }
}

/// catches: an edit that stops every sync shown as somebody else's fault, or the other way round;
/// a repair that is not let through.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_sync_says_whether_it_is_for_this_file() {
    let desk = Desk::new("gecko_editor_refused");
    let mine = playbook("", "1");
    desk.write("p.md", &mine);
    desk.write("q.md", NOTE);
    desk.sync().await;
    let me = person(&desk.db, "eve");
    desk.source(&assert(&me, "p is good", &[]).await, "p").await;
    desk.raw(&[r#"insert $b isa bundle, has bundle-name "other";
                  $c isa concept, has concept-id "taken";
                  $r isa containment, links (container: $b, member: $c);"#])
        .await;

    // (what, another file, the text of this one, whether it is this file's fault, the words)
    let note = |word: &str| typed("test-note", "", word);
    for (what, file, other, text, this_file, words) in [
        (
            "another is broken",
            "q.md",
            BROKEN,
            &mine,
            Some(false),
            "q.md",
        ),
        (
            "another has a taken id",
            "taken.md",
            NOTE,
            &mine,
            Some(false),
            "taken",
        ),
        (
            "another is refused by itself",
            "q.md",
            &*note("bad"),
            &mine,
            Some(false),
            "q.md: bad",
        ),
        (
            "another is refused by the graph",
            "q.md",
            &*note("absent"),
            &mine,
            Some(false),
            "absent",
        ),
        (
            "the whole bundle is refused",
            "q.md",
            &*note("nothing"),
            &mine,
            None,
            "nothing",
        ),
        (
            "this one's type cannot change",
            "q.md",
            NOTE,
            &note("1"),
            Some(true),
            "p",
        ),
        (
            "this one is refused by the graph",
            "q.md",
            NOTE,
            &note("absent"),
            Some(true),
            "p.md",
        ),
    ] {
        desk.write(file, other);
        let preview = desk.preview("p", text).await;
        let (found, message) = refusal(&preview);
        assert_eq!(found, this_file, "{what}: {message}");
        assert!(message.contains(words), "{what}: {message}");
        assert!(!message.contains("/mine/"), "{what}: {message}");
        desk.write("q.md", NOTE);
        let _ = std::fs::remove_file(desk.at("taken.md"));
    }

    // What is odd about this text is said once, whether the sync would go through or not.
    let odd = typed("test-note", "", "\"odd\"");
    for other in [NOTE, BROKEN] {
        desk.write("q.md", other);
        assert_eq!(desk.preview("new", &odd).await.warnings, ["new.md: odd"]);
    }
    desk.write("q.md", NOTE);

    // Only this file is broken, and the text repairs it.
    desk.write("p.md", BROKEN);
    let preview = desk.preview("p", &playbook("", "2")).await;
    assert_eq!(lists(&preview), [vec![], vec![], vec![]]);
}

/// catches: a schema that a sync would add shown as one that stops it; a failed read shown as
/// "not known".
#[tokio::test(flavor = "multi_thread")]
async fn a_schema_that_a_sync_would_add_to_is_not_known() {
    let mine = playbook("", "1");
    let without = async |what: &str, prepared: Desk, text: &str, lacks: &str| {
        let preview = prepared.preview("p", text).await;
        match preview.forecast {
            SyncForecast::Unknown { message } => {
                assert!(message.contains(&format!("`{lacks}`")), "{what}: {message}");
            }
            other => panic!("{what}: {other:?}"),
        }
    };
    let recorded = async |desk: &Desk| {
        desk.write("p.md", &mine);
        let path = desk.root.join("rig");
        desk.record("rig", path.to_str().unwrap()).await;
    };

    let desk = Desk::new("gecko_editor_core");
    let mut router = shared().router(desk.db.name());
    router.ensure_database().await.expect("a database");
    router
        .apply_schema(gecko_engine::db::CORE_SCHEMA)
        .await
        .expect("the core schema");
    recorded(&desk).await;
    without("no ledger", desk, &mine, "memory-item").await;

    let desk = Desk::new("gecko_editor_retired");
    desk.db.schema_init(None).await.expect("schema");
    let undefine = "undefine owns retired-at from concept; retired-at;";
    let mut router = shared().router(desk.db.name());
    router.apply_schema(undefine).await.expect("undefine");
    recorded(&desk).await;
    without("no retired-at", desk, &mine, "retired-at").await;

    let desk = Desk::new("gecko_editor_ext");
    GeckoRuntime::new(GeckoConfig::default(), conn(LIVE))
        .database(desk.db.name())
        .schema_init(None)
        .await
        .expect("schema");
    recorded(&desk).await;
    let text = typed("test-note", "", "1");
    without("no type of the extension", desk, &text, "test-note").await;

    let desk = Desk::new("gecko_editor_check");
    desk.write("p.md", &mine);
    desk.sync().await;
    let text = typed("test-note", "", "typeless");
    without("no type that a check reads", desk, &text, "test-thing").await;

    // The earlier memory is refused for good.
    let desk = Desk::new("gecko_editor_earlier");
    let mut router = shared().router(desk.db.name());
    router.ensure_database().await.expect("a database");
    for schema in [
        gecko_engine::db::CORE_SCHEMA,
        include_str!("../../core/gecko-ledger-import/tests/fixtures/earlier_memory.tql"),
    ] {
        router.apply_schema(schema).await.expect("a schema");
    }
    recorded(&desk).await;
    let preview = desk.preview("p", &mine).await;
    let (this_file, message) = refusal(&preview);
    assert_eq!(this_file, None);
    assert!(message.contains("gecko-ledger-import"), "{message}");
}

/// catches: a removal the person is not told of; a colleague's playbook not marked; this file, or
/// one retired long ago, told as news.
#[tokio::test(flavor = "multi_thread")]
async fn the_forecast_lists_what_the_person_did_not_touch() {
    let desk = Desk::new("gecko_editor_lists");
    let code = playbook("", "1");
    for (file, text) in [
        ("p.md", &*code),
        ("changed.md", NOTE),
        ("retyped.md", &code),
        ("dropped.md", &code),
        ("cited.md", NOTE),
        ("shared.md", NOTE),
        ("long-gone.md", NOTE),
    ] {
        desk.write(file, text);
    }
    desk.sync().await;
    let me = person(&desk.db, "eve");
    for id in ["cited", "long-gone"] {
        desk.source(&assert(&me, id, &[]).await, id).await;
    }
    desk.raw(&[r#"match $c isa concept, has concept-id "shared";
           insert $b isa bundle, has bundle-name "other";
                  $r isa containment, links (container: $b, member: $c);"#])
        .await;
    desk.remove("long-gone.md");
    desk.sync().await;

    desk.write("new.md", &code);
    desk.write("changed.md", &NOTE.replace("A note", "Another note"));
    desk.write("retyped.md", &typed("test-note", "", "1"));
    for file in ["dropped.md", "cited.md", "shared.md"] {
        desk.remove(file);
    }
    let preview = desk.preview("p", &playbook("", "2")).await;
    assert_eq!(
        lists(&preview),
        [
            vec![("new", true)],
            vec![("changed", false), ("retyped", true)],
            vec![("cited", false), ("dropped", true), ("shared", false)],
        ]
    );
}

/// catches: a schema applied, or a file made, by looking.
#[tokio::test(flavor = "multi_thread")]
async fn a_preview_writes_nothing() {
    let desk = Desk::new("gecko_editor_reads");
    desk.write("p.md", &playbook("", "1"));
    desk.sync().await;
    desk.write("q.md", NOTE);
    let state = async || {
        (
            std::fs::read(desk.at("p.md")).unwrap(),
            desk.entries(),
            schema_of(desk.db.name()).await,
            desk.db.watermark().await.expect("watermark"),
        )
    };
    let before = state().await;
    desk.preview("p", &playbook("mem:recall", "2")).await;
    desk.preview("new", &playbook("", "3")).await;
    assert_eq!(state().await, before);
}

/// catches: telling whoever wrote the database what is on this disk.
#[tokio::test(flavor = "multi_thread")]
async fn a_path_outside_is_not_looked_at() {
    let desk = Desk::new("gecko_editor_outside");
    desk.write("p.md", &playbook("", "1"));
    desk.sync().await;
    let outside = desk.root.parent().unwrap().join("out");
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(outside.join("bundle.json"), r#"{"name":"there"}"#).unwrap();
    std::fs::write(outside.join("p.md"), playbook("", "1")).unwrap();
    desk.record("there", outside.to_str().unwrap()).await;
    desk.record("nowhere", "/no/such/place").await;

    let listed = desk.db.editable_bundles(&desk.roots).await.expect("list");
    let reason = |name: &str| {
        let bundle = listed.bundles.iter().find(|b| b.name == name).unwrap();
        assert_eq!((&bundle.path, &bundle.folders), (&None, &None), "{name}");
        bundle.reason.clone().expect("a reason")
    };
    assert_eq!(reason("there"), reason("nowhere"));
    let read = async |name: &str| {
        let read = desk.db.concept_file(&desk.roots, name, "p").await;
        let mut refused = read.expect_err("refused").to_envelope();
        refused.message = refused.message.replace(name, "<name>");
        refused
    };
    let there = read("there").await;
    assert_eq!(there.field.as_deref(), Some("bundle"));
    assert_eq!(there, read("nowhere").await);
}

/// catches: what a link leads to parsed and told, when it took the bundle's place meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_bundle_that_is_replaced_during_the_parse_is_not_told_of() {
    let desk = Desk::new("gecko_editor_swapped");
    let text = playbook("", "1");
    desk.write("p.md", &text);
    desk.sync().await;
    let edit = desk.edit("p", &text).await;
    let (rig, moved) = (desk.root.join("rig"), desk.root.join("moved"));
    let swap = || {
        std::fs::rename(&rig, &moved).unwrap();
        std::os::unix::fs::symlink(desk.tmp.path(), &rig).unwrap();
    };
    let preview = desk.db.preview_file_with(&desk.roots, &edit, swap).await;
    let refused = preview.expect_err("replaced").to_envelope();
    assert_eq!(refused.field.as_deref(), Some("bundle"), "{refused:?}");
}

/// catches: a database without a schema told as a broken query.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_without_a_schema_says_so() {
    let desk = Desk::new("gecko_editor_empty");
    let mut router = shared().router(desk.db.name());
    router.ensure_database().await.expect("a database");
    let listed = desk.db.editable_bundles(&desk.roots).await;
    let code = listed.expect_err("no schema").to_envelope().code;
    assert_eq!(code.to_string(), "SCHEMA_MISSING");
}

/// catches: somebody else's change shown as one's own.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_differed_already() {
    let desk = Desk::new("gecko_editor_synced");
    let mine = playbook("", "1");
    let cites = mine.replace("title: P", "title: P\nsources:\n  - resource: /later.md");
    desk.write("p.md", &mine);
    desk.write("cites.md", &cites);
    desk.sync().await;
    let edited = playbook("", "9");
    let synced = async |id: &str| desk.preview(id, &edited).await.file_synced;

    assert_eq!(synced("p").await, Some(true));
    assert_eq!(
        synced("new").await,
        Some(true),
        "neither on disk nor stored"
    );
    desk.write("p.md", &playbook("", "2"));
    assert_eq!(synced("p").await, Some(false), "changed on disk");
    desk.sync().await;
    assert_eq!(synced("p").await, Some(true), "synced since");
    desk.write("later.md", NOTE);
    assert_eq!(
        synced("cites").await,
        Some(false),
        "its link leads elsewhere"
    );
    desk.write("n.md", &typed("test-note", "", "1"));
    let untyped = GeckoRuntime::new(GeckoConfig::default(), conn(LIVE)).database(desk.db.name());
    let path = desk.root.join("rig");
    untyped.sync_okf(&path).await.expect("sync");
    assert_eq!(synced("n").await, Some(false), "the extension came later");
    desk.write("p.md", BROKEN);
    assert_eq!(synced("p").await, Some(false), "broken on disk");
    assert_eq!(synced("cites").await, None, "another is broken");
    desk.remove("p.md");
    assert_eq!(synced("p").await, Some(false), "gone from the disk");
}

/// catches: a dialog that offers a save which is then refused.
#[tokio::test(flavor = "multi_thread")]
async fn the_save_and_the_preview_refuse_the_same() {
    let desk = Desk::new("gecko_editor_same");
    let good = playbook("", "1");
    desk.write("p.md", &good);
    desk.write("locked.md", &good);
    desk.sync().await;
    desk.raw(&[
        r#"insert $b isa bundle, has bundle-name "other";
                  $c isa concept, has concept-id "taken";
                  $r isa containment, links (container: $b, member: $c);"#,
        r#"insert $c isa concept, has concept-id "loose";"#,
    ])
    .await;

    let belief = assert(&person(&desk.db, "eve"), "it holds", &[]).await;
    std::fs::create_dir_all(desk.at("mem/bel")).unwrap();

    let p = desk.edit("p", &good).await;
    let long = format!("{good}{}", "x".repeat(512 * 1024));
    for (what, text, words) in [
        ("an engine", &*good.replace("quickjs", "cobol"), "cobol"),
        ("scopes", &good.replace("[]", "[7]"), "scope"),
        ("no type", &good.replace("type: playbook\n", ""), "type"),
        ("no frontmatter", "just words", "frontmatter"),
        ("no program", NOTE, "engine"),
        (
            "an extension's",
            &typed("test-note", "", "bad"),
            "p.md: bad",
        ),
        ("too long", &long, "512 KiB"),
    ] {
        let edit = FileEdit {
            text: text.to_string(),
            ..p.clone()
        };
        let refused = desk.refused(what, &edit).await;
        assert_eq!(refused.code.to_string(), "INVALID_INPUT", "{what}");
        assert_eq!(
            refused.field.as_deref(),
            Some("text"),
            "{what}: {refused:?}"
        );
        assert!(refused.message.contains(words), "{what}: {refused:?}");
    }

    let locked = desk.edit("locked", &good).await;
    let read_only = std::fs::Permissions::from_mode(0o444);
    std::fs::set_permissions(desk.at("locked.md"), read_only).unwrap();
    let as_new = |id: &str| FileEdit {
        concept_id: id.into(),
        revision: None,
        ..p.clone()
    };
    let gone = FileEdit {
        concept_id: "gone".into(),
        ..p.clone()
    };
    let stale = FileEdit {
        revision: Some("0".repeat(64)),
        ..p.clone()
    };
    let mut cases = vec![
        ("a stale revision", stale, "FILE_CHANGED", None),
        ("a file that is gone", gone, "FILE_CHANGED", None),
        ("a file that is there", as_new("p"), "FILE_CHANGED", None),
        ("a hidden id", as_new(".p"), "INVALID_INPUT", Some("id")),
        (
            "a reserved id",
            as_new("Index"),
            "INVALID_INPUT",
            Some("id"),
        ),
        (
            "another bundle's id",
            as_new("taken"),
            "INVALID_INPUT",
            Some("id"),
        ),
        (
            "an id of no bundle",
            as_new("loose"),
            "INVALID_INPUT",
            Some("id"),
        ),
        (
            "a belief's id",
            as_new(&belief),
            "INVALID_INPUT",
            Some("id"),
        ),
        (
            "a name too long",
            as_new(&"x".repeat(253)),
            "INVALID_INPUT",
            Some("id"),
        ),
        (
            "no such bundle",
            FileEdit {
                bundle: "none".into(),
                ..p.clone()
            },
            "INVALID_INPUT",
            Some("bundle"),
        ),
    ];
    // root writes everywhere.
    if std::fs::OpenOptions::new()
        .append(true)
        .open(desk.at("locked.md"))
        .is_err()
    {
        cases.push(("a read-only file", locked, "INVALID_INPUT", Some("id")));
    }
    for (what, edit, code, field) in cases {
        let refused = desk.refused(what, &edit).await;
        assert_eq!(refused.code.to_string(), code, "{what}: {refused:?}");
        assert_eq!(refused.field.as_deref(), field, "{what}: {refused:?}");
    }

    // An id that this bundle still holds is its own to bring back.
    desk.remove("p.md");
    desk.save("p", &good).await;
    assert_eq!(std::fs::read_to_string(desk.at("p.md")).unwrap(), good);
}

/// catches: a person shut out of their own file by somebody else's.
#[tokio::test(flavor = "multi_thread")]
async fn a_save_does_not_need_the_rest() {
    let desk = Desk::new("gecko_editor_rest");
    desk.write("p.md", &playbook("", "1"));
    desk.sync().await;
    desk.write("q.md", BROKEN);
    let text = playbook("", "2");
    desk.save("p", &text).await;
    assert_eq!(std::fs::read_to_string(desk.at("p.md")).unwrap(), text);
    let failed = desk.try_sync().await.expect_err("the other is broken");
    assert!(failed.to_string().contains("q.md"), "{failed}");
}

/// catches: one odd bundle that hides all the others.
#[tokio::test(flavor = "multi_thread")]
async fn why_a_bundle_cannot_be_edited() {
    let desk = Desk::new("gecko_editor_bundles");
    desk.write("playbooks/p.md", &playbook("", "1"));
    desk.sync().await;
    let inside = |name: &str| desk.root.join(name).to_str().unwrap().to_string();
    std::fs::write(desk.root.join("attack.json"), "{}").unwrap();
    desk.record("gone", &inside("gone")).await;
    desk.record("attack", &inside("attack.json")).await;
    desk.record("sensors", "sensors").await;
    desk.raw(&[r#"insert $b isa bundle, has bundle-name "pathless";"#])
        .await;

    let listed = desk.db.editable_bundles(&desk.roots).await.expect("list");
    let bundles: BTreeMap<String, Value> = listed
        .bundles
        .into_iter()
        .map(|b| (b.name.clone(), serde_json::to_value(b).unwrap()))
        .collect();
    assert_eq!(
        bundles["rig"],
        json!({
            "name": "rig", "path": inside("rig"), "folders": ["", "playbooks"],
            "folders_truncated": false,
        })
    );
    for (name, words) in [
        ("gone", "no longer there"),
        ("attack", "no directory"),
        ("sensors", "editable_roots"),
        ("pathless", "editable_roots"),
    ] {
        let reason = bundles[name]["reason"].as_str().unwrap_or_default();
        assert!(reason.contains(words), "{name}: {:?}", bundles[name]);
    }
    assert_eq!(bundles.len(), 5);
}
