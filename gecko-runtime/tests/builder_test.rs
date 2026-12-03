//! A runtime assembled with [`GeckoRuntime::builder`] against live TypeDB
//! (`localhost:1729`): a registered extension's schema is synced and its imports
//! answer through the builder's bridge layer, the S3 scope gate refuses an
//! ungranted call before any layer sees it, a failing layer stops a run before its
//! script reaches an extension, a handle scoped with `with_actor` stamps and
//! writes as that actor, and a layer's belief write is held to the handle's write
//! policy. These are regression and smoke proofs of the builder's
//! unit tests. Each test uses a throwaway database; the real `gecko` database is
//! never reached.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_extension_api::{ExtensionCallback, GeckoExtension, HostImportDef};
use gecko_runtime::config::ExtSel;
use gecko_runtime::{
    ActorName, ConceptValue, ConnectionOpts, GeckoConfig, GeckoRuntime, QueryOpts, QueryPayload,
    RuntimeError,
};
use serde_json::{Value, json};

const LIVE: &str = "127.0.0.1:1729";

/// A database name no other test run uses.
fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

/// Deletes the database `0` when dropped, so a failing test leaves none behind.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        // A fresh runtime on its own thread: this may drop inside a test runtime.
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let conn = Arc::new(SharedConnection::new(DbConfig {
                    address: LIVE.to_string(),
                    database: String::new(),
                    username: "admin".to_string(),
                    password: "password".to_string(),
                    tls: TlsMode::Disabled,
                }));
                let _ = conn.router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

/// An extension with one host import, `ping`, counting the calls it answers.
struct Probe(Arc<AtomicUsize>);

impl GeckoExtension for Probe {
    fn name(&self) -> &str {
        "probe-ext"
    }

    fn schema(&self) -> &str {
        "define\n  entity probe-thing @doc(\"A test entity of the probe extension.\");"
    }

    fn host_imports(&self) -> Vec<HostImportDef> {
        vec![HostImportDef {
            name: "ping".to_string(),
            description: "Answers a ping".to_string(),
        }]
    }

    fn call_import(&self, name: &str, _args: &Value) -> Result<Value, String> {
        match name {
            "ping" => {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(json!({"pong": true}))
            }
            other => Err(format!("probe-ext exposes no import '{other}'")),
        }
    }
}

/// A builder on the live server with `probe` registered and enabled, the probe
/// counting its answered calls in `imports`.
fn probe_builder(imports: &Arc<AtomicUsize>) -> gecko_runtime::GeckoRuntimeBuilder {
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: vec!["probe".to_string()],
        },
        ..GeckoConfig::default()
    };
    let imports = Arc::clone(imports);
    GeckoRuntime::builder(
        cfg,
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
    .with_extension("probe", move || Box::new(Probe(Arc::clone(&imports))))
}

/// A runtime whose one layer counts every call it sees in `layer_calls`.
fn counted_runtime(imports: &Arc<AtomicUsize>, layer_calls: &Arc<AtomicUsize>) -> GeckoRuntime {
    let layer_calls = Arc::clone(layer_calls);
    probe_builder(imports)
        .with_bridge_layer(move |_ctx, next| {
            let layer_calls = Arc::clone(&layer_calls);
            let counted: ExtensionCallback = Arc::new(move |ext, func, args| {
                layer_calls.fetch_add(1, Ordering::SeqCst);
                next(ext, func, args)
            });
            Ok(counted)
        })
        .build()
}

/// Writes the rig's OKF bundle under `dir` and returns its path.
fn bundle(dir: &std::path::Path) -> std::path::PathBuf {
    let okf = dir.join("okf");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"builder-rig"}"#).unwrap();
    let playbook = |file: &str, scopes: &str, code: &str| {
        std::fs::write(
            okf.join("playbooks").join(file),
            format!(
                "---\ntype: playbook\ntitle: {file}\nengine: quickjs\n{scopes}---\n\n# {file}\n\n\
                 ```javascript\n{code}\n```\n"
            ),
        )
        .unwrap();
    };
    playbook(
        "ping.md",
        "scopes: [probe-ext:ping]\n",
        r#"gecko.callExtension("probe-ext", "ping", {})"#,
    );
    playbook(
        "ungranted.md",
        "",
        r#"try { gecko.callExtension("probe-ext", "ping", {}); ({ called: true }) } catch (e) { ({ refused: String(e) }) }"#,
    );
    playbook(
        "remember.md",
        "scopes: [mem:remember]\n",
        r#"mem.remember("builder actor check")"#,
    );
    okf
}

#[tokio::test(flavor = "multi_thread")]
async fn a_registered_extension_syncs_and_answers_through_its_layer() {
    let tmp = tempfile::tempdir().unwrap();
    let (imports, layer_calls) = (Arc::default(), Arc::default());
    let rt = counted_runtime(&imports, &layer_calls);
    let name = unique("gecko_builder_ext");
    let _cleanup = Cleanup(name.clone());
    let db = rt.database(&name);

    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let run = db.run_playbook("playbooks/ping", None).await.expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert_eq!(run.execution.output, json!({"pong": true}));
    assert!(run.extensions.contains(&"probe-ext".to_string()), "{run:?}");
    assert_eq!(layer_calls.load(Ordering::SeqCst), 1);
    assert_eq!(imports.load(Ordering::SeqCst), 1);

    db.query("match $t isa probe-thing; select $t;", QueryOpts::default())
        .await
        .expect("the extension's type was defined by the sync");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_ungranted_call_is_refused_before_any_layer_runs() {
    let tmp = tempfile::tempdir().unwrap();
    let (imports, layer_calls) = (Arc::default(), Arc::default());
    let rt = counted_runtime(&imports, &layer_calls);
    let name = unique("gecko_builder_s3");
    let _cleanup = Cleanup(name.clone());
    let db = rt.database(&name);

    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let run = db
        .run_playbook("playbooks/ungranted", None)
        .await
        .expect("run");
    assert!(
        run.execution.output.get("refused").is_some(),
        "{:?}",
        run.execution.output
    );
    assert_eq!(layer_calls.load(Ordering::SeqCst), 0);
    assert_eq!(imports.load(Ordering::SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_layer_fails_the_run_before_it_starts() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_builder_fail");
    let _cleanup = Cleanup(name.clone());
    let (imports, layer_calls): (Arc<AtomicUsize>, Arc<AtomicUsize>) =
        (Arc::default(), Arc::default());
    counted_runtime(&imports, &layer_calls)
        .database(&name)
        .sync_okf(&bundle(tmp.path()))
        .await
        .expect("sync");

    let refused_imports: Arc<AtomicUsize> = Arc::default();
    let refusing = probe_builder(&refused_imports)
        .with_bridge_layer(|_ctx, _next| Err(RuntimeError::config_message(None, "layer refused")))
        .build();
    match refusing
        .database(&name)
        .run_playbook("playbooks/ping", None)
        .await
    {
        Err(RuntimeError::Config { message, .. }) => {
            assert!(message.contains("layer refused"), "{message}");
        }
        other => panic!("expected the layer's Config error, got {other:?}"),
    }
    assert_eq!(
        refused_imports.load(Ordering::SeqCst),
        0,
        "the script never reached the extension"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_with_actor_run_is_stamped_and_written_as_that_actor() {
    let tmp = tempfile::tempdir().unwrap();
    let (imports, layer_calls) = (Arc::default(), Arc::default());
    let rt = counted_runtime(&imports, &layer_calls);
    let name = unique("gecko_builder_actor");
    let _cleanup = Cleanup(name.clone());
    let db = rt.database(&name);

    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let actor = ActorName::try_from("human:builder".to_string()).unwrap();
    let run = db
        .with_actor(actor)
        .run_playbook("playbooks/remember", None)
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
    assert_eq!(run.actor, "human:builder");

    let agents = db
        .query(
            "match $a isa agent, has agent-id $id; select $id;",
            QueryOpts::default(),
        )
        .await
        .expect("query");
    let QueryPayload::Rows { rows } = agents.payload else {
        panic!("expected rows, got {:?}", agents.payload);
    };
    let written = rows.iter().any(|row| {
        matches!(
            row.get("id"),
            Some(ConceptValue::Attribute { value, .. }) if value == "human:builder"
        )
    });
    assert!(written, "{rows:?}");
}

/// A custom layer's belief write through `edge_writer_for` is held to the handle's
/// write policy: an agent handle refuses a human assertion, an unscoped one writes it.
#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread")]
async fn a_layer_edge_write_is_held_to_the_handle_policy() {
    use gecko_extension_api::{ActorId, BeliefDraft, DerivationMethod, Visibility};
    use gecko_runtime::WritePolicy;

    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: vec!["cyber".to_string()],
        },
        ..GeckoConfig::default()
    };
    let rt = GeckoRuntime::builder(
        cfg,
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
    .with_bridge_layer(|ctx, next| {
        let writer = (ctx.edge_writer_for)("cyber-gecko")?;
        let run_ctx = ctx.run_ctx.clone();
        let layered: ExtensionCallback = Arc::new(move |ext, func, args| {
            if ext != "layer" {
                return next(ext, func, args);
            }
            let draft = BeliefDraft {
                text: "a layer asserts this".to_string(),
                owner: ActorId::new(run_ctx.actor.as_str()),
                visibility: Visibility::Private,
                confidence: Some(0.9),
                entrenchment: None,
                valid_from: None,
                valid_to: None,
            };
            let write = writer.assert_belief_with_edges(
                &run_ctx,
                draft,
                &[],
                DerivationMethod::HumanAssertion,
                &[],
            );
            tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(write))
                .map(|id| json!({ "id": id.0 }))
                .map_err(|e| e.to_string())
        });
        Ok(layered)
    })
    .build();

    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_builder_policy");
    let _cleanup = Cleanup(name.clone());
    let db = rt.database(&name);
    db.schema_init(None).await.expect("schema with cyber");
    let okf = tmp.path().join("okf");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"policy-rig"}"#).unwrap();
    std::fs::write(
        okf.join("playbooks/layer.md"),
        "---\ntype: playbook\ntitle: layer\nengine: quickjs\nscopes: [layer:write]\n---\n\n\
         # layer\n\n```javascript\ngecko.callExtension(\"layer\", \"write\", {})\n```\n",
    )
    .unwrap();
    db.sync_okf(&okf).await.expect("sync");

    let refused = db
        .with_write_policy(WritePolicy::Agent)
        .run_playbook("playbooks/layer", None)
        .await
        .expect("run");
    assert!(!refused.execution.success(), "{refused:?}");
    let message = &refused.execution.failure().expect("a failure").message;
    assert!(message.contains("entrenchment violation"), "{message}");
    let listed = db
        .belief_list(gecko_runtime::BeliefListOpts::default())
        .await
        .expect("list");
    assert!(listed.page.beliefs.is_empty(), "{:?}", listed.page.beliefs);

    let written = db.run_playbook("playbooks/layer", None).await.expect("run");
    assert!(written.execution.success(), "{written:?}");
}
