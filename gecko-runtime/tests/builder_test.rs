//! A runtime assembled with [`GeckoRuntime::builder`] against live TypeDB
//! (`localhost:1729`): a registered extension's schema is synced and its imports
//! answer through the builder's bridge layer, the S3 scope gate refuses an
//! ungranted call before any layer sees it, a failing layer stops a run before its
//! script reaches an extension, a handle scoped with `with_actor` stamps and
//! writes as that actor, a layer's belief write has the authority of the run, and a call that
//! a layer answers is on the run's record. These are regression and smoke proofs of the builder's
//! unit tests. Each test uses a throwaway database; the real `gecko` database is
//! never reached.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use gecko_extension_api::{ExtensionCallback, GeckoExtension, HostImportDef};
use gecko_runtime::config::ExtSel;
use gecko_runtime::{
    ActorName, ConceptValue, GeckoConfig, GeckoRuntime, QueryOpts, QueryPayload, RunOpts,
    RuntimeError,
};
use serde_json::{Value, json};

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
    GeckoRuntime::builder(cfg, conn(LIVE))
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
        "observe.md",
        "scopes: [mem:observe]\n",
        r#"mem.observe("builder actor check")"#,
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
    let run = db
        .run_playbook("playbooks/ping", RunOpts::cli(false))
        .await
        .expect("run");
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
        .run_playbook("playbooks/ungranted", RunOpts::cli(false))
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
        .run_playbook("playbooks/ping", RunOpts::cli(false))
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
        .run_playbook("playbooks/observe", RunOpts::cli(false))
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

/// A runtime whose layer answers the calls to `layer`: `write` asserts a belief as cyber-gecko
/// and by `method`, and any other says so.
#[cfg(feature = "cyber")]
fn layered(method: Option<gecko_runtime::Method>) -> GeckoRuntime {
    use gecko_extension_api::ledger::Draft;

    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: vec!["cyber".to_string()],
        },
        ..config(None)
    };
    GeckoRuntime::builder(cfg, conn(LIVE))
        .with_bridge_layer(move |ctx, next| {
            let writer = (ctx.edge_writer_for)("cyber-gecko")?;
            let run_ctx = ctx.run_ctx.clone();
            let layered: ExtensionCallback = Arc::new(move |ext, func, args| {
                if ext != "layer" {
                    return next(ext, func, args);
                }
                if func != "write" {
                    return Ok(json!({ "answered": func }));
                }
                let draft = Draft {
                    text: "a layer asserts this".to_string(),
                    method,
                    confidence: Some(0.9),
                    ..Draft::default()
                };
                let edge = gecko_extension_api::BeliefEdge {
                    relation: "alert-disposition".into(),
                    players: vec![("dispositioned-logic".into(), "playbooks/layer".into())],
                    attrs: vec![("detection-verdict".into(), "true-positive".into())],
                };
                let edges = [edge];
                let write = writer.assert_with_edges(&run_ctx, draft, &edges);
                tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(write))
                    .map(|id| json!({ "id": id.0 }))
                    .map_err(|e| e.to_string())
            });
            Ok(layered)
        })
        .build()
}

/// A bundle of one playbook, `playbooks/layer`, that runs `code`.
#[cfg(feature = "cyber")]
fn layer_bundle(dir: &std::path::Path, code: &str) -> std::path::PathBuf {
    let okf = dir.join("okf");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"layer-rig"}"#).unwrap();
    std::fs::write(
        okf.join("playbooks/layer.md"),
        format!(
            "---\ntype: playbook\ntitle: layer\nengine: quickjs\n\
             scopes: [layer:write, layer:look, mem:observations, mem:assert]\n---\n\n\
             # layer\n\n```javascript\n{code}\n```\n"
        ),
    )
    .unwrap();
    okf
}

/// catches: a layer whose belief write has more authority than its run: only a run a person
/// starts as their own may say what a person asserts.
#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread")]
async fn a_layer_edge_write_has_the_authority_of_its_run() {
    let rt = layered(Some(gecko_runtime::Method::HumanAssertion));
    let tmp = tempfile::tempdir().unwrap();
    let (db, _cleanup) = fresh(&rt, "gecko_builder_authority").await;
    let okf = layer_bundle(tmp.path(), r#"gecko.callExtension("layer", "write", {})"#);
    db.sync_okf(&okf).await.expect("sync");

    for opts in [RunOpts::cli(false), RunOpts::http(false), RunOpts::mcp()] {
        let refused = db.run_playbook("playbooks/layer", opts.clone()).await;
        let refused = refused.expect("run");
        let failure = refused.execution.failure();
        let message = &failure
            .unwrap_or_else(|| panic!("{opts:?} wrote it"))
            .message;
        assert!(message.contains("method"), "{opts:?}: {message}");
        let listed = db.belief_list(Default::default()).await.expect("list");
        assert!(listed.page.beliefs.is_empty(), "{opts:?}");
    }
    for (i, opts) in [RunOpts::cli(true), RunOpts::http(true)]
        .into_iter()
        .enumerate()
    {
        let written = db.run_playbook("playbooks/layer", opts).await.expect("run");
        assert!(written.execution.success(), "{written:?}");
        let run = db.run_detail(&written.run_id).await.expect("the run").run;
        assert_eq!(
            run.facts.actor_class,
            Some(gecko_runtime::ActorClass::Human)
        );
        let listed = db.belief_list(Default::default()).await.expect("list");
        assert_eq!(listed.page.beliefs.len(), i + 1);
    }
}

/// catches: a call that a layer answers left off the record, because the observer sits
/// inside the layer, or kept in a scratch the ledger does not read when a belief cites it.
#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread")]
async fn a_call_a_layer_answers_can_be_cited() {
    let rt = layered(None);
    let tmp = tempfile::tempdir().unwrap();
    let (db, _cleanup) = fresh(&rt, "gecko_builder_observed").await;
    let code = r#"gecko.callExtension("layer", "look", {});
const seen = mem.observations();
const b = mem.assert("the layer answered", seen.map((o) => o.id));
({ seen, belief: b.id })"#;
    db.sync_okf(&layer_bundle(tmp.path(), code))
        .await
        .expect("sync");
    let run = db
        .run_playbook("playbooks/layer", RunOpts::mcp())
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
    let output = &run.execution.output;
    let seen = output["seen"].as_array().expect("a list");
    assert_eq!(seen.len(), 1, "{output}");
    assert_eq!(
        (&seen[0]["extension"], &seen[0]["function"]),
        (&json!("layer"), &json!("look"))
    );
    let belief = output["belief"].as_str().expect("an id");
    let card = db.belief_card(belief).await.expect("card").card;
    assert_eq!(card.row.row.method, gecko_runtime::Method::ExternalTool);
    assert_eq!(card.row.supported, Some(true));
}
