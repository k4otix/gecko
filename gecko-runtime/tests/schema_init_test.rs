//! `schema-init` over a live TypeDB (`localhost:1729`): a database holding an earlier
//! alpha schema that a shipped one cannot be applied over fails with the drop and
//! re-init hint, and a refusal on a database that held no schema does not; one that holds the
//! memory of an earlier version is refused untouched; and every schema apply leaves a ledger
//! that can be written to. Each test uses a throwaway database; the real `gecko` database is
//! never reached.

mod common;

use common::*;
use gecko_engine::db::CORE_SCHEMA;
use gecko_extension_api::{GeckoExtension, GraphStore, GraphWrite, HostImportDef};
use gecko_runtime::config::ExtSel;
use gecko_runtime::{ErrorCode, GeckoConfig, GeckoRuntime, RuntimeError, Surface};
use serde_json::Value;

const HINT: &str = "and run `gecko schema-init --database";

/// The shipped `episode` `@doc` opening, and an earlier text in its place.
const EPISODE_DOC: &str = "Something reported as having happened";
const EARLIER_EPISODE_DOC: &str = "An earlier alpha's episode";

/// The shipped `bundle` `@doc`, and an earlier text in its place.
const BUNDLE_DOC: &str = "An OKF documentation bundle synced into this database";
const EARLIER_BUNDLE_DOC: &str = "An earlier alpha's OKF bundle";

/// A database holding the shipped core schema and the ledger's with an earlier `episode`
/// `@doc`, which `define` refuses to change.
async fn earlier_ledger_db(prefix: &str) -> (String, Cleanup) {
    let ledger = gecko_ledger::SCHEMA;
    assert!(ledger.contains(EPISODE_DOC), "the shipped episode @doc");
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let mut router = shared().router(&name);
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    router
        .apply_schema(&ledger.replace(EPISODE_DOC, EARLIER_EPISODE_DOC))
        .await
        .expect("the earlier ledger schema applies");
    (name, cleanup)
}

/// An extension whose schema passes the belief-edge registry but that TypeDB refuses:
/// it owns an attribute no fragment defines.
struct RefusedExt;

impl GeckoExtension for RefusedExt {
    fn name(&self) -> &str {
        "refused-ext"
    }

    fn schema(&self) -> &str {
        "define\n  entity refused-thing @doc(\"A test entity.\"), owns no-such-attribute;"
    }

    fn host_imports(&self) -> Vec<HostImportDef> {
        vec![]
    }

    fn call_import(&self, name: &str, _args: &Value) -> Result<Value, String> {
        Err(format!("refused-ext exposes no import '{name}'"))
    }
}

/// A database holding the core schema with an earlier `bundle` `@doc`, which `define`
/// refuses to change.
async fn earlier_alpha_db(prefix: &str) -> (String, Cleanup) {
    assert!(CORE_SCHEMA.contains(BUNDLE_DOC), "the shipped bundle @doc");
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    shared()
        .router(&name)
        .apply_schema(&CORE_SCHEMA.replace(BUNDLE_DOC, EARLIER_BUNDLE_DOC))
        .await
        .expect("the earlier core schema applies");
    (name, cleanup)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_earlier_alpha_schema_fails_with_the_rebuild_hint() {
    let (name, _cleanup) = earlier_alpha_db("gecko_si_stale").await;
    let err = runtime(None)
        .database(&name)
        .schema_init(None)
        .await
        .expect_err("the shipped core cannot change the bundle @doc");
    assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
    assert!(err.to_string().contains(HINT), "{err}");
    assert!(
        err.to_string().contains(&format!("`gecko drop {name}`")),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_schema_failure_has_no_rebuild_hint() {
    let (name, _cleanup) = earlier_alpha_db("gecko_si_custom").await;
    let dir = tempfile::tempdir().unwrap();
    let custom = dir.path().join("core.tql");
    std::fs::write(&custom, CORE_SCHEMA).unwrap();
    let err = runtime(None)
        .database(&name)
        .schema_init(Some(&custom))
        .await
        .expect_err("the custom core cannot change the bundle @doc");
    assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
    assert!(!err.to_string().contains(HINT), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_database_initializes_twice() {
    let name = unique("gecko_si_fresh");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(None).database(&name);
    db.schema_init(None).await.expect("first schema-init");
    db.schema_init(None).await.expect("a re-run is idempotent");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_extension_schema_over_an_earlier_alpha_gets_the_hint() {
    let (name, _cleanup) = earlier_ledger_db("gecko_si_stale_mem").await;
    let err = runtime(None)
        .database(&name)
        .schema_init(None)
        .await
        .expect_err("the shipped ledger cannot change the episode @doc");
    assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
    assert!(err.to_string().contains("mem schema"), "{err}");
    assert!(err.to_string().contains(HINT), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_extension_schema_under_a_custom_core_gets_the_hint() {
    let (name, _cleanup) = earlier_ledger_db("gecko_si_stale_mem_custom").await;
    let dir = tempfile::tempdir().unwrap();
    let custom = dir.path().join("core.tql");
    std::fs::write(&custom, CORE_SCHEMA).unwrap();
    let err = runtime(None)
        .database(&name)
        .schema_init(Some(&custom))
        .await
        .expect_err("the shipped ledger cannot change the episode @doc");
    assert!(err.to_string().contains("mem schema"), "{err}");
    assert!(err.to_string().contains(HINT), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_extension_on_a_fresh_database_has_no_rebuild_hint() {
    let name = unique("gecko_si_fresh_refused");
    let _cleanup = Cleanup(name.clone());
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: vec!["refused".to_string()],
        },
        ..GeckoConfig::default()
    };
    let rt = GeckoRuntime::builder(cfg, conn(LIVE))
        .with_extension("refused", || Box::new(RefusedExt))
        .build();
    let err = rt
        .database(&name)
        .schema_init(None)
        .await
        .expect_err("TypeDB refuses an undefined attribute");
    assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
    assert!(err.to_string().contains("refused-ext schema"), "{err}");
    assert!(!err.to_string().contains(HINT), "{err}");
}

/// catches: a schema applied over the memory of an earlier version, or a bundle written
/// beside it, before anyone moved it: each entry must refuse and leave the database as it is.
/// Also a refusal that sends the caller back to `schema-init`, which has just refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_database_of_the_earlier_memory_is_refused_untouched() {
    let (name, _cleanup) = earlier_memory("gecko_si_earlier").await;
    let before = schema_of(&name).await;
    let tmp = tempfile::tempdir().unwrap();
    let okf = tmp.path().join("okf");
    std::fs::create_dir_all(okf.join("notes")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"over"}"#).unwrap();
    std::fs::write(
        okf.join("notes/a.md"),
        "---\ntype: note\ntitle: a\n---\n\n# a\n",
    )
    .unwrap();
    let custom = tmp.path().join("core.tql");
    std::fs::write(&custom, CORE_SCHEMA).unwrap();

    let db = runtime(None).database(&name);
    for (what, refused) in [
        ("schema-init", db.schema_init(None).await.err()),
        (
            "a custom schema-init",
            db.schema_init(Some(&custom)).await.err(),
        ),
        ("sync", db.sync_okf(&okf).await.err()),
    ] {
        let env = refused
            .unwrap_or_else(|| panic!("{what} went through"))
            .to_envelope();
        assert_eq!(env.code, ErrorCode::SchemaMissing, "{what}: {env:?}");
        assert_eq!(
            env.details,
            Some(serde_json::json!({
                "database": name, "label": "ledger-head", "earlier_memory": true
            })),
            "{what}"
        );
        let says = &env.message;
        assert!(says.contains("gecko-ledger-import"), "{what}: {says}");
        assert!(!says.contains("schema-init"), "{what}: {says}");
    }
    assert_eq!(schema_of(&name).await, before);
    assert_eq!(rows(&db, "match $b isa bundle;").await, 0);
    assert_eq!(rows(&db, "match $c isa concept;").await, 0);
}

/// catches: a schema apply that leaves the ledger without a head, so that nothing can be
/// written, or that gives it a second one or a new start when it runs again.
#[tokio::test(flavor = "multi_thread")]
async fn a_schema_apply_leaves_one_head_and_keeps_it() {
    let tmp = tempfile::tempdir().unwrap();
    let okf = tmp.path().join("okf");
    std::fs::create_dir_all(okf.join("notes")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"headed"}"#).unwrap();
    std::fs::write(
        okf.join("notes/a.md"),
        "---\ntype: note\ntitle: a\n---\n\n# a\n",
    )
    .unwrap();
    let name = unique("gecko_si_head");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(None).database(&name);
    db.sync_okf(&okf).await.expect("a sync applies the schema");
    let belief = assert(&db.mem_session(Surface::Cli), "it can be written to", &[]).await;
    let stamp = async || {
        let read = "match $h isa ledger-head, has last-stamp $t; select $t;";
        let outcome = db.query(read, Default::default()).await.expect("query");
        serde_json::to_value(outcome).unwrap()["rows"].clone()
    };
    let before = stamp().await;
    assert_eq!(before.as_array().map(Vec::len), Some(1), "{before}");

    db.schema_init(None).await.expect("again");
    db.sync_okf(&okf).await.expect("and again");
    assert_eq!(stamp().await, before);
    assert!(holds(&db.mem_session(Surface::Cli), &belief).await);
}

/// catches: a ledger made ready without the extensions' edges, whose beliefs a recall would
/// then treat as the ledger's own.
#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread")]
async fn a_schema_apply_stores_the_scope_of_every_extension_edge() {
    let mut cfg = config(None);
    cfg.extensions.enabled = vec!["cyber".into()];
    let (db, _cleanup) = fresh(&runtime_of(cfg), "gecko_si_scopes").await;
    assert_eq!(rows(&db, "match $s isa edge-scope;").await, 7);
}

/// catches: an operation that reads the memory of an earlier version as an empty ledger, or
/// answers with the server's own words where it should name the way on.
#[tokio::test(flavor = "multi_thread")]
async fn every_memory_operation_sends_a_database_of_the_earlier_memory_to_the_import() {
    let (name, _cleanup) = earlier_memory("gecko_si_earlier_ops").await;
    let store = store(&name).await;
    let concept = "insert $c isa concept, has concept-id \"notes/a\", has concept-type \"note\";";
    store
        .write(&[GraphWrite::plain(concept)])
        .await
        .expect("a concept");
    let before = schema_of(&name).await;
    let db = runtime(Some("stub")).database(&name);
    let s = db.mem_session(Surface::Http);
    let id = "mem/bel/x";
    let pair = || vec!["mem/bel/x".to_string(), "mem/bel/y".to_string()];
    let recall = gecko_runtime::RecallOpts {
        text: Some("x".into()),
        as_of: None,
        known_at: None,
        max_chunks: None,
        min_tier: None,
        edge_kind: None,
        exclude_contested: false,
        source: tool("recall"),
    };
    let contested = gecko_runtime::ContestOpts {
        claims: pair(),
        source: tool("contest"),
    };
    let resting = gecko_runtime::RestsOnOpts {
        resting: "mem/bel/z".into(),
        assumptions: pair(),
        source: tool("rests_on"),
    };
    let said = assert_opts(draft("x", &[], Some(gecko_runtime::Method::HumanAssertion)));
    let window = gecko_runtime::DiffOpts {
        from: chrono::Utc::now() - chrono::Duration::hours(1),
        to: chrono::Utc::now(),
        as_of: None,
    };
    let explained = gecko_runtime::ProvenanceOpts {
        id: id.into(),
        max_depth: None,
        max_nodes: None,
    };
    let rebuild = gecko_runtime::RebuildOpts::default();
    for (what, refused) in [
        ("observe", s.observe(observe_opts("x")).await.err()),
        ("ingest", s.ingest(ingest_opts("x", None)).await.err()),
        ("assert", s.assert(said).await.err()),
        ("end", s.end(end_opts(id)).await.err()),
        (
            "withdraw",
            s.withdraw(withdraw_opts("mem/edge/x")).await.err(),
        ),
        ("contest", s.contest(contested).await.err()),
        ("rests_on", s.rests_on(resting).await.err()),
        ("recall", s.recall(recall).await.err()),
        ("list", db.belief_list(Default::default()).await.err()),
        ("card", db.belief_card(id).await.err()),
        ("provenance", db.provenance(explained).await.err()),
        ("blast radius", db.blast_radius_preview(id).await.err()),
        (
            "timeline",
            db.memory_timeline(Default::default()).await.err(),
        ),
        ("diff", db.memory_diff(window).await.err()),
        ("anomalies", db.anomaly_list(Default::default()).await.err()),
        ("runs", db.run_list(Default::default()).await.err()),
        (
            "run",
            db.run_detail("01MASCZJE1SKPHTTWT757AJN16").await.err(),
        ),
        (
            "observations",
            db.observation_list(Default::default()).await.err(),
        ),
        ("observation", db.observation("mem/ep/x").await.err()),
        ("watermark", db.watermark().await.err()),
        ("concept", db.concept("notes/a").await.err()),
        ("missing concept", db.concept("notes/b").await.err()),
        ("rebuild", db.rebuild_embeddings(rebuild).await.err()),
    ] {
        let refused = refused.unwrap_or_else(|| panic!("{what} answered"));
        let env = refused.to_envelope();
        assert_eq!(env.code, ErrorCode::SchemaMissing, "{what}: {env:?}");
        for way in ["gecko schema-init", "gecko-ledger-import"] {
            assert!(env.message.contains(way), "{what}: {}", env.message);
        }
        // Absent, not false: these do not tell the earlier memory from a new database.
        let details = env.details.unwrap();
        assert!(details.get("earlier_memory").is_none(), "{what}: {details}");
    }
    assert_eq!(schema_of(&name).await, before);
}

/// catches: a refusal over the memory of an earlier version that also locks its owner out of
/// what does not read memory, and so out of the way to look at it before moving it.
#[tokio::test(flavor = "multi_thread")]
async fn what_reads_no_memory_answers_on_a_database_of_the_earlier_memory() {
    let (name, _cleanup) = earlier_memory("gecko_si_earlier_plain").await;
    let db = runtime(None).database(&name);
    for (what, refused) in [
        ("status", db.status().await.err()),
        (
            "query",
            db.query("match $b isa bundle;", Default::default())
                .await
                .err(),
        ),
        ("schema", db.schema_text().await.err()),
        ("bundles", db.bundles().await.err()),
        ("concepts", db.concept_list(Default::default()).await.err()),
        (
            "playbooks",
            db.playbook_list(Default::default()).await.err(),
        ),
    ] {
        assert!(refused.is_none(), "{what}: {refused:?}");
    }
}
