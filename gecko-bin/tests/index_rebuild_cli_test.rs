//! `gecko index rebuild` through the real binary against a throwaway database on the
//! live server (`localhost:1729`): `--dry-run` prints the needs-rebuild counts and
//! writes nothing; a rebuild prints what it did and settles the counts.

mod common;

use std::path::Path;
use std::process::{Command, Output};
use std::sync::Arc;

use gecko_engine::db::RouterGraphStore;
use gecko_extension_api::ledger::Draft;
use gecko_extension_api::{ActorId, ProvenanceSource, RunContext};
use gecko_ledger::Ledger;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use common::TestDb;

const CORE_SCHEMA: &str = include_str!("../../core/gecko-engine/schema/core_schema.tql");

fn gecko(dir: &Path, db: &str, args: &[&str]) -> Output {
    let out = Command::new(env!("CARGO_BIN_EXE_gecko"))
        .env_remove("GECKO_TYPEDB_PASSWORD")
        .env("GECKO_CACHE_DIR", dir.join("cache"))
        .arg("--config")
        .arg(dir.join("gecko.toml"))
        .args(["--database", db])
        .args(args)
        .output()
        .expect("failed to run gecko binary");
    assert!(out.status.success(), "{out:?}");
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn json_doc(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("not one JSON document ({e}): {out:?}"))
}

#[tokio::test]
async fn dry_run_counts_and_writes_nothing_then_rebuild_settles_the_counts() {
    let db = TestDb::new("gecko_test_index_rebuild");
    let mut router = db.router();
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    router
        .apply_schema(gecko_ledger::SCHEMA)
        .await
        .expect("ledger schema");
    let store = RouterGraphStore::new(Arc::new(Mutex::new(router)));
    let ledger = Ledger::new(Arc::new(store), None);
    ledger.init().await.expect("the ledger's head");
    let ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    );
    for text in ["first fact", "second fact"] {
        let draft = Draft {
            text: text.into(),
            ..Draft::default()
        };
        ledger.assert(&ctx, draft).await.unwrap();
    }

    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("gecko.toml"),
        "[typedb]\nendpoint = \"localhost:1729\"\nmode = \"external\"\n\n\
         [semantic_index]\nenabled = true\nembedder = \"stub\"\n",
    )
    .unwrap();
    let dir = tmp.path();

    let dry = stdout(&gecko(dir, &db.name, &["index", "rebuild", "--dry-run"]));
    assert_eq!(
        dry,
        format!(
            "Embeddings in '{}': 2 missing, 0 from another model, 0 stale\n\
             Dry run: nothing written.\n",
            db.name
        )
    );
    let doc = json_doc(&gecko(
        dir,
        &db.name,
        &["--json", "index", "rebuild", "--dry-run"],
    ));
    assert_eq!(
        doc,
        json!({
            "database": db.name,
            "status": { "missing": 2, "mismatched": 0, "stale": 0 },
            "rebuilt": null,
        }),
        "the dry run wrote nothing"
    );

    let done = stdout(&gecko(dir, &db.name, &["index", "rebuild"]));
    assert_eq!(
        done,
        format!(
            "Embeddings in '{}': 2 missing, 0 from another model, 0 stale\n\
             ✓ Rebuilt: 2 re-embedded, 0 pruned, 0 failed\n",
            db.name
        )
    );
    let doc = json_doc(&gecko(dir, &db.name, &["--json", "index", "rebuild"]));
    assert_eq!(
        doc,
        json!({
            "database": db.name,
            "status": { "missing": 0, "mismatched": 0, "stale": 0 },
            "rebuilt": { "reembedded": 0, "pruned": 0, "failures": 0 },
        })
    );
}
