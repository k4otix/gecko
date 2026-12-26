//! The host decides who a playbook's memory writes are by. A payload that names a run, an
//! actor or a source is refused with nothing written, and a write is stamped with the run
//! the host minted.
//!
//! Needs a TypeDB on `localhost:1729` (admin/password).

use std::sync::Arc;

use gecko_engine::db::{CORE_SCHEMA, RouterGraphStore};
use gecko_engine::sandbox::engine::ExtensionCallback;
use gecko_engine::sandbox::mem_host::ledger_extension_callback;
use gecko_extension_api::{ActorId, ConceptId, GraphReader, ProvenanceSource, RunContext, RunId};
use gecko_ledger::Ledger;
use serde_json::{Value, json};
use tokio::sync::Mutex;

mod common;
use common::TestDb;

/// Every episode of the database with the run it is from.
async fn episodes(store: &RouterGraphStore) -> Vec<Value> {
    store
        .read(
            "match $ep isa episode; source-link (memory: $ep, origin: $run); \
             $run isa doc-run; \
             fetch { \"id\": $ep.concept-id, \"run\": $run.run-id, \"actor\": $run.run-actor };",
            &[],
            &[],
        )
        .await
        .expect("read the episodes")
}

/// catches: a playbook that writes as another run or another actor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_cannot_name_the_run_it_writes_as() {
    let db = TestDb::new("gecko_test_bridge");
    let mut router = db.router();
    for schema in [CORE_SCHEMA, gecko_ledger::SCHEMA] {
        router.apply_schema(schema).await.expect("a schema applies");
    }
    let store = Arc::new(RouterGraphStore::new(Arc::new(Mutex::new(router))));
    let ledger = Arc::new(Ledger::new(store.clone(), None));
    ledger.init().await.expect("the ledger's head");

    let ctx = RunContext::new(
        ActorId::new("system"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("playbooks/hello"),
        },
        chrono::Utc::now(),
    );
    let run = ctx.run_id.to_string();
    let base: ExtensionCallback = Arc::new(|_, _, _| Err("no such extension".to_string()));
    let mem = ledger_extension_callback(ctx, db.name.clone(), ledger.clone(), ledger, base);

    let text = "observed a suspicious login";
    for (key, value) in [
        ("run_id", RunId::new().to_string()),
        ("actor", "attacker".to_string()),
        ("source", "Manual".to_string()),
    ] {
        let mut forged = json!({ "text": text });
        forged[key] = value.into();
        let refused = mem("mem", "observe", forged).expect_err("a forged identity");
        assert!(refused.contains(key), "{key}: {refused}");
    }
    assert_eq!(episodes(&store).await, Vec::<Value>::new());

    let written = mem("mem", "observe", json!({ "text": text })).expect("an episode");
    let expected = json!({ "id": written["id"], "run": run, "actor": "system" });
    assert_eq!(episodes(&store).await, [expected]);
}
