//! Playbooks that use `mem.*`, in the real sandbox over a real ledger with an embedder:
//! what a recall leaves in the graph, what a playbook learns when it ends a belief, and
//! what it recalls at other times and for other actors.
//!
//! Needs a TypeDB on `localhost:1729` (admin/password). Every test makes its own database
//! and deletes it.

use std::sync::Arc;

use gecko_engine::db::router::TypeDbRouter;
use gecko_engine::db::{CORE_SCHEMA, RouterGraphStore};
use gecko_engine::sandbox::engine::{ExecutionResult, ExtensionCallback, HostImports};
use gecko_engine::sandbox::mem_host::ledger_extension_callback;
use gecko_engine::sandbox::wasm_executor::{SandboxRun, WasmExecutor};
use gecko_extension_api::ledger::Draft;
use gecko_extension_api::{
    ActorId, ConceptId, DateTime, GraphReader, GraphValue, ProvenanceSource, RunContext,
};
use gecko_ledger::{Ledger, Thresholds};
use gecko_semantic_index::StubEmbedder;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use uuid::Uuid;

mod common;
use common::TestDb;

/// Recalls, and asserts a belief that cites what came back.
const RECALL_ASSERT_PROGRAM: &str = r#"
    const chunks = mem.recall("lateral movement", { maxChunks: 10 });
    const b = mem.assert("host is compromised via smb", chunks.map(c => c.id));
    ({ recalled: chunks.map(c => c.id), belief: b.id })
"#;

/// A database with the ledger in it.
struct Fixture {
    db: TestDb,
    store: Arc<RouterGraphStore>,
    ledger: Arc<Ledger>,
}

impl Fixture {
    async fn new() -> Self {
        let db = TestDb::new("gecko_test_mem_e2e");
        let mut router: TypeDbRouter = db.router();
        for schema in [CORE_SCHEMA, gecko_ledger::SCHEMA] {
            router.apply_schema(schema).await.expect("a schema applies");
        }
        let store = Arc::new(RouterGraphStore::new(Arc::new(Mutex::new(router))));
        let floor = Thresholds::default().with_recall(0.0).expect("a floor");
        let ledger = Ledger::new(store.clone(), Some(Arc::new(StubEmbedder::new(1024))))
            .with_thresholds(floor);
        ledger.init().await.expect("the ledger's head");
        Self {
            db,
            store,
            ledger: Arc::new(ledger),
        }
    }

    /// Runs `code` as an agent's run by `actor`, granted `scopes`.
    async fn play(&self, actor: &str, scopes: &[&str], code: &str) -> ExecutionResult {
        let base: ExtensionCallback = Arc::new(|_, _, _| Err("no such extension".to_string()));
        let ctx = ctx(actor, "2026-01-02T00:00:00Z");
        let (reader, writer) = (self.ledger.clone(), self.ledger.clone());
        let mem = ledger_extension_callback(ctx, self.db.name.clone(), writer, reader, base);
        evaluate(scopes, code, mem).await
    }

    /// The output of [`Self::play`] for a playbook that succeeds.
    async fn output(&self, actor: &str, scopes: &[&str], code: &str) -> Value {
        let result = self.play(actor, scopes, code).await;
        assert!(result.success(), "the run failed: {:?}", result.error());
        result.output
    }

    /// The documents `query` fetches for the string parameter `$v`.
    async fn fetch(&self, query: &str, v: &str) -> Vec<Value> {
        self.store
            .read(query, &["v".to_string()], &[GraphValue::from(v)])
            .await
            .expect("a read")
    }

    /// How many recalls the database records.
    async fn retrievals(&self) -> usize {
        self.fetch(
            "given $v: string; \
             match $re isa retrieval-event, has retrieval-method $m; $m == $v; \
             fetch { \"m\": $m };",
            "hybrid",
        )
        .await
        .len()
    }
}

/// Runs `code` in the sandbox, granted `scopes`, with `callback` as its host.
async fn evaluate(scopes: &[&str], code: &str, callback: ExtensionCallback) -> ExecutionResult {
    let scopes: Vec<String> = scopes.iter().map(ToString::to_string).collect();
    WasmExecutor::new()
        .expect("the sandbox")
        .evaluate(
            SandboxRun {
                code,
                scopes: &scopes,
                refused: &[],
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(callback),
        )
        .await
}

fn ctx(actor: &str, at: &str) -> RunContext {
    let at: DateTime = at.parse().expect("a time");
    RunContext::new(
        ActorId::new(actor),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("playbooks/mem-demo"),
        },
        at,
    )
}

fn draft(text: impl Into<String>) -> Draft {
    Draft {
        text: text.into(),
        confidence: Some(0.9),
        ..Draft::default()
    }
}

/// catches: a recall whose record is missing, or names another belief than the one that came
/// back, and a belief that cites a recalled one without the link to that recall.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_belief_that_cites_a_recall_is_linked_to_it() {
    let fx = Fixture::new().await;
    let seed = ctx("agent-1", "2026-01-01T00:00:00Z");
    let evidence = fx
        .ledger
        .assert(&seed, draft("smb lateral movement observed"))
        .await
        .expect("the seed");

    let out = fx
        .output(
            "agent-1",
            &["mem:recall", "mem:assert"],
            RECALL_ASSERT_PROGRAM,
        )
        .await;
    assert_eq!(out["recalled"], json!([evidence.as_str()]));

    assert_eq!(fx.retrievals().await, 1);
    let linked = fx
        .fetch(
            "given $v: string; \
             match $b isa belief, has concept-id $id; $id == $v; \
                   informs-synthesis (retrieval: $re, synthesized: $b); \
                   surfaced (surfacer: $re, item: $ev); \
             fetch { \"surfaced\": $ev.concept-id };",
            out["belief"].as_str().expect("the new belief"),
        )
        .await;
    assert_eq!(linked, [json!({ "surfaced": evidence.as_str() })]);
}

/// catches: a call of `mem` that reaches the host without its scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unscoped_recall_is_denied_by_s3_gate() {
    let host: ExtensionCallback =
        Arc::new(|_, _, _| panic!("the host must not be called when the scope is denied"));
    let result = evaluate(&["mem:assert"], RECALL_ASSERT_PROGRAM, host).await;
    assert!(!result.success(), "the run succeeded: {:?}", result.output);
    let error = result.error().unwrap_or_default();
    assert!(error.contains("not granted"), "{error}");
}

/// catches: a reply over 1 MiB that makes the guest call again, so that one recall is
/// recorded twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_recall_mints_one_retrieval_event() {
    let fx = Fixture::new().await;
    let seed = ctx("agent-1", "2026-01-01T00:00:00Z");
    let filler = "filler ".repeat(100 * 1024 / 7);
    for i in 0..12 {
        let draft = draft(format!("belief {i}: {filler}"));
        fx.ledger.assert(&seed, draft).await.expect("a seed");
    }

    let out = fx
        .output(
            "agent-1",
            &["mem:recall"],
            r#"
            const c = mem.recall("filler", { maxChunks: 12 });
            ({ count: c.length, totalBytes: c.reduce((n, x) => n + x.text.length, 0) })
            "#,
        )
        .await;
    assert_eq!(out["count"], 12, "{out}");
    assert!(out["totalBytes"].as_u64().unwrap() > 1 << 20, "{out}");
    assert_eq!(fx.retrievals().await, 1);
}

/// catches: an ended belief that is still recalled, a lost reason, and a dependent the
/// playbook is not told of.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_ends_a_root_and_learns_what_it_undermined() {
    let fx = Fixture::new().await;
    let out = fx
        .output(
            "agent-1",
            &["mem:assert", "mem:end", "mem:recall"],
            r#"
            const root = mem.assert("smb lateral movement observed", []);
            const kid = mem.assert("the file server is compromised", [root.id]);
            const ended = mem.end(root.id, null, { reason: "wrong host" });
            const after = mem.recall("smb lateral movement observed", { maxChunks: 5 });
            ({ root: root.id, kid: kid.id, ended, after: after.map(c => c.id) })
            "#,
        )
        .await;
    let undermined = json!([{ "id": out["kid"], "undermined": "refuted" }]);
    assert_eq!(out["ended"]["undermined"], undermined, "{out}");
    assert_eq!(out["after"], json!([out["kid"]]), "{out}");
    let reasons = fx
        .fetch(
            "given $v: string; \
             match $b isa belief, has concept-id $id; $id == $v; \
                   $e isa ending, links (ended: $b); \
             fetch { \"why\": $e.reason };",
            out["root"].as_str().unwrap(),
        )
        .await;
    assert_eq!(reasons, [json!({ "why": "wrong host" })]);
}

/// catches: a declared assumption that does not carry the end of what it names, or that is
/// not recorded as the run's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_declares_an_assumption_and_learns_what_rested_on_it() {
    let fx = Fixture::new().await;
    let out = fx
        .output(
            "agent-1",
            &["mem:assert", "mem:rests_on", "mem:end"],
            r#"
            const root = mem.assert("the detection logic is sound", []);
            const kid = mem.assert("the alert was a true positive", []);
            const declared = mem.restsOn(kid.id, [root.id]);
            const ended = mem.end(root.id, null, { reason: "the logic was wrong" });
            ({ root: root.id, kid: kid.id, declared, undermined: ended.undermined })
            "#,
        )
        .await;
    assert_eq!(out["declared"]["resting"], out["kid"], "{out}");
    let edges = out["declared"]["edges"].as_array().expect("the edges");
    assert_eq!(edges.len(), 1, "{out}");
    assert_eq!(edges[0]["assumption"], out["root"], "{out}");
    let undermined = json!([{ "id": out["kid"], "undermined": "refuted" }]);
    assert_eq!(out["undermined"], undermined, "{out}");
    let declarers = fx
        .fetch(
            "given $v: string; \
             match $k isa belief, has concept-id $id; $id == $v; \
                   $e isa rests-on, links (resting: $k, run: $run); \
             fetch { \"actor\": $run.run-actor };",
            out["kid"].as_str().unwrap(),
        )
        .await;
    assert_eq!(declarers, [json!({ "actor": "agent-1" })]);
}

/// catches: an offset read as UTC, a correction that does not take the whole window of the
/// belief it corrects, and a recall that knows what was recorded after its `knownAt`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_corrects_a_belief_and_recalls_on_both_time_axes() {
    let fx = Fixture::new().await;
    // Recorded time is the host's clock, so the reads are far before and far after it.
    let out = fx
        .output(
            "agent-1",
            &["mem:assert", "mem:end", "mem:recall"],
            r#"
            const x = mem.assert("x", [], { validFrom: "2000-01-01T00:00:00+02:00" });
            const y = mem.end(x.id, { text: "y" }, { reason: "r", sameClaim: true }).successor;
            const at = (asOf, knownAt) => mem.recall("x", { asOf, knownAt }).map(c => c.id);
            ({
                y,
                seen: at("2001-01-01T00:00:00Z", "2999-01-01T00:00:00Z"),
                early: at("2001-01-01T00:00:00Z", "1999-01-01T00:00:00Z"),
                justAfterStart: at("1999-12-31T22:30:00Z", "2999-01-01T00:00:00Z"),
                justBeforeStart: at("1999-12-31T21:30:00Z", "2999-01-01T00:00:00Z"),
            })
            "#,
        )
        .await;
    assert!(out["y"].is_string(), "{out}");
    assert_eq!(out["seen"], json!([out["y"]]), "{out}");
    assert_eq!(out["early"], json!([]), "{out}");
    // `validFrom` is the instant 1999-12-31T22:00:00Z.
    assert_eq!(out["justAfterStart"], json!([out["y"]]), "{out}");
    assert_eq!(out["justBeforeStart"], json!([]), "{out}");
}

/// catches: a bound the ledger does not keep, and a change in the world that takes the old
/// belief back for the time before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_bounds_world_time_and_records_a_change_in_the_world() {
    let fx = Fixture::new().await;
    let out = fx
        .output(
            "agent-1",
            &["mem:assert", "mem:end", "mem:recall"],
            r#"
            const bounded = mem.assert("bounded", [], {
                validFrom: "1990-01-01T00:00:00Z", validTo: "1995-01-01T00:00:00Z",
            });
            const a = mem.assert("a", [], {
                validFrom: "2010-01-01T00:00:00Z", validTo: "2030-01-01T00:00:00Z",
            });
            const b = mem.end(
                a.id,
                { text: "b", validFrom: "2020-01-01T00:00:00Z", validTo: "2025-01-01T00:00:00Z" },
                { reason: "changed", effectiveAt: "2020-01-01T00:00:00Z" },
            );
            const at = y => mem.recall("q", {
                asOf: `${y}-01-01T00:00:00Z`, knownAt: "2999-01-01T00:00:00Z",
            }).map(c => c.id);
            ({
                bounded: bounded.id, a: a.id, b: b.successor,
                held: [1992, 1996, 2015, 2022, 2027].map(at),
            })
            "#,
        )
        .await;
    let held = json!([[out["bounded"]], [], [out["a"]], [out["b"]], []]);
    assert_eq!(out["held"], held, "{out}");
}

/// catches: a team belief whose successor falls back to private, so that the team loses it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_successor_of_a_team_belief_stays_with_the_team() {
    let fx = Fixture::new().await;
    let out = fx
        .output(
            "agent-1",
            &["mem:assert", "mem:end"],
            r#"
            const x = mem.assert("the gateway is patched", [], { visibility: "team" });
            const y = mem.end(x.id, { text: "the gateway is patched and rebooted" });
            ({ y: y.successor })
            "#,
        )
        .await;
    let seen = fx
        .output(
            "agent-2",
            &["mem:recall"],
            r#"mem.recall("gateway").map(c => c.id)"#,
        )
        .await;
    assert_eq!(seen, json!([out["y"]]));
}
