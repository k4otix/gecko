//! Live end-to-end: the guest `mem.*` surface driven through the REAL wasm
//! sandbox against live TypeDB (`localhost:1729`, admin/password).
//!
//! This is the first exercise of the guest namespace against a live DB. A real
//! guest JS program calls `mem.recall`, maps the surfaced chunk ids into
//! `mem.derive`, and we assert the retrieval-provenance correlation actually
//! fired in the graph: the synthesized belief carries `retrieval-provenance =
//! "semantic"`, an `informs-synthesis` edge ties it to the minted
//! `retrieval-event`, and the `surfaced` link over the recalled evidence is
//! `was-used = true`.
//!
//! The whole recall→derive pair shares ONE host-minted `RunContext` (the "gecko
//! run" identity) — that shared per-run scratch is what makes the correlation
//! cross the two mem calls. The wiring mirrors `gecko run`
//! (`build_host_bridge` in `gecko-runtime/src/ops/mod.rs`).
//!
//! Every test provisions a throwaway, self-deleting database + a temp index file
//! and cleans both up. The real `gecko` database is never touched.

use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::Mutex;
use uuid::Uuid;

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_engine::sandbox::engine::{ExtensionCallback, HostImports};
use gecko_engine::sandbox::mem_host::epistemic_extension_callback;
use gecko_engine::sandbox::wasm_executor::{SandboxRun, WasmExecutor};
use gecko_extension_api::{
    ActorId, BeliefDraft, ConceptId, DateTime, DerivationMethod, Embedder, EpistemicWriter,
    GeckoExtension, ProvenanceSource, RunContext,
};
use gecko_semantic_index::{HnswIndex, StubEmbedder};
use mem_gecko::{MemGecko, MemWriter};

const CORE_SCHEMA: &str = include_str!("../../core/gecko-engine/schema/core_schema.tql");
const DIM: usize = 64;

/// The real guest program: recall → derive over the recalled chunk ids. Returns
/// how many chunks surfaced and the synthesized belief id — proving the whole
/// guest↔host round-trip, not just a host-side dispatch.
const RECALL_DERIVE_PROGRAM: &str = r#"
    const chunks = mem.recall("lateral movement", { maxChunks: 10 });
    const b = mem.derive("host is compromised via smb", chunks.map(c => c.id));
    ({ recalled: chunks.length, belief: b.id })
"#;

/// A live throwaway database + a shared router, schema applied. Drops itself.
struct Fixture {
    shared: Arc<Mutex<TypeDbRouter>>,
    name: String,
}

impl Fixture {
    async fn new() -> Self {
        let name = format!("memc_e2e_{}", Uuid::new_v4().simple());
        let mut router = TypeDbRouter::new(DbConfig {
            address: "localhost:1729".to_string(),
            database: name.clone(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        });
        router.apply_schema(CORE_SCHEMA).await.expect("core schema");
        router
            .apply_schema(MemGecko::new().schema())
            .await
            .expect("mem schema");
        Fixture {
            shared: Arc::new(Mutex::new(router)),
            name,
        }
    }

    fn store(&self) -> Arc<RouterGraphStore> {
        Arc::new(RouterGraphStore::new(self.shared.clone()))
    }

    async fn raw_fetch(&self, tql: &str) -> Vec<serde_json::Value> {
        let mut router = self.shared.lock().await;
        let tx = router.begin_read().await.expect("read tx");
        let answer = tx.query(tql).await.expect("read query");
        let mut out = Vec::new();
        if answer.is_document_stream() {
            let mut stream = answer.into_documents();
            while let Some(Ok(doc)) = stream.next().await {
                out.push(serde_json::from_str(&doc.into_json().to_string()).unwrap());
            }
        }
        out
    }

    async fn drop_db(&self) {
        let mut router = self.shared.lock().await;
        // `raw_fetch`'s read transactions close asynchronously when dropped; on a
        // networked CI TypeDB that close can lag this immediate delete, yielding a
        // transient "[DBD2] ... database is in use". Retry until the server releases
        // the transaction. The `Drop` impl (a fresh connection) is the final
        // fallback and db names are unique, so a leak on persistent failure is
        // harmless — never fail an otherwise-passing test on cleanup.
        for attempt in 0..30 {
            match router.delete_database(&self.name).await {
                Ok(()) => return,
                Err(e) if e.to_string().contains("in use") => {
                    if attempt == 29 {
                        eprintln!(
                            "drop_db: '{}' still in use after retries; leaving it to the Drop fallback",
                            self.name
                        );
                        return;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
                Err(e) => panic!("drop db: {e}"),
            }
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let name = self.name.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Runtime::new() {
                rt.block_on(async move {
                    let mut db = TypeDbRouter::new(DbConfig {
                        address: "localhost:1729".to_string(),
                        database: name.clone(),
                        username: "admin".to_string(),
                        password: "password".to_string(),
                        tls: TlsMode::Disabled,
                    });
                    let _ = db.delete_database(&name).await;
                });
            }
        })
        .join();
    }
}

fn tmp_index_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("gecko-e2e-{}.hnsw", Uuid::new_v4()))
}

fn dt(s: &str) -> DateTime {
    chrono::DateTime::parse_from_rfc3339(s)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

fn belief(text: &str, conf: f64) -> BeliefDraft {
    BeliefDraft {
        text: text.to_string(),
        visibility: None,
        confidence: Some(conf),
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    }
}

/// Build the index-enabled, provenance-ON writer — the shape that mints
/// retrieval-events. Returns the writer plus its temp index path (for cleanup).
fn provenance_writer(fx: &Fixture) -> (MemWriter, std::path::PathBuf) {
    let path = tmp_index_path();
    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(DIM));
    let index = Arc::new(HnswIndex::open(&path, embedder.model_id(), DIM).unwrap());
    let writer =
        MemWriter::new(fx.store(), Some(embedder), Some(index)).with_retrieval_provenance(true);
    (writer, path)
}

/// The SAME bridge `gecko run` wires (`gecko-runtime/src/ops/mod.rs`): the mem writer is
/// also the reader, sharing one per-run scratch. `run_ctx` is moved in and is the
/// single per-run identity every mem call in the program observes.
fn run_callback(run_ctx: RunContext, writer: Arc<dyn EpistemicWriter>) -> ExtensionCallback {
    let base: ExtensionCallback = Arc::new(|_e, _f, _a| Err("base: no such extension".to_string()));
    let reader = writer.clone().as_epistemic_reader();
    epistemic_extension_callback(run_ctx, writer, reader, base)
}

// ── Positive: live retrieval-provenance correlation through the sandbox ──────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recall_then_derive_records_correlation() {
    let fx = Fixture::new().await;
    let (mem_writer, index_path) = provenance_writer(&fx);

    // Seed a prior belief the recall will surface — asserted DIRECTLY on the writer,
    // earlier, as the SAME actor the run uses. The exact "smb lateral movement
    // observed" text is the proven pair the stub embedder surfaces for the query
    // "lateral movement" below.
    let evidence = mem_writer
        .assert_belief(
            &RunContext::new(
                ActorId::new("agent-1"),
                ProvenanceSource::Manual,
                dt("2026-01-01T00:00:00Z"),
            ),
            belief("smb lateral movement observed", 0.9),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();

    // The ONE per-run context — the "gecko run" identity, SAME actor as the seed.
    let run_ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("playbooks/mem-recall-demo"),
        },
        dt("2026-01-02T00:00:00Z"),
    );

    let writer: Arc<dyn EpistemicWriter> = Arc::new(mem_writer);
    let cb = run_callback(run_ctx, writer);

    // Run the REAL guest program in the sandbox with recall + derive scopes granted.
    let executor = WasmExecutor::new().unwrap();
    let scopes = vec!["mem:recall".to_string(), "mem:derive".to_string()];
    let result = executor
        .evaluate(
            SandboxRun {
                code: RECALL_DERIVE_PROGRAM,
                scopes: &scopes,
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;

    // The whole guest↔host round-trip succeeded.
    assert!(result.success(), "guest run failed: {:?}", result.error());
    let recalled = result.output["recalled"].as_u64().unwrap_or(0);
    assert!(
        recalled >= 1,
        "mem.recall surfaced no chunks to JS (got {recalled}); output={:?}",
        result.output
    );
    let synth_id = result.output["belief"]
        .as_str()
        .expect("mem.derive returned the synthesized belief id to JS");

    // Graph state — exactly one semantic retrieval-event was minted.
    let events = fx
        .raw_fetch(r#"match $re isa retrieval-event, has retrieval-method $m; fetch { "m": $m };"#)
        .await;
    assert_eq!(
        events.len(),
        1,
        "exactly one semantic retrieval-event recorded, got {events:?}"
    );
    assert_eq!(events[0]["m"], "semantic");

    // The synthesized belief carries retrieval-provenance = "semantic".
    let prov = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{synth_id}", has retrieval-provenance $p; fetch {{ "p": $p }};"#
        ))
        .await;
    assert_eq!(prov.len(), 1, "synthesized belief has the retrieval axis");
    assert_eq!(prov[0]["p"], "semantic");

    // …and an informs-synthesis edge back to the retrieval-event, whose surfaced
    // link over the recalled evidence is flagged was-used = true.
    let link = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{synth_id}";
                 $re isa retrieval-event;
                 informs-synthesis (retrieval: $re, synthesized: $b);
                 surfaced (surfacer: $re, item: $ev), has was-used $u;
                 $ev has concept-id "{}";
               fetch {{ "u": $u }};"#,
            evidence.0
        ))
        .await;
    assert_eq!(
        link.len(),
        1,
        "informs-synthesis edge ties belief ↔ retrieval-event over the surfaced evidence"
    );
    assert_eq!(
        link[0]["u"], true,
        "the surfaced evidence is flagged was-used"
    );

    std::fs::remove_file(&index_path).ok();
    fx.drop_db().await;
}

// ── Negative: S3 default-deny rejects un-scoped mem.recall before the callback ──
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unscoped_recall_is_denied_by_s3_gate() {
    // A raw callback that panics if invoked — this pins the guarantee that the S3
    // default-deny gate rejects the un-scoped mem.recall BEFORE any host dispatch.
    // No writer/reader/index is wired: if the gate were broken the callback would
    // fire and panic, failing the test loudly, which is exactly the point.
    let cb: gecko_engine::sandbox::engine::ExtensionCallback = std::sync::Arc::new(|_e, _f, _a| {
        panic!("host callback must not run when the scope is denied")
    });

    // Grant ONLY mem:derive — the program's first call, mem.recall, is un-scoped.
    let executor = WasmExecutor::new().unwrap();
    let scopes = vec!["mem:derive".to_string()];
    let result = executor
        .evaluate(
            SandboxRun {
                code: RECALL_DERIVE_PROGRAM,
                scopes: &scopes,
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;

    assert!(
        !result.success(),
        "un-scoped mem.recall must be rejected, but the run succeeded: {:?}",
        result.output
    );
    let err = result.error().unwrap_or_default();
    assert!(
        err.contains("not granted"),
        "S3 gate should explain the scope denial, got: {err}"
    );
}

// ── An oversized reply runs the recall once ──────────────────────────────────

/// Recalls every seeded belief and returns a summary, not the >1 MiB chunks.
const OVERSIZED_RECALL_PROGRAM: &str = r#"
    const c = mem.recall("filler", { maxChunks: 12 });
    ({ count: c.length, totalBytes: c.reduce((n, x) => n + x.text.length, 0) })
"#;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_oversized_recall_mints_one_retrieval_event() {
    let fx = Fixture::new().await;
    let (mem_writer, index_path) = provenance_writer(&fx);
    let seed_ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::Manual,
        dt("2026-01-01T00:00:00Z"),
    );
    let filler = "filler ".repeat(100 * 1024 / 7);
    for i in 0..12 {
        mem_writer
            .assert_belief(
                &seed_ctx,
                belief(&format!("belief {i}: {filler}"), 0.9),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .unwrap();
    }

    let run_ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("playbooks/oversized-recall"),
        },
        dt("2026-01-02T00:00:00Z"),
    );
    let writer: Arc<dyn EpistemicWriter> = Arc::new(mem_writer);
    let result = WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code: OVERSIZED_RECALL_PROGRAM,
                scopes: &["mem:recall".to_string()],
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(run_callback(run_ctx, writer)),
        )
        .await;

    assert!(result.success(), "guest run failed: {:?}", result.error());
    assert_eq!(result.output["count"], 12, "{:?}", result.output);
    let total = result.output["totalBytes"].as_u64().unwrap();
    assert!(
        total > 1 << 20,
        "the reply exceeds 1 MiB, got {total} bytes"
    );

    let events = fx
        .raw_fetch(r#"match $re isa retrieval-event, has retrieval-method $m; fetch { "m": $m };"#)
        .await;
    assert_eq!(
        events.len(),
        1,
        "exactly one retrieval-event, got {events:?}"
    );

    std::fs::remove_file(&index_path).ok();
    fx.drop_db().await;
}

// ── A playbook retracts a root belief and learns what rested on it ───────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_retracts_a_root_and_learns_what_rested_on_it() {
    let fx = Fixture::new().await;
    let path = tmp_index_path();
    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(DIM));
    let index = Arc::new(HnswIndex::open(&path, embedder.model_id(), DIM).unwrap());
    let writer: Arc<dyn EpistemicWriter> =
        Arc::new(MemWriter::new(fx.store(), Some(embedder), Some(index)));
    let run_ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("playbooks/mem-retract-demo"),
        },
        dt("2026-01-02T00:00:00Z"),
    );
    let cb = run_callback(run_ctx, writer);
    let program = r#"
        const root = mem.derive("smb lateral movement observed", []);
        const kid = mem.derive("the file server is compromised", [root.id]);
        const r = mem.retract(root.id, "wrong host");
        const after = mem.recall("smb lateral movement observed", { maxChunks: 5 });
        ({ root: root.id, kid: kid.id, radius: r.blast_radius, after: after.map(c => c.id) })
    "#;
    let scopes = vec![
        "mem:derive".to_string(),
        "mem:retract".to_string(),
        "mem:recall".to_string(),
    ];
    let result = WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code: program,
                scopes: &scopes,
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;
    assert!(result.success(), "guest run failed: {:?}", result.error());
    let out = &result.output;
    assert_eq!(
        out["radius"],
        serde_json::json!([out["kid"].clone()]),
        "{out}"
    );
    let after = out["after"].as_array().expect("recall ids");
    assert!(!after.contains(&out["root"]), "{out}");
    let reasons = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 $r isa retraction, links (retracted: $b), has retraction-reason $why;
               fetch {{ "why": $why }};"#,
            out["root"].as_str().unwrap()
        ))
        .await;
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert_eq!(reasons[0]["why"], "wrong host");

    std::fs::remove_file(&path).ok();
    fx.drop_db().await;
}

// ── A playbook declares an assumption and learns what rested on it ───────────
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_declares_an_assumption_and_learns_what_rested_on_it() {
    let fx = Fixture::new().await;
    let path = tmp_index_path();
    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(DIM));
    let index = Arc::new(HnswIndex::open(&path, embedder.model_id(), DIM).unwrap());
    let writer: Arc<dyn EpistemicWriter> =
        Arc::new(MemWriter::new(fx.store(), Some(embedder), Some(index)));
    let run_ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("playbooks/mem-rests-on-demo"),
        },
        dt("2026-01-02T00:00:00Z"),
    );
    let cb = run_callback(run_ctx, writer);
    // Neither belief is derived from the other; only the declared assumption links them.
    let program = r#"
        const root = mem.derive("the detection logic is sound", []);
        const kid = mem.derive("the alert was a true positive", []);
        const declared = mem.restsOn(kid.id, [root.id]);
        const r = mem.retract(root.id, "the logic was wrong");
        ({ root: root.id, kid: kid.id, declared, radius: r.blast_radius })
    "#;
    let scopes = vec![
        "mem:derive".to_string(),
        "mem:rests_on".to_string(),
        "mem:retract".to_string(),
    ];
    let result = WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code: program,
                scopes: &scopes,
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;
    assert!(result.success(), "guest run failed: {:?}", result.error());
    let out = &result.output;
    assert_eq!(
        out["declared"],
        serde_json::json!({ "resting": out["kid"].clone(), "assumptions": [out["root"].clone()] }),
        "{out}"
    );
    assert_eq!(
        out["radius"],
        serde_json::json!([out["kid"].clone()]),
        "{out}"
    );
    let declarers = fx
        .raw_fetch(&format!(
            r#"match $k isa belief, has concept-id "{}";
                 $e isa rests-on, links (resting: $k, declarer: $ag); $ag has agent-id $aid;
               fetch {{ "aid": $aid }};"#,
            out["kid"].as_str().unwrap()
        ))
        .await;
    assert_eq!(declarers.len(), 1, "{declarers:?}");
    assert_eq!(declarers[0]["aid"], "agent-1");

    std::fs::remove_file(&path).ok();
    fx.drop_db().await;
}

// ── A playbook sets a world-time window, corrects a belief, and reads on two axes ──
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_corrects_a_belief_and_recalls_on_both_time_axes() {
    let fx = Fixture::new().await;
    let path = tmp_index_path();
    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(DIM));
    let index = Arc::new(HnswIndex::open(&path, embedder.model_id(), DIM).unwrap());
    let writer: Arc<dyn EpistemicWriter> =
        Arc::new(MemWriter::new(fx.store(), Some(embedder), Some(index)));
    let run_ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("playbooks/mem-bitemporal-demo"),
        },
        dt("2026-01-02T00:00:00Z"),
    );
    let cb = run_callback(run_ctx, writer);
    // The runtime stamps recorded time from the system clock, so the read bounds are
    // far past (before anything was recorded) and far future (after everything was).
    let program = r#"
        const x = mem.derive("x", [], { validFrom: "2000-01-01T00:00:00+02:00" });
        const y = mem.supersede(x.id, "y", "r", { mode: "correction" });
        const seen = mem.recall("x", { asOf: "2001-01-01T00:00:00Z", knownAt: "2999-01-01T00:00:00Z" });
        const early = mem.recall("x", { asOf: "2001-01-01T00:00:00Z", knownAt: "1999-01-01T00:00:00Z" });
        const justAfterStart = mem.recall("x", { asOf: "1999-12-31T22:30:00Z", knownAt: "2999-01-01T00:00:00Z" });
        const justBeforeStart = mem.recall("x", { asOf: "1999-12-31T21:30:00Z", knownAt: "2999-01-01T00:00:00Z" });
        ({
            x: x.id, y, seen: seen.map(c => c.id), early: early.length,
            justAfterStart: justAfterStart.map(c => c.id), justBeforeStart: justBeforeStart.length,
        })
    "#;
    let scopes = vec![
        "mem:derive".to_string(),
        "mem:supersede".to_string(),
        "mem:recall".to_string(),
    ];
    let result = WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code: program,
                scopes: &scopes,
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;
    assert!(result.success(), "guest run failed: {:?}", result.error());
    let out = &result.output;
    assert_eq!(out["y"]["mode"], "correction", "{out}");
    assert_ne!(out["y"]["id"], out["x"], "{out}");
    let seen = out["seen"].as_array().expect("recall ids");
    assert_eq!(
        seen,
        &vec![out["y"]["id"].clone()],
        "only the correcting belief is believed: {out}"
    );
    assert_eq!(out["early"], 0, "nothing was known in 1999: {out}");
    // `validFrom` 2000-01-01T00:00:00+02:00 is the instant 1999-12-31T22:00:00Z, and the
    // correction inherits it.
    assert_eq!(
        out["justAfterStart"].as_array().expect("recall ids"),
        &vec![out["y"]["id"].clone()],
        "the window starts at the UTC instant of the offset time: {out}"
    );
    assert_eq!(
        out["justBeforeStart"], 0,
        "nothing holds before that instant: {out}"
    );

    std::fs::remove_file(&path).ok();
    fx.drop_db().await;
}

// ── A playbook bounds beliefs in world time and supersedes with a default world change ──
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_bounds_world_time_and_supersedes_as_a_world_change_by_default() {
    let fx = Fixture::new().await;
    let path = tmp_index_path();
    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(DIM));
    let index = Arc::new(HnswIndex::open(&path, embedder.model_id(), DIM).unwrap());
    let writer: Arc<dyn EpistemicWriter> =
        Arc::new(MemWriter::new(fx.store(), Some(embedder), Some(index)));
    let run_ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("playbooks/mem-world-time-demo"),
        },
        dt("2026-01-02T00:00:00Z"),
    );
    let cb = run_callback(run_ctx, writer);
    let program = r#"
        const bounded = mem.derive("bounded", [], {
            validFrom: "1990-01-01T00:00:00Z", validTo: "1995-01-01T00:00:00Z",
        });
        const a = mem.derive("a", [], {
            validFrom: "2010-01-01T00:00:00Z", validTo: "2030-01-01T00:00:00Z",
        });
        const b = mem.supersede(a.id, "b", "changed", {
            validFrom: "2020-01-01T00:00:00Z", validTo: "2025-01-01T00:00:00Z",
        });
        const at = t => mem.recall("q", { asOf: t, knownAt: "2999-01-01T00:00:00Z" }).map(c => c.id);
        ({
            bounded: bounded.id, a: a.id, b,
            y1992: at("1992-01-01T00:00:00Z"), y1996: at("1996-01-01T00:00:00Z"),
            y2015: at("2015-01-01T00:00:00Z"), y2022: at("2022-01-01T00:00:00Z"),
            y2027: at("2027-01-01T00:00:00Z"),
        })
    "#;
    let scopes = vec![
        "mem:derive".to_string(),
        "mem:supersede".to_string(),
        "mem:recall".to_string(),
    ];
    let result = WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code: program,
                scopes: &scopes,
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;
    assert!(result.success(), "guest run failed: {:?}", result.error());
    let out = &result.output;
    let ids = |key: &str| out[key].as_array().expect("recall ids").clone();
    assert_eq!(
        out["b"]["mode"], "world-change",
        "no mode is a world change: {out}"
    );
    assert_eq!(
        ids("y1992"),
        vec![out["bounded"].clone()],
        "validTo bounds a derive: {out}"
    );
    assert!(ids("y1996").is_empty(), "{out}");
    assert_eq!(
        ids("y2015"),
        vec![out["a"].clone()],
        "a holds up to the change: {out}"
    );
    assert_eq!(
        ids("y2022"),
        vec![out["b"]["id"].clone()],
        "b holds from its validFrom: {out}"
    );
    assert!(
        ids("y2027").is_empty(),
        "b ends at its validTo and a no longer holds after the change: {out}"
    );

    std::fs::remove_file(&path).ok();
    fx.drop_db().await;
}

// ── A playbook shares a belief with the team and keeps it shared on supersede ──
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn playbook_team_belief_is_shared_and_kept_team_on_supersede() {
    let fx = Fixture::new().await;
    let writer: Arc<dyn EpistemicWriter> = Arc::new(MemWriter::new(fx.store(), None, None));
    let scopes = vec![
        "mem:derive".to_string(),
        "mem:supersede".to_string(),
        "mem:recall".to_string(),
    ];
    let run_as = |actor: &str, code: &'static str| {
        let ctx = RunContext::new(
            ActorId::new(actor),
            ProvenanceSource::ExecutableDoc {
                concept_id: ConceptId::new("playbooks/team-share"),
            },
            dt("2026-01-02T00:00:00Z"),
        );
        let cb = run_callback(ctx, writer.clone());
        let scopes = scopes.clone();
        async move {
            WasmExecutor::new()
                .unwrap()
                .evaluate(
                    SandboxRun {
                        code,
                        scopes: &scopes,
                        timeout_ms: Some(30_000),
                        args: None,
                        stop: None,
                        cancel: None,
                        logs: None,
                    },
                    Uuid::new_v4(),
                    &HostImports::default(),
                    Some(cb),
                )
                .await
        }
    };

    let a = run_as(
        "agent-1",
        r#"
        const x = mem.derive("the gateway is patched", [], { visibility: "team" });
        const y = mem.supersede(x.id, "the gateway is patched and rebooted", "rebooted");
        ({ y: y.id })
    "#,
    )
    .await;
    assert!(a.success(), "agent-1's run failed: {:?}", a.error());
    let successor = a.output["y"].as_str().expect("successor id").to_string();

    let b = run_as(
        "agent-2",
        r#"({ seen: mem.recall("gateway").map(c => c.id) })"#,
    )
    .await;
    assert!(b.success(), "agent-2's run failed: {:?}", b.error());
    let seen = b.output["seen"].as_array().expect("recall ids");
    assert!(
        seen.iter().any(|id| id == successor.as_str()),
        "another actor recalls the inherited team successor: {}",
        b.output
    );
    let vis = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{successor}";
                 $o isa ownership, links (owned: $b), has visibility $v;
               fetch {{ "v": $v }};"#
        ))
        .await;
    assert_eq!(vis.len(), 1, "{vis:?}");
    assert_eq!(vis[0]["v"], "team");

    fx.drop_db().await;
}
