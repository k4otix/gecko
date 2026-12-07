//! World-time windows, supersede modes and two-axis reads through the epistemic API
//! (live TypeDB).
//!
//! Each test drives the real [`MemWriter`] over a throwaway database on
//! `localhost:1729` (admin/password), stamping its writes from a fixed clock so every
//! recorded time is exact, and drops the database afterwards. The real `gecko`
//! database is never touched.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::StreamExt;
use tokio::sync::Mutex;

use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_engine::db::write_stamp::FixedClock;
use gecko_engine::db::{RouterGraphStore, run_graph_writes};
use gecko_extension_api::{
    ActorId, BeliefDraft, ConceptId, ContextBudget, DateTime, DerivationMethod, Embedder,
    EpistemicError, EpistemicReader, EpistemicWriter, FilterMeta, GeckoExtension, KnowledgeChange,
    MemId, ProvenanceSource, RecallQuery, RunContext, SemanticIndex, SupersedeMode, Visibility,
};
use mem_gecko::MemWriter;
use ulid::Ulid;

mod common;
#[path = "common/provenance.rs"]
mod provenance;

const CORE_SCHEMA: &str = include_str!("../../gecko-engine/schema/core_schema.tql");

/// A throwaway database with the core and mem schemas applied.
struct Fixture {
    shared: Arc<Mutex<TypeDbRouter>>,
    name: String,
}

impl Fixture {
    async fn new() -> Self {
        let name = format!("bt_api_{}", Ulid::generate().to_string().to_lowercase());
        let mut router = TypeDbRouter::new(DbConfig {
            address: "localhost:1729".to_string(),
            database: name.clone(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        });
        router
            .apply_schema(CORE_SCHEMA)
            .await
            .expect("core schema applies");
        router
            .apply_schema(mem_gecko::MemGecko::new().schema())
            .await
            .expect("mem substrate schema applies");
        Fixture {
            shared: Arc::new(Mutex::new(router)),
            name,
        }
    }

    /// A writer whose writes are stamped by a fresh stamper over a clock fixed at
    /// `at`: its first write is stamped `at`, and each later one 1µs after the last.
    async fn writer_at(&self, at: DateTime) -> MemWriter {
        self.writer_with_index_at(at, None, None).await
    }

    /// [`writer_at`](Self::writer_at) with an embedder and index.
    async fn writer_with_index_at(
        &self,
        at: DateTime,
        embedder: Option<Arc<dyn Embedder>>,
        index: Option<Arc<dyn SemanticIndex>>,
    ) -> MemWriter {
        let handle = self
            .shared
            .lock()
            .await
            .graph_handle()
            .await
            .expect("graph handle")
            .with_clock(Arc::new(FixedClock(at)));
        MemWriter::new(
            Arc::new(RouterGraphStore::from_handle(handle)),
            embedder,
            index,
        )
    }

    async fn raw_fetch(&self, tql: &str) -> Vec<serde_json::Value> {
        let mut router = self.shared.lock().await;
        let tx = router.begin_read().await.expect("read tx");
        let answer = tx.query(tql).await.expect("read query");
        let mut out = Vec::new();
        if answer.is_document_stream() {
            let mut stream = answer.into_documents();
            while let Some(doc) = stream.next().await {
                let doc = doc.expect("document");
                out.push(serde_json::from_str(&doc.into_json().to_string()).unwrap());
            }
        }
        out
    }

    async fn raw_write(&self, tql: &str) {
        let mut router = self.shared.lock().await;
        let tx = router.begin_write().await.expect("write tx");
        tx.query(tql).await.expect("write query");
        tx.commit().await.expect("commit");
    }

    /// Writes raw memory items, each given its ownership and source-link by
    /// [`provenance::seed_provenance`] in the same transaction.
    async fn raw_seed(&self, tql: &str) {
        let mut router = self.shared.lock().await;
        let tx = router.begin_write().await.expect("write tx");
        tx.query(tql).await.expect("write query");
        run_graph_writes(&tx, &provenance::seed_provenance())
            .await
            .expect("seed provenance");
        tx.commit().await.expect("commit");
    }

    async fn drop_db(&self) {
        let mut router = self.shared.lock().await;
        common::drop_db_with_retry(&mut router, &self.name).await;
    }
}

fn dt(s: &str) -> DateTime {
    chrono::DateTime::parse_from_rfc3339(s)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

fn ctx_at(actor: &str, at: DateTime) -> RunContext {
    RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, at)
}

/// A private draft owned by `owner` with world-time bounds `vf` and `vt`.
fn draft(text: &str, owner: &str, vf: Option<DateTime>, vt: Option<DateTime>) -> BeliefDraft {
    BeliefDraft {
        text: text.to_string(),
        owner: ActorId::new(owner),
        visibility: Visibility::Private,
        confidence: Some(0.8),
        entrenchment: None,
        valid_from: vf,
        valid_to: vt,
    }
}

/// A draft with no world-time bounds.
fn plain(text: &str) -> BeliefDraft {
    draft(text, "agent-1", None, None)
}

/// Asserts `b` in a run of `actor` starting at `at`.
async fn assert_as(w: &MemWriter, actor: &str, at: DateTime, b: BeliefDraft) -> MemId {
    w.assert_belief(&ctx_at(actor, at), b, &[], DerivationMethod::HumanAssertion)
        .await
        .expect("assert commits")
}

fn sorted(ids: Vec<MemId>) -> Vec<MemId> {
    let mut ids = ids;
    ids.sort();
    ids
}

fn set(ids: &[&MemId]) -> Vec<MemId> {
    sorted(ids.iter().map(|id| (*id).clone()).collect())
}

fn invalid_input(e: EpistemicError) -> String {
    match e {
        EpistemicError::InvalidInput(msg) => msg,
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

fn storage(e: EpistemicError) -> String {
    match e {
        EpistemicError::Storage(msg) => msg,
        other => panic!("expected Storage, got {other:?}"),
    }
}

/// A `belief-validity` row: (valid-from, valid-to, recorded-from, recorded-to).
type ValidityRow = (DateTime, Option<DateTime>, DateTime, Option<DateTime>);

fn graph_dt(v: &serde_json::Value) -> DateTime {
    let text = v.as_str().unwrap_or_else(|| panic!("a datetime: {v}"));
    chrono::NaiveDateTime::parse_from_str(text.trim_end_matches('Z'), "%Y-%m-%dT%H:%M:%S%.f")
        .unwrap_or_else(|e| panic!("a datetime `{text}`: {e}"))
        .and_utc()
}

fn graph_dt_opt(v: &serde_json::Value) -> Option<DateTime> {
    (!v.is_null()).then(|| graph_dt(v))
}

/// Every `belief-validity` row of belief `id`, sorted.
async fn validity_rows(fx: &Fixture, id: &MemId) -> Vec<ValidityRow> {
    let docs = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 $v isa belief-validity, links (subject: $b);
               fetch {{ "vf": $v.valid-from, "vt": $v.valid-to,
                        "rf": $v.recorded-from, "rt": $v.recorded-to }};"#,
            id.0
        ))
        .await;
    let mut rows: Vec<ValidityRow> = docs
        .iter()
        .map(|d| {
            (
                graph_dt(&d["vf"]),
                graph_dt_opt(&d["vt"]),
                graph_dt(&d["rf"]),
                graph_dt_opt(&d["rt"]),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// Replaces belief `id`'s currently believed rows with `rows`, all recorded from `at`.
async fn rewrite_rows(fx: &Fixture, id: &MemId, at: &str, rows: &[(&str, Option<&str>)]) {
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}";
             $v isa belief-validity, links (subject: $b); not {{ $v has recorded-to $rt; }};
           update $v has recorded-to {at};"#,
        id.0
    ))
    .await;
    for (vf, vt) in rows {
        let to = vt
            .map(|t| format!(", has valid-to {t}"))
            .unwrap_or_default();
        fx.raw_write(&format!(
            r#"match $b isa belief, has concept-id "{}";
               insert belief-validity (subject: $b), has valid-from {vf}{to},
                      has recorded-from {at};"#,
            id.0
        ))
        .await;
    }
}

/// The belief-state of belief `id`.
async fn state_of(fx: &Fixture, id: &MemId) -> String {
    let docs = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has belief-state $s;
               fetch {{ "s": $s }};"#,
            id.0
        ))
        .await;
    docs[0]["s"].as_str().unwrap().to_string()
}

/// How many beliefs the database holds.
async fn belief_count(fx: &Fixture) -> usize {
    fx.raw_fetch(r#"match $b isa belief; fetch { "k": "x" };"#)
        .await
        .len()
}

/// A recall by `actor` in a run at `run` with the given times, as ids in answer order.
async fn recall(
    w: &MemWriter,
    actor: &str,
    run: DateTime,
    as_of: Option<DateTime>,
    known_at: Option<DateTime>,
) -> Vec<MemId> {
    w.recall(
        &ctx_at(actor, run),
        RecallQuery {
            text: String::new(),
            as_of,
            known_at,
        },
        ContextBudget { max_chunks: 20 },
    )
    .await
    .expect("recall")
    .into_iter()
    .map(|c| c.id)
    .collect()
}

// ── The payroll questions (spec §4.6) ────────────────────────────────────────

/// The beliefs of the payroll example.
struct Payroll {
    /// "Host x is internal", recorded Jan 1 from Jan 1.
    internal: MemId,
    /// "Host x is internet-facing", recorded Mar 15: the world changed on Feb 15.
    facing: MemId,
    /// "Host y is exposed", recorded Mar 15 as holding from Feb 1: learned late.
    late: MemId,
    /// "Host z is patched", recorded Jan 1 and retracted Mar 20.
    patched: MemId,
}

async fn payroll(fx: &Fixture) -> Payroll {
    let jan1 = dt("2026-01-01T00:00:00Z");
    let mar15 = dt("2026-03-15T00:00:00Z");
    let w = fx.writer_at(jan1).await;
    let internal = assert_as(&w, "agent-1", jan1, plain("host x is internal")).await;
    let patched = assert_as(&w, "agent-1", jan1, plain("host z is patched")).await;
    let w = fx.writer_at(mar15).await;
    let changed = w
        .supersede(
            &ctx_at("agent-1", mar15),
            internal.clone(),
            draft(
                "host x is internet-facing",
                "agent-1",
                Some(dt("2026-02-15T00:00:00Z")),
                None,
            ),
            "exposed since feb 15",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(changed.mode, SupersedeMode::WorldChange);
    let late = assert_as(
        &w,
        "agent-1",
        mar15,
        draft(
            "host y is exposed",
            "agent-1",
            Some(dt("2026-02-01T00:00:00Z")),
            None,
        ),
    )
    .await;
    fx.writer_at(dt("2026-03-20T00:00:00Z"))
        .await
        .retract(
            &ctx_at("agent-1", dt("2026-03-20T00:00:00Z")),
            patched.clone(),
            None,
        )
        .await
        .unwrap();
    Payroll {
        internal,
        facing: changed.id,
        late,
        patched,
    }
}

fn june() -> RunContext {
    ctx_at("agent-1", dt("2026-06-01T00:00:00Z"))
}

#[tokio::test]
async fn payroll_q1_believed_at_reads_current_knowledge() {
    let fx = Fixture::new().await;
    let p = payroll(&fx).await;
    let w = fx.writer_at(dt("2026-06-01T00:00:00Z")).await;
    assert_eq!(
        sorted(
            w.believed_at(&june(), dt("2026-02-10T00:00:00Z"))
                .await
                .unwrap()
        ),
        set(&[&p.internal, &p.late]),
        "on Feb 10 host x was still internal and host y already exposed"
    );
    assert_eq!(
        sorted(
            w.believed_at(&june(), dt("2026-02-25T00:00:00Z"))
                .await
                .unwrap()
        ),
        set(&[&p.facing, &p.late]),
        "on Feb 25 host x was internet-facing; the retracted belief is never current"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn payroll_q2_believed_as_of_reads_a_past_recording() {
    let fx = Fixture::new().await;
    let p = payroll(&fx).await;
    let w = fx.writer_at(dt("2026-06-01T00:00:00Z")).await;
    let feb25 = dt("2026-02-25T00:00:00Z");
    assert_eq!(
        sorted(
            w.believed_as_of(&june(), feb25, dt("2026-03-01T00:00:00Z"))
                .await
                .unwrap()
        ),
        set(&[&p.internal, &p.patched]),
        "as recorded on Mar 1"
    );
    assert_eq!(
        sorted(
            w.believed_as_of(&june(), feb25, dt("2026-03-16T00:00:00Z"))
                .await
                .unwrap()
        ),
        set(&[&p.facing, &p.late, &p.patched]),
        "as recorded on Mar 16, before the retraction"
    );
    assert_eq!(
        sorted(
            w.believed_as_of(&june(), feb25, dt("2026-04-01T00:00:00Z"))
                .await
                .unwrap()
        ),
        set(&[&p.facing, &p.late]),
        "as recorded after the retraction"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn payroll_q3_as_known_then_audit() {
    let fx = Fixture::new().await;
    let p = payroll(&fx).await;
    let w = fx.writer_at(dt("2026-06-01T00:00:00Z")).await;
    let feb25 = dt("2026-02-25T00:00:00Z");
    assert_eq!(
        sorted(w.believed_as_of(&june(), feb25, feb25).await.unwrap()),
        set(&[&p.internal, &p.patched]),
        "what we believed on Feb 25 about Feb 25"
    );
    assert_eq!(
        sorted(recall(&w, "agent-1", dt("2026-06-01T00:00:00Z"), None, Some(feb25)).await),
        set(&[&p.internal, &p.patched]),
        "recall with only knownAt is the same audit"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn payroll_q4_knowledge_diff_reports_dropped_and_added() {
    let fx = Fixture::new().await;
    let p = payroll(&fx).await;
    let w = fx.writer_at(dt("2026-06-01T00:00:00Z")).await;
    let feb25 = dt("2026-02-25T00:00:00Z");
    let mut want = vec![
        (p.internal.clone(), KnowledgeChange::Dropped),
        (p.patched.clone(), KnowledgeChange::Dropped),
        (p.facing.clone(), KnowledgeChange::Added),
        (p.late.clone(), KnowledgeChange::Added),
    ];
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        w.knowledge_diff(&june(), feb25, feb25).await.unwrap(),
        want,
        "reconciliation of Feb 25, sorted by id"
    );
    let feb10 = dt("2026-02-10T00:00:00Z");
    let mut want = vec![
        (p.patched.clone(), KnowledgeChange::Dropped),
        (p.late.clone(), KnowledgeChange::Added),
    ];
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        w.knowledge_diff(&june(), feb10, feb10).await.unwrap(),
        want,
        "on Feb 10 host x's belief is unchanged"
    );
    assert!(
        w.knowledge_diff(&june(), feb25, dt("2026-04-01T00:00:00Z"))
            .await
            .unwrap()
            .is_empty(),
        "nothing about Feb 25 changed since Apr 1"
    );
    fx.drop_db().await;
}

/// A fresh actor's knowledge diff reads another agent's shared beliefs and hides its
/// private ones.
#[tokio::test]
async fn knowledge_diff_for_a_fresh_actor_sees_shared_beliefs() {
    let fx = Fixture::new().await;
    let mar15 = dt("2026-03-15T00:00:00Z");
    let feb1 = Some(dt("2026-02-01T00:00:00Z"));
    let w = fx.writer_at(mar15).await;
    let shared = BeliefDraft {
        visibility: Visibility::Shared,
        ..draft("host y is exposed", "agent-1", feb1, None)
    };
    let late = assert_as(&w, "agent-1", mar15, shared).await;
    assert_as(
        &w,
        "agent-1",
        mar15,
        draft("host w is exposed", "agent-1", feb1, None),
    )
    .await;

    let feb10 = dt("2026-02-10T00:00:00Z");
    let fresh = ctx_at("agent-never-wrote", dt("2026-06-01T00:00:00Z"));
    assert_eq!(
        w.knowledge_diff(&fresh, feb10, feb10).await.unwrap(),
        vec![(late, KnowledgeChange::Added)],
        "the shared belief learned late, never the private one"
    );
    fx.drop_db().await;
}

// ── Corrections ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_correction_removes_the_old_belief_from_current_knowledge_only() {
    let fx = Fixture::new().await;
    let (jan1, jan15, mar1) = (
        dt("2026-01-01T00:00:00Z"),
        dt("2026-01-15T00:00:00Z"),
        dt("2026-03-01T00:00:00Z"),
    );
    let old = assert_as(
        &fx.writer_at(jan1).await,
        "agent-1",
        jan1,
        plain("first read"),
    )
    .await;
    let w = fx.writer_at(mar1).await;
    let new = w
        .supersede(
            &ctx_at("agent-1", mar1),
            old.clone(),
            draft("second read", "agent-1", Some(jan15), None),
            "it was never so",
            SupersedeMode::Correction,
        )
        .await
        .unwrap();
    assert_eq!(new.mode, SupersedeMode::Correction);
    assert_eq!(state_of(&fx, &old).await, "superseded");
    assert_eq!(
        validity_rows(&fx, &old).await,
        vec![(jan1, None, jan1, Some(mar1))],
        "the old row is closed on system time, its window untouched, and nothing is re-inserted"
    );
    assert_eq!(
        validity_rows(&fx, &new.id).await,
        vec![(jan15, None, mar1, None)]
    );
    for at in ["2026-01-01T00:00:00Z", "2026-01-10T00:00:00Z"] {
        assert!(
            w.believed_at(&june(), dt(at)).await.unwrap().is_empty(),
            "the old belief is in no current knowledge, at {at}"
        );
    }
    assert_eq!(
        w.believed_at(&june(), dt("2026-02-01T00:00:00Z"))
            .await
            .unwrap(),
        vec![new.id.clone()]
    );
    let feb1 = dt("2026-02-01T00:00:00Z");
    assert_eq!(
        w.believed_as_of(&june(), feb1, feb1).await.unwrap(),
        vec![old.clone()],
        "the audit trail still has the old belief"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_correction_inherits_the_old_window_when_none_is_given() {
    let fx = Fixture::new().await;
    let (jan1, apr1) = (dt("2026-01-01T00:00:00Z"), dt("2026-04-01T00:00:00Z"));
    let old = assert_as(
        &fx.writer_at(jan1).await,
        "agent-1",
        jan1,
        plain("two spells"),
    )
    .await;
    rewrite_rows(
        &fx,
        &old,
        "2026-01-02T00:00:00",
        &[
            ("2026-01-01T00:00:00", Some("2026-02-01T00:00:00")),
            ("2026-03-01T00:00:00", None),
        ],
    )
    .await;
    let jan2 = dt("2026-01-02T00:00:00Z");
    let new = fx
        .writer_at(apr1)
        .await
        .supersede(
            &ctx_at("agent-1", apr1),
            old.clone(),
            plain("two spells, restated"),
            "reworded",
            SupersedeMode::Correction,
        )
        .await
        .unwrap();
    assert_eq!(new.mode, SupersedeMode::Correction);
    assert_eq!(
        validity_rows(&fx, &new.id).await,
        vec![
            (jan1, Some(dt("2026-02-01T00:00:00Z")), apr1, None),
            (dt("2026-03-01T00:00:00Z"), None, apr1, None),
        ],
        "both current rows are inherited, with and without a valid-to"
    );
    assert_eq!(
        validity_rows(&fx, &old).await,
        vec![
            (jan1, None, jan1, Some(jan2)),
            (jan1, Some(dt("2026-02-01T00:00:00Z")), jan2, Some(apr1)),
            (dt("2026-03-01T00:00:00Z"), None, jan2, Some(apr1)),
        ],
        "every current row of the old belief is closed at the stamp"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_correction_with_only_valid_to_starts_at_occurred_at() {
    let fx = Fixture::new().await;
    let (jan1, mar1, stamp) = (
        dt("2026-01-01T00:00:00Z"),
        dt("2026-03-01T00:00:00Z"),
        dt("2026-03-02T00:00:00Z"),
    );
    let old = assert_as(
        &fx.writer_at(jan1).await,
        "agent-1",
        jan1,
        plain("open-ended"),
    )
    .await;
    let jun1 = dt("2026-06-01T00:00:00Z");
    let new = fx
        .writer_at(stamp)
        .await
        .supersede(
            &ctx_at("agent-1", mar1),
            old,
            draft("ends in june", "agent-1", None, Some(jun1)),
            "it ends",
            SupersedeMode::Correction,
        )
        .await
        .unwrap();
    assert_eq!(
        validity_rows(&fx, &new.id).await,
        vec![(mar1, Some(jun1), stamp, None)],
        "a draft bound replaces inheritance; the missing start is the run's occurred_at"
    );
    fx.drop_db().await;
}

// ── Windows and world changes ────────────────────────────────────────────────

#[tokio::test]
async fn a_world_change_on_a_multi_interval_belief_truncates_only_the_containing_row() {
    let fx = Fixture::new().await;
    let jan1 = dt("2026-01-01T00:00:00Z");
    let old = assert_as(
        &fx.writer_at(jan1).await,
        "agent-1",
        jan1,
        plain("three spells"),
    )
    .await;
    rewrite_rows(
        &fx,
        &old,
        "2026-01-02T00:00:00",
        &[
            ("2026-01-01T00:00:00", Some("2026-02-01T00:00:00")),
            ("2026-03-01T00:00:00", Some("2026-04-01T00:00:00")),
            ("2026-05-01T00:00:00", None),
        ],
    )
    .await;
    let (jan2, mar15, jun1) = (
        dt("2026-01-02T00:00:00Z"),
        dt("2026-03-15T00:00:00Z"),
        dt("2026-06-01T00:00:00Z"),
    );
    let new = fx
        .writer_at(jun1)
        .await
        .supersede(
            &ctx_at("agent-1", jun1),
            old.clone(),
            draft("changed mid-march", "agent-1", Some(mar15), None),
            "world change",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(new.mode, SupersedeMode::WorldChange);
    let (feb1, mar1, apr1, may1) = (
        dt("2026-02-01T00:00:00Z"),
        dt("2026-03-01T00:00:00Z"),
        dt("2026-04-01T00:00:00Z"),
        dt("2026-05-01T00:00:00Z"),
    );
    assert_eq!(
        validity_rows(&fx, &old).await,
        vec![
            (jan1, None, jan1, Some(jan2)),
            (jan1, Some(feb1), jan2, None),
            (mar1, Some(mar15), jun1, None),
            (mar1, Some(apr1), jan2, Some(jun1)),
            (may1, None, jan2, Some(jun1)),
        ],
        "the earlier row is untouched, the containing row is truncated at eff and the later row is closed"
    );
    assert_eq!(
        validity_rows(&fx, &new.id).await,
        vec![(mar15, None, jun1, None)]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_world_change_at_a_later_rows_start_is_a_world_change_that_keeps_earlier_rows() {
    let fx = Fixture::new().await;
    let jan1 = dt("2026-01-01T00:00:00Z");
    let old = assert_as(
        &fx.writer_at(jan1).await,
        "agent-1",
        jan1,
        plain("two spells"),
    )
    .await;
    rewrite_rows(
        &fx,
        &old,
        "2026-01-02T00:00:00",
        &[
            ("2026-01-01T00:00:00", Some("2026-02-01T00:00:00")),
            ("2026-03-01T00:00:00", None),
        ],
    )
    .await;
    let (jan2, jan15, feb1, mar1) = (
        dt("2026-01-02T00:00:00Z"),
        dt("2026-01-15T00:00:00Z"),
        dt("2026-02-01T00:00:00Z"),
        dt("2026-03-01T00:00:00Z"),
    );
    let w = fx.writer_at(jan15).await;
    let new = w
        .supersede(
            &ctx_at("agent-1", jan15),
            old.clone(),
            draft("changes in march", "agent-1", Some(mar1), None),
            "world change",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(
        new.mode,
        SupersedeMode::WorldChange,
        "the earlier row stays current, so the write is not a correction"
    );
    assert_eq!(
        validity_rows(&fx, &old).await,
        vec![
            (jan1, None, jan1, Some(jan2)),
            (jan1, Some(feb1), jan2, None),
            (mar1, None, jan2, Some(jan15)),
        ],
        "only the row starting at eff is closed"
    );
    assert_eq!(
        w.believed_at(&june(), dt("2026-01-20T00:00:00Z"))
            .await
            .unwrap(),
        vec![old.clone()],
        "old still holds over its earlier row"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_future_effective_belief_is_excluded_from_gate_until_it_holds() {
    let fx = Fixture::new().await;
    let (feb1, mar1) = (dt("2026-02-01T00:00:00Z"), dt("2026-03-01T00:00:00Z"));
    let w = fx.writer_at(feb1).await;
    let b = assert_as(
        &w,
        "agent-1",
        feb1,
        draft("the policy applies from march", "agent-1", Some(mar1), None),
    )
    .await;
    let agent = ActorId::new("agent-1");
    assert!(
        !w.gate(&b, &agent, dt("2026-02-15T00:00:00Z"))
            .await
            .unwrap()
    );
    assert!(
        !w.gate(&b, &agent, dt("2026-02-28T23:59:59Z"))
            .await
            .unwrap()
    );
    assert!(w.gate(&b, &agent, mar1).await.unwrap());
    assert!(
        recall(&w, "agent-1", dt("2026-02-15T00:00:00Z"), None, None)
            .await
            .is_empty(),
        "present-state recall before it holds"
    );
    assert_eq!(recall(&w, "agent-1", mar1, None, None).await, vec![b]);
    fx.drop_db().await;
}

/// B1 asserted Jan 1 holding until Sep 1, superseded on Feb 20 by a world change
/// effective Mar 1 whose successor B2 holds until Jun 1.
async fn future_world_change(fx: &Fixture) -> (MemId, MemId) {
    let jan1 = dt("2026-01-01T00:00:00Z");
    let feb20 = dt("2026-02-20T00:00:00Z");
    let b1 = assert_as(
        &fx.writer_at(jan1).await,
        "agent-1",
        jan1,
        draft(
            "the exception is granted",
            "agent-1",
            None,
            Some(dt("2026-09-01T00:00:00Z")),
        ),
    )
    .await;
    let b2 = fx
        .writer_at(feb20)
        .await
        .supersede(
            &ctx_at("agent-1", feb20),
            b1.clone(),
            draft(
                "the exception is revoked",
                "agent-1",
                Some(dt("2026-03-01T00:00:00Z")),
                Some(dt("2026-06-01T00:00:00Z")),
            ),
            "revoked from march",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(b2.mode, SupersedeMode::WorldChange);
    (b1, b2.id)
}

#[tokio::test]
async fn a_future_effective_world_change_keeps_the_old_belief_gated_in_until_eff() {
    let fx = Fixture::new().await;
    let (b1, b2) = future_world_change(&fx).await;
    let w = fx.writer_at(dt("2026-02-21T00:00:00Z")).await;
    assert_eq!(state_of(&fx, &b1).await, "superseded");
    let agent = ActorId::new("agent-1");
    let feb25 = dt("2026-02-25T00:00:00Z");
    let mar1 = dt("2026-03-01T00:00:00Z");
    assert!(
        w.gate(&b1, &agent, feb25).await.unwrap(),
        "gate reads intervals, not state"
    );
    assert!(!w.gate(&b2, &agent, feb25).await.unwrap());
    assert!(!w.gate(&b1, &agent, mar1).await.unwrap());
    assert!(w.gate(&b2, &agent, mar1).await.unwrap());
    assert_eq!(recall(&w, "agent-1", feb25, None, None).await, vec![b1]);
    assert_eq!(recall(&w, "agent-1", mar1, None, None).await, vec![b2]);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_future_effective_world_change_refuses_retract_of_the_old_belief() {
    let fx = Fixture::new().await;
    let (b1, b2) = future_world_change(&fx).await;
    assert_eq!(
        validity_rows(&fx, &b2).await,
        vec![(
            dt("2026-03-01T00:00:00Z"),
            Some(dt("2026-06-01T00:00:00Z")),
            dt("2026-02-20T00:00:00Z"),
            None
        )],
        "the successor ends at its own valid_to, not the old belief's"
    );
    let feb25 = dt("2026-02-25T00:00:00Z");
    let w = fx.writer_at(feb25).await;
    let msg = storage(
        w.retract(&ctx_at("agent-1", feb25), b1.clone(), None)
            .await
            .expect_err("the old belief is no longer the head of its lineage"),
    );
    for want in [b1.0.as_str(), b2.0.as_str(), "nothing was committed"] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    let msg = storage(
        w.supersede(
            &ctx_at("agent-1", feb25),
            b1.clone(),
            plain("a third view"),
            "again",
            SupersedeMode::Correction,
        )
        .await
        .expect_err("the old belief cannot be superseded again"),
    );
    assert!(msg.contains(&b2.0), "the error names the successor: {msg}");
    assert_eq!(state_of(&fx, &b1).await, "superseded");
    assert_eq!(belief_count(&fx).await, 2, "nothing was committed");
    w.retract(&ctx_at("agent-1", feb25), b2.clone(), None)
        .await
        .expect("the head can be retracted");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_refusal_never_names_a_successor_the_caller_cannot_see() {
    let fx = Fixture::new().await;
    let (jan1, feb1) = (dt("2026-01-01T00:00:00Z"), dt("2026-02-01T00:00:00Z"));
    let team = BeliefDraft {
        visibility: Visibility::Team,
        ..draft("the shared view", "agent-2", None, None)
    };
    let b1 = assert_as(&fx.writer_at(jan1).await, "agent-2", jan1, team).await;
    fx.raw_write(r#"insert $a isa agent, has agent-id "agent-1";"#)
        .await;
    let w = fx.writer_at(feb1).await;
    assert!(
        w.gate(&b1, &ActorId::new("agent-1"), jan1).await.unwrap(),
        "the team belief is visible to agent-1"
    );
    let b2 = w
        .supersede(
            &ctx_at("agent-2", feb1),
            b1.clone(),
            draft("a private revision", "agent-2", None, None),
            "revised privately",
            SupersedeMode::Correction,
        )
        .await
        .expect("the owner supersedes its team belief")
        .id;
    let msg = storage(
        w.retract(&ctx_at("agent-1", feb1), b1.clone(), None)
            .await
            .expect_err("a superseded belief cannot be retracted"),
    );
    assert!(
        msg.contains(&b1.0) && msg.contains("not a current belief visible to the caller"),
        "{msg}"
    );
    assert!(!msg.contains(&b2.0), "names an invisible successor: {msg}");
    assert!(!msg.contains("successor"), "{msg}");
    let msg = storage(
        w.retract(&ctx_at("agent-2", feb1), b1.clone(), None)
            .await
            .expect_err("a superseded belief cannot be retracted"),
    );
    assert!(
        msg.contains(&format!("its latest visible successor is {}", b2.0)),
        "the owner, who can see it, is told the successor: {msg}"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn an_expiring_belief_leaves_gate_at_its_valid_to() {
    let fx = Fixture::new().await;
    let (jan1, apr1) = (dt("2026-01-01T00:00:00Z"), dt("2026-04-01T00:00:00Z"));
    let w = fx.writer_at(jan1).await;
    let b = assert_as(
        &w,
        "agent-1",
        jan1,
        draft("the exception expires apr 1", "agent-1", None, Some(apr1)),
    )
    .await;
    let agent = ActorId::new("agent-1");
    assert!(w.gate(&b, &agent, jan1).await.unwrap());
    assert!(
        w.gate(&b, &agent, dt("2026-03-31T23:59:59Z"))
            .await
            .unwrap()
    );
    assert!(
        !w.gate(&b, &agent, apr1).await.unwrap(),
        "the window is half-open"
    );
    assert_eq!(
        validity_rows(&fx, &b).await,
        vec![(jan1, Some(apr1), jan1, None)]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn an_inverted_or_empty_draft_window_is_refused() {
    let fx = Fixture::new().await;
    let jan1 = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_at(jan1).await;
    let old = assert_as(&w, "agent-1", jan1, plain("held")).await;
    let (feb1, mar1) = (dt("2026-02-01T00:00:00Z"), dt("2026-03-01T00:00:00Z"));
    for (vf, vt) in [(feb1, feb1), (mar1, feb1)] {
        let bad = || draft("bad window", "agent-1", Some(vf), Some(vt));
        let msg = invalid_input(
            w.assert_belief(
                &ctx_at("agent-1", jan1),
                bad(),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .expect_err("an empty or inverted window is refused"),
        );
        assert!(msg.contains("valid_to"), "{msg}");
        for mode in [SupersedeMode::WorldChange, SupersedeMode::Correction] {
            invalid_input(
                w.supersede(&ctx_at("agent-1", jan1), old.clone(), bad(), "r", mode)
                    .await
                    .expect_err("a supersede with an empty or inverted window is refused"),
            );
        }
    }
    assert_eq!(belief_count(&fx).await, 1, "nothing was committed");
    assert_eq!(state_of(&fx, &old).await, "asserted");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_valid_to_at_or_before_the_default_start_is_refused() {
    let fx = Fixture::new().await;
    let jan1 = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_at(jan1).await;
    let old = assert_as(&w, "agent-1", jan1, plain("held")).await;
    let run = dt("2026-03-01T00:00:00Z");
    for vt in [run, dt("2026-02-01T00:00:00Z")] {
        let bad = || draft("ends before it starts", "agent-1", None, Some(vt));
        invalid_input(
            w.assert_belief(
                &ctx_at("agent-1", run),
                bad(),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .expect_err("valid_to alone at or before occurred_at is refused"),
        );
        for mode in [SupersedeMode::WorldChange, SupersedeMode::Correction] {
            invalid_input(
                w.supersede(&ctx_at("agent-1", run), old.clone(), bad(), "r", mode)
                    .await
                    .expect_err("valid_to alone at or before occurred_at is refused"),
            );
        }
    }
    assert_eq!(belief_count(&fx).await, 1, "nothing was committed");
    fx.drop_db().await;
}

#[tokio::test]
async fn an_as_of_read_before_any_record_is_empty_not_an_error() {
    let fx = Fixture::new().await;
    let jan1 = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_at(jan1).await;
    assert_as(&w, "agent-1", jan1, plain("recorded jan 1")).await;
    let dec = dt("2025-12-01T00:00:00Z");
    assert!(
        w.believed_as_of(&june(), dec, dec)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        w.believed_as_of(&june(), dt("2026-01-05T00:00:00Z"), dec)
            .await
            .unwrap()
            .is_empty(),
        "a world time it holds at, as recorded before it was recorded"
    );
    assert!(
        recall(&w, "agent-1", jan1, None, Some(dec))
            .await
            .is_empty(),
        "knownAt before any record"
    );
    assert!(
        recall(&w, "agent-1", jan1, Some(dec), None)
            .await
            .is_empty(),
        "asOf before any world time"
    );
    assert!(
        w.knowledge_diff(&june(), dec, dec)
            .await
            .unwrap()
            .is_empty()
    );
    let stranger = ctx_at("agent-never-seen", jan1);
    assert!(
        w.believed_as_of(&stranger, jan1, jan1)
            .await
            .unwrap()
            .is_empty()
    );
    fx.drop_db().await;
}

// ── The supersede reply ──────────────────────────────────────────────────────

#[tokio::test]
async fn supersede_reports_correction_for_a_same_instant_world_change() {
    let fx = Fixture::new().await;
    let t = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_at(dt("2026-01-01T00:00:05Z")).await;
    let first = assert_as(&w, "agent-1", t, plain("first take")).await;
    let same_run = w
        .supersede(
            &ctx_at("agent-1", t),
            first.clone(),
            plain("second take"),
            "same run",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(
        same_run.mode,
        SupersedeMode::Correction,
        "a world change at the old belief's start is applied as a correction"
    );
    let explicit = w
        .supersede(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            same_run.id.clone(),
            draft("third take", "agent-1", Some(t), None),
            "restated from the start",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(
        explicit.mode,
        SupersedeMode::Correction,
        "an explicit valid_from at the containing row's start is a correction too"
    );
    let later = w
        .supersede(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            explicit.id.clone(),
            plain("fourth take"),
            "the world changed",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(later.mode, SupersedeMode::WorldChange);
    fx.drop_db().await;
}

// ── Recall routing ───────────────────────────────────────────────────────────

struct StubEmbedder;
impl Embedder for StubEmbedder {
    fn model_id(&self) -> &str {
        "stub"
    }
    fn dim(&self) -> usize {
        3
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(vec![0.1, 0.2, 0.3])
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>, EpistemicError> {
        Ok(vec![0.1, 0.2, 0.3])
    }
}

/// An index that records whether it was queried and surfaces nothing.
#[derive(Default)]
struct WatchedIndex {
    queried: AtomicBool,
}
impl SemanticIndex for WatchedIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<(), EpistemicError> {
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<(), EpistemicError> {
        Ok(())
    }
    fn query(
        &self,
        _v: &[f32],
        _k: usize,
        _p: &FilterMeta,
    ) -> Result<Vec<(ConceptId, f32)>, EpistemicError> {
        self.queried.store(true, Ordering::SeqCst);
        Ok(vec![])
    }
    fn model_id(&self) -> &str {
        "stub"
    }
}

#[tokio::test]
async fn recall_as_of_without_known_at_reads_current_knowledge() {
    let fx = Fixture::new().await;
    let (jan1, mar1) = (dt("2026-01-01T00:00:00Z"), dt("2026-03-01T00:00:00Z"));
    let b = assert_as(
        &fx.writer_at(jan1).await,
        "agent-1",
        jan1,
        plain("withdrawn"),
    )
    .await;
    fx.writer_at(mar1)
        .await
        .retract(&ctx_at("agent-1", mar1), b.clone(), None)
        .await
        .unwrap();
    let index = Arc::new(WatchedIndex::default());
    let w = fx
        .writer_with_index_at(
            dt("2026-06-01T00:00:00Z"),
            Some(Arc::new(StubEmbedder)),
            Some(index.clone()),
        )
        .await;
    let (run, feb1) = (dt("2026-06-01T00:00:00Z"), dt("2026-02-01T00:00:00Z"));
    assert!(
        recall(&w, "agent-1", run, Some(feb1), None)
            .await
            .is_empty(),
        "asOf alone is what we now believe held on Feb 1"
    );
    assert_eq!(
        recall(&w, "agent-1", run, Some(feb1), Some(feb1)).await,
        vec![b],
        "asOf with knownAt reads the recording of Feb 1"
    );
    assert!(
        !index.queried.load(Ordering::SeqCst),
        "an as-of recall never touches the index"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn recall_known_at_alone_reads_as_known_then() {
    let fx = Fixture::new().await;
    let jan1 = dt("2026-01-01T00:00:00Z");
    let mar15 = dt("2026-03-15T00:00:00Z");
    let b1 = assert_as(
        &fx.writer_at(jan1).await,
        "agent-1",
        jan1,
        plain("internal"),
    )
    .await;
    let b2 = fx
        .writer_at(mar15)
        .await
        .supersede(
            &ctx_at("agent-1", mar15),
            b1.clone(),
            draft(
                "internet-facing",
                "agent-1",
                Some(dt("2026-02-15T00:00:00Z")),
                None,
            ),
            "learned late",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    let index = Arc::new(WatchedIndex::default());
    let w = fx
        .writer_with_index_at(
            dt("2026-06-01T00:00:00Z"),
            Some(Arc::new(StubEmbedder)),
            Some(index.clone()),
        )
        .await;
    let (run, feb25) = (dt("2026-06-01T00:00:00Z"), dt("2026-02-25T00:00:00Z"));
    assert_eq!(
        recall(&w, "agent-1", run, None, Some(feb25)).await,
        vec![b1],
        "knownAt alone is what we believed on Feb 25 about Feb 25"
    );
    assert_eq!(
        recall(&w, "agent-1", run, Some(feb25), None).await,
        vec![b2],
        "asOf alone is what we now believe about Feb 25"
    );
    assert!(!index.queried.load(Ordering::SeqCst));
    fx.drop_db().await;
}

#[tokio::test]
async fn known_at_occurred_at_does_not_see_the_runs_own_writes() {
    let fx = Fixture::new().await;
    let run = dt("2026-01-01T00:00:00Z");
    // The run's writes are stamped after the run started.
    let w = fx.writer_at(dt("2026-01-01T00:00:01Z")).await;
    let b = assert_as(&w, "agent-1", run, plain("written this run")).await;
    assert!(
        recall(&w, "agent-1", run, None, Some(run)).await.is_empty(),
        "recorded after occurred_at, so not known at it"
    );
    assert_eq!(
        recall(&w, "agent-1", run, None, None).await,
        vec![b.clone()],
        "present-state recall in the same run sees it"
    );
    assert_eq!(recall(&w, "agent-1", run, Some(run), None).await, vec![b]);
    fx.drop_db().await;
}

// ── Diffs and contests ───────────────────────────────────────────────────────

#[tokio::test]
async fn knowledge_diff_is_scoped_to_the_callers_visibility() {
    let fx = Fixture::new().await;
    let (jan1, mar1) = (dt("2026-01-01T00:00:00Z"), dt("2026-03-01T00:00:00Z"));
    let feb1 = dt("2026-02-01T00:00:00Z");
    let w = fx.writer_at(mar1).await;
    let late = |text: &str, owner: &str, vis: Visibility| BeliefDraft {
        visibility: vis,
        ..draft(text, owner, Some(jan1), None)
    };
    let own = assert_as(
        &w,
        "agent-1",
        mar1,
        late("mine", "agent-1", Visibility::Private),
    )
    .await;
    let theirs = assert_as(
        &w,
        "agent-2",
        mar1,
        late("theirs", "agent-2", Visibility::Private),
    )
    .await;
    let team = assert_as(
        &w,
        "agent-2",
        mar1,
        late("ours", "agent-2", Visibility::Team),
    )
    .await;
    let mut want = vec![
        (own.clone(), KnowledgeChange::Added),
        (team.clone(), KnowledgeChange::Added),
    ];
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        w.knowledge_diff(&ctx_at("agent-1", mar1), feb1, feb1)
            .await
            .unwrap(),
        want,
        "another agent's private belief is not in the caller's diff"
    );
    let mut want = vec![
        (theirs, KnowledgeChange::Added),
        (team, KnowledgeChange::Added),
    ];
    want.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        w.knowledge_diff(&ctx_at("agent-2", mar1), feb1, feb1)
            .await
            .unwrap(),
        want,
        "and the caller's own private belief is not in the other agent's"
    );
    fx.drop_db().await;
}

/// Whether `contested-as-of(id, tt)` is true.
async fn contested_as_of(fx: &Fixture, id: &MemId, tt: &str) -> bool {
    !fx.raw_fetch(&format!(
        r#"match $b isa belief, has concept-id "{}"; true == contested-as-of($b, {tt});
           fetch {{ "k": "x" }};"#,
        id.0
    ))
    .await
    .is_empty()
}

#[tokio::test]
async fn contest_stamps_created_at_and_contested_as_of_reads_it() {
    let fx = Fixture::new().await;
    let jan1 = dt("2026-01-01T00:00:00Z");
    let w = fx.writer_at(jan1).await;
    let a = assert_as(&w, "agent-1", jan1, plain("a")).await;
    let b = assert_as(&w, "agent-1", jan1, plain("b")).await;
    let mar1 = dt("2026-03-01T00:00:00Z");
    let anomaly = fx
        .writer_at(mar1)
        .await
        .contest(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            &[a.clone(), b],
        )
        .await
        .unwrap();
    let stamped = fx
        .raw_fetch(&format!(
            r#"match $an isa anomaly, has concept-id "{}";
                 $c isa contradiction, links (hub: $an), has created-at $ca;
               fetch {{ "ca": $ca }};"#,
            anomaly.0
        ))
        .await;
    assert_eq!(stamped.len(), 1);
    assert_eq!(
        graph_dt(&stamped[0]["ca"]),
        mar1,
        "created-at is the write stamp, not occurred_at"
    );
    assert!(!contested_as_of(&fx, &a, "2026-02-28T23:59:59").await);
    assert!(contested_as_of(&fx, &a, "2026-03-01T00:00:00").await);

    fx.drop_db().await;
}

// ── Identity ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn canonical_entity_as_of_reads_a_superseded_resolution_as_recorded() {
    let fx = Fixture::new().await;
    // A resolution of a ↔ b recorded Jan 1, corrected on Mar 1 by one of a ↔ c.
    fx.raw_seed(
        r#"insert
             $ra isa concept, has concept-id "src-a/host";
             $rb isa concept, has concept-id "src-b/host";
             $rc isa concept, has concept-id "src-c/host";
             $ep isa episode, has concept-id "mem/ep/rs",
                 has event-time 2026-01-01T00:00:00, has ingest-time 2026-01-01T00:00:00;
             $old isa resolution, has concept-id "mem/bel/res-old", has belief-state "superseded";
             $new isa resolution, has concept-id "mem/bel/res-new", has belief-state "asserted";
             derivation (derived: $old, source: $ep), has derivation-method "type-join";
             derivation (derived: $new, source: $ep), has derivation-method "type-join";
             resolves (resolution-belief: $old, record-a: $ra, record-b: $rb);
             resolves (resolution-belief: $new, record-a: $ra, record-b: $rc);
             supersession (superseded: $old, superseding: $new),
                 has supersession-reason "wrong record", has created-at 2026-03-01T00:00:00,
                 has supersession-mode "correction";
             belief-validity (subject: $old), has valid-from 2026-01-01T00:00:00,
                 has recorded-from 2026-01-01T00:00:00, has recorded-to 2026-03-01T00:00:00;
             belief-validity (subject: $new), has valid-from 2026-01-01T00:00:00,
                 has recorded-from 2026-03-01T00:00:00;"#,
    )
    .await;
    let w = fx.writer_at(dt("2026-06-01T00:00:00Z")).await;
    let ids = |v: &[&str]| {
        v.iter()
            .map(|s| ConceptId::new(*s))
            .collect::<BTreeSet<_>>()
    };
    let as_of = |vt: &str, tt: &str| {
        let (vt, tt) = (dt(vt), dt(tt));
        let w = &w;
        async move {
            w.canonical_entity_as_of(&ConceptId::new("src-a/host"), vt, tt)
                .await
                .unwrap()
                .into_iter()
                .collect::<BTreeSet<_>>()
        }
    };
    assert_eq!(
        as_of("2026-02-01T00:00:00Z", "2026-02-01T00:00:00Z").await,
        ids(&["src-a/host", "src-b/host"]),
        "as recorded on Feb 1, a resolved to b"
    );
    assert_eq!(
        as_of("2026-02-01T00:00:00Z", "2026-04-01T00:00:00Z").await,
        ids(&["src-a/host", "src-c/host"]),
        "as recorded on Apr 1, a resolves to c"
    );
    assert!(
        as_of("2026-02-01T00:00:00Z", "2025-12-01T00:00:00Z")
            .await
            .is_empty(),
        "nothing was recorded before Jan 1"
    );
    fx.drop_db().await;
}
