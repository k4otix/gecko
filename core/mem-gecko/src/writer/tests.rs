use super::beliefs::validate_confidence;
use super::reader::{DEFAULT_HALF_LIFE_HOURS, finite_similarity, recency_decay};
use super::*;
use DerivationMethod::LlmSynthesis;
use async_trait::async_trait;
use gecko_extension_api::{
    ActorId, BeliefDraft, ConceptId, ContextBudget, DerivationMethod, EpistemicReader,
    EpistemicWriter, FilterMeta, ProvenanceSource, RecallQuery, RunContext, Visibility,
};
use gecko_extension_api::{GraphReader, GraphWrite, SupersedeMode};
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn confidence_validation_enforces_range_and_invariant_7() {
    use DerivationMethod::*;
    for c in [f64::NAN, -0.1, 1.5, f64::INFINITY] {
        assert!(validate_confidence(Some(c), Some(TypeJoin)).is_err(), "{c}");
        assert!(validate_confidence(Some(c), None).is_err(), "{c}");
    }
    assert!(validate_confidence(Some(1.0), Some(LlmSynthesis)).is_err());
    assert!(validate_confidence(Some(0.99), Some(LlmSynthesis)).is_ok());
    assert!(validate_confidence(Some(1.0), Some(TypeJoin)).is_ok());
    assert!(validate_confidence(Some(0.0), Some(HumanAssertion)).is_ok());
    assert!(validate_confidence(None, Some(LlmSynthesis)).is_ok());
}

#[test]
fn similarity_score_is_clamped() {
    // The index reports `1 - distance` as an f32, which can land just outside the
    // cosine range the schema's `@range(-1.0..1.0)` allows.
    let just_above = 1.0 - (-f32::EPSILON);
    assert!(just_above > 1.0);
    assert_eq!(finite_similarity(just_above), Some(1.0));
    assert_eq!(finite_similarity(-1.0 - f32::EPSILON), Some(-1.0));
    for s in [-1.0, -0.25, 0.0, 0.75, 1.0] {
        assert_eq!(finite_similarity(s), Some(s));
    }
    for s in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY] {
        assert_eq!(finite_similarity(s), None, "{s}");
    }
}

fn ctx() -> RunContext {
    RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    )
}

fn belief() -> BeliefDraft {
    BeliefDraft {
        text: "the host is compromised".to_string(),
        visibility: None,
        confidence: Some(0.7),
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    }
}

/// A fake [`GraphStore`] that records committed writes and can be forced to
/// fail — enough to unit-test the best-effort index wrapper without a live DB.
#[derive(Default)]
struct RecordingGraphStore {
    writes: Mutex<Vec<GraphWrite>>,
    /// One entry per `write` call: the ops it carried.
    write_calls: Mutex<Vec<Vec<GraphWrite>>>,
    fail_write: bool,
    /// When set, every `write` fails with a row-count mismatch at the op index this
    /// maps the batch to.
    mismatch_at: Option<fn(&[GraphWrite]) -> usize>,
    /// The documents every `read` returns.
    read_reply: Vec<Value>,
    /// The documents a domain-edge-relations read returns, instead of `read_reply`.
    edge_reply: Vec<Value>,
    /// How many `read` calls were made.
    reads: Mutex<usize>,
    /// The `rows` of each `read_rows` call, one entry per call.
    read_rows_calls: Mutex<Vec<Vec<Vec<gecko_extension_api::GraphValue>>>>,
    /// When set, every `read` fails.
    fail_read: bool,
    /// When set, every `read` fails as a lost server.
    unreachable_read: bool,
    /// When set, every `read` fails as a schema mismatch.
    mismatch_read: bool,
}
impl RecordingGraphStore {
    fn failing() -> Self {
        Self {
            fail_write: true,
            ..Default::default()
        }
    }
}
#[async_trait]
impl GraphStore for RecordingGraphStore {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<gecko_extension_api::DateTime>> {
        if self.fail_write {
            return Err(EpistemicError::Storage("db down".into()));
        }
        if let Some(at) = self.mismatch_at {
            let mismatch = gecko_extension_api::RowCountMismatch {
                op: at(ops),
                expected: 1,
                got: 0,
            };
            return Err(mismatch.into_error("given $b: string;"));
        }
        self.writes.lock().unwrap().extend_from_slice(ops);
        self.write_calls.lock().unwrap().push(ops.to_vec());
        Ok(None)
    }
}
#[async_trait]
impl GraphReader for RecordingGraphStore {
    async fn read(
        &self,
        query: &str,
        _vars: &[String],
        _row: &[gecko_extension_api::GraphValue],
    ) -> Result<Vec<Value>> {
        *self.reads.lock().unwrap() += 1;
        if self.unreachable_read {
            return Err(EpistemicError::Unreachable("connection reset".into()));
        }
        if self.mismatch_read {
            return Err(EpistemicError::SchemaMismatch {
                label: Some("probe-link".into()),
                message: "[INF2] Type label 'probe-link' not found.".into(),
            });
        }
        if self.fail_read {
            return Err(EpistemicError::Storage("read failed".into()));
        }
        if query.contains("\"rt\": $rtl") {
            return Ok(self.edge_reply.clone());
        }
        Ok(self.read_reply.clone())
    }

    /// Records the rows and returns `read_reply` once for the whole batch.
    async fn read_rows(
        &self,
        _query: &str,
        vars: &[String],
        rows: &[Vec<gecko_extension_api::GraphValue>],
    ) -> Result<Vec<Value>> {
        gecko_extension_api::validate_read_rows(vars, rows)?;
        self.read_rows_calls.lock().unwrap().push(rows.to_vec());
        if self.unreachable_read {
            return Err(EpistemicError::Unreachable("connection reset".into()));
        }
        if self.mismatch_read {
            return Err(EpistemicError::SchemaMismatch {
                label: Some("probe-link".into()),
                message: "[INF2] Type label 'probe-link' not found.".into(),
            });
        }
        if self.fail_read {
            return Err(EpistemicError::Storage("read failed".into()));
        }
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        Ok(self.read_reply.clone())
    }
}

struct OkEmbedder;
impl Embedder for OkEmbedder {
    fn model_id(&self) -> &str {
        "test-embedder"
    }
    fn dim(&self) -> usize {
        3
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>> {
        Ok(vec![0.1, 0.2, 0.3])
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>> {
        Ok(vec![0.1, 0.2, 0.3])
    }
}

struct FailingEmbedder;
impl Embedder for FailingEmbedder {
    fn model_id(&self) -> &str {
        "failing-embedder"
    }
    fn dim(&self) -> usize {
        3
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>> {
        Err(EpistemicError::Embedding("boom".into()))
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>> {
        Err(EpistemicError::Embedding("boom".into()))
    }
}

#[derive(Default)]
struct FailingUpsertIndex {
    upserts: AtomicUsize,
    removes: AtomicUsize,
}
impl SemanticIndex for FailingUpsertIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<()> {
        self.upserts.fetch_add(1, Ordering::SeqCst);
        Err(EpistemicError::Index("upsert failed".into()))
    }
    fn remove(&self, _id: ConceptId) -> Result<()> {
        self.removes.fetch_add(1, Ordering::SeqCst);
        Err(EpistemicError::Index("remove failed".into()))
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        Ok(vec![])
    }
    fn model_id(&self) -> &str {
        "test-embedder"
    }
}

#[derive(Default)]
struct OkIndex {
    upserts: Mutex<Vec<ConceptId>>,
}
impl SemanticIndex for OkIndex {
    fn upsert(&self, id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<()> {
        self.upserts.lock().unwrap().push(id);
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<()> {
        Ok(())
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        Ok(vec![])
    }
    fn model_id(&self) -> &str {
        "test-embedder"
    }
}

/// An index whose `query` surfaces one fixed candidate.
struct OneCandidateIndex;
impl SemanticIndex for OneCandidateIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<()> {
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<()> {
        Ok(())
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        Ok(vec![(ConceptId("mem/bel/vanishing".into()), 0.9)])
    }
    fn model_id(&self) -> &str {
        "test-embedder"
    }
}

#[tokio::test]
async fn a_retrieval_event_mismatch_names_the_event() {
    let store = Arc::new(RecordingGraphStore {
        mismatch_at: Some(|ops| ops.len() - 1),
        read_reply: vec![
            serde_json::json!({ "id": "mem/bel/vanishing", "title": "t", "act": 1.0 }),
        ],
        ..Default::default()
    });
    let w = MemWriter::new(
        store,
        Some(Arc::new(OkEmbedder)),
        Some(Arc::new(OneCandidateIndex)),
    )
    .with_retrieval_provenance(true);
    let msg = storage(
        w.recall(
            &ctx(),
            RecallQuery {
                text: "q".into(),
                as_of: None,
                known_at: None,
            },
            ContextBudget { max_chunks: 1 },
        )
        .await
        .expect_err("a vanished candidate fails the retrieval-event write"),
    );
    for want in ["retrieval-event mem/ep/", "nothing was committed"] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
}

/// An index whose `query` returns its scripted candidates verbatim.
struct CandidatesIndex(Vec<(ConceptId, f32)>);
impl SemanticIndex for CandidatesIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<()> {
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<()> {
        Ok(())
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        Ok(self.0.clone())
    }
    fn model_id(&self) -> &str {
        "test-embedder"
    }
}

/// A writer over `store` whose index surfaces `cands` as `(id, similarity)`.
fn indexed_writer(store: Arc<RecordingGraphStore>, cands: &[(&str, f32)]) -> MemWriter {
    let cands = cands
        .iter()
        .map(|(id, s)| (ConceptId((*id).into()), *s))
        .collect();
    MemWriter::new(
        store,
        Some(Arc::new(OkEmbedder)),
        Some(Arc::new(CandidatesIndex(cands))),
    )
}

fn present(text: &str) -> RecallQuery {
    RecallQuery {
        text: text.into(),
        as_of: None,
        known_at: None,
    }
}

fn ids(chunks: &[gecko_extension_api::Chunk]) -> Vec<&str> {
    chunks.iter().map(|c| c.id.0.as_str()).collect()
}

#[tokio::test]
async fn indexed_recall_gates_in_one_read() {
    let names = [
        "mem/bel/a",
        "mem/bel/b",
        "mem/bel/c",
        "mem/bel/d",
        "mem/bel/e",
    ];
    let store = Arc::new(RecordingGraphStore {
        read_reply: names
            .iter()
            .map(|id| serde_json::json!({ "id": id, "title": "t", "act": 1.0 }))
            .collect(),
        ..Default::default()
    });
    let cands: Vec<(&str, f32)> = names.iter().map(|id| (*id, 0.5)).collect();
    let w = indexed_writer(store.clone(), &cands);
    let got = w
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 5 })
        .await
        .unwrap();
    assert_eq!(got.len(), 5);
    assert_eq!(
        store.read_rows_calls.lock().unwrap().len(),
        1,
        "one read_rows"
    );
    assert_eq!(*store.reads.lock().unwrap(), 0, "no per-candidate read");
}

#[tokio::test]
async fn indexed_recall_dedups_repeated_candidates() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: vec![
            serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 1.0 }),
            serde_json::json!({ "id": "mem/bel/b", "title": "b", "act": 0.5 }),
        ],
        ..Default::default()
    });
    let w = indexed_writer(
        store.clone(),
        &[("mem/bel/a", 0.9), ("mem/bel/a", 0.8), ("mem/bel/b", 0.7)],
    );
    let got = w
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 5 })
        .await
        .unwrap();
    assert_eq!(ids(&got), ["mem/bel/a", "mem/bel/b"]);
    let calls = store.read_rows_calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].len(), 2, "one row per distinct candidate");
}

/// A candidate the index scores with a non-finite similarity never reaches the
/// gated read or the retrieval-event write, whose `similarity-score` it would break.
#[tokio::test]
async fn indexed_recall_drops_non_finite_similarities() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: vec![serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 1.0 })],
        ..Default::default()
    });
    let w = indexed_writer(
        store.clone(),
        &[
            ("mem/bel/nan", f32::NAN),
            ("mem/bel/inf", f32::INFINITY),
            ("mem/bel/-inf", f32::NEG_INFINITY),
            ("mem/bel/a", 0.5),
        ],
    )
    .with_retrieval_provenance(true);
    let got = w
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 5 })
        .await
        .unwrap();
    assert_eq!(ids(&got), ["mem/bel/a"]);
    assert_eq!(got[0].score, 0.5);
    {
        let calls = store.read_rows_calls.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].len(), 1, "only the finite candidate is fetched");
    }
    let scores: Vec<f64> = store
        .writes
        .lock()
        .unwrap()
        .iter()
        .filter(|op| op.query.contains("similarity-score"))
        .flat_map(|op| {
            op.vars
                .iter()
                .zip(op.rows.iter().flatten())
                .filter(|(v, _)| v.starts_with('s'))
                .filter_map(|(_, value)| match value {
                    gecko_extension_api::GraphValue::Double(d) => Some(*d),
                    _ => None,
                })
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        scores,
        [0.5],
        "only the finite score is recorded as surfaced"
    );

    let store = Arc::new(RecordingGraphStore::default());
    let w = indexed_writer(store.clone(), &[("mem/bel/nan", f32::NAN)]);
    let got = w
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 5 })
        .await
        .unwrap();
    assert!(got.is_empty());
    assert!(store.read_rows_calls.lock().unwrap().is_empty());
}

#[tokio::test]
async fn indexed_recall_orders_ties_by_similarity_then_id() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: ["mem/bel/c", "mem/bel/b", "mem/bel/a"]
            .iter()
            .map(|id| serde_json::json!({ "id": id, "title": "t", "act": 1.0 }))
            .collect(),
        ..Default::default()
    });
    let w = indexed_writer(
        store,
        &[("mem/bel/c", 0.5), ("mem/bel/b", 0.9), ("mem/bel/a", 0.9)],
    );
    let got = w
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 3 })
        .await
        .unwrap();
    assert_eq!(ids(&got), ["mem/bel/a", "mem/bel/b", "mem/bel/c"]);
}

#[tokio::test]
async fn indexed_recall_records_only_returned_chunks() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: vec![
            serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 0.2 }),
            serde_json::json!({ "id": "mem/bel/b", "title": "b", "act": 0.9 }),
            serde_json::json!({ "id": "mem/bel/c", "title": "c", "act": 0.5 }),
        ],
        ..Default::default()
    });
    let w = indexed_writer(
        store.clone(),
        &[("mem/bel/a", 0.9), ("mem/bel/b", 0.8), ("mem/bel/c", 0.7)],
    )
    .with_retrieval_provenance(true);
    let ctx = ctx();
    let got = w
        .recall(&ctx, present("q"), ContextBudget { max_chunks: 1 })
        .await
        .unwrap();
    assert_eq!(ids(&got), ["mem/bel/b"]);
    let writes = store.writes.lock().unwrap();
    let event: Vec<&GraphWrite> = writes
        .iter()
        .filter(|op| op.query.contains("isa retrieval-event"))
        .collect();
    assert_eq!(event.len(), 1, "one retrieval-event write");
    assert_eq!(
        event[0].query.matches("surfaced (").count(),
        1,
        "only the returned chunk is surfaced"
    );
    let all = [
        MemId::new("mem/bel/a"),
        MemId::new("mem/bel/b"),
        MemId::new("mem/bel/c"),
    ];
    let matched = ctx.matched_retrievals(&all);
    assert_eq!(matched.len(), 1);
    assert_eq!(matched[0].1, vec![MemId::new("mem/bel/b")]);
}

#[tokio::test]
async fn fallback_recall_breaks_rank_ties_by_id() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: ["mem/bel/c", "mem/bel/a", "mem/bel/b"]
            .iter()
            .map(|id| serde_json::json!({ "id": id, "title": "t", "score": 1.0 }))
            .collect(),
        ..Default::default()
    });
    let w = MemWriter::new(store, None, None);
    let got = w
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 3 })
        .await
        .unwrap();
    assert_eq!(ids(&got), ["mem/bel/a", "mem/bel/b", "mem/bel/c"]);
}

#[tokio::test]
async fn assert_belief_survives_failing_index() {
    let idx = Arc::new(FailingUpsertIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    w.assert_belief(&ctx(), belief(), &[], DerivationMethod::LlmSynthesis)
        .await
        .expect("belief write must succeed even when the index fails");
    assert_eq!(idx.upserts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn assert_belief_survives_failing_embed() {
    let idx = Arc::new(FailingUpsertIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(FailingEmbedder)),
        Some(idx.clone()),
    );
    w.assert_belief(&ctx(), belief(), &[], DerivationMethod::LlmSynthesis)
        .await
        .expect("belief write must succeed even when embedding fails");
    assert_eq!(
        idx.upserts.load(Ordering::SeqCst),
        0,
        "embed failed ⇒ no upsert attempt"
    );
    assert!(w.index_drifted(), "the unindexed belief is flagged");
}

#[tokio::test]
async fn a_belief_write_marks_the_index_changed() {
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(OkEmbedder)),
        Some(Arc::new(OkIndex::default())),
    );
    assert!(!w.index_changed());
    w.assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .unwrap();
    assert!(w.index_changed());
}

#[tokio::test]
async fn reconciling_does_not_mark_the_index_changed() {
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &[]));
    let w = MemWriter::new(graph_with_one_item(), Some(Arc::new(OkEmbedder)), Some(idx));
    let report = w.reconcile_index().await.unwrap();
    assert_eq!(report.added, 1, "the reconciliation changed the index");
    assert!(!w.index_changed());
}

#[tokio::test]
async fn writes_without_an_index_do_not_mark_it() {
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(OkEmbedder)),
        None,
    );
    w.assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .unwrap();
    assert!(!w.index_changed());
}

#[tokio::test]
async fn a_post_commit_index_update_that_succeeds_raises_no_drift() {
    let drift = Arc::new(crate::IndexDrift::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(OkEmbedder)),
        Some(Arc::new(OkIndex::default())),
    )
    .with_index_drift(drift.clone());
    w.assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .unwrap();
    assert!(!drift.is_raised());
}

#[tokio::test]
async fn assert_belief_with_working_index_upserts_its_vector() {
    let idx = Arc::new(OkIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let id = w
        .assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .unwrap();
    assert_eq!(idx.upserts.lock().unwrap().as_slice(), &[ConceptId(id.0)]);
}

#[tokio::test]
async fn no_index_configured_skips_embed() {
    let w = MemWriter::without_index(Arc::new(RecordingGraphStore::default()));
    let id = w
        .assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .unwrap();
    assert!(id.0.starts_with("mem/bel/"));
}

#[tokio::test]
async fn authoritative_commit_failure_fails_the_write_and_indexes_nothing() {
    let idx = Arc::new(OkIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::failing()),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let err = w
        .assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .expect_err("a failed graph commit must fail the write");
    assert!(matches!(err, EpistemicError::Storage(_)));
    assert_eq!(idx.upserts.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn supersede_survives_a_failing_remove() {
    let idx = Arc::new(FailingUpsertIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let old = MemId::new("mem/bel/OLD");
    w.supersede(
        &ctx(),
        old.clone(),
        belief(),
        "found contradicting evidence",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .expect("supersede must succeed even when the index errors");
    assert_eq!(idx.removes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn supersede_without_embedder_never_removes() {
    // Old-vector remove is gated on BOTH embedder+index.
    let idx = Arc::new(FailingUpsertIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        None, // no embedder
        Some(idx.clone()),
    );
    w.supersede(
        &ctx(),
        MemId::new("mem/bel/OLD"),
        belief(),
        "reason",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    assert_eq!(
        idx.removes.load(Ordering::SeqCst),
        0,
        "no embedder ⇒ no remove attempt (matches upsert gating)"
    );
}

#[tokio::test]
async fn contest_rejects_fewer_than_two_claims() {
    let w = MemWriter::without_index(Arc::new(RecordingGraphStore::default()));
    let e = w
        .contest(&ctx(), &[MemId::new("mem/bel/x")])
        .await
        .unwrap_err();
    assert!(matches!(e, EpistemicError::InvalidInput(_)));
}

#[tokio::test]
async fn contest_refuses_a_repeated_claim() {
    let store = Arc::new(RecordingGraphStore::default());
    let w = MemWriter::without_index(store.clone());
    let a = MemId::new("mem/bel/a");
    let e = w
        .contest(&ctx(), &[a.clone(), MemId::new("mem/bel/b"), a])
        .await
        .unwrap_err();
    let EpistemicError::InvalidInput(msg) = &e else {
        panic!("expected InvalidInput, got {e:?}");
    };
    assert!(msg.contains("mem/bel/a"), "{msg}");
    assert!(store.writes.lock().unwrap().is_empty());
}

#[test]
fn id_matching_ops_require_exactly_one_row() {
    let id = MemId::new("mem/bel/1");
    let ids = [MemId::new("mem/ep/1"), MemId::new("mem/ep/2")];
    let deriv =
        crate::tql::derivation_op(&id, &ctx().actor, &ids, LlmSynthesis, Some(0.5)).unwrap();
    assert_eq!(deriv.expect_rows, Some(1));
    let contest = crate::tql::contest_ops(&ctx(), &MemId::new("mem/anom/1"), &ids);
    assert_eq!(contest.ops[contest.link].expect_rows, Some(1));
    let rests_on = crate::tql::rests_on_ops(&ctx(), &id, &ids);
    assert_eq!(rests_on.ops[rests_on.link].expect_rows, Some(1), "rests_on");
    assert_eq!(
        crate::tql::record_prediction_op(&id, 0.3).expect_rows,
        Some(1),
        "record_prediction"
    );
    let ev = MemId::new("mem/ep/re");
    assert_eq!(
        crate::tql::informs_synthesis_op(&ev, &id).expect_rows,
        Some(1),
        "informs-synthesis"
    );
    assert_eq!(
        crate::tql::set_was_used_op(&ev, &ids[0]).expect_rows,
        Some(1),
        "was-used"
    );
    let resolve =
        crate::tql::resolve_prediction_ops(&ctx(), &id, &MemId::new("mem/ep/r"), "confirmed");
    assert_eq!(
        resolve.ops[resolve.link].expect_rows,
        Some(1),
        "resolve_prediction"
    );
    let surfaced = [(ConceptId("mem/bel/1".into()), 0.9_f32)];
    let retrieval = crate::tql::retrieval_event_ops(&ctx(), &ev, "semantic", 1, &surfaced);
    assert!(
        retrieval[link_op(&retrieval)]
            .query
            .contains("insert\n           $re isa retrieval-event"),
        "retrieval-event"
    );
}

#[test]
fn belief_ops_reports_the_derivation_index() {
    let w = MemWriter::without_index(Arc::new(RecordingGraphStore::default()))
        .with_retrieval_provenance(true);
    let id = MemId::new("mem/bel/1");
    let ev = [MemId::new("mem/ep/1")];
    let checked = w
        .precheck_assert(&ctx(), &belief(), &ev, LlmSynthesis)
        .unwrap();
    let built = w.belief_ops(
        &ctx(),
        &belief(),
        &id,
        &ev,
        LlmSynthesis,
        checked.entrenchment,
        checked.visibility,
        Some((checked.valid_from, None)),
    );
    let at = built.derivation.expect("evidence ⇒ a derivation op");
    assert_eq!(
        built.ops[at],
        crate::tql::derivation_op(&id, &ctx().actor, &ev, LlmSynthesis, belief().confidence)
            .unwrap()
    );
    let none = w.belief_ops(
        &ctx(),
        &belief(),
        &id,
        &[],
        LlmSynthesis,
        checked.entrenchment,
        checked.visibility,
        Some((checked.valid_from, None)),
    );
    assert_eq!(none.derivation, None);
}

/// The index of a batch's link op: its first op that must match exactly one row.
fn link_op(ops: &[GraphWrite]) -> usize {
    ops.iter()
        .position(|o| o.expect_rows == Some(1))
        .expect("the batch has a link op")
}

/// A writer whose every write fails with a row-count mismatch at `at(ops)`.
fn mismatching_writer(at: fn(&[GraphWrite]) -> usize) -> MemWriter {
    MemWriter::without_index(Arc::new(RecordingGraphStore {
        mismatch_at: Some(at),
        ..Default::default()
    }))
}

fn storage(e: EpistemicError) -> String {
    match e {
        EpistemicError::Storage(m) => m,
        other => panic!("expected Storage, got {other:?}"),
    }
}

#[tokio::test]
async fn a_derivation_mismatch_names_the_evidence() {
    // Without retrieval provenance the derivation is the last op.
    let ev = [MemId::new("mem/ep/1"), MemId::new("mem/ep/gone")];
    let msg = storage(
        mismatching_writer(|ops| ops.len() - 1)
            .assert_belief(&ctx(), belief(), &ev, LlmSynthesis)
            .await
            .unwrap_err(),
    );
    for want in [
        "mem/ep/1",
        "mem/ep/gone",
        "no memory item",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
    // A mismatch on another op passes through unchanged.
    let msg = storage(
        mismatching_writer(|_| 0)
            .assert_belief(&ctx(), belief(), &ev, LlmSynthesis)
            .await
            .unwrap_err(),
    );
    assert!(msg.starts_with("write op 0"), "{msg}");
}

#[tokio::test]
async fn a_retrieval_provenance_mismatch_names_the_event_and_item() {
    let ev = MemId::new("mem/ep/re");
    let item = MemId::new("mem/ep/1");
    let c = ctx();
    c.push_retrieval(
        ev.clone(),
        std::iter::once(ConceptId(item.0.clone())).collect(),
    );
    // With one matched retrieval the ops end: derivation, informs-synthesis,
    // was-used, retrieval-provenance.
    let informs = storage(
        mismatching_writer(|ops| ops.len() - 3)
            .with_retrieval_provenance(true)
            .assert_belief(&c, belief(), std::slice::from_ref(&item), LlmSynthesis)
            .await
            .unwrap_err(),
    );
    for want in [
        "informs-synthesis",
        "mem/ep/re",
        "mem/bel/",
        "nothing was committed",
    ] {
        assert!(informs.contains(want), "{want}: {informs}");
    }
    let used = storage(
        mismatching_writer(|ops| ops.len() - 2)
            .with_retrieval_provenance(true)
            .assert_belief(&c, belief(), std::slice::from_ref(&item), LlmSynthesis)
            .await
            .unwrap_err(),
    );
    for want in ["was-used", "mem/ep/re", "mem/ep/1", "nothing was committed"] {
        assert!(used.contains(want), "{want}: {used}");
    }
}

#[tokio::test]
async fn a_refusal_whose_re_read_row_lacks_its_state_is_an_error_with_context() {
    let w = MemWriter::without_index(Arc::new(RecordingGraphStore {
        mismatch_at: Some(link_op),
        read_reply: vec![serde_json::json!({})],
        ..Default::default()
    }));
    let msg = storage(
        w.retract(&ctx(), MemId::new("mem/bel/r"), None)
            .await
            .unwrap_err(),
    );
    for want in [
        "retract of mem/bel/r",
        "reading why failed",
        "lacks its `state` field",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
}

#[test]
fn a_required_field_missing_from_a_graph_row_is_an_error() {
    let row = serde_json::json!({ "id": "mem/bel/x" });
    assert_eq!(required_str(&row, "id").unwrap(), "mem/bel/x");
    let msg = storage(required_str(&row, "change").unwrap_err());
    assert!(msg.contains("lacks its `change` field"), "{msg}");
}

#[tokio::test]
async fn a_resolve_prediction_mismatch_names_the_belief() {
    let b = MemId::new("mem/bel/p");
    let msg = storage(
        mismatching_writer(link_op)
            .resolve_prediction(&ctx(), b, gecko_extension_api::Outcome::Confirmed)
            .await
            .unwrap_err(),
    );
    for want in [
        "mem/bel/p",
        "open prediction(s)",
        "exactly one is required",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "{want}: {msg}");
    }
}

#[tokio::test]
async fn contest_rests_on_and_record_prediction_mismatches_name_their_ids() {
    let a = MemId::new("mem/bel/a");
    let gone = MemId::new("mem/bel/gone");
    let msg = storage(
        mismatching_writer(link_op)
            .contest(&ctx(), &[a.clone(), gone.clone()])
            .await
            .unwrap_err(),
    );
    for want in [
        "mem/bel/a",
        "mem/bel/gone",
        "no belief",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "contest {want}: {msg}");
    }
    let msg = storage(
        mismatching_writer(link_op)
            .rests_on(&ctx(), a.clone(), std::slice::from_ref(&gone))
            .await
            .unwrap_err(),
    );
    for want in [
        "mem/bel/a",
        "mem/bel/gone",
        "no memory item visible to the caller",
        "nothing was committed",
    ] {
        assert!(msg.contains(want), "rests_on {want}: {msg}");
    }
    let msg = storage(
        mismatching_writer(|_| 0)
            .record_prediction(&ctx(), gone, 0.3)
            .await
            .unwrap_err(),
    );
    for want in ["mem/bel/gone", "does not exist", "nothing was committed"] {
        assert!(msg.contains(want), "record_prediction {want}: {msg}");
    }
}

#[test]
fn recency_decay_halves_each_half_life() {
    let t0 = chrono::Utc::now();
    let one_week = t0 + chrono::Duration::hours(168);
    let d = recency_decay(t0, one_week, DEFAULT_HALF_LIFE_HOURS);
    assert!((d - 0.5).abs() < 1e-6, "one half-life ⇒ 0.5, got {d}");
    assert_eq!(recency_decay(one_week, t0, DEFAULT_HALF_LIFE_HOURS), 1.0);
}

// ── The bound belief-edge writer ──────────────────────────────────────────────

mod edges {
    use super::*;
    use crate::belief_edge::{BeliefEdgeRegistry, ExtensionFragment};
    use crate::tql;
    use gecko_extension_api::{
        AttrDecl, AttrValueType, BeliefEdge, BeliefEdgeDecl, GeckoExtension, GraphValue, RoleDecl,
    };
    use serde_json::json;

    const CORE: &str = include_str!("../../../gecko-engine/schema/core_schema.tql");

    const PROBE_SCHEMA: &str = "define
  attribute probe-ref, value string;
  attribute probe-verdict, value string;
  relation probe-link @doc(\"Links a belief to a concept and a probe target.\"),
      relates probe-claim,
      relates probe-subject,
      relates probe-object,
      owns probe-verdict @card(1);
  entity probe-target @doc(\"A probe entity looked up by a unique reference.\"),
      owns probe-ref @unique,
      plays probe-link:probe-object;
  belief plays probe-link:probe-claim;
  concept plays probe-link:probe-subject;
";

    const Y_SCHEMA: &str = "define
  relation y-link @doc(\"Links a belief to a concept.\"),
      relates y-claim,
      relates y-subject;
  belief plays y-link:y-claim;
  concept plays y-link:y-subject;
";

    const PROBE_DECLS: &[BeliefEdgeDecl] = &[BeliefEdgeDecl {
        relation: "probe-link",
        belief_role: "probe-claim",
        roles: &[
            RoleDecl {
                role: "probe-subject",
                player: "concept",
                key: "concept-id",
            },
            RoleDecl {
                role: "probe-object",
                player: "probe-target",
                key: "probe-ref",
            },
        ],
        owned_attrs: &[AttrDecl {
            attr: "probe-verdict",
            value: AttrValueType::String,
            required: true,
        }],
    }];

    const Y_DECLS: &[BeliefEdgeDecl] = &[BeliefEdgeDecl {
        relation: "y-link",
        belief_role: "y-claim",
        roles: &[RoleDecl {
            role: "y-subject",
            player: "concept",
            key: "concept-id",
        }],
        owned_attrs: &[],
    }];

    fn registry() -> BeliefEdgeRegistry {
        let mem = crate::MemGecko::new();
        BeliefEdgeRegistry::build(
            CORE,
            mem.schema(),
            &[
                ExtensionFragment {
                    name: "probe-ext",
                    schema: PROBE_SCHEMA,
                    decls: PROBE_DECLS,
                },
                ExtensionFragment {
                    name: "y",
                    schema: Y_SCHEMA,
                    decls: Y_DECLS,
                },
            ],
        )
        .expect("the probe registry builds")
    }

    fn store_with(read_reply: Vec<Value>) -> Arc<RecordingGraphStore> {
        Arc::new(RecordingGraphStore {
            read_reply,
            ..Default::default()
        })
    }

    fn passing_store() -> Arc<RecordingGraphStore> {
        store_with(vec![json!({"ok": true})])
    }

    fn writer_over(store: &Arc<RecordingGraphStore>) -> Arc<MemWriter> {
        Arc::new(MemWriter::without_index(store.clone()).with_belief_edges(registry()))
    }

    fn s(v: &str) -> GraphValue {
        GraphValue::String(v.to_string())
    }

    fn pairs(items: &[(&str, GraphValue)]) -> Vec<(String, GraphValue)> {
        items
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    fn probe_edge(subject: &str, object: &str, verdict: &str) -> BeliefEdge {
        BeliefEdge {
            relation: "probe-link".to_string(),
            players: pairs(&[("probe-subject", s(subject)), ("probe-object", s(object))]),
            attrs: pairs(&[("probe-verdict", s(verdict))]),
        }
    }

    fn invalid_input(e: EpistemicError) -> String {
        match e {
            EpistemicError::InvalidInput(m) => m,
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    fn queries(ops: &[GraphWrite]) -> Vec<String> {
        ops.iter().map(|o| o.query.clone()).collect()
    }

    #[test]
    fn edge_writer_for_refuses_an_extension_with_no_declarations() {
        let w = writer_over(&passing_store());
        for ext in ["mem-gecko", "nobody"] {
            let e = w
                .edge_writer_for(ext)
                .err()
                .expect("no declarations ⇒ refused");
            let msg = invalid_input(e);
            assert!(msg.contains(ext), "{msg}");
        }
        assert!(w.edge_writer_for("probe-ext").is_ok());
    }

    #[tokio::test]
    async fn bound_writer_refuses_relations_it_does_not_own() {
        let store = passing_store();
        let h = writer_over(&store).edge_writer_for("y").unwrap();
        let cases = [
            (probe_edge("c/a", "t/1", "yes"), "probe-ext"),
            (
                BeliefEdge {
                    relation: "nobody-link".to_string(),
                    players: vec![],
                    attrs: vec![],
                },
                "no extension declares",
            ),
        ];
        for (edge, want) in cases {
            let e = h
                .assert_belief_with_edges(
                    &ctx(),
                    belief(),
                    &[],
                    DerivationMethod::TypeJoin,
                    std::slice::from_ref(&edge),
                )
                .await
                .expect_err("an unowned relation is refused");
            let msg = invalid_input(e);
            assert!(msg.contains(&edge.relation), "{msg}");
            assert!(msg.contains(want), "{msg}");
        }
        assert!(store.writes.lock().unwrap().is_empty());
        assert_eq!(*store.reads.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn ownership_is_refused_before_confidence_is_checked() {
        let store = passing_store();
        let h = writer_over(&store).edge_writer_for("y").unwrap();
        let mut draft = belief();
        draft.confidence = Some(1.5);
        let e = h
            .assert_belief_with_edges(
                &ctx(),
                draft,
                &[],
                DerivationMethod::TypeJoin,
                &[probe_edge("c/a", "t/1", "yes")],
            )
            .await
            .expect_err("an unowned relation is refused");
        let msg = invalid_input(e);
        assert!(msg.contains("probe-link"), "{msg}");
        assert!(msg.contains("probe-ext"), "{msg}");
        assert!(store.writes.lock().unwrap().is_empty());
        assert_eq!(*store.reads.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn a_row_count_mismatch_names_the_failing_edge() {
        let edges = [
            probe_edge("c/a", "t/1", "yes"),
            probe_edge("c/b", "t/2", "no"),
        ];
        let write_failing_at = |at: fn(&[GraphWrite]) -> usize| {
            let edges = edges.clone();
            async move {
                let store = Arc::new(RecordingGraphStore {
                    read_reply: vec![json!({"ok": true})],
                    mismatch_at: Some(at),
                    ..Default::default()
                });
                writer_over(&store)
                    .edge_writer_for("probe-ext")
                    .unwrap()
                    .assert_belief_with_edges(
                        &ctx(),
                        belief(),
                        &[],
                        DerivationMethod::TypeJoin,
                        &edges,
                    )
                    .await
                    .expect_err("a row-count mismatch fails the write")
            }
        };

        // The last op is the second edge.
        let e = write_failing_at(|ops| ops.len() - 1).await;
        let EpistemicError::Storage(msg) = &e else {
            panic!("expected Storage, got {e:?}");
        };
        assert_eq!(
            msg,
            "belief edge probe-link (probe-subject concept-id=c/b, probe-object probe-ref=t/2) \
             matched 0 rows; nothing was committed"
        );

        // A belief op's mismatch passes through unchanged.
        let e = write_failing_at(|_| 0).await;
        let mismatch = gecko_extension_api::RowCountMismatch::from_error(&e);
        assert_eq!(mismatch.map(|m| m.op), Some(0), "{e:?}");
    }

    #[tokio::test]
    async fn a_lost_server_during_the_schema_check_is_unreachable() {
        let store = Arc::new(RecordingGraphStore {
            unreachable_read: true,
            ..Default::default()
        });
        let e = writer_over(&store)
            .edge_writer_for("probe-ext")
            .unwrap()
            .assert_belief_with_edges(
                &ctx(),
                belief(),
                &[],
                DerivationMethod::TypeJoin,
                &[probe_edge("c/a", "t/1", "yes")],
            )
            .await
            .expect_err("the server is gone");
        assert!(matches!(e, EpistemicError::Unreachable(_)), "{e:?}");
        assert!(store.writes.lock().unwrap().is_empty(), "nothing written");
    }

    #[tokio::test]
    async fn a_derivation_mismatch_with_edges_names_the_evidence() {
        let store = Arc::new(RecordingGraphStore {
            read_reply: vec![json!({"ok": true})],
            // The derivation sits just before the two edge ops.
            mismatch_at: Some(|ops| ops.len() - 3),
            ..Default::default()
        });
        let e = writer_over(&store)
            .edge_writer_for("probe-ext")
            .unwrap()
            .assert_belief_with_edges(
                &ctx(),
                belief(),
                &[MemId::new("mem/ep/gone")],
                DerivationMethod::TypeJoin,
                &[
                    probe_edge("c/a", "t/1", "yes"),
                    probe_edge("c/b", "t/2", "no"),
                ],
            )
            .await
            .expect_err("a derivation mismatch fails the write");
        let EpistemicError::Storage(msg) = &e else {
            panic!("expected Storage, got {e:?}");
        };
        assert!(msg.contains("mem/ep/gone"), "{msg}");
        assert!(msg.contains("no memory item"), "{msg}");
        assert!(!msg.contains("belief edge"), "{msg}");
    }

    #[tokio::test]
    async fn bound_writer_validates_roles_and_attrs() {
        let subject = ("probe-subject", s("c/a"));
        let object = ("probe-object", s("t/1"));
        let verdict = ("probe-verdict", s("yes"));
        let edge = |players: &[(&str, GraphValue)], attrs: &[(&str, GraphValue)]| BeliefEdge {
            relation: "probe-link".to_string(),
            players: pairs(players),
            attrs: pairs(attrs),
        };
        let cases = [
            (
                "missing role",
                edge(
                    std::slice::from_ref(&subject),
                    std::slice::from_ref(&verdict),
                ),
                "probe-object",
            ),
            (
                "duplicate role",
                edge(
                    &[subject.clone(), object.clone(), subject.clone()],
                    std::slice::from_ref(&verdict),
                ),
                "probe-subject",
            ),
            (
                "unknown role",
                edge(
                    &[subject.clone(), object.clone(), ("probe-claim", s("x"))],
                    std::slice::from_ref(&verdict),
                ),
                "probe-claim",
            ),
            (
                "missing required attribute",
                edge(&[subject.clone(), object.clone()], &[]),
                "probe-verdict",
            ),
            (
                "unknown attribute",
                edge(
                    &[subject.clone(), object.clone()],
                    &[verdict.clone(), ("probe-mood", s("calm"))],
                ),
                "probe-mood",
            ),
            (
                "wrong value variant",
                edge(
                    &[subject.clone(), object.clone()],
                    &[("probe-verdict", GraphValue::Long(1))],
                ),
                "probe-verdict",
            ),
        ];
        for (name, edge, label) in cases {
            let store = passing_store();
            let h = writer_over(&store).edge_writer_for("probe-ext").unwrap();
            let e = h
                .assert_belief_with_edges(
                    &ctx(),
                    belief(),
                    &[],
                    DerivationMethod::TypeJoin,
                    &[edge],
                )
                .await
                .expect_err(name);
            let msg = invalid_input(e);
            assert!(msg.contains("probe-link"), "{name}: {msg}");
            assert!(msg.contains(label), "{name}: {msg}");
            assert!(store.writes.lock().unwrap().is_empty(), "{name}");
            assert_eq!(*store.reads.lock().unwrap(), 0, "{name}");
        }
    }

    #[tokio::test]
    async fn a_bound_edge_writer_marks_the_index_changed() {
        let store = passing_store();
        let w = Arc::new(
            MemWriter::new(
                store.clone(),
                Some(Arc::new(OkEmbedder)),
                Some(Arc::new(OkIndex::default())),
            )
            .with_belief_edges(registry()),
        );
        let h = w.edge_writer_for("probe-ext").unwrap();
        h.assert_belief_with_edges(
            &ctx(),
            belief(),
            &[],
            DerivationMethod::TypeJoin,
            &[probe_edge("c/a", "t/1", "yes")],
        )
        .await
        .expect("a valid belief with edges is written");
        assert!(w.index_changed());
    }

    #[tokio::test]
    async fn bound_writer_writes_belief_and_edges_in_one_call() {
        let store = passing_store();
        let w = writer_over(&store);
        let h = w.edge_writer_for("probe-ext").unwrap();
        let c = ctx();
        let edges = [
            probe_edge("c/a", "t/1", "yes"),
            probe_edge("c/b", "t/2", "no"),
        ];
        let id = h
            .assert_belief_with_edges(&c, belief(), &[], DerivationMethod::TypeJoin, &edges)
            .await
            .expect("a valid belief with edges is written");

        let calls = store.write_calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "one transaction");
        let ops = &calls[0];
        let checked = w
            .precheck_assert(&c, &belief(), &[], DerivationMethod::TypeJoin)
            .unwrap();
        let base = w
            .belief_ops(
                &c,
                &belief(),
                &id,
                &[],
                DerivationMethod::TypeJoin,
                checked.entrenchment,
                checked.visibility,
                Some((checked.valid_from, belief().valid_to)),
            )
            .ops;
        assert_eq!(ops.len(), base.len() + 2);
        assert_eq!(queries(&ops[..base.len()]), queries(&base));
        let decl = &PROBE_DECLS[0];
        for (op, edge) in ops[base.len()..].iter().zip(&edges) {
            assert_eq!(op.expect_rows, Some(1));
            assert_eq!(op, &tql::belief_edge_op(decl, &id, edge));
        }
    }

    #[tokio::test]
    async fn empty_edges_matches_assert_belief() {
        let run = |edges: bool| async move {
            let store = passing_store();
            let idx = Arc::new(OkIndex::default());
            let w = Arc::new(
                MemWriter::new(store.clone(), Some(Arc::new(OkEmbedder)), Some(idx.clone()))
                    .with_retrieval_provenance(true)
                    .with_belief_edges(registry()),
            );
            if edges {
                w.edge_writer_for("probe-ext")
                    .unwrap()
                    .assert_belief_with_edges(
                        &ctx(),
                        belief(),
                        &[],
                        DerivationMethod::LlmSynthesis,
                        &[],
                    )
                    .await
                    .unwrap();
            } else {
                w.assert_belief(&ctx(), belief(), &[], DerivationMethod::LlmSynthesis)
                    .await
                    .unwrap();
            }
            let ops = queries(&store.writes.lock().unwrap());
            let upserts = idx.upserts.lock().unwrap().len();
            (ops, upserts)
        };
        let (edge_ops, edge_upserts) = run(true).await;
        let (plain_ops, plain_upserts) = run(false).await;
        assert_eq!(edge_ops, plain_ops);
        assert_eq!(edge_upserts, 1);
        assert_eq!(plain_upserts, 1);
    }

    #[test]
    fn edge_op_keeps_values_out_of_query_text() {
        let hostile = "x\"; delete $b;";
        let op = tql::belief_edge_op(
            &PROBE_DECLS[0],
            &MemId::new("mem/bel/1"),
            &probe_edge("c/a", hostile, "yes"),
        );
        assert!(!op.query.contains(hostile), "{}", op.query);
        assert!(!op.query.contains("yes"), "{}", op.query);
        assert!(op.rows[0].contains(&s(hostile)));
        assert!(op.rows[0].contains(&s("yes")));
        assert_eq!(op.expect_rows, Some(1));
    }

    /// A failed schema read keeps its own class: a mismatch stays a mismatch and a
    /// storage failure stays a storage failure, never the caller's input.
    #[tokio::test]
    async fn live_check_passes_a_read_error_through_with_its_class() {
        let write = |store: RecordingGraphStore| async move {
            let store = Arc::new(store);
            let h = writer_over(&store).edge_writer_for("probe-ext").unwrap();
            h.assert_belief_with_edges(
                &ctx(),
                belief(),
                &[],
                DerivationMethod::TypeJoin,
                &[probe_edge("c/a", "t/1", "yes")],
            )
            .await
            .expect_err("a failed live check refuses the write")
        };
        let e = write(RecordingGraphStore {
            mismatch_read: true,
            ..Default::default()
        })
        .await;
        assert!(
            matches!(&e, EpistemicError::SchemaMismatch { label: Some(l), message }
                if l == "probe-link" && message.contains("[INF2]")),
            "{e:?}"
        );
        let e = write(RecordingGraphStore {
            fail_read: true,
            ..Default::default()
        })
        .await;
        assert!(matches!(&e, EpistemicError::Storage(_)), "{e:?}");
    }

    /// An edge the registry refuses is the caller's input, refused before any
    /// schema read.
    #[tokio::test]
    async fn a_caller_edge_error_stays_invalid_input() {
        let store = passing_store();
        let h = writer_over(&store).edge_writer_for("probe-ext").unwrap();
        let mut edge = probe_edge("c/a", "t/1", "yes");
        edge.players.push(("probe-nobody".into(), s("x")));
        let e = h
            .assert_belief_with_edges(&ctx(), belief(), &[], DerivationMethod::TypeJoin, &[edge])
            .await
            .expect_err("an unknown role is refused");
        assert!(invalid_input(e).contains("probe-nobody"));
        assert_eq!(*store.reads.lock().unwrap(), 0);
    }

    /// A vector cannot be a TypeDB `@key`, so a vector player key is the caller's
    /// input error, refused before any TypeQL is built.
    #[tokio::test]
    async fn a_vector_player_key_is_refused() {
        let store = passing_store();
        let h = writer_over(&store).edge_writer_for("probe-ext").unwrap();
        let mut edge = probe_edge("c/a", "t/1", "yes");
        edge.players[0].1 = GraphValue::Vector(vec![1.0, 0.0]);
        let e = h
            .assert_belief_with_edges(&ctx(), belief(), &[], DerivationMethod::TypeJoin, &[edge])
            .await
            .expect_err("a vector player key is refused");
        let msg = invalid_input(e);
        assert!(
            msg.contains("probe-subject") && msg.contains("vector"),
            "{msg}"
        );
        assert_eq!(
            *store.reads.lock().unwrap(),
            0,
            "refused before any schema read"
        );
        assert!(
            store.writes.lock().unwrap().is_empty(),
            "nothing is written"
        );
    }

    #[tokio::test]
    async fn live_check_runs_once_and_failures_are_not_cached() {
        let checks = tql::belief_edge_schema_reads(&PROBE_DECLS[0]).len();
        assert!(checks > 0);

        let store = passing_store();
        let h = writer_over(&store).edge_writer_for("probe-ext").unwrap();
        for _ in 0..2 {
            h.assert_belief_with_edges(
                &ctx(),
                belief(),
                &[],
                DerivationMethod::TypeJoin,
                &[probe_edge("c/a", "t/1", "yes")],
            )
            .await
            .expect("the live check passes");
        }
        assert_eq!(*store.reads.lock().unwrap(), checks);

        let store = store_with(vec![]);
        let h = writer_over(&store).edge_writer_for("probe-ext").unwrap();
        for attempt in 1..=2 {
            let before = *store.reads.lock().unwrap();
            let e = h
                .assert_belief_with_edges(
                    &ctx(),
                    belief(),
                    &[],
                    DerivationMethod::TypeJoin,
                    &[probe_edge("c/a", "t/1", "yes")],
                )
                .await
                .expect_err("a failed live check refuses the write");
            assert!(
                matches!(&e, EpistemicError::SchemaMismatch { label: None, message }
                    if message.starts_with("belief edge `probe-link` needs `probe-link` relates")),
                "{e:?}"
            );
            assert!(store.writes.lock().unwrap().is_empty());
            assert!(
                *store.reads.lock().unwrap() > before,
                "attempt {attempt} reads the schema again"
            );
        }
    }

    /// Calls the primitive on a bound `probe-ext` writer over `store`.
    async fn supersede_with_edges(
        store: &Arc<RecordingGraphStore>,
        evidence: &[MemId],
        edges: &[BeliefEdge],
        dropped: &[&str],
    ) -> Result<gecko_extension_api::Superseded> {
        writer_over(store)
            .edge_writer_for("probe-ext")
            .unwrap()
            .supersede_belief_with_edges(
                &ctx(),
                MemId::new("mem/bel/old"),
                belief(),
                "why",
                gecko_extension_api::SupersedeMode::Correction,
                DerivationMethod::TypeJoin,
                evidence,
                edges,
                dropped,
            )
            .await
    }

    #[tokio::test]
    async fn primitive_refuses_bad_dropped_before_any_read() {
        let edge = probe_edge("c/a", "t/1", "yes");
        let cases: [(&str, &[BeliefEdge], &[&str], &str); 4] = [
            (
                "another extension's relation",
                &[],
                &["y-link"],
                "registered to extension `y`",
            ),
            (
                "an undeclared relation",
                &[],
                &["no-such-rel"],
                "no extension declares",
            ),
            (
                "a duplicate",
                &[],
                &["probe-link", "probe-link"],
                "more than once",
            ),
            (
                "a supplied relation",
                std::slice::from_ref(&edge),
                &["probe-link"],
                "also supplied",
            ),
        ];
        for (name, edges, dropped, want) in cases {
            let store = passing_store();
            let e = supersede_with_edges(&store, &[], edges, dropped)
                .await
                .expect_err(name);
            let msg = invalid_input(e);
            assert!(msg.contains(want), "{name}: {msg}");
            assert_eq!(*store.reads.lock().unwrap(), 0, "{name}");
            assert!(store.write_calls.lock().unwrap().is_empty(), "{name}");
        }
    }

    #[tokio::test]
    async fn primitive_refuses_duplicate_evidence_before_io() {
        let store = passing_store();
        let dup = MemId::new("mem/ep/dup");
        let e = supersede_with_edges(
            &store,
            &[dup.clone(), dup],
            &[probe_edge("c/a", "t/1", "yes")],
            &[],
        )
        .await
        .expect_err("duplicate evidence is refused");
        let msg = invalid_input(e);
        assert_eq!(msg, "supersede names evidence mem/ep/dup more than once");
        assert_eq!(*store.reads.lock().unwrap(), 0);
        assert!(store.write_calls.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn primitive_coverage_check_names_each_uncovered_relation_sorted() {
        let store = Arc::new(RecordingGraphStore {
            read_reply: vec![json!({"e": "tool-derived", "vis": []})],
            edge_reply: vec![
                json!({"rt": "y-link"}),
                json!({"rt": "probe-link"}),
                json!({"rt": "supersession"}),
            ],
            ..Default::default()
        });
        let e = supersede_with_edges(&store, &[], &[], &[])
            .await
            .expect_err("uncovered edges are refused");
        let msg = invalid_input(e);
        assert!(msg.contains("`probe-link`, `y-link`"), "{msg}");
        assert!(!msg.contains("supersession"), "{msg}");
        assert!(store.write_calls.lock().unwrap().is_empty());

        // A relation named in `dropped` or supplied as an edge is covered.
        let edge = probe_edge("c/a", "t/1", "yes");
        let covered: [(&str, &[BeliefEdge], &[&str]); 2] = [
            ("dropped", &[], &["probe-link"]),
            ("supplied", std::slice::from_ref(&edge), &[]),
        ];
        for (name, edges, dropped) in covered {
            let store = Arc::new(RecordingGraphStore {
                read_reply: vec![json!({"e": "tool-derived", "vis": []})],
                edge_reply: vec![json!({"rt": "probe-link"})],
                ..Default::default()
            });
            supersede_with_edges(&store, &[], edges, dropped)
                .await
                .expect(name);
            assert_eq!(store.write_calls.lock().unwrap().len(), 1, "{name}");
        }
    }

    #[tokio::test]
    async fn agent_edge_write_refuses_human_assertion_before_live_check() {
        use gecko_extension_api::WritePolicy;
        let store = passing_store();
        let w = Arc::new(
            MemWriter::without_index(store.clone())
                .with_belief_edges(registry())
                .with_write_policy(WritePolicy::Agent),
        );
        let h = w.edge_writer_for("probe-ext").unwrap();
        let err = h
            .assert_belief_with_edges(
                &ctx(),
                belief(),
                &[],
                DerivationMethod::HumanAssertion,
                &[probe_edge("c/a", "t/1", "yes")],
            )
            .await
            .expect_err("refused");
        assert!(
            matches!(err, EpistemicError::EntrenchmentViolation(_)),
            "{err:?}"
        );
        assert_eq!(*store.reads.lock().unwrap(), 0);
        assert!(store.write_calls.lock().unwrap().is_empty());
    }
}

/// The pre-filter the scripted graphs' rows carry: `agent-1`'s, private.
fn agent_1_private() -> FilterMeta {
    FilterMeta {
        owner: ActorId::new("agent-1"),
        visibility: Visibility::Private,
        belief_state: gecko_extension_api::BeliefState::Asserted,
        valid_from: chrono::Utc::now(),
    }
}

/// An index with a configurable model id that either lists what it holds or
/// manages itself (`held() == None`), recording resets and upserts — for the
/// reconciliation branches the real `HnswIndex` never takes. Its initial ids hold
/// [`agent_1_private`] pre-filters.
struct ScriptedIndex {
    model: &'static str,
    self_managed: bool,
    live: Mutex<std::collections::HashMap<ConceptId, FilterMeta>>,
    resets: AtomicUsize,
    upserts: AtomicUsize,
}
impl ScriptedIndex {
    fn new(model: &'static str, self_managed: bool, live: &[&str]) -> Self {
        Self {
            model,
            self_managed,
            live: Mutex::new(
                live.iter()
                    .map(|id| (ConceptId((*id).into()), agent_1_private()))
                    .collect(),
            ),
            resets: AtomicUsize::new(0),
            upserts: AtomicUsize::new(0),
        }
    }
}
impl SemanticIndex for ScriptedIndex {
    fn upsert(&self, id: ConceptId, _v: &[f32], m: FilterMeta) -> Result<()> {
        self.upserts.fetch_add(1, Ordering::SeqCst);
        self.live.lock().unwrap().insert(id, m);
        Ok(())
    }
    fn remove(&self, id: ConceptId) -> Result<()> {
        self.live.lock().unwrap().remove(&id);
        Ok(())
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        Ok(vec![])
    }
    fn model_id(&self) -> &str {
        self.model
    }
    fn held(&self) -> Option<std::collections::HashMap<ConceptId, FilterMeta>> {
        (!self.self_managed).then(|| self.live.lock().unwrap().clone())
    }
    fn len(&self) -> usize {
        self.live.lock().unwrap().len()
    }
    fn reset(&self) {
        self.resets.fetch_add(1, Ordering::SeqCst);
        self.live.lock().unwrap().clear();
    }
}

/// A graph whose enumerate reads return one belief row, `mem/bel/live`.
fn graph_with_one_item() -> Arc<RecordingGraphStore> {
    Arc::new(RecordingGraphStore {
        read_reply: vec![serde_json::json!({
            "id": "mem/bel/live", "text": "a claim", "owner": "agent-1", "vis": "private"
        })],
        ..Default::default()
    })
}

#[tokio::test]
async fn reconcile_rebuilds_an_index_built_for_another_model() {
    let idx = Arc::new(ScriptedIndex::new("another-model", false, &["mem/bel/old"]));
    let w = MemWriter::new(
        graph_with_one_item(),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let report = w.reconcile_index().await.unwrap();
    assert_eq!(
        idx.resets.load(Ordering::SeqCst),
        1,
        "a model change resets"
    );
    assert_eq!(
        idx.ids(),
        Some([ConceptId("mem/bel/live".into())].into_iter().collect())
    );
    assert_eq!((report.added, report.removed), (1, 1));
}

#[tokio::test]
async fn reconcile_leaves_a_populated_self_managed_index_alone() {
    let idx = Arc::new(ScriptedIndex::new(
        "test-embedder",
        true,
        &["mem/bel/other"],
    ));
    let w = MemWriter::new(
        graph_with_one_item(),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let report = w.reconcile_index().await.unwrap();
    assert_eq!(idx.resets.load(Ordering::SeqCst), 0);
    assert_eq!(idx.len(), 1, "nothing embedded or removed");
    assert_eq!((report.added, report.removed), (0, 0));
}

#[tokio::test]
async fn reconcile_fills_an_empty_self_managed_index() {
    let idx = Arc::new(ScriptedIndex::new("test-embedder", true, &[]));
    let w = MemWriter::new(
        graph_with_one_item(),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let report = w.reconcile_index().await.unwrap();
    assert_eq!(idx.len(), 1, "the graph's item was embedded");
    assert_eq!((report.added, report.removed), (1, 0));
}

/// A reconciliation that could not embed an item reports it and raises the drift
/// flag, so a host knows to reconcile again; one that leaves the index in step
/// raises nothing.
#[tokio::test]
async fn reconcile_reports_what_it_could_not_index_and_raises_drift() {
    let drift = Arc::new(crate::IndexDrift::default());
    let idx = Arc::new(ScriptedIndex::new("failing-embedder", false, &[]));
    let w = MemWriter::new(
        graph_with_one_item(),
        Some(Arc::new(FailingEmbedder)),
        Some(idx.clone()),
    )
    .with_index_drift(drift.clone());
    let report = w.reconcile_index().await.unwrap();
    assert_eq!((report.added, report.failures), (0, 1));
    assert!(drift.take(), "the missing item is flagged");

    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &[]));
    let w = MemWriter::new(
        graph_with_one_item(),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    )
    .with_index_drift(drift.clone());
    let report = w.reconcile_index().await.unwrap();
    assert_eq!((report.added, report.failures), (1, 0));
    assert!(!drift.is_raised());
}

/// A graph whose every read first lets a concurrent run index a belief it commits
/// after this read, then answers with `mem/bel/live` only.
struct RacingGraph {
    index: Arc<ScriptedIndex>,
    inner: Arc<RecordingGraphStore>,
}
#[async_trait]
impl GraphStore for RacingGraph {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<gecko_extension_api::DateTime>> {
        self.inner.write(ops).await
    }
}
#[async_trait]
impl GraphReader for RacingGraph {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[gecko_extension_api::GraphValue],
    ) -> Result<Vec<Value>> {
        self.index.upsert(
            ConceptId("mem/bel/concurrent".into()),
            &[0.1, 0.2, 0.3],
            FilterMeta {
                owner: ActorId::new("agent-1"),
                visibility: Visibility::Private,
                belief_state: gecko_extension_api::BeliefState::Asserted,
                valid_from: chrono::Utc::now(),
            },
        )?;
        self.inner.read(query, vars, row).await
    }
}

/// Regression test: a belief another run indexes while the graph is enumerated is
/// not taken for a stale id and removed.
#[tokio::test]
async fn reconcile_keeps_a_belief_indexed_during_the_graph_read() {
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &[]));
    let graph = Arc::new(RacingGraph {
        index: idx.clone(),
        inner: graph_with_one_item(),
    });
    let w = MemWriter::new(graph, Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    w.reconcile_index().await.unwrap();
    let held = idx.ids().unwrap();
    assert!(
        held.contains(&ConceptId("mem/bel/concurrent".into())),
        "{held:?}"
    );
    assert!(held.contains(&ConceptId("mem/bel/live".into())), "{held:?}");
}

#[test]
fn supersession_ops_guard_the_link_and_close_the_old_intervals_in_the_same_batch() {
    let eff = chrono::DateTime::parse_from_rfc3339("2026-03-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let ops = crate::tql::supersession_ops(
        &ActorId::new("agent-1"),
        &MemId::new("mem/bel/old"),
        &MemId::new("mem/bel/new"),
        "revised",
        crate::tql::SupersedeResolution::WorldChange { eff },
    );
    let expectations: Vec<Option<usize>> = ops.iter().map(|o| o.expect_rows).collect();
    assert_eq!(expectations, vec![Some(1), Some(1), None, None]);
    let link = &ops[crate::tql::SUPERSESSION_LINK_OP];
    assert!(link.query.contains("insert supersession"), "{}", link.query);
    assert!(
        link.query.contains("$rf0 > $now"),
        "the link carries the skew guard: {}",
        link.query
    );
    assert!(
        link.query.contains("true == holds-at($o, $eff)"),
        "the link carries the window guard: {}",
        link.query
    );
    assert!(
        link.query.contains("not { not { $vk isa belief-validity"),
        "a world change proves an open row starts before eff, as one row: {}",
        link.query
    );
    assert!(
        link.query
            .contains("has supersession-mode \"world-change\", has effective-at == $eff"),
        "the link records the mode and effective time: {}",
        link.query
    );
    assert!(
        link.rows[0].contains(&gecko_extension_api::GraphValue::WriteStamp),
        "the skew guard and the edge read the write stamp: {:?}",
        link.rows
    );
    for op in &ops {
        assert!(!op.query.contains("2026-03-01"), "{}", op.query);
        assert!(
            !op.query.contains("$o has valid-to") && !op.query.contains("$b has valid-to"),
            "no op writes a belief-level window: {}",
            op.query
        );
    }
    assert_eq!(
        ops[2],
        crate::tql::truncate_validity_op(&MemId::new("mem/bel/old"), eff)
    );
    assert_eq!(
        ops[3],
        crate::tql::close_validity_from_op(&MemId::new("mem/bel/old"), eff)
    );
}

#[test]
fn supersession_ops_record_each_resolution_with_its_row_guard() {
    let eff = utc("2026-03-01T00:00:00Z");
    let link_of = |res| {
        crate::tql::supersession_ops(
            &ActorId::new("agent-1"),
            &MemId::new("mem/bel/old"),
            &MemId::new("mem/bel/new"),
            "revised",
            res,
        )
        .swap_remove(crate::tql::SUPERSESSION_LINK_OP)
        .query
    };
    let downgraded = link_of(crate::tql::SupersedeResolution::DowngradedCorrection { eff });
    assert!(
        downgraded.contains("true == holds-at($o, $eff)"),
        "{downgraded}"
    );
    assert!(
        downgraded.contains("not { $vk isa belief-validity")
            && !downgraded.contains("not { not { $vk"),
        "a downgraded world change proves no open row starts before eff: {downgraded}"
    );
    assert!(
        downgraded.contains("has supersession-mode \"correction\";"),
        "{downgraded}"
    );
    assert!(!downgraded.contains("effective-at"), "{downgraded}");
    for inherit in [true, false] {
        let corr = link_of(crate::tql::SupersedeResolution::Correction { inherit });
        assert!(!corr.contains("$eff") && !corr.contains("$vk"), "{corr}");
        assert!(
            corr.contains("has supersession-mode \"correction\";"),
            "{corr}"
        );
    }
}

/// A currently believed row's `(valid-from, valid-to)`.
type RowWindow = (
    gecko_extension_api::DateTime,
    Option<gecko_extension_api::DateTime>,
);

/// A graph that answers a supersede's reads by query text, as a writer racing another
/// would see them: the old belief's entrenchment, its state `state`, one row for the
/// `holds-at` read, and its currently believed rows from `rows`, one reply per read
/// (the last repeats). Its write fails at the supersession's link op.
struct ScriptedReadsGraph {
    state: Option<&'static str>,
    rows: Mutex<Vec<Vec<RowWindow>>>,
}
#[async_trait]
impl GraphStore for ScriptedReadsGraph {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<gecko_extension_api::DateTime>> {
        let op = ops
            .iter()
            .position(|o| o.query.contains("insert supersession"))
            .expect("a supersede writes its link op");
        Err(gecko_extension_api::RowCountMismatch {
            op,
            expected: 1,
            got: 0,
        }
        .into_error("match $o isa belief;"))
    }
}
#[async_trait]
impl GraphReader for ScriptedReadsGraph {
    async fn read(
        &self,
        query: &str,
        _vars: &[String],
        _row: &[gecko_extension_api::GraphValue],
    ) -> Result<Vec<Value>> {
        if query.contains("\"e\":") {
            return Ok(vec![serde_json::json!({ "e": "inferred" })]);
        }
        if query.contains("\"state\":") {
            return Ok(self
                .state
                .map(|s| serde_json::json!({ "state": s }))
                .into_iter()
                .collect());
        }
        if query.contains("holds-at") {
            return Ok(vec![serde_json::json!({ "ok": "mem/bel/OLD" })]);
        }
        if query.contains("\"vt\":") {
            let mut replies = self.rows.lock().unwrap();
            let rows = if replies.len() > 1 {
                replies.remove(0)
            } else {
                replies[0].clone()
            };
            return Ok(rows
                .iter()
                .map(|(vf, vt)| {
                    serde_json::json!({ "vf": vf.to_rfc3339(), "vt": vt.map(|t| t.to_rfc3339()) })
                })
                .collect());
        }
        Ok(vec![])
    }
}

/// A world change at `eff` whose pre-read found a row before `eff`, written as a
/// world change, against rows that no longer have one.
async fn supersede_against_stale_rows(state: Option<&'static str>) -> EpistemicError {
    let eff = utc("2026-03-01T00:00:00Z");
    let graph = Arc::new(ScriptedReadsGraph {
        state,
        rows: Mutex::new(vec![vec![(eff - chrono::Duration::days(30), None)], vec![]]),
    });
    let w = MemWriter::new(graph, None, None);
    let run = RunContext::new(ActorId::new("agent-1"), ProvenanceSource::Manual, eff);
    w.supersede(
        &run,
        MemId::new("mem/bel/OLD"),
        belief(),
        "changed",
        SupersedeMode::WorldChange,
    )
    .await
    .expect_err("the link op matched no row")
}

#[tokio::test]
async fn stale_pre_read_is_refused_as_concurrent_change() {
    let err = supersede_against_stale_rows(Some("asserted"))
        .await
        .to_string();
    assert!(
        err.contains("mem/bel/OLD changed while this supersede was written; retry"),
        "{err}"
    );
}

#[tokio::test]
async fn concurrent_change_is_not_reported_for_an_invisible_belief() {
    let err = supersede_against_stale_rows(None).await.to_string();
    assert!(
        err.contains("not a current belief visible to the caller"),
        "{err}"
    );
    assert!(!err.contains("changed while"), "{err}");
}

#[test]
fn retraction_ops_expectations() {
    let at = chrono::DateTime::parse_from_rfc3339("2026-03-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let ctx = RunContext::new(ActorId::new("agent-1"), ProvenanceSource::Manual, at);
    let id = MemId::new("mem/bel/target");
    let built = crate::tql::retraction_ops(&ctx, &id, Some("wrong host"));
    let ops = &built.ops;
    let stamps = crate::tql::run_stamp_ops(&ctx);
    let mut want = vec![None, None, Some(1), Some(1), None];
    want.extend(stamps.iter().map(|o| o.expect_rows));
    let expectations: Vec<Option<usize>> = ops.iter().map(|o| o.expect_rows).collect();
    assert_eq!(expectations, want);
    assert!(
        ops[built.link].query.contains("insert retraction"),
        "the link index names the link op"
    );
    assert!(
        ops[built.link].query.contains("$rf0 > $now"),
        "the link carries the skew guard"
    );
    assert!(ops.contains(&crate::tql::close_open_validity_op(&id)));
    assert_eq!(
        ops[ops.len() - stamps.len()..],
        stamps[..],
        "stamps come last"
    );
    for op in ops {
        for literal in ["wrong host", "2026-03-01", "mem/bel/target"] {
            assert!(!op.query.contains(literal), "{literal} in {}", op.query);
        }
    }
    let link = &ops[2];
    assert!(link.query.contains("retraction-reason"), "{}", link.query);
    assert!(
        link.rows[0].contains(&gecko_extension_api::GraphValue::String(
            "wrong host".into()
        )),
        "{:?}",
        link.rows
    );
    assert!(
        link.rows[0].contains(&gecko_extension_api::GraphValue::WriteStamp),
        "the retraction is stamped at the write stamp: {:?}",
        link.rows
    );
    let bare = crate::tql::retraction_ops(&ctx, &id, None);
    let bare_link = &bare.ops[bare.link];
    assert!(
        !bare_link.query.contains("retraction-reason"),
        "{}",
        bare_link.query
    );
}

#[tokio::test]
async fn retract_survives_a_failing_remove() {
    let idx = Arc::new(FailingUpsertIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let radius = w
        .retract(&ctx(), MemId::new("mem/bel/OLD"), Some("wrong"))
        .await
        .expect("retract must succeed even when the index errors");
    assert!(radius.is_empty());
    assert_eq!(idx.removes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn retract_without_embedder_never_removes() {
    let idx = Arc::new(FailingUpsertIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        None,
        Some(idx.clone()),
    );
    w.retract(&ctx(), MemId::new("mem/bel/OLD"), None)
        .await
        .unwrap();
    assert_eq!(idx.removes.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_failed_blast_radius_read_says_the_retraction_committed() {
    let store = Arc::new(RecordingGraphStore {
        fail_read: true,
        ..Default::default()
    });
    let w = MemWriter::new(store.clone(), None, None);
    let err = w
        .retract(&ctx(), MemId::new("mem/bel/OLD"), None)
        .await
        .expect_err("the blast-radius read failed");
    let EpistemicError::Storage(msg) = &err else {
        panic!("{err:?}")
    };
    assert!(msg.contains("committed"), "{msg}");
    assert!(msg.contains("blast radius"), "{msg}");
    assert_eq!(
        store.write_calls.lock().unwrap().len(),
        1,
        "the write landed"
    );
}

#[tokio::test]
async fn a_refused_retract_names_the_id_and_reads_no_dependents() {
    let store = Arc::new(RecordingGraphStore {
        mismatch_at: Some(link_op),
        ..Default::default()
    });
    let w = MemWriter::new(store.clone(), None, None);
    let err = w
        .retract(&ctx(), MemId::new("mem/bel/OLD"), None)
        .await
        .expect_err("refused");
    let msg = err.to_string();
    assert!(msg.contains("retract of mem/bel/OLD"), "{msg}");
    assert!(
        msg.contains("not a current belief visible to the caller; nothing was committed"),
        "{msg}"
    );
    assert_eq!(
        *store.reads.lock().unwrap(),
        1,
        "a refusal reads only the belief it words the error by, never its dependents"
    );
}

#[tokio::test]
async fn retract_sorts_and_dedups_the_blast_radius() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: vec![
            serde_json::json!({"id": "mem/bel/b"}),
            serde_json::json!({"id": "mem/bel/a"}),
            serde_json::json!({"id": "mem/bel/b"}),
        ],
        ..Default::default()
    });
    let w = MemWriter::new(store, None, None);
    let radius = w
        .retract(&ctx(), MemId::new("mem/bel/OLD"), None)
        .await
        .unwrap();
    assert_eq!(
        radius,
        vec![MemId::new("mem/bel/a"), MemId::new("mem/bel/b")]
    );
}

// ── The index hooks keep the async runtime unblocked ─────────────────────────

/// Spawns a task that counts the ticks of a 5 ms interval: it can only count while
/// the runtime gets to run it.
fn probe() -> Arc<AtomicUsize> {
    let ticks = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&ticks);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(5));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    ticks
}

/// Waits up to 5 s for `done`, checking every 10 ms.
async fn eventually(done: impl Fn() -> bool) -> bool {
    for _ in 0..500 {
        if done() {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    done()
}

fn ms(n: u64) -> std::time::Duration {
    std::time::Duration::from_millis(n)
}

/// An embedder that blocks its thread for `delay`, then succeeds or fails.
struct SlowEmbedder {
    delay: std::time::Duration,
    fail: bool,
}
impl SlowEmbedder {
    fn embed(&self) -> Result<Vec<f32>> {
        std::thread::sleep(self.delay);
        if self.fail {
            Err(EpistemicError::Embedding("slow and broken".into()))
        } else {
            Ok(vec![0.1, 0.2, 0.3])
        }
    }
}
impl Embedder for SlowEmbedder {
    fn model_id(&self) -> &str {
        "test-embedder"
    }
    fn dim(&self) -> usize {
        3
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>> {
        self.embed()
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>> {
        self.embed()
    }
}

/// An embedder that blocks its thread for `delay`, then panics.
struct PanickingEmbedder {
    delay: std::time::Duration,
}
impl Embedder for PanickingEmbedder {
    fn model_id(&self) -> &str {
        "test-embedder"
    }
    fn dim(&self) -> usize {
        3
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>> {
        std::thread::sleep(self.delay);
        panic!("the embedder panicked")
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>> {
        std::thread::sleep(self.delay);
        panic!("the embedder panicked")
    }
}

/// An index whose `remove` blocks its thread for `delay` (and fails when `fail`),
/// and whose `upsert` records the id.
#[derive(Default)]
struct SlowRemoveIndex {
    delay: std::time::Duration,
    fail: bool,
    removes: AtomicUsize,
    upserts: Mutex<Vec<ConceptId>>,
}
impl SemanticIndex for SlowRemoveIndex {
    fn upsert(&self, id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<()> {
        self.upserts.lock().unwrap().push(id);
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<()> {
        std::thread::sleep(self.delay);
        self.removes.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(EpistemicError::Index("remove failed".into()))
        } else {
            Ok(())
        }
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        Ok(vec![])
    }
    fn model_id(&self) -> &str {
        "test-embedder"
    }
}

fn writer_over(
    emb: impl Embedder + 'static,
    idx: Arc<dyn SemanticIndex>,
) -> (MemWriter, Arc<IndexDrift>) {
    let drift = Arc::new(IndexDrift::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::default()),
        Some(Arc::new(emb)),
        Some(idx),
    )
    .with_index_drift(Arc::clone(&drift));
    (w, drift)
}

#[tokio::test]
async fn a_slow_index_update_leaves_other_tasks_running() {
    let idx = Arc::new(OkIndex::default());
    let (w, _) = writer_over(
        SlowEmbedder {
            delay: ms(300),
            fail: false,
        },
        idx.clone(),
    );
    let ticks = probe();
    w.assert_belief(&ctx(), belief(), &[], LlmSynthesis)
        .await
        .unwrap();
    let seen = ticks.load(Ordering::SeqCst);
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms embed"
    );
    assert_eq!(idx.upserts.lock().unwrap().len(), 1, "read-your-write");
}

#[tokio::test]
async fn a_slow_supersede_leaves_other_tasks_running() {
    let idx = Arc::new(OkIndex::default());
    let (w, _) = writer_over(
        SlowEmbedder {
            delay: ms(300),
            fail: false,
        },
        idx.clone(),
    );
    let ticks = probe();
    w.supersede(
        &ctx(),
        MemId::new("mem/bel/OLD"),
        belief(),
        "newer evidence",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let seen = ticks.load(Ordering::SeqCst);
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms embed"
    );
    assert_eq!(idx.upserts.lock().unwrap().len(), 1, "read-your-write");
}

#[tokio::test]
async fn a_slow_retract_leaves_other_tasks_running() {
    let idx = Arc::new(SlowRemoveIndex {
        delay: ms(300),
        ..Default::default()
    });
    let (w, _) = writer_over(OkEmbedder, idx.clone());
    let ticks = probe();
    w.retract(&ctx(), MemId::new("mem/bel/OLD"), None)
        .await
        .unwrap();
    let seen = ticks.load(Ordering::SeqCst);
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms remove"
    );
    assert_eq!(idx.removes.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_dropped_write_still_raises_drift_when_its_update_fails() {
    let (w, drift) = writer_over(
        SlowEmbedder {
            delay: ms(200),
            fail: true,
        },
        Arc::new(OkIndex::default()),
    );
    let c = ctx();
    tokio::select! {
        _ = w.assert_belief(&c, belief(), &[], LlmSynthesis) => panic!("finished"),
        _ = tokio::time::sleep(ms(50)) => {}
    }
    // The caller's guard flags the index at once; a reconciliation starting now
    // takes the flag while the update is still on its way.
    assert!(drift.take(), "the abandoned caller raised no drift");
    assert!(
        eventually(|| drift.is_raised()).await,
        "the failed update raised no drift"
    );
}

#[tokio::test]
async fn a_dropped_write_is_still_indexed() {
    let idx = Arc::new(OkIndex::default());
    let (w, drift) = writer_over(
        SlowEmbedder {
            delay: ms(200),
            fail: false,
        },
        idx.clone(),
    );
    let c = ctx();
    tokio::select! {
        _ = w.assert_belief(&c, belief(), &[], LlmSynthesis) => panic!("finished"),
        _ = tokio::time::sleep(ms(50)) => {}
    }
    // The caller's guard flags the index at once; a reconciliation starting now
    // takes the flag while the update is still on its way.
    assert!(drift.take(), "the abandoned caller raised no drift");
    assert!(eventually(|| idx.upserts.lock().unwrap().len() == 1).await);
    // The update landed after that reconciliation, so it flags the index again.
    assert!(
        eventually(|| drift.is_raised()).await,
        "the late update raised no drift"
    );
}

#[tokio::test]
async fn a_dropped_supersede_still_indexes_the_new_belief() {
    // Dropped inside the slow remove: a supersede that removed and indexed in two
    // separate steps would never index the new belief.
    let idx = Arc::new(SlowRemoveIndex {
        delay: ms(200),
        ..Default::default()
    });
    let (w, drift) = writer_over(OkEmbedder, idx.clone());
    let c = ctx();
    tokio::select! {
        _ = w.supersede(
            &c,
            MemId::new("mem/bel/OLD"),
            belief(),
            "newer",
            SupersedeMode::WorldChange,
        ) => {
            panic!("finished")
        }
        _ = tokio::time::sleep(ms(50)) => {}
    }
    assert!(drift.take(), "the abandoned caller raised no drift");
    assert!(eventually(|| idx.upserts.lock().unwrap().len() == 1).await);
    assert_eq!(idx.removes.load(Ordering::SeqCst), 1);
    assert!(
        eventually(|| drift.is_raised()).await,
        "the late update raised no drift"
    );
}

#[tokio::test]
async fn a_dropped_retract_still_removes_the_vector() {
    let idx = Arc::new(SlowRemoveIndex {
        delay: ms(200),
        ..Default::default()
    });
    let (w, _) = writer_over(OkEmbedder, idx.clone());
    let c = ctx();
    tokio::select! {
        _ = w.retract(&c, MemId::new("mem/bel/OLD"), None) => panic!("finished"),
        _ = tokio::time::sleep(ms(50)) => {}
    }
    assert!(eventually(|| idx.removes.load(Ordering::SeqCst) == 1).await);
}

#[tokio::test]
async fn a_hook_that_panics_after_its_caller_left_raises_drift() {
    let (w, drift) = writer_over(
        PanickingEmbedder { delay: ms(200) },
        Arc::new(OkIndex::default()),
    );
    let c = ctx();
    tokio::select! {
        _ = w.assert_belief(&c, belief(), &[], LlmSynthesis) => panic!("finished"),
        _ = tokio::time::sleep(ms(50)) => {}
    }
    // The caller's guard flags the index at once; a reconciliation starting now
    // takes the flag while the update is still on its way.
    assert!(drift.take(), "the abandoned caller raised no drift");
    assert!(
        eventually(|| drift.is_raised()).await,
        "the panicking update raised no drift"
    );
}

#[tokio::test]
async fn a_hook_that_panics_raises_drift_and_the_write_succeeds() {
    let (w, drift) = writer_over(
        PanickingEmbedder { delay: ms(0) },
        Arc::new(OkIndex::default()),
    );
    w.assert_belief(&ctx(), belief(), &[], LlmSynthesis)
        .await
        .expect("a panicking index update never fails the write");
    assert!(drift.is_raised());
}

#[tokio::test]
async fn supersede_indexes_the_new_belief_when_the_remove_fails() {
    // Regression: a failed remove does not stop the new belief being indexed.
    let idx = Arc::new(SlowRemoveIndex {
        fail: true,
        ..Default::default()
    });
    let (w, drift) = writer_over(OkEmbedder, idx.clone());
    w.supersede(
        &ctx(),
        MemId::new("mem/bel/OLD"),
        belief(),
        "newer",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    assert_eq!(idx.removes.load(Ordering::SeqCst), 1);
    assert_eq!(idx.upserts.lock().unwrap().len(), 1);
    assert!(drift.is_raised());
}

#[tokio::test]
async fn a_future_world_change_applied_as_a_correction_drops_the_old_vector() {
    // The old belief's row starts at `eff`, so the world change is applied as a
    // correction that closes every row: old holds at no time and loses its vector.
    let c = ctx();
    let eff = c.occurred_at + chrono::Duration::days(1);
    let idx = Arc::new(SlowRemoveIndex::default());
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore {
            read_reply: vec![serde_json::json!({ "vf": eff.to_rfc3339() })],
            ..Default::default()
        }),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let applied = w
        .supersede(
            &c,
            MemId::new("mem/bel/OLD"),
            BeliefDraft {
                valid_from: Some(eff),
                ..belief()
            },
            "newer",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .mode;
    assert_eq!(applied, SupersedeMode::Correction);
    assert_eq!(
        idx.removes.load(Ordering::SeqCst),
        1,
        "old's vector is dropped"
    );
}

/// An index whose `query` blocks its thread for `delay` and finds nothing.
struct SlowQueryIndex {
    delay: std::time::Duration,
}
impl SemanticIndex for SlowQueryIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<()> {
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<()> {
        Ok(())
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        std::thread::sleep(self.delay);
        Ok(vec![])
    }
    fn model_id(&self) -> &str {
        "test-embedder"
    }
}

fn recall_query() -> RecallQuery {
    RecallQuery {
        text: "q".into(),
        as_of: None,
        known_at: None,
    }
}

#[tokio::test]
async fn a_slow_query_embed_leaves_other_tasks_running() {
    let (w, _) = writer_over(
        SlowEmbedder {
            delay: ms(300),
            fail: false,
        },
        Arc::new(OkIndex::default()),
    );
    let ticks = probe();
    w.recall(&ctx(), recall_query(), ContextBudget { max_chunks: 1 })
        .await
        .unwrap();
    let seen = ticks.load(Ordering::SeqCst);
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms embed"
    );
}

#[tokio::test]
async fn a_slow_index_query_leaves_other_tasks_running() {
    let (w, _) = writer_over(OkEmbedder, Arc::new(SlowQueryIndex { delay: ms(300) }));
    let ticks = probe();
    w.recall(&ctx(), recall_query(), ContextBudget { max_chunks: 1 })
        .await
        .unwrap();
    let seen = ticks.load(Ordering::SeqCst);
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms query"
    );
}

#[tokio::test]
async fn a_recall_whose_embed_panics_is_an_index_error() {
    let (w, _) = writer_over(
        PanickingEmbedder { delay: ms(0) },
        Arc::new(OkIndex::default()),
    );
    let err = w
        .recall(&ctx(), recall_query(), ContextBudget { max_chunks: 1 })
        .await
        .expect_err("a panicking embed fails recall");
    assert!(matches!(err, EpistemicError::Index(_)), "{err:?}");
}

/// An index whose id and length reads block their thread for `delay` (or panic),
/// and that counts every change made to it.
#[derive(Default)]
struct SlowReadIndex {
    delay: std::time::Duration,
    model: &'static str,
    /// The ids `held` lists, each with an [`agent_1_private`] pre-filter; `None` is
    /// an index that does not track its ids.
    ids: Option<HashSet<ConceptId>>,
    panic: bool,
    changes: AtomicUsize,
    len_reads: AtomicUsize,
}
impl SlowReadIndex {
    fn read(&self) {
        std::thread::sleep(self.delay);
        if self.panic {
            panic!("the index panicked")
        }
    }
}
impl SemanticIndex for SlowReadIndex {
    fn upsert(&self, _id: ConceptId, _v: &[f32], _m: FilterMeta) -> Result<()> {
        self.changes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn upsert_many(&self, _items: Vec<(ConceptId, Vec<f32>, FilterMeta)>) -> Result<()> {
        self.changes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn remove(&self, _id: ConceptId) -> Result<()> {
        self.changes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn remove_many(&self, _ids: Vec<ConceptId>) -> Result<()> {
        self.changes.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn held(&self) -> Option<std::collections::HashMap<ConceptId, FilterMeta>> {
        self.read();
        self.ids.as_ref().map(|ids| {
            ids.iter()
                .map(|id| (id.clone(), agent_1_private()))
                .collect()
        })
    }
    fn query(&self, _v: &[f32], _k: usize, _p: &FilterMeta) -> Result<Vec<(ConceptId, f32)>> {
        Ok(vec![])
    }
    fn model_id(&self) -> &str {
        self.model
    }
    fn len(&self) -> usize {
        self.len_reads.fetch_add(1, Ordering::SeqCst);
        self.read();
        0
    }
    fn reset(&self) {
        self.changes.fetch_add(1, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn an_index_without_ids_is_asked_its_length_once_per_read() {
    let idx = Arc::new(SlowReadIndex {
        model: "test-embedder",
        ids: None,
        ..Default::default()
    });
    let (w, _) = writer_over(OkEmbedder, idx.clone());
    w.reconcile_index().await.unwrap();
    // Once in the first read, once after the rebuild.
    assert_eq!(idx.len_reads.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn an_index_that_tracks_its_ids_is_not_asked_its_length() {
    let idx = Arc::new(SlowReadIndex {
        model: "test-embedder",
        ids: Some(HashSet::new()),
        ..Default::default()
    });
    let (w, _) = writer_over(OkEmbedder, idx.clone());
    w.reconcile_index().await.unwrap();
    assert_eq!(idx.len_reads.load(Ordering::SeqCst), 0);
}

async fn reconcile_beside_a_probe(idx: SlowReadIndex) -> usize {
    let (w, _) = writer_over(OkEmbedder, Arc::new(idx));
    let ticks = probe();
    w.reconcile_index().await.unwrap();
    ticks.load(Ordering::SeqCst)
}

#[tokio::test]
async fn reconciling_a_slow_index_leaves_other_tasks_running() {
    let seen = reconcile_beside_a_probe(SlowReadIndex {
        delay: ms(300),
        model: "test-embedder",
        ids: Some(HashSet::new()),
        ..Default::default()
    })
    .await;
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms read"
    );
}

#[tokio::test]
async fn rebuilding_a_slow_index_leaves_other_tasks_running() {
    let seen = reconcile_beside_a_probe(SlowReadIndex {
        delay: ms(300),
        model: "another-model",
        ..Default::default()
    })
    .await;
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms read"
    );
}

#[tokio::test]
async fn reconciling_a_slow_index_without_ids_leaves_other_tasks_running() {
    let seen = reconcile_beside_a_probe(SlowReadIndex {
        delay: ms(300),
        model: "test-embedder",
        ids: None,
        ..Default::default()
    })
    .await;
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms read"
    );
}

#[tokio::test]
async fn a_panicking_first_read_leaves_the_index_alone() {
    let idx = Arc::new(SlowReadIndex {
        model: "test-embedder",
        ids: Some(HashSet::new()),
        panic: true,
        ..Default::default()
    });
    let (w, drift) = writer_over(OkEmbedder, idx.clone());
    drift.take();
    let report = w
        .reconcile_index()
        .await
        .expect("an index failure is reported, not returned");
    assert_eq!(report.failures, 1, "{report:?}");
    assert_eq!(
        idx.changes.load(Ordering::SeqCst),
        0,
        "the index was changed"
    );
    assert!(drift.is_raised());
}

#[tokio::test]
async fn writes_without_an_index_succeed_and_raise_no_drift() {
    // Regression: with either half of the index stack missing, no hook runs.
    type IndexStack = (Option<Arc<dyn Embedder>>, Option<Arc<dyn SemanticIndex>>);
    let stacks: [IndexStack; 2] = [
        (Some(Arc::new(PanickingEmbedder { delay: ms(0) })), None),
        (None, Some(Arc::new(SlowRemoveIndex::default()))),
    ];
    for (emb, idx) in stacks {
        let drift = Arc::new(IndexDrift::default());
        let w = MemWriter::new(Arc::new(RecordingGraphStore::default()), emb, idx)
            .with_index_drift(Arc::clone(&drift));
        let c = ctx();
        let now = chrono::Utc::now();
        w.observe(
            &c,
            gecko_extension_api::EpisodeDraft {
                text: "seen".into(),
                event_time: now,
                ingest_time: now,
            },
        )
        .await
        .unwrap();
        w.assert_belief(&c, belief(), &[], LlmSynthesis)
            .await
            .unwrap();
        w.supersede(
            &c,
            MemId::new("mem/bel/OLD"),
            belief(),
            "newer",
            SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .unwrap();
        w.retract(&c, MemId::new("mem/bel/OLD"), None)
            .await
            .unwrap();
        assert!(!drift.is_raised());
    }
}

// ── Index membership follows world-time windows ──────────────────────────────

/// A graph that stamps every write at a fixed instant and answers each read by its
/// query text: the read of a belief's currently believed rows with `rows`, the belief
/// enumeration with those of `beliefs` whose window has not ended at the read's
/// `$now`, and every other read with nothing.
struct WindowedGraph {
    stamp: gecko_extension_api::DateTime,
    /// `(valid-from, valid-to)` of each currently believed row of the superseded belief.
    rows: Vec<(
        gecko_extension_api::DateTime,
        Option<gecko_extension_api::DateTime>,
    )>,
    /// `(id, valid-to)` of each belief with a currently believed row.
    beliefs: Mutex<Vec<(String, Option<gecko_extension_api::DateTime>)>>,
    /// The belief id bound by each read of currently believed rows, in order.
    rows_read: Mutex<Vec<String>>,
}
#[async_trait]
impl GraphStore for WindowedGraph {
    async fn write(&self, _ops: &[GraphWrite]) -> Result<Option<gecko_extension_api::DateTime>> {
        Ok(Some(self.stamp))
    }
}
#[async_trait]
impl GraphReader for WindowedGraph {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[gecko_extension_api::GraphValue],
    ) -> Result<Vec<Value>> {
        if query.contains("\"vt\"") {
            let bid = vars
                .iter()
                .position(|v| v == "bid")
                .and_then(|i| match &row[i] {
                    gecko_extension_api::GraphValue::String(s) => Some(s.clone()),
                    _ => None,
                })
                .expect("the rows read binds $bid");
            self.rows_read.lock().unwrap().push(bid);
            return Ok(self
                .rows
                .iter()
                .map(|(vf, vt)| {
                    serde_json::json!({ "vf": vf.to_rfc3339(), "vt": vt.map(|t| t.to_rfc3339()) })
                })
                .collect());
        }
        if !query.contains("belief-validity") {
            return Ok(vec![]);
        }
        let now = vars
            .iter()
            .position(|v| v == "now")
            .and_then(|i| match &row[i] {
                gecko_extension_api::GraphValue::Datetime(t) => Some(*t),
                _ => None,
            })
            .expect("the enumeration binds $now");
        Ok(self
            .beliefs
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, vt)| vt.is_none_or(|vt| vt > now))
            .map(|(id, _)| {
                serde_json::json!({ "id": id, "text": "a claim", "owner": "agent-1", "vis": "private" })
            })
            .collect())
    }
}

fn utc(s: &str) -> gecko_extension_api::DateTime {
    chrono::DateTime::parse_from_rfc3339(s)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

#[tokio::test]
async fn a_future_effective_world_change_keeps_the_old_vector_until_reconcile() {
    let stamp = chrono::Utc::now();
    let graph = Arc::new(WindowedGraph {
        stamp,
        rows: vec![(stamp - chrono::Duration::days(30), None)],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    });
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &["mem/bel/OLD"]));
    let eff = stamp + chrono::Duration::days(10);
    // Reconcile reads the clock: first a day before eff, then a day after.
    let clock = gecko_extension_api::StepClock::new(vec![
        eff - chrono::Duration::days(1),
        eff + chrono::Duration::days(1),
    ]);
    let w = MemWriter::new(graph.clone(), Some(Arc::new(OkEmbedder)), Some(idx.clone()))
        .with_clock(Arc::new(clock));
    let new = w
        .supersede(
            &ctx(),
            MemId::new("mem/bel/OLD"),
            BeliefDraft {
                valid_from: Some(eff),
                ..belief()
            },
            "changes in ten days",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(new.mode, SupersedeMode::WorldChange);
    let held = idx.ids().unwrap();
    assert!(
        held.contains(&ConceptId("mem/bel/OLD".into())),
        "the old belief holds until eff, so it keeps its vector: {held:?}"
    );
    assert!(
        held.contains(&ConceptId(new.id.0.clone())),
        "the successor is indexed when written: {held:?}"
    );

    // The old row now ends at eff. Before eff a reconcile keeps both vectors; after
    // it, the next reconcile drops the old one.
    *graph.beliefs.lock().unwrap() =
        vec![("mem/bel/OLD".into(), Some(eff)), (new.id.0.clone(), None)];
    let report = w.reconcile_index().await.unwrap();
    assert_eq!((report.added, report.removed), (0, 0));
    let report = w.reconcile_index().await.unwrap();
    assert_eq!((report.added, report.removed), (0, 1));
    assert_eq!(
        idx.ids().unwrap(),
        [ConceptId(new.id.0.clone())].into_iter().collect()
    );

    // A world change effective by the write stamp replaces the vector at once.
    let run = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::Manual,
        stamp - chrono::Duration::seconds(1),
    );
    let now = w
        .supersede(
            &run,
            new.id.clone(),
            belief(),
            "changed already",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(
        idx.ids().unwrap(),
        [ConceptId(now.id.0)].into_iter().collect()
    );
}

#[tokio::test]
async fn a_world_change_at_a_later_rows_start_keeps_the_old_vector_while_an_earlier_row_holds() {
    // Old holds over [Jan 1, Feb 1) and [Mar 1, ∞); a world change at Mar 1 closes
    // only the later row, so old still holds on Jan 15, the write stamp.
    let (jan1, jan15, feb1, mar1) = (
        utc("2026-01-01T00:00:00Z"),
        utc("2026-01-15T00:00:00Z"),
        utc("2026-02-01T00:00:00Z"),
        utc("2026-03-01T00:00:00Z"),
    );
    let graph = Arc::new(WindowedGraph {
        stamp: jan15,
        rows: vec![(jan1, Some(feb1)), (mar1, None)],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    });
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &["mem/bel/OLD"]));
    let w = MemWriter::new(graph, Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    let run = RunContext::new(ActorId::new("agent-1"), ProvenanceSource::Manual, jan15);
    let new = w
        .supersede(
            &run,
            MemId::new("mem/bel/OLD"),
            BeliefDraft {
                valid_from: Some(mar1),
                ..belief()
            },
            "changes in march",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(
        new.mode,
        SupersedeMode::WorldChange,
        "an earlier row stays current, so the write is not a correction"
    );
    let held = idx.ids().unwrap();
    assert!(
        held.contains(&ConceptId("mem/bel/OLD".into())),
        "old still holds at the write stamp, so it keeps its vector: {held:?}"
    );
    assert!(held.contains(&ConceptId(new.id.0.clone())), "{held:?}");
}

#[tokio::test]
async fn a_world_change_at_the_only_rows_start_is_a_correction_that_drops_the_old_vector() {
    let (jan15, mar1) = (utc("2026-01-15T00:00:00Z"), utc("2026-03-01T00:00:00Z"));
    let graph = Arc::new(WindowedGraph {
        stamp: jan15,
        rows: vec![(mar1, None)],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    });
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &["mem/bel/OLD"]));
    let w = MemWriter::new(graph, Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    let run = RunContext::new(ActorId::new("agent-1"), ProvenanceSource::Manual, jan15);
    let new = w
        .supersede(
            &run,
            MemId::new("mem/bel/OLD"),
            BeliefDraft {
                valid_from: Some(mar1),
                ..belief()
            },
            "restated from its start",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap();
    assert_eq!(new.mode, SupersedeMode::Correction);
    assert_eq!(
        idx.ids().unwrap(),
        [ConceptId(new.id.0)].into_iter().collect(),
        "every row of old is closed, so its vector is replaced"
    );
}

/// Supersedes `mem/bel/OLD` as `agent-1` at `stamp` by a correction that inherits
/// its rows; returns the successor's id.
async fn inherit_correction(w: &MemWriter, stamp: gecko_extension_api::DateTime) -> MemId {
    let run = RunContext::new(ActorId::new("agent-1"), ProvenanceSource::Manual, stamp);
    w.supersede(
        &run,
        MemId::new("mem/bel/OLD"),
        belief(),
        "restated",
        SupersedeMode::Correction,
    )
    .await
    .unwrap()
    .id
}

#[tokio::test]
async fn a_correction_inheriting_only_ended_rows_is_not_indexed() {
    let (jan1, feb1, mar1) = (
        utc("2026-01-01T00:00:00Z"),
        utc("2026-02-01T00:00:00Z"),
        utc("2026-03-01T00:00:00Z"),
    );
    let graph = Arc::new(WindowedGraph {
        stamp: mar1,
        rows: vec![(jan1, Some(feb1)), (jan1, Some(mar1))],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    });
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &["mem/bel/OLD"]));
    let w = MemWriter::new(graph.clone(), Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    let new = inherit_correction(&w, mar1).await;
    assert_eq!(
        *graph.rows_read.lock().unwrap(),
        vec![new.0],
        "the rows read is of the successor"
    );
    assert_eq!(
        idx.ids().unwrap(),
        HashSet::new(),
        "old is dropped, new never added"
    );
    assert!(!w.index_drifted());
}

#[tokio::test]
async fn a_correction_inheriting_an_open_row_is_indexed_from_its_start() {
    let (jan1, feb1, mar1, apr1) = (
        utc("2026-01-01T00:00:00Z"),
        utc("2026-02-01T00:00:00Z"),
        utc("2026-03-01T00:00:00Z"),
        utc("2026-04-01T00:00:00Z"),
    );
    let graph = Arc::new(WindowedGraph {
        stamp: mar1,
        rows: vec![(jan1, Some(feb1)), (apr1, None), (feb1, Some(apr1))],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    });
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &["mem/bel/OLD"]));
    let w = MemWriter::new(graph.clone(), Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    let new = inherit_correction(&w, mar1).await;
    assert_eq!(
        *graph.rows_read.lock().unwrap(),
        vec![new.0.clone()],
        "the rows read is of the successor"
    );
    let held = idx.held().unwrap();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(
        held[&ConceptId(new.0)].valid_from,
        feb1,
        "the earliest row not ended at the stamp starts the entry"
    );
}

/// A [`WindowedGraph`] whose read of a belief's currently believed rows fails.
struct RowsReadFails(WindowedGraph);
#[async_trait]
impl GraphStore for RowsReadFails {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<gecko_extension_api::DateTime>> {
        self.0.write(ops).await
    }
}
#[async_trait]
impl GraphReader for RowsReadFails {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[gecko_extension_api::GraphValue],
    ) -> Result<Vec<Value>> {
        if query.contains("\"vt\"") {
            return Err(EpistemicError::Storage("rows read failed".into()));
        }
        self.0.read(query, vars, row).await
    }
}

#[tokio::test]
async fn a_failed_inherited_rows_read_still_commits_and_raises_drift() {
    let mar1 = utc("2026-03-01T00:00:00Z");
    let graph = Arc::new(RowsReadFails(WindowedGraph {
        stamp: mar1,
        rows: vec![],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    }));
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &["mem/bel/OLD"]));
    let w = MemWriter::new(graph, Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    inherit_correction(&w, mar1).await;
    assert_eq!(
        idx.ids().unwrap(),
        HashSet::new(),
        "old is still dropped, and the successor waits for the next reconciliation"
    );
    assert!(
        w.index_drifted(),
        "the next reconciliation indexes the successor"
    );
}

/// A [`WindowedGraph`] whose read of a belief's currently believed rows never
/// answers.
struct RowsReadHangs(WindowedGraph);
#[async_trait]
impl GraphStore for RowsReadHangs {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<gecko_extension_api::DateTime>> {
        self.0.write(ops).await
    }
}
#[async_trait]
impl GraphReader for RowsReadHangs {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[gecko_extension_api::GraphValue],
    ) -> Result<Vec<Value>> {
        if query.contains("\"vt\"") {
            std::future::pending::<()>().await;
        }
        self.0.read(query, vars, row).await
    }
}

#[tokio::test]
async fn a_correction_dropped_while_reading_its_inherited_rows_raises_drift() {
    let mar1 = utc("2026-03-01T00:00:00Z");
    let graph = Arc::new(RowsReadHangs(WindowedGraph {
        stamp: mar1,
        rows: vec![],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    }));
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &["mem/bel/OLD"]));
    let w = MemWriter::new(graph, Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    tokio::select! {
        _ = inherit_correction(&w, mar1) => panic!("finished"),
        _ = tokio::time::sleep(ms(50)) => {}
    }
    assert!(
        w.index_drifted(),
        "the correction committed, so the next reconciliation must update the index"
    );
}

#[tokio::test]
async fn a_belief_is_indexed_under_the_writing_actor() {
    let now = utc("2026-03-01T00:00:00Z");
    let graph = Arc::new(WindowedGraph {
        stamp: now,
        rows: vec![],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    });
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &[]));
    let w = MemWriter::new(graph, Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    let run = RunContext::new(ActorId::new("agent-2"), ProvenanceSource::Manual, now);
    let id = w
        .assert_belief(&run, belief(), &[], DerivationMethod::HumanAssertion)
        .await
        .unwrap();
    assert_eq!(
        idx.held().unwrap()[&ConceptId(id.0)].owner,
        ActorId::new("agent-2"),
        "the writing actor owns the pre-filter"
    );
}

#[tokio::test]
async fn reconcile_repairs_a_pre_filter_that_disagrees_with_the_graph() {
    let idx = Arc::new(ScriptedIndex::new(
        "test-embedder",
        false,
        &["mem/bel/live"],
    ));
    idx.live.lock().unwrap().insert(
        ConceptId("mem/bel/live".into()),
        FilterMeta {
            owner: ActorId::new("someone-else"),
            ..agent_1_private()
        },
    );
    let w = MemWriter::new(
        graph_with_one_item(),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    let report = w.reconcile_index().await.unwrap();
    assert_eq!(
        report,
        IndexReconciliation {
            repaired: 1,
            ..Default::default()
        }
    );
    assert_eq!(idx.upserts.load(Ordering::SeqCst), 1);
    assert_eq!(
        idx.held().unwrap()[&ConceptId("mem/bel/live".into())].owner,
        ActorId::new("agent-1")
    );
    let report = w.reconcile_index().await.unwrap();
    assert!(
        report.is_noop(),
        "a repaired entry stays repaired: {report:?}"
    );
    assert_eq!(idx.upserts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn reconcile_repairs_a_visibility_that_disagrees_with_the_graph() {
    let idx = Arc::new(ScriptedIndex::new(
        "test-embedder",
        false,
        &["mem/bel/live"],
    ));
    idx.live.lock().unwrap().insert(
        ConceptId("mem/bel/live".into()),
        FilterMeta {
            visibility: Visibility::Shared,
            ..agent_1_private()
        },
    );
    let w = MemWriter::new(
        graph_with_one_item(),
        Some(Arc::new(OkEmbedder)),
        Some(idx.clone()),
    );
    assert_eq!(w.reconcile_index().await.unwrap().repaired, 1);
    assert_eq!(
        idx.held().unwrap()[&ConceptId("mem/bel/live".into())].visibility,
        Visibility::Private
    );
}

#[tokio::test]
async fn reconcile_drops_a_belief_whose_window_ended() {
    let now = utc("2026-06-01T00:00:00Z");
    let graph = Arc::new(WindowedGraph {
        stamp: now,
        rows: vec![],
        rows_read: Mutex::default(),
        beliefs: Mutex::new(vec![
            ("mem/bel/ended".into(), Some(utc("2026-01-01T00:00:00Z"))),
            ("mem/bel/ends-now".into(), Some(now)),
            (
                "mem/bel/ends-later".into(),
                Some(utc("2026-06-02T00:00:00Z")),
            ),
            ("mem/bel/open".into(), None),
        ]),
    });
    let idx = Arc::new(ScriptedIndex::new(
        "test-embedder",
        false,
        &[
            "mem/bel/ended",
            "mem/bel/ends-now",
            "mem/bel/ends-later",
            "mem/bel/open",
        ],
    ));
    let w = MemWriter::new(graph, Some(Arc::new(OkEmbedder)), Some(idx.clone()))
        .with_clock(Arc::new(gecko_extension_api::FixedClock(now)));
    let report = w.reconcile_index().await.unwrap();
    // A window [vf, vt) has ended at `now` when vt <= now.
    assert_eq!((report.added, report.removed), (0, 2));
    assert_eq!(
        idx.ids().unwrap(),
        ["mem/bel/ends-later", "mem/bel/open"]
            .into_iter()
            .map(|id| ConceptId(id.into()))
            .collect()
    );
}

#[tokio::test]
async fn an_assert_whose_window_already_ended_is_not_indexed() {
    let stamp = chrono::Utc::now();
    let graph = Arc::new(WindowedGraph {
        stamp,
        rows: vec![],
        beliefs: Mutex::new(vec![]),
        rows_read: Mutex::default(),
    });
    let idx = Arc::new(ScriptedIndex::new("test-embedder", false, &[]));
    let w = MemWriter::new(graph, Some(Arc::new(OkEmbedder)), Some(idx.clone()));
    let past = BeliefDraft {
        valid_from: Some(stamp - chrono::Duration::days(60)),
        valid_to: Some(stamp - chrono::Duration::days(30)),
        ..belief()
    };
    w.assert_belief(&ctx(), past, &[], LlmSynthesis)
        .await
        .unwrap();
    assert_eq!(idx.len(), 0, "a historical fact is never indexed");
    let expiring = BeliefDraft {
        valid_to: Some(stamp + chrono::Duration::days(30)),
        ..belief()
    };
    let id = w
        .assert_belief(&ctx(), expiring, &[], LlmSynthesis)
        .await
        .unwrap();
    assert_eq!(
        idx.ids().unwrap(),
        [ConceptId(id.0)].into_iter().collect(),
        "a belief whose window has not ended is indexed"
    );
}

#[test]
fn a_window_must_end_after_it_starts() {
    let t = utc("2026-03-01T00:00:00Z");
    assert!(super::beliefs::validate_window(t, None).is_ok());
    assert!(
        super::beliefs::validate_window(t, Some(t + chrono::Duration::microseconds(1))).is_ok()
    );
    for vt in [t, t - chrono::Duration::days(1)] {
        assert!(matches!(
            super::beliefs::validate_window(t, Some(vt)),
            Err(EpistemicError::InvalidInput(_))
        ));
    }
}

mod write_policy {
    use super::*;
    use gecko_extension_api::{Entrenchment, GraphValue, Superseded, WritePolicy};
    use serde_json::json;

    fn store(read_reply: Vec<Value>) -> Arc<RecordingGraphStore> {
        Arc::new(RecordingGraphStore {
            read_reply,
            ..Default::default()
        })
    }

    fn tier(e: &str) -> Vec<Value> {
        vec![json!({ "e": e })]
    }

    fn agent(store: &Arc<RecordingGraphStore>) -> MemWriter {
        MemWriter::without_index(store.clone()).with_write_policy(WritePolicy::Agent)
    }

    fn violation(err: EpistemicError) -> String {
        match err {
            EpistemicError::EntrenchmentViolation(m) => m,
            other => panic!("expected EntrenchmentViolation, got {other:?}"),
        }
    }

    fn untouched(store: &RecordingGraphStore) {
        assert_eq!(*store.reads.lock().unwrap(), 0, "no read");
        assert!(store.write_calls.lock().unwrap().is_empty(), "no write");
    }

    fn nothing_written(store: &RecordingGraphStore) {
        assert!(store.write_calls.lock().unwrap().is_empty(), "no write");
    }

    /// Whether any written op carries the string value `v`.
    fn wrote(store: &RecordingGraphStore, v: &str) -> bool {
        store.writes.lock().unwrap().iter().any(|op| {
            op.rows
                .iter()
                .flatten()
                .any(|x| matches!(x, GraphValue::String(s) if s == v))
        })
    }

    fn tiered(e: Entrenchment) -> BeliefDraft {
        BeliefDraft {
            entrenchment: Some(e),
            ..belief()
        }
    }

    #[tokio::test]
    async fn agent_assert_refuses_a_human_or_provable_method_before_io() {
        use DerivationMethod::*;
        for m in [
            HumanAssertion,
            TypeJoin,
            Cardinality,
            FunctionalDependency,
            TypeDbFunction,
        ] {
            let s = store(vec![]);
            let err = agent(&s)
                .assert_belief(&ctx(), belief(), &[], m)
                .await
                .expect_err("refused");
            let msg = violation(err);
            assert!(msg.contains(m.as_str()), "{msg}");
            assert!(msg.contains("llm-synthesis, external-tool"), "{msg}");
            untouched(&s);
        }
    }

    #[tokio::test]
    async fn agent_supersede_refuses_a_non_agent_method() {
        let s = store(tier("inferred"));
        let err = agent(&s)
            .supersede_with(
                &ctx(),
                MemId::new("mem/bel-old"),
                belief(),
                "r",
                SupersedeMode::WorldChange,
                Some(DerivationMethod::TypeJoin),
            )
            .await
            .expect_err("refused");
        let msg = violation(err);
        assert!(msg.contains("type-join"), "{msg}");
        untouched(&s);
    }

    #[tokio::test]
    async fn supersede_with_an_agent_method_writes_that_methods_tier() {
        for (method, tier_name) in [
            (DerivationMethod::LlmSynthesis, "llm"),
            (DerivationMethod::ExternalTool, "tool-derived"),
        ] {
            let s = store(tier("llm"));
            agent(&s)
                .supersede_with(
                    &ctx(),
                    MemId::new("mem/bel/OLD"),
                    belief(),
                    "revised",
                    SupersedeMode::Correction,
                    Some(method),
                )
                .await
                .expect("allowed");
            assert!(wrote(&s, tier_name), "{method:?} writes {tier_name}");
        }
    }

    #[tokio::test]
    async fn supersede_with_a_method_refuses_a_tier_above_its_ceiling() {
        let s = store(tier("llm"));
        let err = MemWriter::without_index(s.clone())
            .supersede_with(
                &ctx(),
                MemId::new("mem/bel/OLD"),
                tiered(Entrenchment::UserStated),
                "revised",
                SupersedeMode::Correction,
                Some(DerivationMethod::LlmSynthesis),
            )
            .await
            .expect_err("refused");
        let msg = violation(err);
        assert!(msg.contains("llm-synthesis"), "{msg}");
        untouched(&s);
    }

    #[tokio::test]
    async fn agent_assert_accepts_llm_and_external_tool() {
        for m in WritePolicy::AGENT_METHODS {
            let s = store(vec![]);
            agent(&s)
                .assert_belief(&ctx(), belief(), &[], m)
                .await
                .expect("allowed");
        }
    }

    #[tokio::test]
    async fn agent_assert_refuses_an_explicit_tier_above_tool_derived() {
        for e in [Entrenchment::UserStated, Entrenchment::Axiom] {
            let s = store(vec![]);
            let err = agent(&s)
                .assert_belief(&ctx(), tiered(e), &[], DerivationMethod::ExternalTool)
                .await
                .expect_err("refused");
            assert!(violation(err).contains(e.as_str()));
            untouched(&s);
        }
    }

    #[tokio::test]
    async fn assert_refuses_a_tier_above_the_method_ceiling() {
        use DerivationMethod::*;
        let cases = [
            (LlmSynthesis, Entrenchment::ToolDerived),
            (LlmSynthesis, Entrenchment::Inferred),
            (ExternalTool, Entrenchment::UserStated),
        ];
        for (m, e) in cases {
            for policy in [WritePolicy::Unrestricted, WritePolicy::Agent] {
                let s = store(vec![]);
                let w = MemWriter::without_index(s.clone()).with_write_policy(policy);
                let err = w
                    .assert_belief(&ctx(), tiered(e), &[], m)
                    .await
                    .expect_err("refused");
                let msg = violation(err);
                assert!(msg.contains(e.as_str()), "{msg}");
                nothing_written(&s);
            }
        }
    }

    #[tokio::test]
    async fn assert_refuses_full_confidence_at_the_llm_tier() {
        let s = store(vec![]);
        let draft = BeliefDraft {
            entrenchment: Some(Entrenchment::Llm),
            confidence: Some(1.0),
            ..belief()
        };
        let err = MemWriter::without_index(s.clone())
            .assert_belief(&ctx(), draft, &[], DerivationMethod::HumanAssertion)
            .await
            .expect_err("refused");
        assert!(matches!(err, EpistemicError::InvalidInput(_)), "{err:?}");
        nothing_written(&s);
    }

    async fn supersede(w: &MemWriter, draft: BeliefDraft) -> Result<Superseded> {
        w.supersede(
            &ctx(),
            MemId::new("mem/bel/OLD"),
            draft,
            "revised",
            SupersedeMode::Correction,
        )
        .await
    }

    #[tokio::test]
    async fn agent_supersede_without_a_tier_writes_llm() {
        let s = store(tier("llm"));
        supersede(&agent(&s), belief()).await.expect("allowed");
        assert!(wrote(&s, "llm"));
    }

    #[tokio::test]
    async fn agent_supersede_refuses_an_explicit_user_stated_tier_before_io() {
        let s = store(tier("user-stated"));
        let err = supersede(&agent(&s), tiered(Entrenchment::UserStated))
            .await
            .expect_err("refused");
        violation(err);
        untouched(&s);
    }

    #[tokio::test]
    async fn agent_supersede_refuses_full_confidence_without_a_tier_before_io() {
        let s = store(tier("llm"));
        let draft = BeliefDraft {
            confidence: Some(1.0),
            ..belief()
        };
        let err = supersede(&agent(&s), draft).await.expect_err("refused");
        match err {
            EpistemicError::InvalidInput(m) => assert!(m.contains("invariant 7"), "{m}"),
            other => panic!("expected InvalidInput, got {other:?}"),
        }
        untouched(&s);
    }

    #[tokio::test]
    async fn agent_supersede_of_an_unreadable_old_tier_is_refused() {
        let s = store(vec![]);
        let err = supersede(&agent(&s), belief()).await.expect_err("refused");
        assert!(violation(err).contains("not readable as this actor"));
        nothing_written(&s);
    }

    #[tokio::test]
    async fn agent_supersede_of_an_unknown_old_tier_is_refused() {
        let s = store(tier("bogus"));
        let err = supersede(&agent(&s), belief()).await.expect_err("refused");
        assert!(violation(err).contains("not readable as this actor"));
        nothing_written(&s);
    }

    #[tokio::test]
    async fn agent_supersede_of_a_user_stated_belief_is_refused() {
        let s = store(tier("user-stated"));
        let err = supersede(&agent(&s), belief()).await.expect_err("refused");
        violation(err);
        nothing_written(&s);
    }

    #[tokio::test]
    async fn agent_supersede_propagates_unreachable() {
        let s = Arc::new(RecordingGraphStore {
            unreachable_read: true,
            ..Default::default()
        });
        let err = supersede(&agent(&s), belief()).await.expect_err("refused");
        assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
        nothing_written(&s);
    }

    #[tokio::test]
    async fn unrestricted_supersede_still_inherits() {
        let s = store(tier("user-stated"));
        let w = MemWriter::without_index(s.clone());
        supersede(&w, belief()).await.expect("allowed");
        assert!(wrote(&s, "user-stated"));
    }

    #[tokio::test]
    async fn agent_retract_above_tool_derived_is_refused() {
        let s = store(tier("user-stated"));
        let err = agent(&s)
            .retract(&ctx(), MemId::new("mem/bel/OLD"), None)
            .await
            .expect_err("refused");
        violation(err);
        nothing_written(&s);
    }

    #[tokio::test]
    async fn caller_cap_and_policy_cap_take_the_stricter() {
        let s = store(tier("tool-derived"));
        let err = agent(&s)
            .retract_committed(
                &ctx(),
                MemId::new("mem/bel/OLD"),
                None,
                Some(Entrenchment::Llm),
            )
            .await
            .expect_err("refused");
        violation(err);
        nothing_written(&s);

        let s = store(tier("tool-derived"));
        agent(&s)
            .retract_committed(&ctx(), MemId::new("mem/bel/OLD"), None, None)
            .await
            .expect("within the agent cap");

        // Unrestricted with no cap reads nothing before the write: its one read is
        // the blast radius after the commit.
        let s = store(vec![]);
        MemWriter::without_index(s.clone())
            .retract_committed(&ctx(), MemId::new("mem/bel/OLD"), None, None)
            .await
            .expect("uncapped");
        assert_eq!(*s.reads.lock().unwrap(), 1);
        assert!(!s.write_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn with_write_policy_only_tightens() {
        let w = MemWriter::without_index(store(vec![]))
            .with_write_policy(WritePolicy::Agent)
            .with_write_policy(WritePolicy::Unrestricted);
        assert_eq!(w.write_policy(), WritePolicy::Agent);
    }
}

mod cap_verdict {
    use super::super::beliefs::cap_verdict;
    use super::*;
    use gecko_extension_api::Entrenchment;

    fn id() -> MemId {
        MemId::new("mem/bel/x")
    }

    #[test]
    fn cap_verdict_passes_a_failed_read_through() {
        let read = Err(EpistemicError::Unreachable("down".into()));
        match cap_verdict(&id(), read, Entrenchment::ToolDerived) {
            Err(EpistemicError::Unreachable(_)) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cap_verdict_refuses_an_unreadable_tier() {
        match cap_verdict(&id(), Ok(None), Entrenchment::ToolDerived) {
            Err(EpistemicError::EntrenchmentViolation(m)) => {
                assert!(
                    m.contains("its entrenchment is not readable as this actor"),
                    "{m}"
                )
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cap_verdict_refuses_above_and_allows_within() {
        let cap = Entrenchment::ToolDerived;
        for above in [Entrenchment::UserStated, Entrenchment::Axiom] {
            assert!(matches!(
                cap_verdict(&id(), Ok(Some(above)), cap),
                Err(EpistemicError::EntrenchmentViolation(_))
            ));
        }
        for within in [
            Entrenchment::ToolDerived,
            Entrenchment::Inferred,
            Entrenchment::Llm,
        ] {
            assert!(
                cap_verdict(&id(), Ok(Some(within)), cap).is_ok(),
                "{within:?}"
            );
        }
    }
}

#[test]
fn link_ops_point_at_their_link_insert() {
    let ctx = ctx();
    let id = MemId::new("mem/bel/1");
    let ids = [MemId::new("mem/ep/1"), MemId::new("mem/ep/2")];
    let cases = [
        (
            "retract",
            crate::tql::retraction_ops(&ctx, &id, None),
            "insert retraction",
        ),
        (
            "contest",
            crate::tql::contest_ops(&ctx, &MemId::new("mem/anom/1"), &ids),
            "contradiction (hub: $an",
        ),
        (
            "rests_on",
            crate::tql::rests_on_ops(&ctx, &id, &ids),
            "insert rests-on",
        ),
        (
            "resolve_prediction",
            crate::tql::resolve_prediction_ops(&ctx, &id, &MemId::new("mem/ep/r"), "confirmed"),
            "prediction-resolution",
        ),
    ];
    for (name, built, want) in cases {
        let link = &built.ops[built.link];
        assert!(link.query.contains(want), "{name}: {}", link.query);
        assert_eq!(link.expect_rows, Some(1), "{name}");
        assert_eq!(
            built.link,
            link_op(&built.ops),
            "{name}: the first expecting op"
        );
        assert!(
            built.ops.ends_with(&crate::tql::run_stamp_ops(&ctx)),
            "{name}: stamps come last"
        );
    }
}

#[test]
fn stamp_ops_follow_the_source() {
    let at = chrono::DateTime::parse_from_rfc3339("2026-03-01T00:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let stamps = |source: ProvenanceSource| {
        let ctx = RunContext::new(ActorId::new("agent-1"), source, at);
        let ops = crate::tql::run_stamp_ops(&ctx);
        assert!(ops.iter().all(|o| o.expect_rows.is_none()), "{ops:?}");
        ops.iter()
            .map(|o| o.query.clone())
            .collect::<Vec<_>>()
            .join("\n")
    };
    for (source, concept, tool) in [
        (ProvenanceSource::Manual, false, false),
        (ProvenanceSource::Sync { bundle: "b".into() }, false, false),
        (
            ProvenanceSource::ExecutableDoc {
                concept_id: ConceptId("playbooks/x".into()),
            },
            true,
            false,
        ),
        (
            ProvenanceSource::Tool {
                name: "derive".into(),
            },
            false,
            true,
        ),
    ] {
        let label = format!("{source:?}");
        let q = stamps(source);
        assert!(q.contains("run-actor"), "{label}: {q}");
        assert!(q.contains("run-kind"), "{label}: {q}");
        assert_eq!(q.contains("run-concept"), concept, "{label}: {q}");
        assert_eq!(q.contains("run-tool"), tool, "{label}: {q}");
    }
}

#[tokio::test]
async fn zero_chunk_recall_reads_and_writes_nothing() {
    let t = gecko_extension_api::DateTime::from_timestamp(1_700_000_000, 0).expect("valid time");
    let queries = [(None, None), (Some(t), None), (None, Some(t))];
    let budget = ContextBudget { max_chunks: 0 };
    let store = Arc::new(RecordingGraphStore::default());
    let indexed = MemWriter::new(
        store.clone(),
        Some(Arc::new(OkEmbedder)),
        Some(Arc::new(OkIndex::default())),
    );
    for (as_of, known_at) in queries {
        let q = RecallQuery {
            text: "q".into(),
            as_of,
            known_at,
        };
        let got = indexed.recall(&ctx(), q, budget).await.expect("recall");
        assert!(got.is_empty());
    }
    let fallback = MemWriter::new(store.clone(), None, None);
    let q = RecallQuery {
        text: "q".into(),
        as_of: None,
        known_at: None,
    };
    let got = fallback.recall(&ctx(), q, budget).await.expect("recall");
    assert!(got.is_empty());
    assert_eq!(*store.reads.lock().unwrap(), 0, "no read");
    assert!(store.write_calls.lock().unwrap().is_empty(), "no write");
}

use gecko_extension_api::{Entrenchment, WritePolicy};

/// Why the assert matrix's oracle expects a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AssertRefusal {
    Method,
    Ceiling,
    Cap,
    Confidence,
}

/// The assert checks as stated, independent of the writer: the agent's methods, the
/// default tier per method, each method's ceiling, the agent's tier cap, and the
/// confidence rule (1.0 is refused for an `llm` tier or a probabilistic method).
fn expected_assert(
    policy: WritePolicy,
    explicit: Option<Entrenchment>,
    method: DerivationMethod,
    confidence: f64,
) -> std::result::Result<Entrenchment, AssertRefusal> {
    use DerivationMethod::*;
    use Entrenchment as E;
    let agent = policy == WritePolicy::Agent;
    if agent && !matches!(method, LlmSynthesis | ExternalTool) {
        return Err(AssertRefusal::Method);
    }
    let default = match method {
        HumanAssertion => E::UserStated,
        LlmSynthesis => E::Llm,
        TypeJoin | Cardinality | FunctionalDependency | TypeDbFunction | ExternalTool => {
            E::ToolDerived
        }
    };
    let ceiling = match method {
        HumanAssertion => E::Axiom,
        _ => default,
    };
    let tier = explicit.unwrap_or(default);
    if tier.strength() > ceiling.strength() {
        return Err(AssertRefusal::Ceiling);
    }
    if agent && tier.strength() > E::ToolDerived.strength() {
        return Err(AssertRefusal::Cap);
    }
    if confidence >= 1.0 && (tier == E::Llm || method == LlmSynthesis) {
        return Err(AssertRefusal::Confidence);
    }
    Ok(tier)
}

/// Every policy × requested tier (or none) × method × confidence meets the stated
/// assert rules, refused for the first rule it breaks in the code's
/// order (method, ceiling, cap, confidence).
#[test]
fn precheck_assert_matrix_matches_the_stated_rules() {
    let tiers: Vec<Option<Entrenchment>> = std::iter::once(None)
        .chain(Entrenchment::ALL.into_iter().map(Some))
        .collect();
    let mut cases = 0;
    for policy in WritePolicy::ALL {
        let w = MemWriter::without_index(Arc::new(RecordingGraphStore::default()))
            .with_write_policy(policy);
        for &explicit in &tiers {
            for method in DerivationMethod::ALL {
                for confidence in [1.0, 0.5] {
                    cases += 1;
                    let draft = BeliefDraft {
                        entrenchment: explicit,
                        confidence: Some(confidence),
                        ..belief()
                    };
                    let case = format!("{policy:?} {explicit:?} {method:?} {confidence}");
                    let got = w
                        .precheck_assert(&ctx(), &draft, &[], method)
                        .map(|c| c.entrenchment);
                    match (expected_assert(policy, explicit, method, confidence), got) {
                        (Ok(tier), Ok(got)) => assert_eq!(got, tier, "{case}"),
                        (Err(AssertRefusal::Confidence), Err(EpistemicError::InvalidInput(_))) => {}
                        (Err(why), Err(EpistemicError::EntrenchmentViolation(msg))) => {
                            let words = match why {
                                AssertRefusal::Method => "cannot be derived by",
                                AssertRefusal::Ceiling => "may claim at most",
                                AssertRefusal::Cap => "an agent cannot write",
                                AssertRefusal::Confidence => unreachable!(),
                            };
                            assert!(msg.contains(words), "{case}: {why:?}: {msg}");
                        }
                        (want, got) => panic!("{case}: expected {want:?}, got {got:?}"),
                    }
                }
            }
        }
    }
    assert_eq!(cases, 2 * 6 * 7 * 2);
}

#[test]
fn precheck_assert_reports_the_ceiling_before_the_agent_cap() {
    let w = MemWriter::without_index(Arc::new(RecordingGraphStore::default()))
        .with_write_policy(WritePolicy::Agent);
    let draft = BeliefDraft {
        entrenchment: Some(Entrenchment::Axiom),
        ..belief()
    };
    match w
        .precheck_assert(&ctx(), &draft, &[], DerivationMethod::ExternalTool)
        .map(|c| c.entrenchment)
    {
        Err(EpistemicError::EntrenchmentViolation(msg)) => {
            assert!(msg.contains("may claim at most"), "{msg}")
        }
        other => panic!("expected the ceiling refusal, got {other:?}"),
    }
    let human_as_llm = BeliefDraft {
        entrenchment: Some(Entrenchment::Llm),
        confidence: Some(1.0),
        ..belief()
    };
    let w = MemWriter::without_index(Arc::new(RecordingGraphStore::default()));
    assert!(matches!(
        w.precheck_assert(&ctx(), &human_as_llm, &[], DerivationMethod::HumanAssertion)
            .map(|c| c.entrenchment),
        Err(EpistemicError::InvalidInput(_))
    ));
}

/// The cap never decides an assert: both agent methods' ceilings are at or below
/// the agent's tier cap, so the ceiling refuses first.
#[test]
fn the_agent_cap_is_never_the_first_assert_refusal() {
    let w = MemWriter::without_index(Arc::new(RecordingGraphStore::default()))
        .with_write_policy(WritePolicy::Agent);
    for explicit in Entrenchment::ALL.into_iter().map(Some).chain([None]) {
        for method in DerivationMethod::ALL {
            for confidence in [1.0, 0.5] {
                let draft = BeliefDraft {
                    entrenchment: explicit,
                    confidence: Some(confidence),
                    ..belief()
                };
                if let Err(EpistemicError::EntrenchmentViolation(msg)) = w
                    .precheck_assert(&ctx(), &draft, &[], method)
                    .map(|c| c.entrenchment)
                {
                    assert!(
                        !msg.contains("an agent cannot write"),
                        "{explicit:?} {method:?} {confidence}: {msg}"
                    );
                }
            }
        }
    }
}

/// Why the supersede matrix's oracle expects a refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SupersedeRefusal {
    Method,
    Ceiling,
    Cap,
    Confidence,
    Unreadable,
    LessEntrenched,
}

/// The supersede checks as stated, independent of the writer. `Ok` is the new
/// belief's resolved tier. `old` is the superseded belief's tier as the caller reads
/// it (`None` when unreadable). A refusal carries whether it comes before the read.
fn expected_supersede(
    policy: WritePolicy,
    method: Option<DerivationMethod>,
    explicit: Option<Entrenchment>,
    old: Option<Entrenchment>,
    confidence: f64,
) -> std::result::Result<Entrenchment, (SupersedeRefusal, bool)> {
    use DerivationMethod::*;
    use Entrenchment as E;
    use SupersedeRefusal as R;
    let agent = policy == WritePolicy::Agent;
    let mut draft = explicit;
    if let Some(m) = method {
        if agent && !matches!(m, LlmSynthesis | ExternalTool) {
            return Err((R::Method, true));
        }
        let default = match m {
            HumanAssertion => E::UserStated,
            LlmSynthesis => E::Llm,
            _ => E::ToolDerived,
        };
        let ceiling = if m == HumanAssertion {
            E::Axiom
        } else {
            default
        };
        let tier = explicit.unwrap_or(default);
        if tier.strength() > ceiling.strength() {
            return Err((R::Ceiling, true));
        }
        draft = Some(tier);
    }
    // An agent's new belief never inherits: its tier is explicit or `llm`, checked
    // against the cap and the `llm` confidence rule before the read.
    let capped = agent.then(|| draft.unwrap_or(E::Llm));
    if let Some(tier) = capped {
        if tier.strength() > E::ToolDerived.strength() {
            return Err((R::Cap, true));
        }
        if tier == E::Llm && confidence >= 1.0 {
            return Err((R::Confidence, true));
        }
        if old.is_none() {
            return Err((R::Unreadable, false));
        }
    }
    let new_tier = capped.or(draft);
    let resolved = new_tier.or(old).unwrap_or(E::Inferred);
    if capped.is_none() && resolved == E::Llm && confidence >= 1.0 {
        return Err((R::Confidence, false));
    }
    if let (Some(t), Some(o)) = (new_tier, old)
        && t.strength() < o.strength()
    {
        return Err((R::LessEntrenched, false));
    }
    Ok(resolved)
}

/// Every policy × method (or none) × requested tier (or none) × stored tier (or
/// unreadable) × confidence meets the stated supersede rules: an allowed supersede
/// writes the new belief at the resolved tier, and a refused one writes nothing (and
/// reads nothing when refused before the read).
#[tokio::test]
async fn supersede_prechecks_match_the_stated_rules() {
    let methods: Vec<Option<DerivationMethod>> = std::iter::once(None)
        .chain(DerivationMethod::ALL.into_iter().map(Some))
        .collect();
    let tiers: Vec<Option<Entrenchment>> = std::iter::once(None)
        .chain(Entrenchment::ALL.into_iter().map(Some))
        .collect();
    for policy in WritePolicy::ALL {
        for &method in &methods {
            for &explicit in &tiers {
                for &old in &tiers {
                    for confidence in [1.0, 0.5] {
                        let case =
                            format!("{policy:?} {method:?} {explicit:?} old={old:?} {confidence}");
                        let store = Arc::new(RecordingGraphStore {
                            read_reply: old
                                .map(|t| vec![serde_json::json!({ "e": t.as_str() })])
                                .unwrap_or_default(),
                            ..Default::default()
                        });
                        let w = MemWriter::without_index(store.clone()).with_write_policy(policy);
                        let draft = BeliefDraft {
                            entrenchment: explicit,
                            confidence: Some(confidence),
                            ..belief()
                        };
                        let got = w
                            .supersede_with(
                                &ctx(),
                                MemId::new("mem/bel/old"),
                                draft,
                                "revised",
                                SupersedeMode::Correction,
                                method,
                            )
                            .await;
                        let writes = store.writes.lock().unwrap().len();
                        let reads = *store.reads.lock().unwrap();
                        match expected_supersede(policy, method, explicit, old, confidence) {
                            Ok(want) => {
                                assert!(got.is_ok(), "{case}: {:?}", got.err());
                                assert!(writes > 0, "{case}: an allowed supersede writes");
                                let tiers: Vec<String> = store
                                    .writes
                                    .lock()
                                    .unwrap()
                                    .iter()
                                    .flat_map(|op| {
                                        op.vars
                                            .iter()
                                            .zip(op.rows.iter().flatten())
                                            .filter(|(v, _)| v.as_str() == "ent")
                                            .filter_map(|(_, value)| match value {
                                                gecko_extension_api::GraphValue::String(t) => {
                                                    Some(t.clone())
                                                }
                                                _ => None,
                                            })
                                            .collect::<Vec<_>>()
                                    })
                                    .collect();
                                assert_eq!(tiers, [want.as_str()], "{case}: the new belief's tier");
                            }
                            Err((why, before_read)) => {
                                let words = match why {
                                    SupersedeRefusal::Method => "cannot be derived by",
                                    SupersedeRefusal::Ceiling => "may claim at most",
                                    SupersedeRefusal::Cap => "an agent cannot write",
                                    SupersedeRefusal::Confidence => "below 1.0",
                                    SupersedeRefusal::Unreadable => "is not readable as this actor",
                                    SupersedeRefusal::LessEntrenched => {
                                        "cannot supersede a more-entrenched"
                                    }
                                };
                                match (&got, why) {
                                    (
                                        Err(EpistemicError::InvalidInput(msg)),
                                        SupersedeRefusal::Confidence,
                                    ) => assert!(msg.contains(words), "{case}: {msg}"),
                                    (Err(EpistemicError::EntrenchmentViolation(msg)), _)
                                        if why != SupersedeRefusal::Confidence =>
                                    {
                                        assert!(msg.contains(words), "{case}: {why:?}: {msg}")
                                    }
                                    _ => panic!("{case}: expected {why:?}, got {:?}", got.err()),
                                }
                                assert_eq!(writes, 0, "{case}: a refused supersede writes nothing");
                                if before_read {
                                    assert_eq!(reads, 0, "{case}: refused before the read");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The retract cap over every stored tier (or unreadable, or a
/// failed read) × caller cap (or none) × policy. With no cap from either side the
/// writer runs no check.
#[test]
fn retract_cap_verdict_matrix() {
    let tiers: Vec<Option<Entrenchment>> = std::iter::once(None)
        .chain(Entrenchment::ALL.into_iter().map(Some))
        .collect();
    let id = MemId::new("mem/bel/x");
    for policy in WritePolicy::ALL {
        for &cap in &tiers {
            let Some(cap) = WritePolicy::stricter_cap(cap, policy.tier_cap()) else {
                assert_eq!((cap, policy), (None, WritePolicy::Unrestricted));
                continue;
            };
            for &stored in &tiers {
                let case = format!("{policy:?} cap={cap:?} stored={stored:?}");
                match (stored, super::beliefs::cap_verdict(&id, Ok(stored), cap)) {
                    (None, Err(EpistemicError::EntrenchmentViolation(msg))) => {
                        assert!(msg.contains("not readable"), "{case}: {msg}")
                    }
                    (Some(t), Err(EpistemicError::EntrenchmentViolation(msg)))
                        if t.strength() > cap.strength() =>
                    {
                        assert!(msg.contains("above"), "{case}: {msg}")
                    }
                    (Some(t), Ok(())) if t.strength() <= cap.strength() => {}
                    (_, got) => panic!("{case}: got {got:?}"),
                }
            }
            assert!(matches!(
                super::beliefs::cap_verdict(&id, Err(EpistemicError::Storage("down".into())), cap),
                Err(EpistemicError::Storage(_))
            ));
        }
    }
}

/// The `vis` parameter of the op that writes the belief's ownership.
fn written_visibility(store: &RecordingGraphStore) -> String {
    let writes = store.writes.lock().unwrap();
    let op = writes
        .iter()
        .find(|op| {
            op.query
                .contains("ownership (owned: $b, owner: $ag), has visibility == $vis")
        })
        .expect("a belief ownership op");
    let at = op
        .vars
        .iter()
        .position(|v| v == "vis")
        .expect("a vis parameter");
    match &op.rows[0][at] {
        gecko_extension_api::GraphValue::String(s) => s.clone(),
        other => panic!("vis is not a string: {other:?}"),
    }
}

/// Regression test: a draft with no visibility is written private.
#[tokio::test]
async fn assert_without_visibility_writes_private() {
    let store = Arc::new(RecordingGraphStore::default());
    let w = MemWriter::without_index(store.clone());
    let draft = BeliefDraft {
        visibility: None,
        ..belief()
    };
    w.assert_belief(&ctx(), draft, &[], DerivationMethod::LlmSynthesis)
        .await
        .unwrap();
    assert_eq!(written_visibility(&store), "private");
}

/// Regression test: a draft's explicit visibility is the one written.
#[tokio::test]
async fn assert_with_team_visibility_writes_team() {
    let store = Arc::new(RecordingGraphStore::default());
    let w = MemWriter::without_index(store.clone());
    let draft = BeliefDraft {
        visibility: Some(Visibility::Team),
        ..belief()
    };
    w.assert_belief(&ctx(), draft, &[], DerivationMethod::LlmSynthesis)
        .await
        .unwrap();
    assert_eq!(written_visibility(&store), "team");
}

mod domain_edge_relations {
    use super::*;
    use serde_json::json;

    fn writer(edge_reply: Vec<Value>) -> MemWriter {
        MemWriter::without_index(Arc::new(RecordingGraphStore {
            edge_reply,
            read_reply: vec![json!({ "e": "inferred" })],
            ..Default::default()
        }))
    }

    #[tokio::test]
    async fn keeps_only_domain_labels_once_each() {
        let w = writer(vec![
            json!({ "rt": "probe-link" }),
            json!({ "rt": "supersession" }),
            json!({ "rt": "evidence" }),
            json!({ "rt": "probe-link" }),
        ]);
        let got = w
            .domain_edge_relations(&MemId("mem/bel/a".into()), &ActorId("act".into()))
            .await
            .unwrap();
        assert_eq!(got.into_iter().collect::<Vec<_>>(), ["probe-link"]);
    }

    #[tokio::test]
    async fn a_row_without_a_label_is_a_storage_error() {
        let w = writer(vec![json!({ "other": 1 })]);
        let err = w
            .domain_edge_relations(&MemId("mem/bel/a".into()), &ActorId("act".into()))
            .await
            .unwrap_err();
        assert!(matches!(err, EpistemicError::Storage(_)), "{err:?}");
    }

    #[tokio::test]
    async fn no_edges_is_an_empty_set() {
        let got = writer(vec![])
            .domain_edge_relations(&MemId("mem/bel/a".into()), &ActorId("act".into()))
            .await
            .unwrap();
        assert!(got.is_empty());
    }
}
