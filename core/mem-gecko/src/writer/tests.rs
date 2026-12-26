use super::beliefs::validate_confidence;
use super::reader::{DEFAULT_HALF_LIFE_HOURS, finite_similarity, recency_decay};
use super::*;
use DerivationMethod::LlmSynthesis;
use async_trait::async_trait;
use gecko_extension_api::{
    ActorId, BeliefDraft, ContextBudget, DerivationMethod, EpistemicReader, EpistemicWriter,
    ProvenanceSource, RecallQuery, RunContext, Visibility,
};
use gecko_extension_api::{Carry, ConceptId, GraphReader, GraphWrite, SupersedeMode};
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
    // An f32 cosine can land just outside the range the schema's `@range(-1.0..1.0)`
    // allows.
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
/// fail — enough to unit-test the writer without a live DB.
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
    /// The documents every `read_rows` returns: `{"id": …}` for each id the actor can
    /// see.
    visible_ids: Vec<Value>,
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

    /// Records the rows and returns `visible_ids` once for the whole batch.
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
        Ok(self.visible_ids.clone())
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

/// A 1024-wide unit vector along axis `i`: a vector a `belief-embedding` stores.
fn axis(i: usize) -> Vec<f32> {
    let mut v = vec![0.0; crate::tql::BELIEF_EMBEDDING_DIM];
    v[i] = 1.0;
    v
}

/// Whether any op `store` committed writes a `belief-embedding`.
fn wrote_an_embedding(store: &RecordingGraphStore) -> bool {
    store
        .writes
        .lock()
        .unwrap()
        .iter()
        .any(|op| op.query.contains("insert $b has belief-embedding"))
}

#[tokio::test]
async fn a_retrieval_event_mismatch_names_the_event() {
    let store = Arc::new(RecordingGraphStore {
        mismatch_at: Some(|ops| ops.len() - 1),
        read_reply: vec![
            serde_json::json!({ "id": "mem/bel/vanishing", "title": "t", "act": 1.0, "sim": 0.9 }),
        ],
        ..Default::default()
    });
    let w = vector_writer(store).with_retrieval_provenance(true);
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
async fn vector_recall_orders_ties_by_similarity_then_id() {
    let store = Arc::new(RecordingGraphStore {
        // Every key is exactly 0.53125: 0.5 + 0.05 * 1.25 / 2, and 0.53125 with no boost.
        read_reply: [
            ("mem/bel/c", 0.53125, 0.0),
            ("mem/bel/a", 0.5, 1.25),
            ("mem/bel/b", 0.53125, 0.0),
        ]
        .iter()
        .map(|(id, sim, act)| serde_json::json!({ "id": id, "title": "t", "act": act, "sim": sim }))
        .collect(),
        ..Default::default()
    });
    let got = vector_writer(store)
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 3 })
        .await
        .unwrap();
    assert_eq!(ids(&got), ["mem/bel/b", "mem/bel/c", "mem/bel/a"]);
}

#[tokio::test]
async fn vector_recall_records_only_returned_chunks() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: vec![
            serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 0.2, "sim": 0.80 }),
            serde_json::json!({ "id": "mem/bel/b", "title": "b", "act": 0.9, "sim": 0.79 }),
            serde_json::json!({ "id": "mem/bel/c", "title": "c", "act": 0.5, "sim": 0.70 }),
        ],
        ..Default::default()
    });
    let w = vector_writer(store.clone()).with_retrieval_provenance(true);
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

/// A writer recalling through TypeDB's vector search over `store`.
fn vector_writer(store: Arc<RecordingGraphStore>) -> MemWriter {
    MemWriter::new(
        store,
        Some(Arc::new(gecko_semantic_index::StubEmbedder::new(1024))),
    )
}

#[tokio::test]
async fn vector_recall_refuses_a_row_without_a_finite_similarity() {
    for row in [
        serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 1.0 }),
        serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 1.0, "sim": null }),
    ] {
        let store = Arc::new(RecordingGraphStore {
            read_reply: vec![row.clone()],
            ..Default::default()
        });
        let err = vector_writer(store)
            .recall(&ctx(), present("q"), ContextBudget { max_chunks: 5 })
            .await
            .unwrap_err();
        assert!(
            matches!(&err, EpistemicError::Storage(m) if m.contains("no finite similarity")),
            "{row}: {err:?}"
        );
    }
}

#[tokio::test]
async fn vector_recall_keeps_each_beliefs_best_rank() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: vec![
            serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 0.2, "sim": 0.87 }),
            serde_json::json!({ "id": "mem/bel/b", "title": "b", "act": 1.0, "sim": 0.88 }),
            serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 2.0, "sim": 0.87 }),
            serde_json::json!({ "id": "mem/bel/a", "title": "a", "act": 0.2, "sim": 0.87 }),
        ],
        ..Default::default()
    });
    let got = vector_writer(store)
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 5 })
        .await
        .unwrap();
    assert_eq!(ids(&got), ["mem/bel/a", "mem/bel/b"]);
    assert_eq!(got[0].score, 0.87);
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
    let w = MemWriter::without_embedder(store);
    let got = w
        .recall(&ctx(), present("q"), ContextBudget { max_chunks: 3 })
        .await
        .unwrap();
    assert_eq!(ids(&got), ["mem/bel/a", "mem/bel/b", "mem/bel/c"]);
}

#[tokio::test]
async fn assert_belief_survives_failing_embed() {
    let store = Arc::new(RecordingGraphStore::default());
    let w = MemWriter::new(store.clone(), Some(Arc::new(FailingEmbedder)));
    w.assert_belief(&ctx(), belief(), &[], DerivationMethod::LlmSynthesis)
        .await
        .expect("belief write must succeed even when embedding fails");
    assert!(!wrote_an_embedding(&store), "embed failed ⇒ no embedding");
}

#[tokio::test]
async fn assert_belief_with_an_embedder_writes_its_embedding_in_its_batch() {
    let store = Arc::new(RecordingGraphStore::default());
    let w = vector_writer(store.clone());
    w.assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .unwrap();
    let calls = store.write_calls.lock().unwrap();
    assert_eq!(calls.len(), 1, "one transaction");
    assert!(
        calls[0]
            .iter()
            .any(|op| op.query.contains("insert $b has belief-embedding")),
        "the belief and its embedding commit together"
    );
}

#[tokio::test]
async fn no_embedder_configured_writes_no_embedding() {
    let store = Arc::new(RecordingGraphStore::default());
    let w = MemWriter::without_embedder(store.clone());
    let id = w
        .assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .unwrap();
    assert!(id.0.starts_with("mem/bel/"));
    assert!(!wrote_an_embedding(&store));
}

#[tokio::test]
async fn authoritative_commit_failure_fails_the_write() {
    let w = MemWriter::new(
        Arc::new(RecordingGraphStore::failing()),
        Some(Arc::new(gecko_semantic_index::StubEmbedder::new(1024))),
    );
    let err = w
        .assert_belief(&ctx(), belief(), &[], DerivationMethod::TypeJoin)
        .await
        .expect_err("a failed graph commit must fail the write");
    assert!(matches!(err, EpistemicError::Storage(_)));
}

#[tokio::test]
async fn contest_rejects_fewer_than_two_claims() {
    let w = MemWriter::without_embedder(Arc::new(RecordingGraphStore::default()));
    let e = w
        .contest(&ctx(), &[MemId::new("mem/bel/x")])
        .await
        .unwrap_err();
    assert!(matches!(e, EpistemicError::InvalidInput(_)));
}

#[tokio::test]
async fn contest_refuses_a_repeated_claim() {
    let store = Arc::new(RecordingGraphStore::default());
    let w = MemWriter::without_embedder(store.clone());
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
    let w = MemWriter::without_embedder(Arc::new(RecordingGraphStore::default()))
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
    MemWriter::without_embedder(Arc::new(RecordingGraphStore {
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

/// The message of a write refused for ids its caller cannot see.
fn not_found(e: EpistemicError) -> String {
    match e {
        EpistemicError::NotFound { message, .. } => message,
        other => panic!("expected NotFound, got {other:?}"),
    }
}

#[tokio::test]
async fn a_derivation_mismatch_names_the_evidence() {
    // Without retrieval provenance the derivation is the last op.
    let ev = [MemId::new("mem/ep/1"), MemId::new("mem/ep/gone")];
    let msg = not_found(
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
    assert!(!msg.contains("write op"), "{msg}");
    // A mismatch on another op passes through unchanged.
    let msg = storage(
        mismatching_writer(|_| 0)
            .assert_belief(&ctx(), belief(), &ev, LlmSynthesis)
            .await
            .unwrap_err(),
    );
    assert!(msg.starts_with("write op 0"), "{msg}");
}

/// catches: a lost server or a missing schema reported as an unusable id.
#[tokio::test]
async fn a_failed_lookup_keeps_its_cause() {
    let refused = |store: RecordingGraphStore| async move {
        let w = MemWriter::without_embedder(Arc::new(RecordingGraphStore {
            mismatch_at: Some(link_op),
            ..store
        }));
        let claims = [MemId::new("mem/bel/a"), MemId::new("mem/bel/b")];
        let contest = w.contest(&ctx(), &claims).await.unwrap_err();
        let retract = w.retract(&ctx(), claims[0].clone(), None).await;
        [("contest", contest), ("retract", retract.unwrap_err())]
    };
    for (verb, err) in refused(RecordingGraphStore {
        unreachable_read: true,
        ..Default::default()
    })
    .await
    {
        assert!(
            matches!(err, EpistemicError::Unreachable(_)),
            "{verb}: {err:?}"
        );
    }
    for (verb, err) in refused(RecordingGraphStore {
        mismatch_read: true,
        ..Default::default()
    })
    .await
    {
        assert!(
            matches!(err, EpistemicError::SchemaMismatch { .. }),
            "{verb}: {err:?}"
        );
    }
    for (verb, err) in refused(RecordingGraphStore {
        fail_read: true,
        ..Default::default()
    })
    .await
    {
        let msg = storage(err);
        for want in [verb, "refused", "reading why failed", "read failed"] {
            assert!(msg.contains(want), "{want}: {msg}");
        }
    }
}

/// catches: the caller blamed for a race, when every id it named is there.
#[tokio::test]
async fn ids_all_visible_on_the_lookup_stay_a_storage_error() {
    let (a, b) = (MemId::new("mem/bel/a"), MemId::new("mem/bel/b"));
    let store = Arc::new(RecordingGraphStore {
        mismatch_at: Some(link_op),
        visible_ids: vec![
            serde_json::json!({ "id": a.0 }),
            serde_json::json!({ "id": b.0 }),
        ],
        ..Default::default()
    });
    let msg = storage(
        MemWriter::without_embedder(store.clone())
            .contest(&ctx(), &[a, b])
            .await
            .unwrap_err(),
    );
    assert!(msg.contains("nothing was committed"), "{msg}");
    assert_eq!(store.read_rows_calls.lock().unwrap().len(), 1);
}

/// catches: an extra read on a write that succeeds.
#[tokio::test]
async fn a_successful_write_looks_nothing_up() {
    let store = Arc::new(RecordingGraphStore::default());
    let w = MemWriter::without_embedder(store.clone());
    let (a, b) = (MemId::new("mem/bel/a"), MemId::new("mem/bel/b"));
    w.assert_belief(&ctx(), belief(), &[a.clone(), b.clone()], LlmSynthesis)
        .await
        .unwrap();
    w.contest(&ctx(), &[a.clone(), b.clone()]).await.unwrap();
    w.rests_on(&ctx(), a, &[b]).await.unwrap();
    assert_eq!(*store.reads.lock().unwrap(), 0);
    assert!(store.read_rows_calls.lock().unwrap().is_empty());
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
    let w = MemWriter::without_embedder(Arc::new(RecordingGraphStore {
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
        "retract of `mem/bel/r`",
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
    let msg = not_found(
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
    // No id is visible, so the resting item is the one named.
    let msg = not_found(
        mismatching_writer(link_op)
            .rests_on(&ctx(), a.clone(), std::slice::from_ref(&gone))
            .await
            .unwrap_err(),
    );
    for want in [
        "mem/bel/a",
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
        AttrDecl, AttrValueType, BeliefEdge, BeliefEdgeDecl, EdgeScope, GeckoExtension, GraphValue,
        RoleDecl,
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
        scope: EdgeScope::EVERYWHERE,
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
        scope: EdgeScope::EVERYWHERE,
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
        Arc::new(MemWriter::without_embedder(store.clone()).with_belief_edges(registry()))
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
        let msg = not_found(e);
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
    async fn a_bound_edge_writer_commits_the_embedding_with_the_belief_and_edges() {
        let store = passing_store();
        let w = Arc::new(
            MemWriter::new(
                store.clone(),
                Some(Arc::new(gecko_semantic_index::StubEmbedder::new(1024))),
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
        let calls = store.write_calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "one transaction");
        assert!(
            calls[0]
                .iter()
                .any(|op| op.query.contains("insert $b has belief-embedding")),
            "the embedding commits with the belief and its edges"
        );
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
            let w = Arc::new(
                MemWriter::new(
                    store.clone(),
                    Some(Arc::new(gecko_semantic_index::StubEmbedder::new(1024))),
                )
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
            (ops, wrote_an_embedding(&store))
        };
        let (edge_ops, edge_embedded) = run(true).await;
        let (plain_ops, plain_embedded) = run(false).await;
        assert_eq!(edge_ops, plain_ops);
        assert!(edge_embedded);
        assert!(plain_embedded);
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
                gecko_extension_api::Carry::default(),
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
            MemWriter::without_embedder(store.clone())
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
    assert_eq!(expectations, vec![Some(1), Some(1), None, None, None]);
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
    assert_eq!(
        ops[4],
        crate::tql::drop_embedding_if_ended_op(&MemId::new("mem/bel/old")),
        "the embedding pair's delete follows the truncate and close"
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
        let corr = link_of(crate::tql::SupersedeResolution::Correction {
            inherit,
            same_claim: false,
        });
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
    let w = MemWriter::new(graph, None);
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
    let mut want = vec![None, None, Some(1), Some(1), None, None];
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
    assert!(ops.contains(&crate::tql::drop_embedding_op(&id)));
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
async fn a_failed_blast_radius_read_says_the_retraction_committed() {
    let store = Arc::new(RecordingGraphStore {
        fail_read: true,
        ..Default::default()
    });
    let w = MemWriter::new(store.clone(), None);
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
    let w = MemWriter::new(store.clone(), None);
    let err = w
        .retract(&ctx(), MemId::new("mem/bel/OLD"), None)
        .await
        .expect_err("refused");
    let msg = err.to_string();
    assert!(msg.contains("retract of `mem/bel/OLD`"), "{msg}");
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
    let w = MemWriter::new(store, None);
    let radius = w
        .retract(&ctx(), MemId::new("mem/bel/OLD"), None)
        .await
        .unwrap();
    assert_eq!(
        radius,
        vec![MemId::new("mem/bel/a"), MemId::new("mem/bel/b")]
    );
}

// ── Embedding keeps the async runtime unblocked ──────────────────────────────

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

fn ms(n: u64) -> std::time::Duration {
    std::time::Duration::from_millis(n)
}

/// An embedder that blocks its thread for `delay`, then returns a storable vector.
struct SlowEmbedder {
    delay: std::time::Duration,
}
impl SlowEmbedder {
    fn embed(&self) -> Result<Vec<f32>> {
        std::thread::sleep(self.delay);
        Ok(axis(0))
    }
}
impl Embedder for SlowEmbedder {
    fn model_id(&self) -> &str {
        "test-embedder"
    }
    fn dim(&self) -> usize {
        crate::tql::BELIEF_EMBEDDING_DIM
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
        crate::tql::BELIEF_EMBEDDING_DIM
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

/// A writer with embedder `emb` over a fresh recording store, and that store.
fn writer_over(emb: impl Embedder + 'static) -> (MemWriter, Arc<RecordingGraphStore>) {
    let store = Arc::new(RecordingGraphStore::default());
    let w = MemWriter::new(store.clone(), Some(Arc::new(emb)));
    (w, store)
}

#[tokio::test]
async fn a_slow_write_embed_leaves_other_tasks_running() {
    let (w, store) = writer_over(SlowEmbedder { delay: ms(300) });
    let ticks = probe();
    w.assert_belief(&ctx(), belief(), &[], LlmSynthesis)
        .await
        .unwrap();
    let seen = ticks.load(Ordering::SeqCst);
    assert!(
        seen >= 5,
        "the probe ticked {seen} times beside a 300 ms embed"
    );
    assert!(wrote_an_embedding(&store), "the embedding is written");
}

#[tokio::test]
async fn a_slow_supersede_embed_leaves_other_tasks_running() {
    let store = Arc::new(RecordingGraphStore {
        read_reply: vec![
            serde_json::json!({ "e": "inferred", "vf": ctx().occurred_at.to_rfc3339() }),
        ],
        ..Default::default()
    });
    let w = MemWriter::new(
        store.clone(),
        Some(Arc::new(SlowEmbedder { delay: ms(300) })),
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
    assert!(
        wrote_an_embedding(&store),
        "the successor's embedding is written"
    );
}

/// Counts the documents it embeds.
#[derive(Default)]
struct CountingEmbedder(AtomicUsize);
impl Embedder for CountingEmbedder {
    fn model_id(&self) -> &str {
        "counting-embedder"
    }
    fn dim(&self) -> usize {
        crate::tql::BELIEF_EMBEDDING_DIM
    }
    fn embed_query(&self, _t: &str) -> Result<Vec<f32>> {
        Ok(axis(0))
    }
    fn embed_document(&self, _t: &str) -> Result<Vec<f32>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(axis(0))
    }
}

/// catches: the refusal left to the link op, after the embedding and the write.
#[tokio::test]
async fn an_absent_old_belief_is_refused_before_the_embedding() {
    let store = Arc::new(RecordingGraphStore::default());
    let embedder = Arc::new(CountingEmbedder::default());
    let err = MemWriter::new(store.clone(), Some(embedder.clone()))
        .supersede(
            &ctx(),
            MemId::new("mem/bel/GONE"),
            belief(),
            "newer evidence",
            SupersedeMode::WorldChange,
        )
        .await
        .expect_err("there is nothing to supersede");
    assert!(
        matches!(&err, EpistemicError::NotFound { field: "old", .. }),
        "{err:?}"
    );
    assert_eq!(embedder.0.load(Ordering::SeqCst), 0);
    assert!(store.write_calls.lock().unwrap().is_empty());
}

/// catches: a state the writer does not know reported as a missing or ended belief.
#[tokio::test]
async fn an_unknown_state_is_a_storage_error() {
    let store = Arc::new(RecordingGraphStore {
        mismatch_at: Some(link_op),
        read_reply: vec![serde_json::json!({ "state": "bogus" })],
        ..Default::default()
    });
    let msg = storage(
        MemWriter::without_embedder(store)
            .retract(&ctx(), MemId::new("mem/bel/r"), None)
            .await
            .unwrap_err(),
    );
    assert!(msg.contains("`bogus`"), "{msg}");
}

#[tokio::test]
async fn a_write_whose_embed_panics_commits_without_an_embedding() {
    let (w, store) = writer_over(PanickingEmbedder { delay: ms(0) });
    w.assert_belief(&ctx(), belief(), &[], LlmSynthesis)
        .await
        .expect("a panicking embed never fails the write");
    assert_eq!(store.write_calls.lock().unwrap().len(), 1);
    assert!(!wrote_an_embedding(&store));
}

#[tokio::test]
async fn a_future_world_change_applied_as_a_correction_drops_the_old_embedding() {
    // The old belief's row starts at `eff`, so the world change is applied as a
    // correction that closes every row: old holds at no time and loses its pair in
    // the same transaction.
    let c = ctx();
    let eff = c.occurred_at + chrono::Duration::days(1);
    let store = Arc::new(RecordingGraphStore {
        read_reply: vec![serde_json::json!({ "vf": eff.to_rfc3339() })],
        ..Default::default()
    });
    let w = vector_writer(store.clone());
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
    let calls = store.write_calls.lock().unwrap();
    assert_eq!(calls.len(), 1, "one transaction");
    assert!(
        calls[0].contains(&crate::tql::drop_embedding_op(&MemId::new("mem/bel/OLD"))),
        "old's embedding pair is dropped"
    );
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
    let (w, _) = writer_over(SlowEmbedder { delay: ms(300) });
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
async fn a_recall_whose_embed_panics_is_an_index_error() {
    let (w, _) = writer_over(PanickingEmbedder { delay: ms(0) });
    let err = w
        .recall(&ctx(), recall_query(), ContextBudget { max_chunks: 1 })
        .await
        .expect_err("a panicking embed fails recall");
    assert!(matches!(err, EpistemicError::Index(_)), "{err:?}");
}

fn utc(s: &str) -> gecko_extension_api::DateTime {
    chrono::DateTime::parse_from_rfc3339(s)
        .unwrap()
        .with_timezone(&chrono::Utc)
}

#[tokio::test]
async fn an_assert_whose_window_already_ended_is_not_embedded() {
    let (w, store) = writer_over(gecko_semantic_index::StubEmbedder::new(1024));
    let now = chrono::Utc::now();
    let past = BeliefDraft {
        valid_from: Some(now - chrono::Duration::days(60)),
        valid_to: Some(now - chrono::Duration::days(30)),
        ..belief()
    };
    w.assert_belief(&ctx(), past, &[], LlmSynthesis)
        .await
        .unwrap();
    assert!(
        !wrote_an_embedding(&store),
        "a historical fact is never embedded"
    );
    let expiring = BeliefDraft {
        valid_to: Some(now + chrono::Duration::days(30)),
        ..belief()
    };
    w.assert_belief(&ctx(), expiring, &[], LlmSynthesis)
        .await
        .unwrap();
    assert!(
        wrote_an_embedding(&store),
        "a belief whose window has not ended is embedded"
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
        MemWriter::without_embedder(store.clone()).with_write_policy(WritePolicy::Agent)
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
                Carry::default(),
            )
            .await
            .expect_err("refused");
        let msg = violation(err);
        assert!(msg.contains("type-join"), "{msg}");
        untouched(&s);
    }

    /// catches: a caller that skips the typed request and marks a world change.
    #[tokio::test]
    async fn a_same_claim_world_change_is_refused_before_any_io() {
        let s = store(tier("llm"));
        let err = MemWriter::without_embedder(s.clone())
            .supersede_with(
                &ctx(),
                MemId::new("mem/bel/OLD"),
                belief(),
                "r",
                SupersedeMode::WorldChange,
                None,
                Carry {
                    same_claim: true,
                    ..Carry::default()
                },
            )
            .await;
        assert!(
            matches!(&err, Err(EpistemicError::InvalidInput(m)) if m.contains("same_claim")),
            "{err:?}"
        );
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
                    Carry::default(),
                )
                .await
                .expect("allowed");
            assert!(wrote(&s, tier_name), "{method:?} writes {tier_name}");
        }
    }

    #[tokio::test]
    async fn supersede_with_a_method_refuses_a_tier_above_its_ceiling() {
        let s = store(tier("llm"));
        let err = MemWriter::without_embedder(s.clone())
            .supersede_with(
                &ctx(),
                MemId::new("mem/bel/OLD"),
                tiered(Entrenchment::UserStated),
                "revised",
                SupersedeMode::Correction,
                Some(DerivationMethod::LlmSynthesis),
                Carry::default(),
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
                let w = MemWriter::without_embedder(s.clone()).with_write_policy(policy);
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
        let err = MemWriter::without_embedder(s.clone())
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

    /// catches: a missing belief reported as one above the agent's tier.
    #[tokio::test]
    async fn agent_supersede_of_an_absent_belief_is_not_found() {
        let s = store(vec![]);
        let err = supersede(&agent(&s), belief()).await.expect_err("refused");
        assert!(
            matches!(&err, EpistemicError::NotFound { field: "old", .. }),
            "{err:?}"
        );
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

    /// catches: a lost server reported as a missing or unreadable belief.
    #[tokio::test]
    async fn agent_retract_propagates_unreachable() {
        let s = Arc::new(RecordingGraphStore {
            unreachable_read: true,
            ..Default::default()
        });
        let err = agent(&s)
            .retract(&ctx(), MemId::new("mem/bel/OLD"), None)
            .await
            .expect_err("refused");
        assert!(matches!(err, EpistemicError::Unreachable(_)), "{err:?}");
        nothing_written(&s);
    }

    #[tokio::test]
    async fn unrestricted_supersede_still_inherits() {
        let s = store(tier("user-stated"));
        let w = MemWriter::without_embedder(s.clone());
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
        MemWriter::without_embedder(s.clone())
            .retract_committed(&ctx(), MemId::new("mem/bel/OLD"), None, None)
            .await
            .expect("uncapped");
        assert_eq!(*s.reads.lock().unwrap(), 1);
        assert!(!s.write_calls.lock().unwrap().is_empty());
    }

    #[test]
    fn with_write_policy_only_tightens() {
        let w = MemWriter::without_embedder(store(vec![]))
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
    fn cap_verdict_refuses_an_unreadable_tier() {
        match cap_verdict(&id(), None, Entrenchment::ToolDerived) {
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
                cap_verdict(&id(), Some(above), cap),
                Err(EpistemicError::EntrenchmentViolation(_))
            ));
        }
        for within in [
            Entrenchment::ToolDerived,
            Entrenchment::Inferred,
            Entrenchment::Llm,
        ] {
            assert!(cap_verdict(&id(), Some(within), cap).is_ok(), "{within:?}");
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
    let indexed = MemWriter::new(store.clone(), Some(Arc::new(OkEmbedder)));
    for (as_of, known_at) in queries {
        let q = RecallQuery {
            text: "q".into(),
            as_of,
            known_at,
        };
        let got = indexed.recall(&ctx(), q, budget).await.expect("recall");
        assert!(got.is_empty());
    }
    let fallback = MemWriter::new(store.clone(), None);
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
        let w = MemWriter::without_embedder(Arc::new(RecordingGraphStore::default()))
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
    let w = MemWriter::without_embedder(Arc::new(RecordingGraphStore::default()))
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
    let w = MemWriter::without_embedder(Arc::new(RecordingGraphStore::default()));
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
    let w = MemWriter::without_embedder(Arc::new(RecordingGraphStore::default()))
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
    Absent,
    Unreadable,
    LessEntrenched,
}

/// The belief a supersede names, as its caller reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Old {
    /// Missing or hidden.
    Absent,
    /// Visible, with no stored tier.
    Untiered,
    Tier(Entrenchment),
}

/// The supersede checks as stated, independent of the writer. `Ok` is the new
/// belief's resolved tier. A refusal carries whether it comes before the read.
fn expected_supersede(
    policy: WritePolicy,
    method: Option<DerivationMethod>,
    explicit: Option<Entrenchment>,
    old: Old,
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
    // against the cap before the read.
    let capped = agent.then(|| draft.unwrap_or(E::Llm));
    if capped.is_some_and(|tier| tier.strength() > E::ToolDerived.strength()) {
        return Err((R::Cap, true));
    }
    // A tier the caller named or the cap chose is checked before the read; only an
    // inherited one has to wait for it.
    let new_tier = capped.or(draft);
    if new_tier == Some(E::Llm) && confidence >= 1.0 {
        return Err((R::Confidence, true));
    }
    let old = match old {
        Old::Absent => return Err((R::Absent, false)),
        Old::Untiered if agent => return Err((R::Unreadable, false)),
        Old::Untiered => None,
        Old::Tier(tier) => Some(tier),
    };
    let resolved = new_tier.or(old).unwrap_or(E::Inferred);
    if resolved == E::Llm && confidence >= 1.0 {
        return Err((R::Confidence, false));
    }
    if let (Some(t), Some(o)) = (new_tier, old)
        && t.strength() < o.strength()
    {
        return Err((R::LessEntrenched, false));
    }
    Ok(resolved)
}

/// Every policy × method (or none) × requested tier (or none) × old belief (absent,
/// untiered or at a tier) × confidence meets the stated supersede rules: an allowed supersede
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
    let olds: Vec<Old> = [Old::Absent, Old::Untiered]
        .into_iter()
        .chain(Entrenchment::ALL.into_iter().map(Old::Tier))
        .collect();
    for policy in WritePolicy::ALL {
        for &method in &methods {
            for &explicit in &tiers {
                for &old in &olds {
                    for confidence in [1.0, 0.5] {
                        let case =
                            format!("{policy:?} {method:?} {explicit:?} old={old:?} {confidence}");
                        let store = Arc::new(RecordingGraphStore {
                            read_reply: match old {
                                Old::Absent => vec![],
                                Old::Untiered => vec![serde_json::json!({})],
                                Old::Tier(t) => vec![serde_json::json!({ "e": t.as_str() })],
                            },
                            ..Default::default()
                        });
                        let w =
                            MemWriter::without_embedder(store.clone()).with_write_policy(policy);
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
                                Carry::default(),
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
                                    SupersedeRefusal::Absent => "visible to the caller",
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
                                    (
                                        Err(EpistemicError::NotFound {
                                            field: "old",
                                            message: msg,
                                            ..
                                        }),
                                        SupersedeRefusal::Absent,
                                    ) => assert!(msg.contains(words), "{case}: {msg}"),
                                    (Err(EpistemicError::EntrenchmentViolation(msg)), _)
                                        if !matches!(
                                            why,
                                            SupersedeRefusal::Confidence | SupersedeRefusal::Absent
                                        ) =>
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

/// The retract cap over every stored tier (or unreadable) × caller cap (or none) × policy. With no cap from either side the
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
                match (stored, super::beliefs::cap_verdict(&id, stored, cap)) {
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
    let w = MemWriter::without_embedder(store.clone());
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
    let w = MemWriter::without_embedder(store.clone());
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
        MemWriter::without_embedder(Arc::new(RecordingGraphStore {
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
