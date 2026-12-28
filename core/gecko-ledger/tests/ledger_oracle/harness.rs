//! A live ledger driven by the model's steps, with every id translated both ways.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::sync::{Arc, Mutex};

use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::ledger::{
    Candidate, CandidateOutcome, Draft, EdgedEnd, EndRequest, IngestRequest, LedgerEdgeWriter,
    Message,
};
use gecko_extension_api::{
    ActorId, DateTime, EpistemicError, GraphReader, GraphWrite, MemId, ProvenanceSource,
    RunContext, RunId, SharedScratch, WriteClock,
};
use gecko_ledger::Ledger;
use gecko_semantic_index::StubEmbedder;

use crate::batched;
use crate::cases::Failure;
use crate::common::extension::{PAIR, registry};
use crate::common::{self, Db};
use crate::model::{CONCEPT, Op, Reply, Run, Step, T};

/// A clock that reads what it was last set to. Every store of a comparison shares one.
pub struct Dial(Mutex<DateTime>);

impl Dial {
    pub fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(DateTime::UNIX_EPOCH)))
    }

    pub fn set(&self, now: DateTime) {
        *self.0.lock().expect("no reader panicked") = now;
    }
}

impl WriteClock for Dial {
    fn now(&self) -> DateTime {
        *self.0.lock().expect("no reader panicked")
    }
}

/// The contexts of a sequence's runs. The calls of one run share its scratch.
#[derive(Default)]
pub struct Runs(HashMap<&'static str, (RunId, SharedScratch)>);

impl Runs {
    pub fn context(&mut self, run: Run, time: T) -> RunContext {
        let (id, scratch) = self.0.entry(run.id).or_default().clone();
        let actor = ActorId::new(run.actor);
        RunContext::with_scratch(actor, ProvenanceSource::Manual, time, id, scratch)
            .with_class(run.class)
    }

    /// The id of the run that the model calls `run`, once it has made a call.
    pub fn id(&self, run: &str) -> Option<String> {
        self.0.get(run).map(|(id, _)| id.to_string())
    }
}

/// A run of `reader` at world time `time` that only reads.
pub fn reading(reader: &str, time: T) -> RunContext {
    RunContext::new(ActorId::new(reader), ProvenanceSource::Manual, time)
}

/// Which id of the model is which of a store, beliefs, items and edges alike.
#[derive(Default)]
pub struct Ids {
    stored: BTreeMap<String, String>,
    modelled: HashMap<String, String>,
}

impl Ids {
    /// Records that the model's `modelled` and the store's `stored` were written by the
    /// same step.
    pub fn pair(&mut self, modelled: impl Display, stored: impl Display) -> Result<(), Failure> {
        let (modelled, stored) = (modelled.to_string(), stored.to_string());
        let earlier = [
            self.stored.insert(modelled.clone(), stored.clone()),
            self.modelled.insert(stored.clone(), modelled.clone()),
        ];
        if earlier == [None, None] {
            Ok(())
        } else {
            Err(Failure::Mismatch(format!(
                "`{stored}` for the new {modelled} is an id already paired: {earlier:?}"
            )))
        }
    }

    pub fn knows(&self, modelled: impl Display) -> bool {
        self.stored.contains_key(&modelled.to_string())
    }

    /// The store's id for `modelled`. One that was never written stays as it is, and so
    /// names nothing in the store either.
    pub fn store(&self, modelled: impl Display) -> MemId {
        let modelled = modelled.to_string();
        MemId::new(self.stored.get(&modelled).unwrap_or(&modelled).clone())
    }

    pub fn stores(&self, modelled: &[MemId]) -> Vec<MemId> {
        modelled.iter().map(|id| self.store(id)).collect()
    }

    /// The model's id for `stored`, or `stored` itself, which then equals none of the
    /// model's.
    pub fn model(&self, stored: impl Display) -> String {
        let stored = stored.to_string();
        self.modelled.get(&stored).unwrap_or(&stored).clone()
    }

    /// The set of `stored`, in the model's ids.
    pub fn models(&self, stored: &[MemId]) -> Result<BTreeSet<MemId>, Failure> {
        let set: BTreeSet<MemId> = stored.iter().map(|b| MemId::new(self.model(b))).collect();
        if set.len() == stored.len() {
            Ok(set)
        } else {
            Err(Failure::Mismatch(format!("an id is repeated: {stored:?}")))
        }
    }

    pub fn draft(&self, draft: &Draft) -> Draft {
        Draft {
            evidence: self.stores(&draft.evidence),
            ..draft.clone()
        }
    }

    fn end(&self, request: &EndRequest) -> EndRequest {
        EndRequest {
            id: self.store(&request.id),
            successor: request.successor.as_ref().map(|d| self.draft(d)),
            ..request.clone()
        }
    }
}

/// `err` met outside a refusal: a fault when the server is gone, else a store's own error.
pub fn unexpected(what: &str, err: &EpistemicError) -> Failure {
    match err {
        EpistemicError::Unreachable(_) => Failure::Fault(err.to_string()),
        _ => Failure::Mismatch(format!("{what} failed: {err:?}")),
    }
}

/// Deletes all that a sequence wrote, in one transaction, and leaves the concept that
/// extension edges link to.
pub async fn clear(db: &Db) {
    use gecko_extension_api::GraphStore;
    let mut writes: Vec<GraphWrite> = ["relation", "entity", "attribute"]
        .iter()
        .map(|kind| GraphWrite::plain(format!("match {kind} $t; $x isa! $t; delete $x;")))
        .collect();
    writes.push(GraphWrite::plain(format!(
        "insert $c isa concept, has concept-id \"{CONCEPT}\";"
    )));
    db.store.write(&writes).await.expect("clear the database");
}

/// The relations of the extension edges that link belief `id` in `store` to the concept.
pub async fn relations(store: &impl GraphReader, id: &MemId) -> Result<BTreeSet<String>, Failure> {
    let query = "given $id: string;
         match $b isa belief, has concept-id == $id;
           $c isa concept, has concept-id $cc; $r isa! $type, links ($b, $c);
           let $label = label($type);
         fetch { \"label\": $label };";
    let docs = store
        .read(query, &["id".into()], &[id.as_str().into()])
        .await;
    let docs = docs.map_err(|e| unexpected("the read of a belief's extension edges", &e))?;
    let label = |doc: &serde_json::Value| doc["label"].as_str().expect("a label").to_owned();
    Ok(docs.iter().map(label).collect())
}

/// One sequence's ledger.
pub struct Live {
    pub ledger: Arc<Ledger>,
    edges: Arc<dyn LedgerEdgeWriter>,
    pub store: Arc<RouterGraphStore>,
    pub ids: Ids,
    clock: Arc<Dial>,
    pub runs: Runs,
}

impl Live {
    /// An empty ledger in `db`, stamping its batches by `clock`.
    pub async fn start(db: &Db, clock: Arc<Dial>) -> Self {
        clear(db).await;
        db.ledger().init().await.expect("write the head");
        let store = db.store_with_clock(clock.clone()).await;
        let embedder = Arc::new(StubEmbedder::new(1024));
        let ledger =
            Ledger::new(store.clone(), Some(embedder)).with_belief_edges(registry(&[&PAIR]));
        let ledger = Arc::new(ledger);
        let edges = ledger.edge_writer_for(PAIR.name);
        Self {
            edges: edges.expect("the extension declares edges"),
            ledger,
            store,
            ids: Ids::default(),
            clock,
            runs: Runs::default(),
        }
    }

    /// Makes the call of `step` and returns its reply in the store's ids.
    pub async fn apply(&mut self, step: &Step) -> Result<Reply, EpistemicError> {
        self.clock.set(step.stamp);
        let ctx = &self.runs.context(step.run, step.time);
        let ids = &self.ids;
        Ok(match &step.op {
            Op::HostCall(outcome) => Reply::Observed(ctx.push_observation(common::call(*outcome))),
            Op::Observe => Reply::Observed(self.ledger.observe(ctx, "an episode", None).await?),
            Op::Ingest(ingest) => {
                let message = Message {
                    text: "a message".into(),
                    ..Message::default()
                };
                let candidate = Candidate {
                    text: ingest.text.clone(),
                    from: (0..ingest.messages).collect(),
                    confidence: ingest.confidence,
                };
                let messages = vec![message; ingest.messages];
                let request = IngestRequest::new(messages, vec![candidate], ingest.visibility)
                    .expect("a valid request");
                let mut results = self.ledger.ingest(ctx, request).await?.results;
                match results.pop() {
                    Some(CandidateOutcome::Written {
                        id,
                        sources,
                        related: None,
                    }) if results.is_empty() => Reply::Ingested {
                        belief: id,
                        episodes: sources,
                    },
                    other => panic!("one belief, compared with nothing: {other:?}"),
                }
            }
            Op::Assert(draft) => Reply::Asserted(self.ledger.assert(ctx, ids.draft(draft)).await?),
            Op::AssertWithEdges(draft, edges) => {
                let belief = self.edges.assert_with_edges(ctx, ids.draft(draft), edges);
                Reply::Asserted(belief.await?)
            }
            Op::End(request) => Reply::Ended(self.ledger.end(ctx, ids.end(request)).await?),
            Op::EndWithEdges(request) => {
                let request = EdgedEnd {
                    end: ids.end(&request.end),
                    ..request.clone()
                };
                Reply::Ended(self.edges.end_with_edges(ctx, request).await?)
            }
            Op::Withdraw(id) => {
                let id = ids.store(id);
                Reply::Withdrawn(self.ledger.withdraw(ctx, id.as_str(), None).await?)
            }
            Op::Contest(claims) => {
                Reply::Contested(self.ledger.contest(ctx, &ids.stores(claims)).await?)
            }
            Op::RestsOn {
                resting,
                assumptions,
            } => {
                let assumptions = ids.stores(assumptions);
                let resting = ids.store(resting);
                Reply::RestsOn(self.ledger.rests_on(ctx, &resting, &assumptions).await?)
            }
        })
    }

    /// Makes each of `calls` of the ledger, batched, and returns the sets of beliefs they
    /// answer in the model's ids, or a call's refusal.
    pub async fn ask<C>(
        &self,
        calls: &[C],
        call: impl AsyncFn(&Ledger, &C) -> Result<Vec<MemId>, EpistemicError>,
    ) -> Result<Vec<Result<Vec<MemId>, EpistemicError>>, Failure> {
        let answers = batched::all(&*self.store, calls, call).await;
        answers.map_err(|e| unexpected("a batch of reads", &e))
    }

    /// The relations of the extension edges that belief `id` of the model has in the store.
    pub async fn relations(&self, id: &MemId) -> Result<BTreeSet<String>, Failure> {
        relations(&*self.store, &self.ids.store(id)).await
    }

    /// The beliefs with an embedding, in the model's ids.
    pub async fn embedded(&self) -> Result<BTreeSet<MemId>, Failure> {
        let query = "match $b isa belief, has concept-id $id, has belief-embedding $v,
               has embedding-model $m;
             fetch { \"id\": $id };";
        let docs = self.store.read(query, &[], &[]).await;
        let docs = docs.map_err(|e| unexpected("the read of the embedded beliefs", &e))?;
        let ids: Vec<MemId> = docs
            .iter()
            .map(|doc| doc["id"].as_str().expect("an id").into())
            .collect();
        self.ids.models(&ids)
    }

    /// The assumptions that belief `resting` of the model has in force in the store, each
    /// with its edge, in the store's ids.
    pub async fn assumptions(&self, resting: &MemId) -> Result<Vec<(MemId, String)>, Failure> {
        let query = "given $id: string;
             match $b isa belief, has concept-id == $id;
               $r isa rests-on, links (resting: $b, assumption: $a), has edge-id $edge;
               not { withdrawal (withdrawn: $r); };
               $a has concept-id $assumption;
             fetch { \"assumption\": $assumption, \"edge\": $edge };";
        let id = self.ids.store(resting).as_str().into();
        let docs = self.store.read(query, &["id".into()], &[id]).await;
        let docs = docs.map_err(|e| unexpected("the read of a successor's assumptions", &e))?;
        let text = |doc: &serde_json::Value, key: &str| doc[key].as_str().unwrap().to_owned();
        Ok(docs
            .iter()
            .map(|doc| (text(doc, "assumption").into(), text(doc, "edge")))
            .collect())
    }
}
