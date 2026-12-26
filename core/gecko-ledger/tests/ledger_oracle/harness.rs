//! A live ledger driven by the model's steps, with every id translated both ways.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::sync::{Arc, Mutex};

use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::ledger::{Draft, EndRequest};
use gecko_extension_api::{
    ActorId, DateTime, EpistemicError, GraphReader, GraphWrite, MemId, ProvenanceSource,
    RunContext, RunId, SharedScratch, WriteClock,
};
use gecko_ledger::Ledger;

use crate::batched;
use crate::cases::Failure;
use crate::common::{self, Db};
use crate::model::{Op, Reply, Run, Step, T};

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
}

/// `err` met outside a refusal: a fault when the server is gone, else a store's own error.
pub fn unexpected(what: &str, err: &EpistemicError) -> Failure {
    match err {
        EpistemicError::Unreachable(_) => Failure::Fault(err.to_string()),
        _ => Failure::Mismatch(format!("{what} failed: {err:?}")),
    }
}

/// Deletes all that a sequence wrote, in one transaction.
pub async fn clear(db: &Db) {
    use gecko_extension_api::GraphStore;
    let deletes: Vec<GraphWrite> = ["relation", "entity", "attribute"]
        .iter()
        .map(|kind| GraphWrite::plain(format!("match {kind} $t; $x isa! $t; delete $x;")))
        .collect();
    db.store.write(&deletes).await.expect("clear the database");
}

/// One sequence's ledger.
pub struct Live {
    pub ledger: Ledger,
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
        Self {
            ledger: Ledger::new(store.clone(), None),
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
            Op::Assert(draft) => Reply::Asserted(self.ledger.assert(ctx, ids.draft(draft)).await?),
            Op::End(request) => {
                let request = EndRequest {
                    id: ids.store(&request.id),
                    successor: request.successor.as_ref().map(|d| ids.draft(d)),
                    ..request.clone()
                };
                Reply::Ended(self.ledger.end(ctx, request).await?)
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
