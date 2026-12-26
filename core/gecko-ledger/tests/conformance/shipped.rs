//! The shipped store, driven by the ledger's steps through the mapping of SPEC 7.2.

use std::collections::BTreeSet;
use std::sync::Arc;

use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::ledger::{self, ActorClass, Audience, Draft, EndRequest, Tier};
use gecko_extension_api::{
    BeliefDraft, Carry, DerivationMethod, Entrenchment, EpisodeDraft, EpistemicError,
    EpistemicWriter, GraphValue, MemId, RunContext, SupersedeMode, Visibility, WritePolicy,
};
use mem_gecko::MemWriter;

use crate::batched;
use crate::cases::Failure;
use crate::common::Db;
use crate::harness::{Dial, Ids, Runs, clear, unexpected};
use crate::model::{Model, Op, Step, T};
use crate::subset;

/// One sequence's shipped store.
pub struct Shipped {
    store: Arc<RouterGraphStore>,
    human: MemWriter,
    agent: MemWriter,
    pub ids: Ids,
    clock: Arc<Dial>,
    runs: Runs,
}

/// The new item of an accepted call; `None` for a call that writes none.
type Written = Option<MemId>;

impl Shipped {
    /// An empty store in `db`, stamping its batches by `clock`.
    pub async fn start(db: &Db, clock: Arc<Dial>) -> Self {
        clear(db).await;
        let store = db.store_with_clock(clock.clone()).await;
        let writer = |policy| {
            MemWriter::without_embedder(store.clone())
                .with_clock(clock.clone())
                .with_write_policy(policy)
        };
        Self {
            human: writer(WritePolicy::Unrestricted),
            agent: writer(WritePolicy::Agent),
            store,
            ids: Ids::default(),
            clock,
            runs: Runs::default(),
        }
    }

    /// Makes the shipped call that `step`, a step of the subset, stands for. `before` is
    /// the model's state, which says what an agent's evidence comes to.
    pub async fn apply(&mut self, step: &Step, before: &Model) -> Result<Written, EpistemicError> {
        self.clock.set(step.stamp);
        let ctx = &self.runs.context(step.run, step.time);
        let writer = match step.run.class {
            ActorClass::Human => &self.human,
            ActorClass::Agent => &self.agent,
            ActorClass::Host => unreachable!("not in the subset"),
        };
        let ids = &self.ids;
        let method = |draft: &Draft| subset::method(step, draft, before);
        Ok(match &step.op {
            // An observation has no counterpart: its receipt decides the method alone.
            Op::HostCall(_) => None,
            Op::Observe => {
                let episode = EpisodeDraft {
                    text: "an episode".into(),
                    event_time: step.time,
                    ingest_time: step.time,
                };
                Some(writer.observe(ctx, episode).await?)
            }
            Op::Assert(draft) => {
                let evidence = draft.evidence.iter();
                let evidence = evidence.filter(|id| !before.observations.contains_key(*id));
                let evidence: Vec<MemId> = evidence.map(|id| ids.store(id)).collect();
                let new = belief(draft, draft.valid_from);
                let method = method(draft);
                Some(writer.assert_belief(ctx, new, &evidence, method).await?)
            }
            Op::End(EndRequest {
                id,
                successor: None,
                max_tier,
                ..
            }) => {
                let cap = max_tier.map(tier);
                let report = writer.retract_committed(ctx, ids.store(id), None, cap);
                report.await?.radius?;
                None
            }
            Op::End(request) => Some(supersede(writer, ctx, ids, step, request, method).await?),
            Op::Contest(claims) => Some(writer.contest(ctx, &ids.stores(claims)).await?.0.into()),
            Op::RestsOn {
                resting,
                assumptions,
            } => {
                let assumptions = ids.stores(assumptions);
                writer
                    .rests_on(ctx, ids.store(resting), &assumptions)
                    .await?;
                None
            }
            Op::Withdraw(_) => unreachable!("not in the subset"),
        })
    }

    /// Every belief that the stored function `held-as-of` says held at each of `pairs`,
    /// `(t, c)`, in the model's ids.
    pub async fn held(&self, pairs: &[(T, T)]) -> Result<Vec<BTreeSet<MemId>>, Failure> {
        let rows: Vec<Vec<GraphValue>> = pairs
            .iter()
            .map(|(t, c)| vec![GraphValue::Datetime(*t), GraphValue::Datetime(*c)])
            .collect();
        self.beliefs(
            "given $t: datetime, $c: datetime;
             match $b isa belief, has concept-id $id; true == held-as-of($b, $t, $c);
             fetch { \"id\": $id };",
            &["t", "c"],
            &rows,
        )
        .await
    }

    /// Every belief that `holds-at` says holds at each of `times`, in the model's ids.
    pub async fn holds(&self, times: &[T]) -> Result<Vec<BTreeSet<MemId>>, Failure> {
        let rows: Vec<Vec<GraphValue>> = times
            .iter()
            .map(|t| vec![GraphValue::Datetime(*t)])
            .collect();
        self.beliefs(
            "given $t: datetime;
             match $b isa belief, has concept-id $id; true == holds-at($b, $t);
             fetch { \"id\": $id };",
            &["t"],
            &rows,
        )
        .await
    }

    async fn beliefs(
        &self,
        query: &str,
        vars: &[&str],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<BTreeSet<MemId>>, Failure> {
        let vars: Vec<String> = vars.iter().map(|v| (*v).to_string()).collect();
        batched::read_each(&*self.store, query, &vars, rows)
            .await
            .map_err(|e| unexpected("a batch of shipped reads", &e))?
            .iter()
            .map(|docs| {
                let id = |doc: &serde_json::Value| MemId::new(doc["id"].as_str().expect("an id"));
                self.ids.models(&docs.iter().map(id).collect::<Vec<_>>())
            })
            .collect()
    }
}

async fn supersede(
    writer: &MemWriter,
    ctx: &RunContext,
    ids: &Ids,
    step: &Step,
    request: &EndRequest,
    method: impl Fn(&Draft) -> DerivationMethod,
) -> Result<MemId, EpistemicError> {
    let draft = request.successor.as_ref().expect("a successor");
    let (mode, valid_from) = match request.effective_at {
        None => (SupersedeMode::Correction, draft.valid_from),
        // The shipped default of a world change is the run's time.
        Some(at) if at == step.time && draft.valid_from.is_none() => {
            (SupersedeMode::WorldChange, None)
        }
        Some(at) => (SupersedeMode::WorldChange, Some(at)),
    };
    let superseded = writer
        .supersede_with(
            ctx,
            ids.store(&request.id),
            belief(draft, valid_from),
            "a reason",
            mode,
            Some(method(draft)),
            Carry {
                assumptions: request.same_claim,
                same_claim: request.same_claim,
            },
        )
        .await?;
    Ok(superseded.id)
}

fn belief(draft: &Draft, valid_from: Option<T>) -> BeliefDraft {
    BeliefDraft {
        text: draft.text.clone(),
        visibility: draft.visibility.map(|audience| match audience {
            Audience::Private => Visibility::Private,
            Audience::Team => Visibility::Team,
        }),
        confidence: draft.confidence,
        entrenchment: None,
        valid_from,
        valid_to: draft.valid_to,
    }
}

fn tier(tier: Tier) -> Entrenchment {
    match tier {
        Tier::Llm => Entrenchment::Llm,
        Tier::ToolDerived => Entrenchment::ToolDerived,
        Tier::UserStated => Entrenchment::UserStated,
    }
}

/// The shipped method of the ledger's `method`.
pub fn shipped_method(method: ledger::Method) -> DerivationMethod {
    match method {
        ledger::Method::HumanAssertion => DerivationMethod::HumanAssertion,
        ledger::Method::ExternalTool => DerivationMethod::ExternalTool,
        ledger::Method::LlmSynthesis => DerivationMethod::LlmSynthesis,
    }
}
