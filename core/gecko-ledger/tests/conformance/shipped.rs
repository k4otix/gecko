//! The shipped store, driven by the ledger's steps through the mapping of SPEC 7.2.

use std::collections::BTreeSet;
use std::sync::Arc;

use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::ledger::{self, ActorClass, Audience, Draft, EdgedEnd, EndRequest, Tier};
use gecko_extension_api::{
    BeliefDraft, BeliefEdgeWriter, Carry, DerivationMethod, Entrenchment, EpisodeDraft,
    EpistemicError, EpistemicWriter, GeckoExtension, GraphReader, GraphValue, MemId, SupersedeMode,
    Visibility, WritePolicy,
};
use mem_gecko::{BeliefEdgeRegistry, ExtensionFragment, MemGecko, MemWriter};

use crate::batched;
use crate::cases::Failure;
use crate::common::Db;
use crate::common::extension::PAIR;
use crate::harness::{self, Dial, Ids, Runs, clear, unexpected};
use crate::model::{Model, Op, Step, T};
use crate::subset;

/// One sequence's shipped store.
pub struct Shipped {
    store: Arc<RouterGraphStore>,
    human: Writer,
    agent: Writer,
    pub ids: Ids,
    clock: Arc<Dial>,
    runs: Runs,
}

/// The two writers of one class.
struct Writer {
    plain: Arc<MemWriter>,
    edges: Arc<dyn BeliefEdgeWriter>,
}

/// The new item of an accepted call; `None` for a call that writes none.
type Written = Option<MemId>;

impl Shipped {
    /// An empty store in `db`, stamping its batches by `clock`.
    pub async fn start(db: &Db, clock: Arc<Dial>) -> Self {
        clear(db).await;
        let store = db.store_with_clock(clock.clone()).await;
        let fragment = ExtensionFragment {
            name: PAIR.name,
            schema: PAIR.schema,
            decls: PAIR.decls,
        };
        let registry =
            BeliefEdgeRegistry::build(CORE_SCHEMA, MemGecko::new().schema(), &[fragment])
                .expect("the shipped registry accepts the extension");
        let writer = |policy| {
            let plain = MemWriter::without_embedder(store.clone())
                .with_clock(clock.clone())
                .with_write_policy(policy)
                .with_belief_edges(registry.clone());
            let plain = Arc::new(plain);
            let edges = plain.edge_writer_for(PAIR.name);
            Writer {
                edges: edges.expect("the extension declares edges"),
                plain,
            }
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
        let Writer { plain, edges } = match step.run.class {
            ActorClass::Human => &self.human,
            ActorClass::Agent => &self.agent,
            ActorClass::Host => unreachable!("not in the subset"),
        };
        let ids = &self.ids;
        let method = |draft: &Draft| subset::method(step, draft, before);
        // An observation has no counterpart: its receipt decides the method alone.
        let evidence = |draft: &Draft| -> Vec<MemId> {
            let evidence = draft.evidence.iter();
            let evidence = evidence.filter(|id| !before.observations.contains_key(*id));
            evidence.map(|id| ids.store(id)).collect()
        };
        Ok(match &step.op {
            Op::HostCall(_) => None,
            Op::Observe => {
                let episode = EpisodeDraft {
                    text: "an episode".into(),
                    event_time: step.time,
                    ingest_time: step.time,
                };
                Some(plain.observe(ctx, episode).await?)
            }
            Op::Assert(draft) => {
                let new = belief(draft, draft.valid_from);
                let (evidence, method) = (evidence(draft), method(draft));
                let written = plain.assert_belief(ctx, new, &evidence, method);
                Some(written.await?)
            }
            Op::AssertWithEdges(draft, written) => {
                let new = belief(draft, draft.valid_from);
                let (evidence, method) = (evidence(draft), method(draft));
                let written = edges.assert_belief_with_edges(ctx, new, &evidence, method, written);
                Some(written.await?)
            }
            Op::End(EndRequest {
                id,
                successor: None,
                max_tier,
                ..
            }) => {
                let cap = max_tier.map(tier);
                let report = plain.retract_committed(ctx, ids.store(id), None, cap);
                report.await?.radius?;
                None
            }
            Op::End(request) => {
                let Superseding { draft, mode, new } = superseding(step, request);
                let carry = Carry {
                    assumptions: request.same_claim,
                    same_claim: request.same_claim,
                };
                let (old, method) = (ids.store(&request.id), Some(method(draft)));
                let written = plain.supersede_with(ctx, old, new, REASON, mode, method, carry);
                Some(written.await?.id)
            }
            Op::EndWithEdges(EdgedEnd {
                end,
                written,
                dropped,
                keep_others,
                keep_assumptions,
            }) => {
                assert!(!keep_others, "the shipped store cannot be asked for this");
                let Superseding { draft, mode, new } = superseding(step, end);
                let carry = Carry {
                    assumptions: end.same_claim || *keep_assumptions,
                    same_claim: end.same_claim,
                };
                let dropped: Vec<&str> = dropped.iter().map(String::as_str).collect();
                let evidence = evidence(draft);
                let written = edges.supersede_belief_with_edges(
                    ctx,
                    ids.store(&end.id),
                    new,
                    REASON,
                    mode,
                    method(draft),
                    &evidence,
                    written,
                    &dropped,
                    carry,
                );
                Some(written.await?.id)
            }
            Op::Contest(claims) => Some(plain.contest(ctx, &ids.stores(claims)).await?.0.into()),
            Op::RestsOn {
                resting,
                assumptions,
            } => {
                let assumptions = ids.stores(assumptions);
                plain
                    .rests_on(ctx, ids.store(resting), &assumptions)
                    .await?;
                None
            }
            Op::Withdraw(_) => unreachable!("not in the subset"),
        })
    }

    /// The relations of the extension edges of belief `id`, and what it assumes, in the
    /// model's ids.
    pub async fn carried(
        &self,
        id: &MemId,
    ) -> Result<(BTreeSet<String>, BTreeSet<MemId>), Failure> {
        let id = self.ids.store(id);
        let query = "given $id: string;
             match $b isa belief, has concept-id == $id;
               rests-on (resting: $b, assumption: $a); $a has concept-id $assumption;
             distinct;
             fetch { \"assumption\": $assumption };";
        let (vars, row) = (["id".into()], [id.as_str().into()]);
        let docs = self.store.read(query, &vars, &row).await;
        let docs = docs.map_err(|e| unexpected("the read of a belief's assumptions", &e))?;
        let assumed = docs
            .iter()
            .map(|doc| MemId::new(doc["assumption"].as_str().expect("an id")));
        // Two edges can assume one item.
        let assumed: BTreeSet<MemId> = assumed.collect();
        let assumed = self.ids.models(&Vec::from_iter(assumed))?;
        Ok((harness::relations(&*self.store, &id).await?, assumed))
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

const REASON: &str = "a reason";

/// The shipped terms of an end with a successor.
struct Superseding<'a> {
    draft: &'a Draft,
    mode: SupersedeMode,
    new: BeliefDraft,
}

fn superseding<'a>(step: &Step, request: &'a EndRequest) -> Superseding<'a> {
    let draft = request.successor.as_ref().expect("a successor");
    let (mode, valid_from) = match request.effective_at {
        None => (SupersedeMode::Correction, draft.valid_from),
        // The shipped default of a world change is the run's time.
        Some(at) if at == step.time && draft.valid_from.is_none() => {
            (SupersedeMode::WorldChange, None)
        }
        Some(at) => (SupersedeMode::WorldChange, Some(at)),
    };
    Superseding {
        draft,
        mode,
        new: belief(draft, valid_from),
    }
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
