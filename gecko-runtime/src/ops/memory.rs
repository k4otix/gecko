//! A [`MemSession`]'s direct memory writes: `observe`, `ingest`, `assert`, `end`, `withdraw`,
//! `contest` and `rests_on`, stamped with the caller's source. All but `ingest`, which no
//! playbook can call, are validated by the sandbox's own rules
//! (`gecko_engine::sandbox::mem_host::request`).

use std::sync::Arc;

use chrono::{DateTime, Utc};
use gecko_engine::sandbox::mem_host::request::{Assert, Contest, End, Observe, RestsOn, Withdraw};
use gecko_extension_api::ledger::{
    AssertRequest, Asserted, Audience, Candidate, CandidateOutcome, Draft, EndRequest, Ended,
    IngestRequest, Message, Method, NearDuplicate, Related, Retraction, Tier, Undermined,
    UnderminedBeliefs, Withdrawn, WithdrawnKind,
};
use gecko_extension_api::{ActorId, EdgeId, EpistemicError, MemId, ProvenanceSource, kebab};
use gecko_ledger::reads::{self, BeliefRow, ReadScope};
use gecko_ledger::{BeliefEdgeRegistry, Ledger};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::error::{ErrorEnvelope, RuntimeError};
use crate::ops::build_ledger;
use crate::ops::session::MemSession;

/// An episode to record.
#[derive(Debug, Clone)]
pub struct ObserveOpts {
    /// What happened. Must not be blank.
    pub text: String,
    /// When it happened; the call's time when absent.
    pub event_time: Option<DateTime<Utc>>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// Messages, and the beliefs the caller drew from them.
#[derive(Debug, Clone)]
pub struct IngestOpts {
    pub messages: Vec<Message>,
    pub candidates: Vec<Candidate>,
    /// Who may see the beliefs and the messages they cite; private when absent.
    pub visibility: Option<Audience>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// A belief to write.
#[derive(Debug, Clone, Default)]
pub struct BeliefDraft {
    /// The claim. Must not be blank.
    pub text: String,
    /// How it came about; it sets the belief's tier. A person's session must name it, and
    /// an agent's must not: the ledger decides it by the evidence.
    pub method: Option<Method>,
    /// The memory ids it derives from, observations included, each named once.
    pub evidence: Vec<String>,
    /// How sure the writer is, in `[0, 1]`, and below 1 for `llm-synthesis`.
    pub confidence: Option<f64>,
    /// When it starts to hold.
    pub valid_from: Option<DateTime<Utc>>,
    /// When it stops holding.
    pub valid_to: Option<DateTime<Utc>>,
    /// Who may see it; when absent, private for a new belief and as the ended belief's for
    /// a successor.
    pub visibility: Option<Audience>,
}

impl From<BeliefDraft> for Draft {
    fn from(draft: BeliefDraft) -> Self {
        Draft {
            text: draft.text,
            method: draft.method,
            confidence: draft.confidence,
            evidence: mem_ids(draft.evidence),
            valid_from: draft.valid_from,
            valid_to: draft.valid_to,
            visibility: draft.visibility,
        }
    }
}

/// A belief to assert.
#[derive(Debug, Clone)]
pub struct AssertOpts {
    /// The belief.
    pub draft: BeliefDraft,
    /// Writes it also beside a belief that says nearly the same.
    pub proceed: bool,
    /// Ends this belief with the new one as its successor, as a correction. Not together
    /// with `proceed`.
    pub replaces: Option<String>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// A belief to end.
#[derive(Debug, Clone)]
pub struct EndOpts {
    /// The belief.
    pub id: String,
    /// Why.
    pub reason: Option<String>,
    /// When it stops holding. Without one it is ended as never having held.
    pub effective_at: Option<DateTime<Utc>>,
    /// The belief that replaces it: a correction, or with `effective_at` what holds from
    /// then on. Its tier may not be below the old one's (invariant 7).
    pub successor: Option<BeliefDraft>,
    /// The successor makes the same claim, on the caller's word, and takes over the
    /// assumptions the caller can see. Needs a successor and no `effective_at`.
    pub same_claim: bool,
    /// Refuses a belief above this tier; an agent's session is held to `tool-derived`
    /// whatever is passed.
    pub max_entrenchment: Option<Tier>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// An edge to withdraw.
#[derive(Debug, Clone)]
pub struct WithdrawOpts {
    /// An ending, a rests-on or a contradiction, by its edge id, or an anomaly.
    pub id: String,
    /// Why.
    pub reason: Option<String>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// Claims to contest.
#[derive(Debug, Clone)]
pub struct ContestOpts {
    /// At least two distinct belief ids.
    pub claims: Vec<String>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// Assumptions a belief rests on.
#[derive(Debug, Clone)]
pub struct RestsOnOpts {
    /// The belief that rests.
    pub resting: String,
    /// What it rests on: at least one distinct id, none of them `resting`.
    pub assumptions: Vec<String>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// The episode an `observe` recorded.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ObserveOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The new episode.
    pub id: String,
}

/// What an `ingest` did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IngestOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// How many messages no candidate names. They are not stored.
    pub uncited_messages: usize,
    /// What became of each candidate, in the order given.
    pub results: Vec<CandidateResult>,
}

/// What became of one candidate of an `ingest`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum CandidateResult {
    /// It was written.
    Written {
        /// The new belief.
        id: String,
        /// The episodes of the messages it cites, in the order it named them.
        sources: Vec<String>,
        /// The beliefs that hold and are most like it, the most similar first. They may agree
        /// with it, contradict it or neither. `null` when it was compared with nothing: there is
        /// no semantic index, or the text could not be embedded.
        related: Option<Vec<RelatedBelief>>,
    },
    /// Nothing was written, because of beliefs nearly the same in text: those that hold and,
    /// for an agent, those that a person retracted. They may say the same or the opposite.
    Similar {
        /// Those beliefs, the most similar first.
        near_duplicates: Vec<SimilarBelief>,
        /// Whether there are more than the ones listed.
        near_duplicates_more: bool,
    },
    /// It failed, and ended the call. The candidates before it are as they say. Unless `error`
    /// says that nothing was written, it may have been.
    Failed { error: ErrorEnvelope },
    /// The call had ended before its turn, and nothing of it was written.
    NotTried,
}

/// A belief that holds, that the actor can see and that is like a new one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RelatedBelief {
    pub id: String,
    pub text: String,
    /// The cosine similarity of the two texts' embeddings.
    pub similarity: f64,
}

/// A belief nearly the same in text as a candidate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SimilarBelief {
    pub id: String,
    pub text: String,
    /// The cosine similarity of the two texts' embeddings.
    pub similarity: f64,
    /// How a person ended it as never having held; `null` for a belief that holds.
    pub retracted: Option<RetractionView>,
}

/// A belief that a write left without intact support.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UndermineRef {
    pub id: String,
    /// What became of its support.
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabUndermined")
    )]
    pub undermined: Undermined,
}

/// What a committed write undermined. It is read after the commit, so a failure of that
/// read is told here and never as a failure of the write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UnderminedList {
    /// The visible beliefs that directly cite or assume what ended; `null` when they could
    /// not be read.
    pub undermined: Option<Vec<UndermineRef>>,
    /// Whether there are more than the ones listed.
    pub undermined_more: bool,
    /// Why they could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undermined_error: Option<String>,
}

impl From<Result<UnderminedBeliefs, String>> for UnderminedList {
    fn from(read: Result<UnderminedBeliefs, String>) -> Self {
        match read {
            Ok(UnderminedBeliefs { beliefs, more }) => Self {
                undermined: Some(
                    beliefs
                        .into_iter()
                        .map(|(id, undermined)| UndermineRef {
                            id: id.0,
                            undermined,
                        })
                        .collect(),
                ),
                undermined_more: more,
                undermined_error: None,
            },
            Err(error) => Self {
                undermined: None,
                undermined_more: false,
                undermined_error: Some(error),
            },
        }
    }
}

/// What an `assert` did.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "outcome", rename_all = "kebab-case")]
pub enum AssertOutcome {
    /// It wrote the belief.
    Written {
        /// The database written.
        database: String,
        /// The actor the write ran as.
        actor: String,
        /// The run the write is stamped with.
        run_id: String,
        /// The new belief.
        id: String,
        /// The belief it replaced, when the call named one.
        replaced: Option<Replaced>,
    },
    /// It wrote nothing, because of beliefs that say nearly the same: those that hold and,
    /// when an agent asserts, those that a person retracted.
    NearDuplicate {
        /// The database asked.
        database: String,
        /// The actor the call ran as.
        actor: String,
        /// The session's run.
        run_id: String,
        /// Those beliefs, the most similar first.
        near_duplicates: Vec<NearDuplicateRow>,
        /// Whether there are more than the ones listed.
        near_duplicates_more: bool,
    },
}

/// The belief an `assert` replaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Replaced {
    /// The belief that ended.
    pub id: String,
    /// Its ending, by which it can be withdrawn.
    pub edge_id: String,
    #[serde(flatten)]
    pub undermined: UnderminedList,
}

/// A belief that says nearly the same as the one asserted.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NearDuplicateRow {
    #[serde(flatten)]
    pub belief: BeliefRow,
    /// The cosine similarity of the two texts' embeddings.
    pub similarity: f64,
    /// How a person ended it as never having held; `null` for a belief that holds.
    pub retracted: Option<RetractionView>,
}

/// How a person ended a belief that an agent is about to say again.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RetractionView {
    /// The ending.
    pub edge_id: String,
    /// The person who ended it.
    pub ender: String,
    pub at: DateTime<Utc>,
    pub reason: Option<String>,
    /// The belief that replaced it, when there is one and the actor can see it.
    pub successor: Option<String>,
}

impl From<Retraction> for RetractionView {
    fn from(r: Retraction) -> Self {
        Self {
            edge_id: r.edge.0,
            ender: r.ender.0,
            at: r.at,
            reason: r.reason,
            successor: r.successor.map(|id| id.0),
        }
    }
}

/// What an `end` wrote. The ending committed whenever this is returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The belief that ended.
    pub id: String,
    /// The ending, by which it can be withdrawn.
    pub edge_id: String,
    /// The new belief that replaced it.
    pub successor: Option<String>,
    /// The effective time as stored: `null` also when the one asked for was the start of
    /// the belief's window, since it then never held.
    pub effective_at: Option<DateTime<Utc>>,
    #[serde(flatten)]
    pub undermined: UnderminedList,
}

/// The successor that ended with a withdrawn ending.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndedSuccessor {
    pub id: String,
    /// Its new ending.
    pub edge_id: String,
}

/// What a `withdraw` wrote. The withdrawal committed whenever this is returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct WithdrawOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The edge that stopped counting, also when the call named its anomaly.
    pub edge_id: String,
    /// What that edge was.
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabWithdrawnKind")
    )]
    pub kind: WithdrawnKind,
    /// The belief whose ending was withdrawn.
    pub restored: Option<String>,
    /// The successor that ended with it.
    pub ended_successor: Option<EndedSuccessor>,
    /// What the end of the successor undermined.
    #[serde(flatten)]
    pub undermined: UnderminedList,
}

/// What a `contest` wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContestOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The anomaly opened over the claims.
    pub anomaly: String,
    /// The contradiction. Either id withdraws it.
    pub edge_id: String,
}

/// One assumption, with its edge in force.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RestsOnEdge {
    /// The edge, new, or the one there was already.
    pub edge_id: String,
    pub assumption: String,
}

/// What a `rests_on` wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RestsOnOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The belief that rests.
    pub resting: String,
    /// What it rests on, in the order given.
    pub edges: Vec<RestsOnEdge>,
}

pub(super) fn mem_ids(ids: Vec<String>) -> Vec<MemId> {
    ids.into_iter().map(MemId::new).collect()
}

type Stamp = (String, String, String);

/// The outcome of the committed ending `ended`.
fn end_outcome((database, actor, run_id): Stamp, ended: Ended) -> EndOutcome {
    EndOutcome {
        database,
        actor,
        run_id,
        id: ended.id.0,
        edge_id: ended.edge.0,
        successor: ended.successor.map(|id| id.0),
        effective_at: ended.effective_at,
        undermined: ended.undermined.into(),
    }
}

/// The outcome of the committed withdrawal `withdrawn`.
fn withdraw_outcome((database, actor, run_id): Stamp, withdrawn: Withdrawn) -> WithdrawOutcome {
    let ended_successor = |(id, edge): (MemId, EdgeId)| EndedSuccessor {
        id: id.0,
        edge_id: edge.0,
    };
    WithdrawOutcome {
        database,
        actor,
        run_id,
        edge_id: withdrawn.edge.0,
        kind: withdrawn.kind,
        restored: withdrawn.restored.map(|id| id.0),
        ended_successor: withdrawn.ended_successor.map(ended_successor),
        undermined: withdrawn.undermined.into(),
    }
}

impl MemSession {
    /// The database's ledger, embedding and comparing what it writes when semantic recall
    /// is enabled.
    async fn embedding_ledger(&self, doing: &str) -> Result<Arc<Ledger>, RuntimeError> {
        let store = self.store(doing).await?;
        let inner = &self.database().inner;
        build_ledger(store, inner, BeliefEdgeRegistry::default()).await
    }

    /// The database's ledger, for an operation with no text to embed.
    async fn ledger(&self, doing: &str) -> Result<Ledger, RuntimeError> {
        Ok(Ledger::new(self.store(doing).await?, None))
    }

    /// The database's graph store and a belief-edge writer bound to cyber-gecko's declared
    /// edges, embedding each belief it writes when semantic recall is enabled.
    #[cfg(feature = "cyber")]
    pub(super) async fn cyber_writer(
        &self,
        doing: &str,
    ) -> Result<
        (
            Arc<gecko_engine::db::RouterGraphStore>,
            Arc<dyn gecko_extension_api::ledger::LedgerEdgeWriter>,
        ),
        RuntimeError,
    > {
        let inner = &self.database().inner;
        // A bad extension declaration fails here, before anything connects.
        let belief_edges = inner.belief_edges()?;
        let store = self.store(doing).await?;
        let ledger = build_ledger(Arc::clone(&store), inner, belief_edges).await?;
        let edges = crate::ops::cyber_edge_writer(&ledger)?;
        Ok((store, edges))
    }

    /// Records an episode, which only the session's actor sees.
    pub async fn observe(&self, opts: ObserveOpts) -> Result<ObserveOutcome, RuntimeError> {
        let doing = "observing";
        self.logged("observe", self.run_id(), async {
            let req = Observe::new(opts.text, opts.event_time)?;
            let ledger = self.ledger(doing).await?;
            let ctx = self.context(opts.source);
            let id = req
                .run(&ledger, &ctx)
                .await
                .map_err(|e| self.epistemic(e, doing))?;
            let (database, actor, run_id) = self.stamp();
            Ok(ObserveOutcome {
                database,
                actor,
                run_id,
                id: id.0,
            })
        })
        .await
    }

    /// Writes the beliefs a caller drew from messages, each with the messages it cites, unless
    /// one that holds, or for an agent one that a person retracted, is nearly the same.
    pub async fn ingest(&self, opts: IngestOpts) -> Result<IngestOutcome, RuntimeError> {
        let doing = "ingesting";
        self.logged("ingest", self.run_id(), async {
            let req = IngestRequest::new(opts.messages, opts.candidates, opts.visibility)?;
            let ledger = self.embedding_ledger(doing).await?;
            let ctx = self.context(opts.source);
            let ingested = ledger
                .ingest(&ctx, req)
                .await
                .map_err(|e| self.epistemic(e, doing))?;
            let (database, actor, run_id) = self.stamp();
            // Nothing is read here: a failure would hide what was written.
            let results = ingested.results.into_iter();
            Ok(IngestOutcome {
                database,
                actor,
                run_id,
                uncited_messages: ingested.uncited_messages,
                results: results.map(|r| self.candidate_result(r, doing)).collect(),
            })
        })
        .await
    }

    /// The error of a candidate that failed, logged by its code: the call itself succeeds.
    fn failed_candidate(&self, e: EpistemicError, doing: &str) -> ErrorEnvelope {
        let error = self.epistemic(e, doing).to_envelope();
        warn!(
            database = %self.database().name(),
            run_id = %self.run_id(),
            code = %error.code,
            "a candidate of an ingest failed"
        );
        error
    }

    fn candidate_result(&self, outcome: CandidateOutcome, doing: &str) -> CandidateResult {
        let related = |r: Related| RelatedBelief {
            id: r.id.0,
            text: r.text,
            similarity: r.similarity,
        };
        let similar = |b: NearDuplicate| SimilarBelief {
            id: b.id.0,
            text: b.text,
            similarity: b.similarity,
            retracted: b.retracted.map(Into::into),
        };
        match outcome {
            CandidateOutcome::Written {
                id,
                sources,
                related: closest,
            } => CandidateResult::Written {
                id: id.0,
                sources: sources.into_iter().map(|id| id.0).collect(),
                related: closest.map(|r| r.into_iter().map(related).collect()),
            },
            CandidateOutcome::Similar(near) => CandidateResult::Similar {
                near_duplicates: near.beliefs.into_iter().map(similar).collect(),
                near_duplicates_more: near.more,
            },
            CandidateOutcome::Failed(e) => CandidateResult::Failed {
                error: self.failed_candidate(e, doing),
            },
            CandidateOutcome::NotTried => CandidateResult::NotTried,
        }
    }

    /// Writes a belief, unless one that holds, or for an agent one that a person retracted, says
    /// nearly the same and the call neither proceeds nor replaces.
    pub async fn assert(&self, opts: AssertOpts) -> Result<AssertOutcome, RuntimeError> {
        let doing = "asserting";
        self.logged("assert", self.run_id(), async {
            let req = AssertRequest {
                draft: opts.draft.into(),
                proceed: opts.proceed,
                replaces: opts.replaces.map(MemId::new),
            };
            let req = Assert::new(self.class(), req)?;
            let ledger = self.embedding_ledger(doing).await?;
            let ctx = self.context(opts.source);
            let asserted = req.run(&*ledger, &ctx).await.map_err(|e| {
                // The one belief an assert acts on is the one it replaces.
                self.epistemic(e, doing)
                    .with_field_renamed("id", "replaces")
            })?;
            let (database, actor, run_id) = self.stamp();
            let (id, replaced) = match asserted {
                Asserted::Written(id) => (id, None),
                Asserted::Replaced(ended) => {
                    let id = ended.successor.ok_or_else(|| RuntimeError::Internal {
                        message: format!("the ending `{}` names no successor", ended.edge),
                        source: None,
                    })?;
                    let replaced = Replaced {
                        id: ended.id.0,
                        edge_id: ended.edge.0,
                        undermined: ended.undermined.into(),
                    };
                    (id, Some(replaced))
                }
                Asserted::NearDuplicates(near) => {
                    return Ok(AssertOutcome::NearDuplicate {
                        database,
                        actor,
                        run_id,
                        near_duplicates: self.near_duplicates(near.beliefs, doing).await?,
                        near_duplicates_more: near.more,
                    });
                }
            };
            Ok(AssertOutcome::Written {
                database,
                actor,
                run_id,
                id: id.0,
                replaced,
            })
        })
        .await
    }

    /// The rows of `near`, which the ledger found visible to the session's actor.
    async fn near_duplicates(
        &self,
        near: Vec<NearDuplicate>,
        doing: &str,
    ) -> Result<Vec<NearDuplicateRow>, RuntimeError> {
        let db = self.database();
        let reader = db.snapshot(doing).await?;
        let actor = ActorId::new(db.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let ids: Vec<MemId> = near.iter().map(|b| b.id.clone()).collect();
        let rows = reads::belief_rows(&scope, &ids)
            .await
            .map_err(|e| db.read_error(e, doing))?;
        Ok(rows
            .into_iter()
            .zip(near)
            .map(|(belief, near)| NearDuplicateRow {
                belief,
                similarity: near.similarity,
                retracted: near.retracted.map(Into::into),
            })
            .collect())
    }

    /// Ends a belief, with or without a successor.
    pub async fn end(&self, opts: EndOpts) -> Result<EndOutcome, RuntimeError> {
        let doing = "ending a belief";
        self.logged("end", self.run_id(), async {
            let embeds = opts.successor.is_some();
            let req = EndRequest {
                id: MemId::new(opts.id),
                successor: opts.successor.map(Draft::from),
                effective_at: opts.effective_at,
                same_claim: opts.same_claim,
                reason: opts.reason,
                max_tier: opts.max_entrenchment,
            };
            let req = End::new(self.class(), req)?;
            // Without a successor there is no text, and so no need of the model.
            let ledger = if embeds {
                self.embedding_ledger(doing).await?
            } else {
                Arc::new(self.ledger(doing).await?)
            };
            let ctx = self.context(opts.source);
            let ended = req.run(&*ledger, &ctx).await.map_err(|e| {
                self.epistemic(e, doing)
                    .with_field_renamed("visibility", "successor.visibility")
                    .with_field_renamed("evidence", "successor.evidence")
                    .with_field_renamed("confidence", "successor.confidence")
                    .with_field_renamed("valid_to", "successor.valid_to")
            })?;
            Ok(end_outcome(self.stamp(), ended))
        })
        .await
    }

    /// Makes an ending, a rests-on or a contradiction stop counting.
    pub async fn withdraw(&self, opts: WithdrawOpts) -> Result<WithdrawOutcome, RuntimeError> {
        let doing = "withdrawing";
        self.logged("withdraw", self.run_id(), async {
            let req = Withdraw::new(opts.id, opts.reason)?;
            // A belief that is restored is embedded again.
            let ledger = self.embedding_ledger(doing).await?;
            let ctx = self.context(opts.source);
            let withdrawn = req
                .run(&*ledger, &ctx)
                .await
                .map_err(|e| self.epistemic(e, doing))?;
            Ok(withdraw_outcome(self.stamp(), withdrawn))
        })
        .await
    }

    /// Opens an anomaly over claims that cannot all hold.
    pub async fn contest(&self, opts: ContestOpts) -> Result<ContestOutcome, RuntimeError> {
        let doing = "contesting";
        self.logged("contest", self.run_id(), async {
            let req = Contest::new(mem_ids(opts.claims))?;
            let ledger = self.ledger(doing).await?;
            let ctx = self.context(opts.source);
            let contested = req
                .run(&ledger, &ctx)
                .await
                .map_err(|e| self.epistemic(e, doing))?;
            let (database, actor, run_id) = self.stamp();
            Ok(ContestOutcome {
                database,
                actor,
                run_id,
                anomaly: contested.anomaly.0,
                edge_id: contested.edge.0,
            })
        })
        .await
    }

    /// Records that a belief rests on assumptions.
    pub async fn rests_on(&self, opts: RestsOnOpts) -> Result<RestsOnOutcome, RuntimeError> {
        let doing = "recording rests_on";
        self.logged("rests_on", self.run_id(), async {
            let req = RestsOn::new(MemId::new(opts.resting), mem_ids(opts.assumptions))?;
            let resting = req.resting().0.clone();
            let ledger = self.ledger(doing).await?;
            let ctx = self.context(opts.source);
            let edges = req
                .run(&ledger, &ctx)
                .await
                .map_err(|e| self.epistemic(e, doing))?;
            let (database, actor, run_id) = self.stamp();
            Ok(RestsOnOutcome {
                database,
                actor,
                run_id,
                resting,
                edges: edges
                    .into_iter()
                    .map(|(assumption, edge)| RestsOnEdge {
                        edge_id: edge.0,
                        assumption: assumption.0,
                    })
                    .collect(),
            })
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::runtime_at;
    use crate::{GeckoConfig, Surface};
    use serde_json::json;

    fn stamp() -> Stamp {
        ("d".into(), "system".into(), "r".into())
    }

    fn ended(undermined: Result<UnderminedBeliefs, String>) -> Ended {
        Ended {
            id: MemId::new("mem/bel/x"),
            edge: EdgeId("mem/edge/e".into()),
            successor: Some(MemId::new("mem/bel/y")),
            effective_at: None,
            undermined,
        }
    }

    /// catches: an ending that committed reported as if nothing was undermined, or as an
    /// error, because the read after it failed.
    #[test]
    fn a_failed_read_after_the_commit_is_a_note() {
        let outcome = end_outcome(stamp(), ended(Err("lost".into())));
        let json = serde_json::to_value(&outcome).unwrap();
        assert_eq!(
            json,
            json!({
                "database": "d", "actor": "system", "run_id": "r",
                "id": "mem/bel/x", "edge_id": "mem/edge/e", "successor": "mem/bel/y",
                "effective_at": null,
                "undermined": null, "undermined_more": false, "undermined_error": "lost",
            })
        );
    }

    /// catches: a renamed or nested field of a write's reply, which clients read by name.
    #[test]
    fn outcomes_have_the_shape_the_surfaces_promise() {
        let undermined = || {
            Ok(UnderminedBeliefs {
                beliefs: vec![(MemId::new("mem/bel/z"), Undermined::Refuted)],
                more: true,
            })
        };
        let listed = json!([{ "id": "mem/bel/z", "undermined": "refuted" }]);

        let end = serde_json::to_value(end_outcome(stamp(), ended(undermined()))).unwrap();
        assert_eq!(end["undermined"], listed);
        assert_eq!(end["undermined_more"], true);
        assert!(end.get("undermined_error").is_none(), "{end}");

        let withdrawn = Withdrawn {
            edge: EdgeId("mem/edge/e".into()),
            kind: WithdrawnKind::RestsOn,
            restored: Some(MemId::new("mem/bel/x")),
            ended_successor: Some((MemId::new("mem/bel/y"), EdgeId("mem/edge/f".into()))),
            undermined: undermined(),
        };
        assert_eq!(
            serde_json::to_value(withdraw_outcome(stamp(), withdrawn)).unwrap(),
            json!({
                "database": "d", "actor": "system", "run_id": "r",
                "edge_id": "mem/edge/e", "kind": "rests-on", "restored": "mem/bel/x",
                "ended_successor": { "id": "mem/bel/y", "edge_id": "mem/edge/f" },
                "undermined": listed, "undermined_more": true,
            })
        );

        let (database, actor, run_id) = stamp();
        let written = AssertOutcome::Written {
            database,
            actor,
            run_id,
            id: "mem/bel/y".into(),
            replaced: Some(Replaced {
                id: "mem/bel/x".into(),
                edge_id: "mem/edge/e".into(),
                undermined: undermined().into(),
            }),
        };
        let json = serde_json::to_value(&written).unwrap();
        assert_eq!(
            json,
            json!({
                "outcome": "written",
                "database": "d", "actor": "system", "run_id": "r", "id": "mem/bel/y",
                "replaced": {
                    "id": "mem/bel/x", "edge_id": "mem/edge/e",
                    "undermined": listed, "undermined_more": true,
                },
            })
        );
        assert_eq!(
            serde_json::from_value::<AssertOutcome>(json).unwrap(),
            written
        );
    }

    fn session(surface: Surface) -> MemSession {
        runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .mem_session(surface)
    }

    fn refusal<T: std::fmt::Debug>(result: Result<T, RuntimeError>) -> (String, String) {
        match result {
            Err(RuntimeError::InvalidInput { field, message }) => (field, message),
            other => panic!("expected a refusal before anything connects, got {other:?}"),
        }
    }

    fn draft(text: &str, method: Option<Method>) -> BeliefDraft {
        BeliefDraft {
            text: text.into(),
            method,
            ..BeliefDraft::default()
        }
    }

    fn assert_of(draft: BeliefDraft) -> AssertOpts {
        AssertOpts {
            draft,
            proceed: false,
            replaces: None,
            source: ProvenanceSource::Manual,
        }
    }

    fn end_of(id: &str) -> EndOpts {
        EndOpts {
            id: id.into(),
            reason: None,
            effective_at: None,
            successor: None,
            same_claim: false,
            max_entrenchment: None,
            source: ProvenanceSource::Manual,
        }
    }

    /// catches: a surface that opens a session with another's authority. A person must say
    /// how a belief came about, and a model must not be able to.
    #[tokio::test]
    async fn each_surface_has_its_own_authority() {
        let human = Some(Method::HumanAssertion);
        for surface in [Surface::Cli, Surface::Http] {
            let s = session(surface);
            let (field, _) = refusal(s.assert(assert_of(draft("t", None))).await);
            assert_eq!(field, "method", "{surface:?}");
            let named = s.assert(assert_of(draft("t", human))).await.unwrap_err();
            assert!(
                matches!(named, RuntimeError::TypeDbUnreachable { .. }),
                "{surface:?}: {named:?}"
            );
        }
        let s = session(Surface::Mcp);
        for method in Method::ALL {
            let (field, _) = refusal(s.assert(assert_of(draft("t", Some(method)))).await);
            assert_eq!(field, "method", "{method:?}");
            let mut end = end_of("mem/bel/x");
            end.successor = Some(draft("t", Some(method)));
            assert_eq!(refusal(s.end(end).await).0, "successor.method");
        }
        let unnamed = s.assert(assert_of(draft("t", None))).await.unwrap_err();
        assert!(
            matches!(unnamed, RuntimeError::TypeDbUnreachable { .. }),
            "{unnamed:?}"
        );
    }

    /// catches: a blank id reported as a lost server, or on the wrong field.
    #[tokio::test]
    async fn a_blank_id_is_refused_before_connecting() {
        let s = session(Surface::Http);
        for (resting, assumptions, field) in [
            (" ", vec!["b".to_string()], "resting"),
            ("a", vec![String::new()], "assumptions"),
        ] {
            let opts = RestsOnOpts {
                resting: resting.into(),
                assumptions,
                source: ProvenanceSource::Manual,
            };
            assert_eq!(
                refusal(s.rests_on(opts).await),
                (field.into(), format!("{field} must not hold a blank id"))
            );
        }
        assert_eq!(refusal(s.end(end_of("")).await).0, "id");
        let withdraw = WithdrawOpts {
            id: " ".into(),
            reason: None,
            source: ProvenanceSource::Manual,
        };
        assert_eq!(refusal(s.withdraw(withdraw).await).0, "id");
    }

    /// catches: input the graph is not needed for refused only once the server answered.
    #[tokio::test]
    async fn bad_text_evidence_and_confidence_are_refused_before_connecting() {
        let s = session(Surface::Http);
        let observe = ObserveOpts {
            text: "  ".into(),
            event_time: None,
            source: ProvenanceSource::Manual,
        };
        assert_eq!(refusal(s.observe(observe).await).0, "text");

        let method = Some(Method::LlmSynthesis);
        let twice = BeliefDraft {
            evidence: vec!["a".into(), "a".into()],
            ..draft("t", method)
        };
        assert_eq!(refusal(s.assert(assert_of(twice)).await).0, "evidence");
        let certain = BeliefDraft {
            confidence: Some(1.0),
            ..draft("t", method)
        };
        assert_eq!(refusal(s.assert(assert_of(certain)).await).0, "confidence");
        let both = AssertOpts {
            proceed: true,
            replaces: Some("mem/bel/x".into()),
            ..assert_of(draft("t", method))
        };
        assert_eq!(refusal(s.assert(both).await).0, "proceed");
        let alone = EndOpts {
            same_claim: true,
            ..end_of("mem/bel/x")
        };
        assert_eq!(refusal(s.end(alone).await).0, "same_claim");
    }
}
