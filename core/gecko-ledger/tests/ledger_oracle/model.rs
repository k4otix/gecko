//! The reference model of the ledger: a plain transcription of sections 2 to 5 of
//! `verification/ledger/SPEC.md` for the operations and reads of
//! [`gecko_extension_api::ledger`]; `answers` beside it has the views. It never calls into `gecko_ledger`, so agreement
//! between the two is evidence about both.
//!
//! The model mints its own ids; a harness pairs them with the store's by the step that
//! wrote them.

use std::collections::{BTreeMap, BTreeSet};

use chrono::Duration;
use gecko_extension_api::ledger::{
    ActorClass, Audience, CallOutcome, Contested, Draft, EdgedEnd, EndRequest, Ended, Method, Tier,
    Withdrawn, WithdrawnKind,
};
use gecko_extension_api::{AnomalyId, BeliefEdge, DateTime, EdgeId, GraphValue, MemId};

pub type T = DateTime;

/// The distance at which an instant beside a boundary is probed, and the finest step
/// between two stamps.
pub const UNIT: Duration = Duration::microseconds(1);

/// The relations that an extension attaches to beliefs, each linking one to a [`CONCEPT`].
pub const RELATIONS: [&str; 2] = ["mark", "tick"];

/// The one concept an extension edge can link a belief to.
pub const CONCEPT: &str = "c1";

/// A run: what the host fixes before any of its calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Run {
    /// Tells apart two runs of one actor, which do not share pending observations.
    pub id: &'static str,
    pub actor: &'static str,
    pub class: ActorClass,
}

/// One call, with everything the host supplies to it.
#[derive(Debug, Clone, PartialEq)]
pub struct Step {
    pub run: Run,
    /// The run's own (world) time.
    pub time: T,
    /// The stamp the batch gets if it writes: above the [head](Model::head).
    pub stamp: T,
    pub op: Op,
}

/// An ingest of one candidate, which cites each of its messages.
#[derive(Debug, Clone, PartialEq)]
pub struct Ingest {
    pub text: String,
    pub messages: usize,
    pub confidence: Option<f64>,
    pub visibility: Option<Audience>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// The host executes a call of the run and holds its observation as pending.
    HostCall(CallOutcome),
    Observe,
    Ingest(Ingest),
    Assert(Draft),
    AssertWithEdges(Draft, Vec<BeliefEdge>),
    End(EndRequest),
    EndWithEdges(EdgedEnd),
    /// By edge id or anomaly id.
    Withdraw(String),
    Contest(Vec<MemId>),
    RestsOn {
        resting: MemId,
        assumptions: Vec<MemId>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reply {
    /// The id of an episode or of a pending observation.
    Observed(MemId),
    Asserted(MemId),
    Ingested {
        belief: MemId,
        episodes: Vec<MemId>,
    },
    Ended(Ended),
    Withdrawn(Withdrawn),
    Contested(Contested),
    RestsOn(Vec<(MemId, EdgeId)>),
}

/// The precondition that refused a call, one variant per row of SPEC 4's tables.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Rule {
    HostWritesObservationsOnly,
    HumanNamesAMethod,
    AgentNamesNoMethod,
    DistinctEvidence,
    ConfidenceInRange,
    EmptyWindow,
    EvidenceNotFound,
    LlmConfidenceBelowOne,
    SameClaim,
    SuccessorStartsAtEffectiveTime,
    IdNotFound,
    AboveAgentCap,
    AboveCallersCap,
    OneEndingInForce,
    EffectiveTimeInsideWindow,
    TierNeverFalls,
    VisibilityNeverNarrows,
    HumansEdge,
    DeclarerOrHuman,
    FilerOrHuman,
    AlreadyWithdrawn,
    SuccessorHasEnding,
    TwoDistinctClaims,
    ClaimsNotFound,
    DistinctAssumptions,
    RestsOnItself,
    RestingNotFound,
    AssumptionsNotFound,
    /// The edges of a request, or what it drops, are not as declared.
    UnfitEdges,
    PlayersNotFound,
    /// The form with edges says nothing of one that the ended belief has.
    EdgeLost,
    /// A plain end would replace, or a withdrawal end, a belief with an extension edge.
    ExtensionEdge,
}

/// The error kind of a refusal, with what SPEC 4.1 says it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    InvalidInput,
    NotFound {
        field: &'static str,
        /// Every id of the field that names nothing the caller can see, in its order.
        ids: Vec<MemId>,
    },
    EntrenchmentViolation,
    Refused {
        field: &'static str,
        ended: Option<HowEnded>,
    },
}

/// The ending that stands in the way of another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HowEnded {
    pub edge: EdgeId,
    /// Whether the ending has a successor, which `successor` may have to hide.
    pub superseded: bool,
    /// The successor, if the caller sees it.
    pub successor: Option<MemId>,
    /// When it takes effect, unless the belief never held.
    pub effective: Option<T>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub rule: Rule,
    pub kind: Kind,
}

impl Refusal {
    /// The `EpistemicError` variant's name and its field, if it has one.
    pub fn shape(&self) -> (&'static str, Option<&'static str>) {
        match self.kind {
            Kind::InvalidInput => ("InvalidInput", None),
            Kind::NotFound { field, .. } => ("NotFound", Some(field)),
            Kind::EntrenchmentViolation => ("EntrenchmentViolation", None),
            Kind::Refused { field, .. } => ("Refused", Some(field)),
        }
    }
}

type Outcome<R> = Result<R, Refusal>;

fn require(condition: bool, rule: Rule, kind: Kind) -> Outcome<()> {
    if condition {
        Ok(())
    } else {
        Err(Refusal { rule, kind })
    }
}

fn valid(condition: bool, rule: Rule) -> Outcome<()> {
    require(condition, rule, Kind::InvalidInput)
}

fn authority(condition: bool, rule: Rule) -> Outcome<()> {
    require(condition, rule, Kind::EntrenchmentViolation)
}

fn allowed(condition: bool, rule: Rule, field: &'static str) -> Outcome<()> {
    require(condition, rule, Kind::Refused { field, ended: None })
}

fn found(missing: Vec<MemId>, rule: Rule, field: &'static str) -> Outcome<()> {
    require(
        missing.is_empty(),
        rule,
        Kind::NotFound {
            field,
            ids: missing,
        },
    )
}

fn distinct(ids: &[MemId]) -> bool {
    ids.iter().collect::<BTreeSet<_>>().len() == ids.len()
}

#[derive(Debug, Clone, PartialEq)]
pub struct Belief {
    pub text: String,
    pub confidence: Option<f64>,
    pub owner: &'static str,
    pub visibility: Audience,
    pub method: Method,
    pub valid_from: T,
    pub valid_to: Option<T>,
    pub created: T,
    pub evidence: Vec<MemId>,
    /// The relations of its extension edges.
    pub relations: BTreeSet<String>,
}

impl Belief {
    fn window(&self, t: T) -> bool {
        self.valid_from <= t && self.valid_to.is_none_or(|end| t < end)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Observation {
    pub owner: &'static str,
    pub outcome: CallOutcome,
    /// The run that still holds it; `None` once a batch has stored it.
    pub pending_in: Option<&'static str>,
}

/// A withdrawable edge.
#[derive(Debug, Clone, PartialEq)]
pub struct Edge {
    pub id: EdgeId,
    pub link: Link,
    pub actor: &'static str,
    pub class: ActorClass,
    /// The [id](Run::id) of the run that wrote it.
    pub run: &'static str,
    /// Why, for an ending whose request says so.
    pub reason: Option<String>,
    pub created: T,
    pub withdrawn: Option<Withdrawal>,
}

/// Who withdrew an edge, and when.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Withdrawal {
    pub at: T,
    pub actor: &'static str,
    pub run: &'static str,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Link {
    Ending {
        ended: MemId,
        successor: Option<MemId>,
        effective: Option<T>,
        same_claim: bool,
    },
    RestsOn {
        resting: MemId,
        assumption: MemId,
    },
    Contradiction {
        anomaly: AnomalyId,
        claims: Vec<MemId>,
    },
}

impl Edge {
    /// In force at recorded time `c`, or by all that is recorded when `c` is `None`.
    pub fn in_force(&self, c: Option<T>) -> bool {
        match c {
            None => self.withdrawn.is_none(),
            Some(c) => self.created <= c && self.withdrawn.is_none_or(|w| c < w.at),
        }
    }
}

/// The instants at which a read can change its answer, each with one [`UNIT`] before and
/// after.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Boundaries {
    /// Window bounds and effective times.
    pub world: BTreeSet<T>,
    /// The stamps of beliefs, edges and withdrawals.
    pub recorded: BTreeSet<T>,
}

impl Boundaries {
    /// Both axes together: a read that compared a time with the wrong axis differs at
    /// one of these.
    pub fn all(&self) -> BTreeSet<T> {
        self.world.union(&self.recorded).copied().collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Episode {
    pub owner: &'static str,
    pub visibility: Audience,
}

impl Episode {
    pub fn seen_by(&self, actor: &str) -> bool {
        self.visibility == Audience::Team || self.owner == actor
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Model {
    pub head: Option<T>,
    pub beliefs: BTreeMap<MemId, Belief>,
    pub episodes: BTreeMap<MemId, Episode>,
    pub observations: BTreeMap<MemId, Observation>,
    /// In the order written.
    pub edges: Vec<Edge>,
}

// ── operations ───────────────────────────────────────────────────────────────

impl Model {
    /// Applies one call. A refused one changes nothing.
    ///
    /// Panics when a batch that moves the head is stamped at or below it: the driver's
    /// clock is wrong, and no answer would mean anything.
    pub fn apply(&mut self, step: &Step) -> Outcome<Reply> {
        let host = step.run.class == ActorClass::Host;
        valid(
            !host || matches!(step.op, Op::HostCall(_)),
            Rule::HostWritesObservationsOnly,
        )?;
        match &step.op {
            Op::HostCall(outcome) => {
                let id = MemId::new(format!("o{:03}", self.observations.len()));
                let observation = Observation {
                    owner: step.run.actor,
                    outcome: *outcome,
                    pending_in: Some(step.run.id),
                };
                self.observations.insert(id.clone(), observation);
                Ok(Reply::Observed(id))
            }
            Op::Observe => Ok(Reply::Observed(self.write_episode(step, Audience::Private))),
            Op::Ingest(ingest) => Ok(self.ingest(step, ingest)),
            Op::Assert(draft) => self.assert(step, draft, &[]).map(Reply::Asserted),
            Op::AssertWithEdges(draft, edges) => {
                valid(!edges.is_empty() && fitting(edges), Rule::UnfitEdges)?;
                self.assert(step, draft, edges).map(Reply::Asserted)
            }
            Op::End(request) => self.end(step, request, None).map(Reply::Ended),
            Op::EndWithEdges(request) => {
                let dropped = &request.dropped;
                let known = |r: &String| RELATIONS.contains(&r.as_str());
                let written = |r: &String| request.written.iter().any(|e| e.relation == *r);
                valid(
                    request.end.successor.is_some()
                        && fitting(&request.written)
                        && dropped.iter().all(|r| known(r) && !written(r))
                        && dropped.iter().collect::<BTreeSet<_>>().len() == dropped.len(),
                    Rule::UnfitEdges,
                )?;
                let ended = self.end(step, &request.end, Some(request));
                ended.map(Reply::Ended)
            }
            Op::Withdraw(id) => self.withdraw(step, id).map(Reply::Withdrawn),
            Op::Contest(claims) => self.contest(step, claims).map(Reply::Contested),
            Op::RestsOn {
                resting,
                assumptions,
            } => self
                .rests_on(step, resting, assumptions)
                .map(Reply::RestsOn),
        }
    }

    /// SPEC 4.11, for a candidate like nothing there is.
    fn ingest(&mut self, step: &Step, ingest: &Ingest) -> Reply {
        let visibility = ingest.visibility.unwrap_or(Audience::Private);
        self.move_head(step.stamp);
        let episodes: Vec<MemId> = (0..ingest.messages)
            .map(|_| self.write_episode(step, visibility))
            .collect();
        let draft = Draft {
            text: ingest.text.clone(),
            confidence: ingest.confidence,
            evidence: episodes.clone(),
            ..Draft::default()
        };
        let window = (step.time, None);
        let belief = self.write_belief(step, &draft, Method::LlmSynthesis, visibility, window, &[]);
        Reply::Ingested { belief, episodes }
    }

    fn write_episode(&mut self, step: &Step, visibility: Audience) -> MemId {
        let id = MemId::new(format!("e{:03}", self.episodes.len()));
        let owner = step.run.actor;
        self.episodes
            .insert(id.clone(), Episode { owner, visibility });
        id
    }

    /// SPEC 4.5. A plain assert has no `edges`.
    fn assert(&mut self, step: &Step, draft: &Draft, edges: &[BeliefEdge]) -> Outcome<MemId> {
        check_draft(step.run.class, draft, step.time)?;
        let method = self.check_evidence(step.run, draft)?;
        check_players(edges)?;
        self.move_head(step.stamp);
        Ok(self.write_belief(
            step,
            draft,
            method,
            draft.visibility.unwrap_or(Audience::Private),
            (draft.valid_from.unwrap_or(step.time), draft.valid_to),
            edges,
        ))
    }

    /// SPEC 4.6. `edged` is the whole request of the form with extension edges.
    fn end(
        &mut self,
        step: &Step,
        request: &EndRequest,
        edged: Option<&EdgedEnd>,
    ) -> Outcome<Ended> {
        let EndRequest {
            id,
            successor,
            effective_at,
            same_claim,
            reason: _,
            max_tier,
        } = request;
        let written = edged.map_or(&[][..], |edged| &edged.written);
        let dropped = edged.map_or(&[][..], |edged| &edged.dropped);
        let keeps_assumptions = *same_claim || edged.is_some_and(|edged| edged.keep_assumptions);
        let default_start = effective_at.unwrap_or(step.time);
        valid(
            !same_claim || (successor.is_some() && effective_at.is_none()),
            Rule::SameClaim,
        )?;
        if let Some(draft) = successor {
            valid(
                effective_at.is_none()
                    || draft.valid_from.is_none()
                    || draft.valid_from == *effective_at,
                Rule::SuccessorStartsAtEffectiveTime,
            )?;
            check_draft(step.run.class, draft, default_start)?;
        }

        found(self.unseen_beliefs(step.run, [id]), Rule::IdNotFound, "id")?;
        let old = self.beliefs[id].clone();
        let tier = old.method.tier();
        self.check_cap(step.run, id)?;
        authority(
            max_tier.is_none_or(|cap| tier <= cap),
            Rule::AboveCallersCap,
        )?;
        if let Some((edge, ending)) = self.ending(id, None) {
            let ended = HowEnded {
                edge: edge.clone(),
                superseded: ending.successor.is_some(),
                successor: ending
                    .successor
                    .filter(|s| self.sees_belief(step.run.actor, s))
                    .cloned(),
                effective: ending.effective,
            };
            return Err(Refusal {
                rule: Rule::OneEndingInForce,
                kind: Kind::Refused {
                    field: "id",
                    ended: Some(ended),
                },
            });
        }
        allowed(
            effective_at.is_none_or(|at| old.window(at)),
            Rule::EffectiveTimeInsideWindow,
            "effective_at",
        )?;

        let mut replacement = None;
        if let Some(draft) = successor {
            let method = self.check_evidence(step.run, draft)?;
            authority(method.tier() >= tier, Rule::TierNeverFalls)?;
            let visibility = draft.visibility.unwrap_or(old.visibility);
            allowed(
                old.visibility != Audience::Team || visibility != Audience::Private,
                Rule::VisibilityNeverNarrows,
                "visibility",
            )?;
            allowed(
                old.relations
                    .iter()
                    .all(|r| dropped.contains(r) || written.iter().any(|e| e.relation == *r)),
                if edged.is_some() {
                    Rule::EdgeLost
                } else {
                    Rule::ExtensionEdge
                },
                "id",
            )?;
            check_players(written)?;
            let window = match (draft.valid_from, draft.valid_to, effective_at) {
                (None, None, None) => (old.valid_from, old.valid_to),
                (None, None, Some(at)) => (*at, None),
                (from, to, _) => (from.unwrap_or(default_start), to),
            };
            replacement = Some((draft, method, visibility, window));
        }

        self.move_head(step.stamp);
        let successor = replacement.map(|(draft, method, visibility, window)| {
            self.write_belief(step, draft, method, visibility, window, written)
        });
        let effective = effective_at.filter(|at| *at != old.valid_from);
        let edge = self.write_edge(
            step,
            Link::Ending {
                ended: id.clone(),
                successor: successor.clone(),
                effective,
                same_claim: *same_claim,
            },
        );
        if let (true, Some(successor)) = (keeps_assumptions, &successor) {
            let kept: Vec<MemId> = self
                .assumptions(id)
                .into_iter()
                .filter(|a| self.sees_item(step.run, a))
                .collect();
            for assumption in kept {
                let resting = successor.clone();
                self.write_edge(
                    step,
                    Link::RestsOn {
                        resting,
                        assumption,
                    },
                );
            }
        }
        Ok(Ended {
            id: id.clone(),
            edge,
            successor,
            effective_at: effective,
            undermined: Ok(self.left_undermined(step, id)),
        })
    }

    /// SPEC 4.7.
    fn withdraw(&mut self, step: &Step, id: &str) -> Outcome<Withdrawn> {
        let run = step.run;
        let named = self.edges.iter().position(|e| {
            e.id.as_str() == id
                || matches!(&e.link, Link::Contradiction { anomaly, .. } if anomaly.as_str() == id)
        });
        let Some(at) = named.filter(|&at| self.sees_link(run, &self.edges[at].link)) else {
            return Err(Refusal {
                rule: Rule::IdNotFound,
                kind: Kind::NotFound {
                    field: "id",
                    ids: vec![MemId::new(id)],
                },
            });
        };
        let edge = self.edges[at].clone();
        let agent = run.class == ActorClass::Agent;
        authority(!agent || edge.class != ActorClass::Human, Rule::HumansEdge)?;
        match &edge.link {
            Link::Ending {
                ended, successor, ..
            } => {
                for belief in std::iter::once(ended).chain(successor) {
                    self.check_cap(run, belief)?;
                }
            }
            Link::RestsOn { resting, .. } => {
                self.check_cap(run, resting)?;
                authority(!agent || edge.actor == run.actor, Rule::DeclarerOrHuman)?;
            }
            Link::Contradiction { .. } => {
                authority(!agent || edge.actor == run.actor, Rule::FilerOrHuman)?;
            }
        }
        allowed(edge.withdrawn.is_none(), Rule::AlreadyWithdrawn, "id")?;
        let (kind, restored, successor) = match edge.link {
            Link::Ending {
                ended, successor, ..
            } => (WithdrawnKind::Ending, Some(ended), successor),
            Link::RestsOn { .. } => (WithdrawnKind::RestsOn, None, None),
            Link::Contradiction { .. } => (WithdrawnKind::Contradiction, None, None),
        };
        if let Some(successor) = &successor {
            allowed(
                self.ending(successor, None).is_none(),
                Rule::SuccessorHasEnding,
                "id",
            )?;
            allowed(
                self.beliefs[successor].relations.is_empty(),
                Rule::ExtensionEdge,
                "id",
            )?;
        }

        self.move_head(step.stamp);
        self.edges[at].withdrawn = Some(Withdrawal {
            at: step.stamp,
            actor: run.actor,
            run: run.id,
        });
        let ended_successor = successor.map(|successor| {
            let ending = Link::Ending {
                ended: successor.clone(),
                successor: None,
                effective: None,
                same_claim: false,
            };
            (successor, self.write_edge(step, ending))
        });
        let undermined = ended_successor
            .as_ref()
            .map(|(b, _)| self.left_undermined(step, b));
        Ok(Withdrawn {
            edge: edge.id,
            kind,
            restored,
            ended_successor,
            undermined: Ok(undermined.unwrap_or_default()),
        })
    }

    /// SPEC 4.8.
    fn contest(&mut self, step: &Step, claims: &[MemId]) -> Outcome<Contested> {
        valid(
            claims.len() >= 2 && distinct(claims),
            Rule::TwoDistinctClaims,
        )?;
        found(
            self.unseen_beliefs(step.run, claims),
            Rule::ClaimsNotFound,
            "claims",
        )?;
        self.move_head(step.stamp);
        let anomaly = AnomalyId::new(format!("a{:03}", self.edges.len()));
        let edge = self.write_edge(
            step,
            Link::Contradiction {
                anomaly: anomaly.clone(),
                claims: claims.to_vec(),
            },
        );
        Ok(Contested { anomaly, edge })
    }

    /// SPEC 4.9.
    fn rests_on(
        &mut self,
        step: &Step,
        resting: &MemId,
        assumptions: &[MemId],
    ) -> Outcome<Vec<(MemId, EdgeId)>> {
        valid(
            !assumptions.is_empty() && distinct(assumptions),
            Rule::DistinctAssumptions,
        )?;
        valid(!assumptions.contains(resting), Rule::RestsOnItself)?;
        found(
            self.unseen_beliefs(step.run, [resting]),
            Rule::RestingNotFound,
            "resting",
        )?;
        found(
            self.unseen_items(step.run, assumptions),
            Rule::AssumptionsNotFound,
            "assumptions",
        )?;
        self.check_cap(step.run, resting)?;

        let declared = self.assumptions(resting);
        let new: Vec<MemId> = assumptions
            .iter()
            .filter(|a| !declared.contains(*a))
            .cloned()
            .collect();
        if !new.is_empty() {
            self.move_head(step.stamp);
            self.store_observations(&new);
        }
        for assumption in new {
            let resting = resting.clone();
            self.write_edge(
                step,
                Link::RestsOn {
                    resting,
                    assumption,
                },
            );
        }
        Ok(assumptions
            .iter()
            .map(|a| {
                let edge = self.edges.iter().find(|e| {
                    e.in_force(None)
                        && matches!(&e.link, Link::RestsOn { resting: r, assumption }
                            if r == resting && assumption == a)
                });
                (a.clone(), edge.expect("each pair is in force").id.clone())
            })
            .collect())
    }

    /// B1 and B2, and the method the belief gets.
    fn check_evidence(&self, run: Run, draft: &Draft) -> Outcome<Method> {
        found(
            self.unseen_items(run, &draft.evidence),
            Rule::EvidenceNotFound,
            "evidence",
        )?;
        let cites_ok = draft.evidence.iter().any(|id| {
            self.observations
                .get(id)
                .is_some_and(|o| o.outcome == CallOutcome::Ok)
        });
        let method = draft.method.unwrap_or(if cites_ok {
            Method::ExternalTool
        } else {
            Method::LlmSynthesis
        });
        allowed(
            method != Method::LlmSynthesis || draft.confidence.is_none_or(|c| c < 1.0),
            Rule::LlmConfidenceBelowOne,
            "confidence",
        )?;
        Ok(method)
    }

    fn check_cap(&self, run: Run, belief: &MemId) -> Outcome<()> {
        let tier = self.beliefs[belief].method.tier();
        authority(
            run.class != ActorClass::Agent || tier <= Tier::ToolDerived,
            Rule::AboveAgentCap,
        )
    }

    fn move_head(&mut self, stamp: T) {
        assert!(
            self.head.is_none_or(|head| head < stamp),
            "stamp {stamp} is not above the head {:?}",
            self.head
        );
        self.head = Some(stamp);
    }

    fn write_belief(
        &mut self,
        step: &Step,
        draft: &Draft,
        method: Method,
        visibility: Audience,
        (valid_from, valid_to): (T, Option<T>),
        edges: &[BeliefEdge],
    ) -> MemId {
        let id = MemId::new(format!("b{:03}", self.beliefs.len()));
        self.store_observations(&draft.evidence);
        self.beliefs.insert(
            id.clone(),
            Belief {
                text: draft.text.clone(),
                confidence: draft.confidence,
                owner: step.run.actor,
                visibility,
                method,
                valid_from,
                valid_to,
                created: step.stamp,
                evidence: draft.evidence.clone(),
                relations: edges.iter().map(|e| e.relation.clone()).collect(),
            },
        );
        id
    }

    fn write_edge(&mut self, step: &Step, link: Link) -> EdgeId {
        let id = EdgeId::new(format!("x{:03}", self.edges.len()));
        let reason = match (&step.op, &link) {
            (
                Op::End(request) | Op::EndWithEdges(EdgedEnd { end: request, .. }),
                Link::Ending { .. },
            ) => request.reason.clone(),
            _ => None,
        };
        self.edges.push(Edge {
            id: id.clone(),
            link,
            actor: step.run.actor,
            class: step.run.class,
            run: step.run.id,
            reason,
            created: step.stamp,
            withdrawn: None,
        });
        id
    }

    fn store_observations(&mut self, cited: &[MemId]) {
        for id in cited {
            if let Some(observation) = self.observations.get_mut(id) {
                observation.pending_in = None;
            }
        }
    }
}

/// Whether each of `edges` is of a declared relation. The generator gets the rest of an edge
/// right.
fn fitting(edges: &[BeliefEdge]) -> bool {
    edges
        .iter()
        .all(|e| RELATIONS.contains(&e.relation.as_str()))
}

/// Requires every node that `edges` link to exist.
fn check_players(edges: &[BeliefEdge]) -> Outcome<()> {
    let mut missing: Vec<MemId> = Vec::new();
    for (_, key) in edges.iter().flat_map(|e| &e.players) {
        let GraphValue::String(key) = key else {
            unreachable!("concepts are named by text")
        };
        if key != CONCEPT && !missing.iter().any(|id| id.as_str() == key) {
            missing.push(MemId::new(key));
        }
    }
    found(missing, Rule::PlayersNotFound, "edges")
}

/// D1 to D5.
fn check_draft(class: ActorClass, draft: &Draft, default_start: T) -> Outcome<()> {
    let human = class == ActorClass::Human;
    valid(!human || draft.method.is_some(), Rule::HumanNamesAMethod)?;
    valid(human || draft.method.is_none(), Rule::AgentNamesNoMethod)?;
    valid(distinct(&draft.evidence), Rule::DistinctEvidence)?;
    valid(
        draft.confidence.is_none_or(|c| (0.0..=1.0).contains(&c)),
        Rule::ConfidenceInRange,
    )?;
    let start = draft.valid_from.unwrap_or(default_start);
    valid(
        draft.valid_to.is_none_or(|end| start < end),
        Rule::EmptyWindow,
    )
}

// ── visibility (SPEC 3.3) ────────────────────────────────────────────────────

impl Model {
    pub fn sees_belief(&self, actor: &str, id: &MemId) -> bool {
        self.beliefs
            .get(id)
            .is_some_and(|b| b.visibility == Audience::Team || b.owner == actor)
    }

    /// Whether `run` may cite `id`: a visible belief or episode, or its actor's own
    /// observation, stored or pending in this very run.
    pub fn sees_item(&self, run: Run, id: &MemId) -> bool {
        self.sees_belief(run.actor, id)
            || self.episodes.get(id).is_some_and(|e| e.seen_by(run.actor))
            || self.observations.get(id).is_some_and(|o| {
                o.owner == run.actor && o.pending_in.is_none_or(|holder| holder == run.id)
            })
    }

    fn sees_link(&self, run: Run, link: &Link) -> bool {
        match link {
            Link::Ending {
                ended, successor, ..
            } => std::iter::once(ended)
                .chain(successor)
                .all(|b| self.sees_belief(run.actor, b)),
            Link::RestsOn {
                resting,
                assumption,
            } => self.sees_belief(run.actor, resting) && self.sees_item(run, assumption),
            Link::Contradiction { claims, .. } => {
                let visible = claims.iter().filter(|c| self.sees_belief(run.actor, c));
                visible.count() >= 2
            }
        }
    }

    fn unseen_beliefs<'a>(&self, run: Run, ids: impl IntoIterator<Item = &'a MemId>) -> Vec<MemId> {
        ids.into_iter()
            .filter(|id| !self.sees_belief(run.actor, id))
            .cloned()
            .collect()
    }

    fn unseen_items(&self, run: Run, ids: &[MemId]) -> Vec<MemId> {
        ids.iter()
            .filter(|id| !self.sees_item(run, id))
            .cloned()
            .collect()
    }
}

// ── reads (SPEC 5) ───────────────────────────────────────────────────────────

pub struct Ending<'a> {
    pub successor: Option<&'a MemId>,
    pub effective: Option<T>,
    pub same_claim: bool,
}

impl Model {
    /// The ending of `b` in force at `c`, or by all that is recorded.
    pub fn ending(&self, b: &MemId, c: Option<T>) -> Option<(&EdgeId, Ending<'_>)> {
        self.edges.iter().find_map(|e| match &e.link {
            Link::Ending {
                ended,
                successor,
                effective,
                same_claim,
            } if ended == b && e.in_force(c) => Some((
                &e.id,
                Ending {
                    successor: successor.as_ref(),
                    effective: *effective,
                    same_claim: *same_claim,
                },
            )),
            _ => None,
        })
    }

    fn stands(&self, b: &MemId, t: T, c: Option<T>) -> bool {
        self.beliefs[b].window(t)
            && self
                .ending(b, c)
                .is_none_or(|(_, ending)| ending.effective.is_some_and(|e| t < e))
    }

    /// Whether a person ended belief `b` as never having held, and did not only reword it.
    pub fn retracted_by_person(&self, b: &MemId) -> bool {
        self.ending(b, None).is_some_and(|(edge, ending)| {
            let class = self.edges.iter().find(|e| e.id == *edge).map(|e| e.class);
            class == Some(ActorClass::Human) && ending.effective.is_none() && !ending.same_claim
        })
    }

    /// The beliefs whose embedding the operations leave in place (SPEC 4.6, 4.7).
    pub fn embedded(&self) -> BTreeSet<MemId> {
        let kept = |b: &&MemId| match self.ending(b, None) {
            Some((_, ending)) => ending.effective.is_some() || self.retracted_by_person(b),
            None => true,
        };
        self.beliefs.keys().filter(kept).cloned().collect()
    }

    /// The beliefs that have an embedding after a rebuild at `now`: those that hold or may
    /// hold later, and those that a person retracted.
    pub fn embedded_by_rebuild(&self, now: T) -> BTreeSet<MemId> {
        let wanted = |b: &&MemId| {
            let ending = self.ending(b, None).map(|(_, ending)| ending.effective);
            let last = match ending {
                Some(None) => return self.retracted_by_person(b),
                Some(Some(effective)) => Some(effective),
                None => None,
            };
            let ends = [self.beliefs[*b].valid_to, last];
            ends.into_iter().flatten().all(|end| now < end)
        };
        self.beliefs.keys().filter(wanted).cloned().collect()
    }

    /// Whether belief `b` holds at world time `t`, by all that is recorded.
    pub fn holds(&self, b: &MemId, t: T) -> bool {
        self.stands(b, t, None)
    }

    /// Whether belief `b` held at world time `t`, by what was recorded up to `c`.
    pub fn held(&self, b: &MemId, t: T, c: T) -> bool {
        self.beliefs[b].created <= c && self.stands(b, t, Some(c))
    }

    /// The beliefs `reader` sees that hold at `t`.
    pub fn believed_at(&self, reader: &str, t: T) -> BTreeSet<MemId> {
        self.seen(reader, |b| self.holds(b, t))
    }

    /// The beliefs `reader` sees that held at `t`, by what was recorded up to `c`.
    pub fn believed_as_of(&self, reader: &str, t: T, c: T) -> BTreeSet<MemId> {
        self.seen(reader, |b| self.held(b, t, c))
    }

    fn seen(&self, reader: &str, keep: impl Fn(&MemId) -> bool) -> BTreeSet<MemId> {
        self.beliefs
            .keys()
            .filter(|b| self.sees_belief(reader, b) && keep(b))
            .cloned()
            .collect()
    }

    /// What `b` assumes, by the rests-on edges in force.
    pub fn assumptions(&self, b: &MemId) -> BTreeSet<MemId> {
        self.edges
            .iter()
            .filter(|e| e.in_force(None))
            .filter_map(|e| match &e.link {
                Link::RestsOn {
                    resting,
                    assumption,
                } if resting == b => Some(assumption.clone()),
                _ => None,
            })
            .collect()
    }

    /// The answer of the blast-radius read of `root` for `reader` (SPEC 5.4).
    pub fn blast_radius(&self, reader: &str, root: &MemId, now: T) -> Outcome<BTreeSet<MemId>> {
        let missing = Vec::from_iter((!self.sees_belief(reader, root)).then(|| root.clone()));
        found(missing, Rule::IdNotFound, "id")?;
        let mut blast = BTreeSet::new();
        let mut open = self.hop(root);
        while let Some(next) = open.pop_first() {
            if blast.insert(next.clone()) {
                open.extend(self.hop(&next));
            }
        }
        blast.remove(root);
        blast.retain(|b| self.sees_belief(reader, b) && self.holds(b, now));
        Ok(blast)
    }

    fn hop(&self, x: &MemId) -> BTreeSet<MemId> {
        let mut reached = BTreeSet::new();
        for version in self.versions(x, Direction::Earlier) {
            for d in self.depends(&version) {
                reached.extend(self.versions(&d, Direction::Later));
            }
        }
        reached
    }

    /// The beliefs that cite `x`, or rest on it by an edge in force.
    pub fn depends(&self, x: &MemId) -> BTreeSet<MemId> {
        let beliefs = self.beliefs.iter();
        beliefs
            .filter(|(d, belief)| belief.evidence.contains(x) || self.assumptions(d).contains(x))
            .map(|(d, _)| d.clone())
            .collect()
    }

    /// `x` and the beliefs that version steps reach from it.
    pub fn versions(&self, x: &MemId, direction: Direction) -> BTreeSet<MemId> {
        let mut reached = BTreeSet::from([x.clone()]);
        loop {
            let further: Vec<MemId> = self
                .edges
                .iter()
                .filter(|e| e.in_force(None))
                .filter_map(|e| match &e.link {
                    Link::Ending {
                        ended,
                        successor: Some(successor),
                        same_claim: true,
                        ..
                    } => Some(match direction {
                        Direction::Later => (ended, successor),
                        Direction::Earlier => (successor, ended),
                    }),
                    _ => None,
                })
                .filter(|(from, to)| reached.contains(*from) && !reached.contains(*to))
                .map(|(_, to)| to.clone())
                .collect();
            if further.is_empty() {
                return reached;
            }
            reached.extend(further);
        }
    }

    /// The instants worth probing in this state.
    pub fn boundaries(&self) -> Boundaries {
        let around = |t: T| [t - UNIT, t, t + UNIT];
        let mut found = Boundaries::default();
        for b in self.beliefs.values() {
            let bounds = std::iter::once(b.valid_from).chain(b.valid_to);
            found.world.extend(bounds.flat_map(around));
            found.recorded.extend(around(b.created));
        }
        for e in &self.edges {
            if let Link::Ending {
                effective: Some(at),
                ..
            } = e.link
            {
                found.world.extend(around(at));
            }
            let stamps = std::iter::once(e.created).chain(e.withdrawn.map(|w| w.at));
            found.recorded.extend(stamps.flat_map(around));
        }
        found
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Direction {
    Earlier,
    Later,
}
