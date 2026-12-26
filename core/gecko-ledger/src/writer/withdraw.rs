//! `withdraw` (SPEC 4.7).

use async_trait::async_trait;
use gecko_extension_api::ledger::{ActorClass, UnderminedBeliefs, Withdrawn, WithdrawnKind};
use gecko_extension_api::{
    ActorId, EdgeId, EpistemicError, GraphReader, MemId, MissingIds, RunContext,
};
use serde_json::Value;

use crate::embed::{Embedding, embed};
use crate::head::{self, Attempt, Batch};
use crate::items::{self, Kind};
use crate::stored::{self, StoredBelief, denied, refused, require_within_cap};
use crate::tql::end::NewEnding;
use crate::{Ledger, Result, draft, mint, row, tql};

impl Ledger {
    /// Makes an ending, a rests-on or a contradiction stop counting. `id` is that of the
    /// edge, or of the anomaly of a contradiction. Withdrawing an ending also ends the
    /// successor it named.
    pub async fn withdraw(
        &self,
        ctx: &RunContext,
        id: &str,
        reason: Option<&str>,
    ) -> Result<Withdrawn> {
        draft::require_writer(ctx)?;
        let mut call = Withdraw {
            ctx,
            id: id.into(),
            reason,
            successor_edge: mint("mem/edge").0.into(),
            embedding: None,
        };
        if let Some(embedder) = &self.embedder {
            // A refused call must not pay for an embedding, nor one that brings back a
            // belief whose pair is still there.
            let snapshot = self.store.snapshot().await?;
            let restored = call.check(&*snapshot).await?.restored;
            drop(snapshot);
            if let Some(belief) = restored
                && belief.model.as_deref() != Some(embedder.model_id())
            {
                call.embedding = embed(Some(embedder), &belief.text).await;
            }
        }
        let mut withdrawn = head::commit(&*self.store, &call).await?;
        if let Some((successor, _)) = &withdrawn.ended_successor {
            withdrawn.undermined = self.undermined_by(ctx, successor).await;
        }
        Ok(withdrawn)
    }
}

/// One call of `withdraw`.
struct Withdraw<'a> {
    ctx: &'a RunContext,
    /// What the caller named: an edge or an anomaly.
    id: MemId,
    reason: Option<&'a str>,
    /// The id of the ending of the successor, if there is one to end.
    successor_edge: EdgeId,
    /// The pair of the belief brought back, if it needs one.
    embedding: Option<Embedding>,
}

/// An edge that passed every check.
struct Withdrawable {
    edge: Edge,
    /// The belief that its withdrawal brings back.
    restored: Option<StoredBelief>,
}

impl Withdraw<'_> {
    /// Checks 2 to 9.
    async fn check(&self, snapshot: &dyn GraphReader) -> Result<Withdrawable> {
        let ctx = self.ctx;
        let found = tql::end::edge_read(self.id.as_str()).run(snapshot).await?;
        let not_found = || items::not_found("id", Kind::EDGE, MissingIds::one(self.id.clone()));
        let edge = Edge::from_doc(found.first().ok_or_else(not_found)?)?;
        if !edge.is_seen_by(snapshot, &ctx.actor).await? {
            return Err(not_found());
        }

        let changed = stored::read(snapshot, &ctx.actor, &edge.changes()).await?;
        if ctx.class == ActorClass::Agent {
            edge.require_agents(ctx, &changed)?;
        }
        if edge.withdrawn {
            return Err(refused(
                "id",
                format!("the edge `{}` is already withdrawn", edge.id),
            ));
        }
        let Link::Ending { ended, successor } = &edge.link else {
            return Ok(Withdrawable {
                edge,
                restored: None,
            });
        };
        let mut restored = None;
        for belief in changed {
            if belief.id == *ended {
                restored = Some(belief);
            } else if Some(&belief.id) == successor.as_ref() {
                require_endable(&belief)?;
            }
        }
        Ok(Withdrawable { edge, restored })
    }
}

/// Checks 8 and 9, of the successor that ends with the withdrawal.
fn require_endable(successor: &StoredBelief) -> Result<()> {
    let id = &successor.id;
    if let Some(ending) = &successor.ending {
        return Err(refused(
            "id",
            format!(
                "the successor `{id}` has the ending `{}` in force, which must be withdrawn first",
                ending.edge
            ),
        ));
    }
    if !successor.extension_relations.is_empty() {
        return Err(refused(
            "id",
            format!("the successor `{id}` carries an extension's edge, which its end would lose"),
        ));
    }
    Ok(())
}

#[async_trait]
impl Attempt for Withdraw<'_> {
    type Reply = Withdrawn;

    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<Withdrawn>> {
        let ctx = self.ctx;
        let Withdrawable { edge, .. } = self.check(snapshot).await?;
        let mut ops = tql::run::ensure_ops(ctx);
        ops.push(tql::end::withdrawal_op(ctx, &edge.id, self.reason));
        let kind = edge.link.kind();
        let (mut restored, mut ended_successor) = (None, None);
        if let Link::Ending { ended, successor } = edge.link {
            if let Some(successor) = successor {
                let ending = NewEnding {
                    edge: &self.successor_edge,
                    ended: &successor,
                    successor: None,
                    effective_at: None,
                    same_claim: false,
                    reason: None,
                };
                ops.push(tql::end::ending_op(ctx, &ending));
                // A person who ends it has retracted it, and an agent that says it again is told.
                if ctx.class != ActorClass::Human {
                    ops.push(tql::end::remove_embedding_op(&successor));
                }
                ended_successor = Some((successor, self.successor_edge.clone()));
            }
            if let Some(embedding) = &self.embedding {
                ops.push(tql::end::restore_embedding_op(&ended, embedding));
            }
            restored = Some(ended);
        }
        Ok(Batch {
            ops,
            reply: Withdrawn {
                edge: edge.id,
                kind,
                restored,
                ended_successor,
                undermined: Ok(UnderminedBeliefs::default()),
            },
        })
    }
}

/// A stored edge that can be withdrawn.
struct Edge {
    id: EdgeId,
    /// The actor and class of the run that wrote it.
    actor: ActorId,
    class: ActorClass,
    withdrawn: bool,
    link: Link,
}

/// What an edge links.
enum Link {
    Ending {
        ended: MemId,
        successor: Option<MemId>,
    },
    RestsOn {
        resting: MemId,
        assumption: MemId,
    },
    Contradiction {
        claims: Vec<MemId>,
    },
}

impl Link {
    fn from_doc(doc: &Value) -> Result<Self> {
        let players = row::list(doc, "players")?;
        // The items in `role`, which the document names with its relation.
        let all = |role: &str| -> Result<Vec<MemId>> {
            let mut ids = Vec::new();
            for player in players {
                if row::string(player, "role")? == role {
                    ids.push(row::string(player, "id")?.into());
                }
            }
            Ok(ids)
        };
        let one = |role: &str| {
            all(role)?.pop().ok_or_else(|| {
                EpistemicError::Storage(format!("a graph document lacks a `{role}`: {doc}"))
            })
        };
        Ok(match row::parsed(doc, "kind", WithdrawnKind::from_str)? {
            WithdrawnKind::Ending => Self::Ending {
                ended: one("ending:ended")?,
                successor: all("ending:successor")?.pop(),
            },
            WithdrawnKind::RestsOn => Self::RestsOn {
                resting: one("rests-on:resting")?,
                assumption: one("rests-on:assumption")?,
            },
            WithdrawnKind::Contradiction => Self::Contradiction {
                claims: all("contradiction:claim")?,
            },
        })
    }

    fn kind(&self) -> WithdrawnKind {
        match self {
            Self::Ending { .. } => WithdrawnKind::Ending,
            Self::RestsOn { .. } => WithdrawnKind::RestsOn,
            Self::Contradiction { .. } => WithdrawnKind::Contradiction,
        }
    }
}

impl Edge {
    fn from_doc(doc: &Value) -> Result<Self> {
        Ok(Self {
            id: row::string(doc, "edge")?.into(),
            actor: row::string(doc, "actor")?.into(),
            class: row::parsed(doc, "class", ActorClass::from_str)?,
            withdrawn: !row::list(doc, "withdrawals")?.is_empty(),
            link: Link::from_doc(doc)?,
        })
    }

    /// Whether `actor` sees what the edge touches: every item of an ending or a rests-on,
    /// and two claims of a contradiction.
    async fn is_seen_by(&self, snapshot: &dyn GraphReader, actor: &ActorId) -> Result<bool> {
        let (touched, enough) = match &self.link {
            Link::Ending { ended, successor } => {
                let touched: Vec<MemId> =
                    std::iter::once(ended).chain(successor).cloned().collect();
                let all = touched.len();
                (touched, all)
            }
            Link::RestsOn {
                resting,
                assumption,
            } => (vec![resting.clone(), assumption.clone()], 2),
            Link::Contradiction { claims } => (claims.clone(), 2),
        };
        let visible = items::visible(snapshot, actor, Kind::SUPPORT, &touched).await?;
        Ok(visible.len() >= enough)
    }

    /// The beliefs whose holding or assumptions its withdrawal changes.
    fn changes(&self) -> Vec<MemId> {
        match &self.link {
            Link::Ending { ended, successor } => {
                std::iter::once(ended).chain(successor).cloned().collect()
            }
            Link::RestsOn { resting, .. } => vec![resting.clone()],
            Link::Contradiction { .. } => Vec::new(),
        }
    }

    /// Checks 3 to 6, of an agent. `changed` are the beliefs of [`Edge::changes`].
    fn require_agents(&self, ctx: &RunContext, changed: &[StoredBelief]) -> Result<()> {
        if self.class == ActorClass::Human {
            return denied(format!(
                "a human wrote the edge `{}`, and an agent cannot withdraw it",
                self.id
            ));
        }
        for belief in changed {
            require_within_cap(ctx, &belief.id, belief.method)?;
        }
        let wrote = match self.link {
            Link::Ending { .. } => return Ok(()),
            Link::RestsOn { .. } => "declared",
            Link::Contradiction { .. } => "filed",
        };
        if self.actor != ctx.actor {
            return denied(format!(
                "only a human or the actor that {wrote} the edge `{}` may withdraw it",
                self.id
            ));
        }
        Ok(())
    }
}
