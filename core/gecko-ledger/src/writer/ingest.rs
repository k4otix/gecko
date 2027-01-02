//! `ingest` (SPEC 4.11).

use std::time::Instant;

use async_trait::async_trait;
use gecko_extension_api::ledger::{
    Candidate, CandidateOutcome, Draft, IngestRequest, Ingested, Method,
};
use gecko_extension_api::{GraphReader, MemId, RunContext};
use tracing::info;

use crate::draft::{self, Checked, NewBelief, Support, Window};
use crate::embed::{Embedding, embed_many};
use crate::head::{self, Attempt, Batch};
use crate::recall::{Comparison, Scanned};
use crate::{Ledger, Result, mint, tql};

impl Ledger {
    /// Writes each candidate that is not nearly the same as a belief there is, in a batch of its
    /// own with the messages it cites that are not stored yet. A failure is an error only while
    /// no candidate has been written; after that it is the outcome of the one that failed.
    pub async fn ingest(&self, ctx: &RunContext, req: IngestRequest) -> Result<Ingested> {
        draft::require_writer(ctx)?;
        let started = Instant::now();
        let texts: Vec<String> = req
            .candidates()
            .iter()
            .map(|candidate| candidate.text.clone())
            .collect();
        let embeddings = embed_many(self.embedder.as_ref(), texts).await;
        let embed_ms = started.elapsed().as_millis() as u64;

        let compare_started = Instant::now();
        let scanned = self.compare_all(&embeddings).await?;
        let compare_ms = compare_started.elapsed().as_millis() as u64;

        let commit_started = Instant::now();
        let mut episodes: Vec<Episode> = req
            .messages()
            .iter()
            .map(|_| Episode {
                id: mint("mem/ep"),
                stored: false,
            })
            .collect();
        let mut results = Vec::with_capacity(req.candidates().len());
        let (mut written, mut similar, mut failed) = (0u64, 0u64, 0u64);
        for (place, (candidate, embedding)) in req.candidates().iter().zip(embeddings).enumerate() {
            let drawn = Drawn {
                ledger: self,
                ctx,
                req: &req,
                candidate,
                place,
                scanned: scanned.as_ref(),
                episodes: &episodes,
                id: mint("mem/bel"),
                embedding,
            };
            match head::commit(&*self.store, &drawn).await {
                Ok(outcome) => {
                    match &outcome {
                        CandidateOutcome::Written { .. } => {
                            written += 1;
                            for &place in &candidate.from {
                                episodes[place].stored = true;
                            }
                        }
                        CandidateOutcome::Similar(_) => similar += 1,
                        CandidateOutcome::Failed(_) => failed += 1,
                        CandidateOutcome::NotTried => {}
                    }
                    results.push(outcome);
                }
                Err(e) if !episodes.iter().any(|episode| episode.stored) => return Err(e),
                Err(e) => {
                    failed += 1;
                    results.push(CandidateOutcome::Failed(e));
                    results.resize_with(req.candidates().len(), || CandidateOutcome::NotTried);
                    break;
                }
            }
        }
        let commit_ms = commit_started.elapsed().as_millis() as u64;
        info!(
            candidates = req.candidates().len() as u64,
            written,
            similar,
            failed,
            embed_ms,
            compare_ms,
            commit_ms,
            total_ms = started.elapsed().as_millis() as u64,
            "mem.ingest"
        );
        Ok(Ingested {
            results,
            uncited_messages: req.uncited_messages(),
        })
    }
}

/// The episode of one message.
struct Episode {
    id: MemId,
    /// A candidate that cites it has been written.
    stored: bool,
}

/// One candidate, and what the candidates before it left stored.
struct Drawn<'a> {
    ledger: &'a Ledger,
    ctx: &'a RunContext,
    req: &'a IngestRequest,
    candidate: &'a Candidate,
    /// Its place among the candidates.
    place: usize,
    /// What the candidates are like, of the beliefs there were before the first was written.
    scanned: Option<&'a Scanned>,
    /// One for each message.
    episodes: &'a [Episode],
    id: MemId,
    embedding: Option<Embedding>,
}

#[async_trait]
impl Attempt for Drawn<'_> {
    type Reply = CandidateOutcome;

    async fn prepare(&self, snapshot: &dyn GraphReader) -> Result<Batch<CandidateOutcome>> {
        let comparison = match (&self.embedding, self.scanned) {
            (Some(embedding), Some(scanned)) => Some(
                self.ledger
                    .compare(snapshot, self.ctx, embedding, scanned, self.place)
                    .await?,
            ),
            _ => None,
        };
        let related = match comparison {
            Some(Comparison::Near(duplicates)) => {
                return Ok(Batch {
                    ops: Vec::new(),
                    reply: CandidateOutcome::Similar(duplicates),
                });
            }
            Some(Comparison::Related(related)) => Some(related),
            None => None,
        };
        let from = &self.candidate.from;
        let sources: Vec<MemId> = from.iter().map(|&i| self.episodes[i].id.clone()).collect();

        let mut ops = tql::run::ensure_ops(self.ctx);
        for &place in from {
            let episode = &self.episodes[place];
            if !episode.stored {
                let message = &self.req.messages()[place];
                ops.push(tql::items::episode_op(
                    self.ctx,
                    &episode.id,
                    &message.episode_text(),
                    message.at.unwrap_or(self.ctx.occurred_at),
                    self.req.visibility(),
                ));
            }
        }
        let checked = Checked {
            draft: Draft {
                text: self.candidate.text.clone(),
                confidence: self.candidate.confidence,
                evidence: sources.clone(),
                ..Draft::default()
            },
            window: None,
        };
        ops.extend(draft::belief_ops(
            self.ctx,
            &NewBelief {
                id: &self.id,
                checked: &checked,
                window: Window {
                    from: self.ctx.occurred_at,
                    to: None,
                },
                visibility: self.req.visibility(),
                // Whoever sends it, a model drew it from what others said.
                support: &Support {
                    method: Method::LlmSynthesis,
                    unwritten: Vec::new(),
                },
                embedding: self.embedding.as_ref(),
            },
        ));
        Ok(Batch {
            ops,
            reply: CandidateOutcome::Written {
                id: self.id.clone(),
                sources,
                related,
            },
        })
    }
}
