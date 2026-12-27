//! `recall` (SPEC 4.10 and 5.10), and the search for near duplicates that shares its walk.
//!
//! Both order every belief that could answer first, and then look down that order for those
//! that do: the ones the reader can see, that hold and that pass the filters. So neither
//! misses a belief for how many others rank above it.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use gecko_extension_api::ledger::{
    ActorClass, Method, NearDuplicate, NearDuplicates, RecallRequest, Retraction,
};
use gecko_extension_api::{
    ActorId, BitemporalPoint, Chunk, ConceptId, DateTime, Embedder, EpistemicError, GraphReader,
    MemId, RunContext, validate_vector,
};
use serde_json::Value;
use tracing::info;

use crate::draft::{invalid, require_writer};
use crate::embed::{DIM, Embedding};
use crate::reads::list::check_edge_kind;
use crate::reads::scope_labels;
use crate::tql::recall::Filter;
use crate::{Ledger, Result, head, mint, row, tql};

/// The most beliefs one recall returns.
pub const MAX_CHUNKS: usize = 100;

/// The most near duplicates one reply names.
const MAX_DUPLICATES: usize = 10;

/// The most that confidence and recency add to a similarity, so that they settle only close
/// matches.
const MAX_BOOST: f64 = 0.05;

/// The age at which recency counts half, in hours: one week.
const HALF_LIFE: f64 = 168.0;

/// How many beliefs the first step down an order looks at; each later one takes
/// [`STEP_GROWTH`] times as many, so a search that finds little takes few steps.
const FIRST_STEP: usize = 128;
const STEP_GROWTH: usize = 4;

/// How many of the most similar beliefs a recall reads before it reads them all. They settle
/// the answer unless many of them cannot be returned or are about as similar as each other.
const NEAREST: usize = 512;

/// The most characters of a recall's text that go to the log.
const MAX_LOGGED: usize = 256;

/// The cosine similarities a ledger with an embedder goes by. What they should be depends on
/// the model.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Thresholds {
    recall: f64,
    near_duplicate: f64,
}

impl Thresholds {
    /// Recalls only beliefs at least as similar as `recall`, and takes a belief at least as
    /// similar as `near_duplicate` for a near duplicate. `None` unless both are within
    /// `-1.0..=1.0`.
    pub fn new(recall: f64, near_duplicate: f64) -> Option<Self> {
        let cosines = -1.0..=1.0;
        (cosines.contains(&recall) && cosines.contains(&near_duplicate)).then_some(Self {
            recall,
            near_duplicate,
        })
    }

    /// These with `recall` for the least similarity a recall returns. `None` unless it is
    /// within `-1.0..=1.0`.
    pub fn with_recall(self, recall: f64) -> Option<Self> {
        Self::new(recall, self.near_duplicate)
    }
}

impl Default for Thresholds {
    /// Recalls any belief, however dissimilar, and takes 0.92 for a near duplicate:
    /// for `bge-large-en-v1.5`, more than two beliefs that say different things were found to
    /// have, and less than most beliefs and those that replaced them.
    fn default() -> Self {
        Self {
            recall: -1.0,
            near_duplicate: 0.92,
        }
    }
}

impl Ledger {
    /// The beliefs that answer `req` best for the actor of `ctx`, the best first, and at most
    /// [`MAX_CHUNKS`].
    ///
    /// They hold at the run's own time, or did at the past time asked for. Now, similarity to
    /// the text ranks them, with a small boost for confidence and recency; without an embedder
    /// that boost alone does, and at a past time the latest start does. An extension can keep
    /// the beliefs that carry one of its edges out of a recall that does not name that edge.
    ///
    /// What is returned is recorded beside the ledger's head, so a recall never makes another
    /// write start again.
    pub async fn recall(&self, ctx: &RunContext, req: RecallRequest) -> Result<Vec<Chunk>> {
        require_writer(ctx)?;
        let (chunks, by_similarity) = self.answer(ctx, &req).await?;
        if !chunks.is_empty() {
            self.record_retrieval(ctx, &chunks, by_similarity).await?;
        }
        Ok(chunks)
    }

    /// What [`recall`](Self::recall) answers as of a past time, written down nowhere: for a
    /// reader that is not a run. A `req` of the present is refused, since that recall is
    /// always recorded.
    pub async fn recall_unrecorded(
        &self,
        ctx: &RunContext,
        req: RecallRequest,
    ) -> Result<Vec<Chunk>> {
        if req.as_of.is_none() && req.known_at.is_none() {
            return invalid(
                "as_of: a recall of the present is always recorded; give as_of or known_at to \
                 look at the past without a record",
            );
        }
        let (chunks, _) = self.answer(ctx, &req).await?;
        Ok(chunks)
    }

    /// The beliefs that answer `req`, and whether similarity to its text chose them. It
    /// writes nothing.
    async fn answer(&self, ctx: &RunContext, req: &RecallRequest) -> Result<(Vec<Chunk>, bool)> {
        if req.max_chunks > MAX_CHUNKS {
            return invalid(format!(
                "max_chunks: a recall returns at most {MAX_CHUNKS} beliefs, not {}",
                req.max_chunks
            ));
        }
        if req.edge_kind.is_some() {
            let snapshot = self.store.snapshot().await?;
            check_edge_kind(&*snapshot, req.edge_kind.as_deref()).await?;
        }
        if req.max_chunks == 0 {
            return Ok((Vec::new(), false));
        }

        let started = Instant::now();
        let past = (req.as_of.is_some() || req.known_at.is_some())
            .then(|| BitemporalPoint::resolve(req.as_of, req.known_at, ctx.occurred_at));
        let query = match (&self.embedder, past) {
            (Some(embedder), None) => Some(embed_query(embedder, &req.text).await?),
            _ => None,
        };
        let embed_ms = started.elapsed().as_millis() as u64;

        let snapshot = self.store.snapshot().await?;
        let mut outside = scope_labels::out_of_scope(&*snapshot, |scope| scope.recall).await?;
        if let Some(named) = &req.edge_kind {
            outside.remove(named);
        }
        let methods: Vec<Method> = Method::ALL
            .into_iter()
            .filter(|method| req.min_tier.is_none_or(|tier| method.tier() >= tier))
            .collect();
        let filter = Filter {
            actor: &ctx.actor,
            at: past.unwrap_or(BitemporalPoint::AsOf {
                valid_at: ctx.occurred_at,
            }),
            methods: &methods,
            edge_kind: req.edge_kind.as_deref(),
            outside: &outside,
            uncontested: req.exclude_contested,
        };
        let wanted = req.max_chunks;
        let chunks = match &query {
            Some(query) => {
                let floor = self.thresholds.recall;
                most_similar(&*snapshot, query, floor, ctx.occurred_at, &filter, wanted).await?
            }
            None => {
                let read = tql::recall::every_read();
                let every = Candidate::from_docs(&read.run(&*snapshot).await?)?;
                let order = match past {
                    Some(_) => by_start(every),
                    None => by_rank(every, ctx.occurred_at),
                };
                first_chunks(&*snapshot, &order, &filter, wanted).await?
            }
        };
        let (logged, truncated) = first_chars(&req.text, MAX_LOGGED);
        info!(
            run_id = %ctx.run_id,
            actor = %ctx.actor,
            ranking = match (past, &query) {
                (Some(_), _) => "time",
                (None, Some(_)) => "similarity",
                (None, None) => "salience",
            },
            k = req.max_chunks as u64,
            hits = chunks.len() as u64,
            zero_hit = chunks.is_empty(),
            embed_ms,
            total_ms = started.elapsed().as_millis() as u64,
            query_text = logged,
            query_truncated = truncated,
            "mem.recall"
        );
        Ok((chunks, query.is_some()))
    }

    /// Writes down that a recall of the run returned `returned`, and has the run remember it,
    /// so that a belief that cites one of them is linked to the recall.
    async fn record_retrieval(
        &self,
        ctx: &RunContext,
        returned: &[Chunk],
        by_similarity: bool,
    ) -> Result<()> {
        let event = mint("mem/ep");
        let mut ops = tql::run::ensure_ops(ctx);
        ops.extend(tql::recall::retrieval_ops(
            ctx,
            &event,
            returned,
            by_similarity,
        ));
        head::commit_beside(&*self.store, &ops).await?;
        let surfaced: HashSet<ConceptId> = returned
            .iter()
            .map(|chunk| ConceptId(chunk.id.0.clone()))
            .collect();
        ctx.push_retrieval(event, surfaced);
        Ok(())
    }

    /// The beliefs that the actor of `ctx` can see and whose text is nearly the one `embedding`
    /// was computed from: those that hold and, for an agent, those that a person retracted.
    /// `None` when there are none, and when the embedder's similarities say nothing about
    /// meaning.
    pub(crate) async fn near_duplicates(
        &self,
        snapshot: &dyn GraphReader,
        ctx: &RunContext,
        embedding: &Embedding,
    ) -> Result<Option<NearDuplicates>> {
        if !self.embedder.as_ref().is_some_and(|e| e.is_semantic()) {
            return Ok(None);
        }
        let (mut candidates, _) =
            similar(snapshot, embedding, self.thresholds.near_duplicate, None).await?;
        candidates.sort_by(|a, b| descending(a.similarity, b.similarity).then(a.id.cmp(&b.id)));
        let filter = Filter {
            actor: &ctx.actor,
            at: BitemporalPoint::AsOf {
                valid_at: ctx.occurred_at,
            },
            methods: &Method::ALL,
            edge_kind: None,
            outside: &BTreeSet::new(),
            uncontested: false,
        };
        // One past the list says whether there are more.
        let holding = first_passing(snapshot, &candidates, &filter, MAX_DUPLICATES + 1).await?;
        let mut beliefs: Vec<NearDuplicate> = holding
            .into_iter()
            .map(|(candidate, text)| NearDuplicate {
                id: candidate.id.clone(),
                text,
                similarity: candidate.similarity.unwrap_or(0.0),
                retracted: None,
            })
            .collect();
        if ctx.class == ActorClass::Agent {
            beliefs.extend(retracted(snapshot, &ctx.actor, &candidates).await?);
            beliefs.sort_by(|a, b| {
                (b.similarity.total_cmp(&a.similarity)).then_with(|| a.id.cmp(&b.id))
            });
        }
        let more = beliefs.len() > MAX_DUPLICATES;
        beliefs.truncate(MAX_DUPLICATES);
        Ok((!beliefs.is_empty()).then_some(NearDuplicates { beliefs, more }))
    }
}

/// Embeds the text of a recall on the blocking pool. The embedder may download its model when
/// it is configured to.
async fn embed_query(embedder: &Arc<dyn Embedder>, text: &str) -> Result<Embedding> {
    let embedder = Arc::clone(embedder);
    let text = text.to_owned();
    tokio::task::spawn_blocking(move || {
        let vector = embedder.embed_query(&text)?;
        validate_vector(&vector, DIM)?;
        Ok(Embedding {
            vector,
            model: embedder.model_id().to_owned(),
        })
    })
    .await
    .unwrap_or_else(|panic| {
        Err(EpistemicError::Index(format!(
            "embedding the recall's text failed: {panic}"
        )))
    })
}

/// A belief before anything is known of who may see it or whether it holds.
#[derive(Debug, Clone)]
struct Candidate {
    id: MemId,
    created: DateTime,
    confidence: Option<f64>,
    from: DateTime,
    similarity: Option<f64>,
}

impl Candidate {
    fn from_docs(docs: &[Value]) -> Result<Vec<Self>> {
        docs.iter()
            .map(|doc| {
                Ok(Self {
                    id: row::string(doc, "id")?.into(),
                    created: row::datetime(doc, "created")?,
                    confidence: row::optional(doc, "confidence", row::double)?,
                    from: row::datetime(doc, "from")?,
                    // Rounding can take a cosine just past its range.
                    similarity: row::optional(doc, "similarity", row::double)?
                        .map(|similarity| similarity.clamp(-1.0, 1.0)),
                })
            })
            .collect()
    }
}

/// The beliefs of the model of `query` that are at least as similar to it as `threshold`: all
/// of them, or those among the `nearest` most similar. With them, how many beliefs the search
/// returned, the ones just short of `threshold` included.
async fn similar(
    snapshot: &dyn GraphReader,
    query: &Embedding,
    threshold: f64,
    nearest: Option<usize>,
) -> Result<(Vec<Candidate>, usize)> {
    let read = tql::recall::similar_read(query, threshold, nearest);
    let mut found = Candidate::from_docs(&read.run(snapshot).await?)?;
    let returned = found.len();
    found.retain(|candidate| candidate.similarity >= Some(threshold));
    Ok((found, returned))
}

/// Compares two similarities, the greater first and none as 0.
fn descending(a: Option<f64>, b: Option<f64>) -> std::cmp::Ordering {
    b.unwrap_or(0.0).total_cmp(&a.unwrap_or(0.0))
}

/// What the confidence in a belief and its age at `now` add to its similarity. One written
/// after `now` has no age: a run's own time can be earlier than the stamps of its writes.
fn boost(confidence: Option<f64>, created: DateTime, now: DateTime) -> f64 {
    let age = (now - created).num_milliseconds().max(0) as f64 / 3_600_000.0;
    let weight = (1.0 + confidence.unwrap_or(0.5)) * 0.5_f64.powf(age / HALF_LIFE) / 2.0;
    MAX_BOOST * weight.clamp(0.0, 1.0)
}

/// What orders `candidate` in a recall at `now`.
fn rank(candidate: &Candidate, now: DateTime) -> f64 {
    candidate.similarity.unwrap_or(0.0) + boost(candidate.confidence, candidate.created, now)
}

/// `candidates` by similarity and boost at `now`, then by similarity, both descending, then by
/// id.
fn by_rank(candidates: Vec<Candidate>, now: DateTime) -> Vec<Candidate> {
    let mut ranked: Vec<(f64, Candidate)> =
        candidates.into_iter().map(|c| (rank(&c, now), c)).collect();
    ranked.sort_by(|(a_rank, a), (b_rank, b)| {
        b_rank
            .total_cmp(a_rank)
            .then_with(|| descending(a.similarity, b.similarity))
            .then_with(|| a.id.cmp(&b.id))
    });
    ranked.into_iter().map(|(_, candidate)| candidate).collect()
}

/// How many of `ranked`, the most similar candidates in the order of [`by_rank`] at `now`, no
/// candidate left out can come before.
fn settled(ranked: &[Candidate], now: DateTime) -> usize {
    let Some(least) = ranked
        .iter()
        .filter_map(|c| c.similarity)
        .min_by(f64::total_cmp)
    else {
        return 0;
    };
    ranked.partition_point(|c| rank(c, now) > least + MAX_BOOST)
}

/// `candidates` by the start of their window, the latest first, then by id.
fn by_start(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    candidates.sort_by(|a, b| b.from.cmp(&a.from).then_with(|| a.id.cmp(&b.id)));
    candidates
}

/// The first `wanted` beliefs in the order of [`by_rank`] at `now` that are at least as similar
/// to `query` as `threshold` and that `filter` lets through.
///
/// The [`NEAREST`] most similar answer when what they settle is enough, which spares reading
/// every other match. The answer is the same either way.
async fn most_similar(
    snapshot: &dyn GraphReader,
    query: &Embedding,
    threshold: f64,
    now: DateTime,
    filter: &Filter<'_>,
    wanted: usize,
) -> Result<Vec<Chunk>> {
    let (nearest, returned) = similar(snapshot, query, threshold, Some(NEAREST)).await?;
    let nearest = by_rank(nearest, now);
    // Fewer than asked for are all there are.
    if returned < NEAREST {
        return first_chunks(snapshot, &nearest, filter, wanted).await;
    }
    let settled = &nearest[..settled(&nearest, now)];
    let chunks = first_chunks(snapshot, settled, filter, wanted).await?;
    if chunks.len() == wanted {
        return Ok(chunks);
    }
    let (every, _) = similar(snapshot, query, threshold, None).await?;
    let every = by_rank(every, now);
    first_chunks(snapshot, &every, filter, wanted).await
}

/// What [`first_passing`] finds, as a recall returns it.
async fn first_chunks(
    snapshot: &dyn GraphReader,
    order: &[Candidate],
    filter: &Filter<'_>,
    wanted: usize,
) -> Result<Vec<Chunk>> {
    let found = first_passing(snapshot, order, filter, wanted).await?;
    Ok(found
        .into_iter()
        .map(|(candidate, text)| Chunk {
            id: candidate.id.clone(),
            text,
            score: candidate.similarity.unwrap_or(0.0) as f32,
            matched_identifiers: Vec::new(),
        })
        .collect())
}

/// The first `wanted` of `order` that `filter` lets through, in that order, each with its text.
async fn first_passing<'a>(
    snapshot: &dyn GraphReader,
    order: &'a [Candidate],
    filter: &Filter<'_>,
    wanted: usize,
) -> Result<Vec<(&'a Candidate, String)>> {
    let mut found = Vec::new();
    let mut rest = order;
    let mut step = FIRST_STEP;
    while !rest.is_empty() && found.len() < wanted {
        let (next, behind) = rest.split_at(step.min(rest.len()));
        let ids: Vec<MemId> = next.iter().map(|candidate| candidate.id.clone()).collect();
        let docs = tql::recall::passing_read(filter, &ids)
            .run(snapshot)
            .await?;
        let mut texts: HashMap<&str, &str> = HashMap::new();
        for doc in &docs {
            texts.insert(row::string(doc, "id")?, row::string(doc, "text")?);
        }
        let passing = next.iter().filter_map(|candidate| {
            let text = texts.get(candidate.id.as_str())?;
            Some((candidate, (*text).to_owned()))
        });
        found.extend(passing.take(wanted - found.len()));
        rest = behind;
        step *= STEP_GROWTH;
    }
    Ok(found)
}

/// Those of `candidates` that a person retracted and `actor` can see, in no order.
async fn retracted(
    snapshot: &dyn GraphReader,
    actor: &ActorId,
    candidates: &[Candidate],
) -> Result<Vec<NearDuplicate>> {
    let similarities: HashMap<&str, f64> = candidates
        .iter()
        .map(|c| (c.id.as_str(), c.similarity.unwrap_or(0.0)))
        .collect();
    let ids = candidates.iter().map(|candidate| &candidate.id);
    tql::recall::retracted_read(actor, ids)
        .run(snapshot)
        .await?
        .iter()
        .map(|doc| {
            let id = row::string(doc, "id")?;
            Ok(NearDuplicate {
                id: id.into(),
                text: row::string(doc, "text")?.to_owned(),
                similarity: similarities.get(id).copied().unwrap_or(0.0),
                retracted: Some(Retraction {
                    edge: row::string(doc, "edge")?.into(),
                    ender: row::string(doc, "ender")?.into(),
                    at: row::datetime(doc, "at")?,
                    reason: row::optional(doc, "reason", row::string)?.map(str::to_owned),
                    successor: row::list(doc, "successor")?
                        .first()
                        .map(|successor| row::string(successor, "id").map(MemId::from))
                        .transpose()?,
                }),
            })
        })
        .collect()
}

/// The first `max` characters of `text`, and whether there are more.
fn first_chars(text: &str, max: usize) -> (&str, bool) {
    match text.char_indices().nth(max) {
        Some((end, _)) => (&text[..end], true),
        None => (text, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime {
        s.parse().unwrap()
    }

    /// The run's time in the cases below; a week before it is `2026-03-03`.
    const NOW: &str = "2026-03-10T00:00:00Z";

    fn candidate(id: &str, similarity: f64, confidence: Option<f64>, created: &str) -> Candidate {
        Candidate {
            id: MemId::new(id),
            created: at(created),
            confidence,
            from: at(created),
            similarity: Some(similarity),
        }
    }

    /// catches: a wrong weight, half-life or default confidence, an age below zero adding more
    /// than a new belief gets, and a boost past its bounds.
    #[test]
    fn the_boost_follows_confidence_and_age() {
        for (confidence, created, expected) in [
            (Some(1.0), NOW, 0.05),
            (Some(0.0), NOW, 0.025),
            (None, NOW, 0.0375),
            (Some(1.0), "2026-03-03T00:00:00Z", 0.025),
            (None, "2026-02-24T00:00:00Z", 0.009375),
            (Some(1.0), "2026-03-17T00:00:00Z", 0.05),
            (Some(0.2), "2027-01-01T00:00:00Z", 0.03),
            (Some(9.0), NOW, 0.05),
            (Some(-9.0), NOW, 0.0),
        ] {
            let got = boost(confidence, at(created), at(NOW));
            assert!(
                (got - expected).abs() < 1e-12,
                "{confidence:?} {created}: {got}"
            );
        }
    }

    /// catches: an order that ignores the boost, lets it outweigh a clearly closer match, or
    /// breaks ties the wrong way.
    #[test]
    fn rank_decides_then_similarity_then_id() {
        let old = "2020-01-01T00:00:00Z";
        // An old belief's boost is nothing, and a new certain one's is the most there is.
        let ranked = by_rank(
            vec![
                candidate("tied-b", 0.5, Some(1.0), NOW),
                candidate("tied-a", 0.5, Some(1.0), NOW),
                // The same rank as the two above: 0.55 without a boost.
                candidate("closer", 0.55, Some(1.0), old),
                candidate("far", 0.1, Some(1.0), NOW),
                candidate("closest", 0.56, None, old),
                candidate("boosted", 0.53, Some(1.0), NOW),
            ],
            at(NOW),
        );
        let ids: Vec<&str> = ranked.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            ["boosted", "closest", "closer", "tied-a", "tied-b", "far"]
        );
    }

    /// catches: an answer taken from the most similar beliefs alone that a less similar one,
    /// left out, comes before by its boost.
    #[test]
    fn only_what_no_boost_can_overtake_is_settled() {
        let old = "2020-01-01T00:00:00Z";
        let settles = |candidates: Vec<Candidate>| {
            let ranked = by_rank(candidates, at(NOW));
            settled(&ranked, at(NOW))
        };
        // Whatever is left out is at most as similar as `last`, and so ranks 0.55 at most.
        let last = || candidate("last", 0.5, None, old);
        assert_eq!(settles(vec![last()]), 0);
        assert_eq!(settles(vec![candidate("ties", 0.55, None, old), last()]), 0);
        assert_eq!(
            settles(vec![
                candidate("clear", 0.56, None, old),
                candidate("boosted", 0.52, Some(1.0), NOW),
                candidate("short", 0.54, None, old),
                last(),
            ]),
            2
        );
        assert_eq!(settles(vec![]), 0);
    }

    /// catches: a threshold no cosine reaches, or a NaN, taken as one.
    #[test]
    fn a_threshold_is_a_cosine() {
        assert!(Thresholds::new(-1.0, 1.0).is_some());
        for (recall, near) in [(1.01, 0.9), (0.5, -1.01), (f64::NAN, 0.9), (0.5, f64::NAN)] {
            assert_eq!(Thresholds::new(recall, near), None, "{recall} {near}");
        }
    }

    /// catches: a text cut inside a character, which panics.
    #[test]
    fn a_logged_text_is_cut_between_characters() {
        assert_eq!(first_chars("abcd", 4), ("abcd", false));
        assert_eq!(first_chars("αβγδε", 3), ("αβγ", true));
        assert_eq!(first_chars("", 3), ("", false));
    }
}
