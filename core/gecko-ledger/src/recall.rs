//! `recall` (SPEC 4.10 and 5.10), and the search for near duplicates that shares its walk.
//!
//! Both order every belief that could answer first, and then look down that order for those
//! that do: the ones the reader can see, that hold and that pass the filters. So neither
//! misses a belief for how many others rank above it, and nothing about a hidden belief shows
//! in the order of the others.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

use futures_util::stream::{self, StreamExt, TryStreamExt};
use gecko_extension_api::ledger::{
    ActorClass, Method, NearDuplicate, NearDuplicates, RecallRequest, Related, Retraction,
};
use gecko_extension_api::{
    ActorId, BitemporalPoint, Chunk, ConceptId, DateTime, Embedder, EpistemicError, GraphReader,
    MemId, RunContext, validate_vector,
};
use serde_json::Value;
use tracing::info;

use crate::draft::{invalid, require_writer};
use crate::embed::{DIM, Embedding};
use crate::lexical::{MatchedMask, Terms};
use crate::reads::list::check_edge_kind;
use crate::reads::scope_labels;
use crate::tql::recall::Filter;
use crate::{Ledger, Result, head, mint, row, tql};

/// The most beliefs one recall returns.
pub const MAX_CHUNKS: usize = 100;

/// The most near duplicates one reply names.
const MAX_DUPLICATES: usize = 10;

/// The most related beliefs one reply names.
const MAX_RELATED: usize = 5;

/// The least cosine similarity there is.
const NO_FLOOR: f64 = -1.0;

/// The most texts compared with every belief at once.
const SCANS_AT_ONCE: usize = 5;

/// The most beliefs looked up one by one to be compared with a text. Among 10,000 beliefs,
/// comparing it with every one again takes less time than looking up thousands.
const MAX_LOOKED_UP: usize = 500;

/// The most that confidence and recency add to a similarity, so that they settle only close
/// matches.
const MAX_BOOST: f64 = 0.05;

/// What a belief that contains every word, and every identifier, of the recall's text gains for
/// each. They suit a model whose similarities for related texts span about 0.25.
const WORDS_WEIGHT: f64 = 0.1;
const IDENTIFIERS_WEIGHT: f64 = 0.1;

/// The age at which recency counts half, in hours: one week.
const HALF_LIFE: f64 = 168.0;

/// How many beliefs the first step down an order looks at; each later one takes
/// [`STEP_GROWTH`] times as many, so a search that finds little takes few steps.
const FIRST_STEP: usize = 128;
const STEP_GROWTH: usize = 4;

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
    /// Recalls beliefs at least as similar as `recall`, and those that contain an identifier of
    /// the text, and takes a belief at least as similar as `near_duplicate` for a near
    /// duplicate. `None` unless both are within `-1.0..=1.0`.
    pub fn new(recall: f64, near_duplicate: f64) -> Option<Self> {
        let cosines = -1.0..=1.0;
        (cosines.contains(&recall) && cosines.contains(&near_duplicate)).then_some(Self {
            recall,
            near_duplicate,
        })
    }

    /// These with `recall` for the least similarity that [`Self::new`] describes. `None` unless
    /// it is within `-1.0..=1.0`.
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
    /// They hold at the run's own time, or did at the past time asked for. Now, they are ranked
    /// by their similarity to the text, by how many of its words and identifiers they contain,
    /// and by a small boost for confidence and recency; without an embedder, by all but the
    /// similarity. One that contains an identifier is recalled whatever its similarity. At a
    /// past time the latest start comes first. An extension can keep the beliefs that carry one
    /// of its edges out of a recall that does not name that edge.
    ///
    /// What is returned is recorded beside the ledger's head, so a recall never makes another
    /// write start again.
    pub async fn recall(&self, ctx: &RunContext, req: RecallRequest) -> Result<Vec<Chunk>> {
        require_writer(ctx)?;
        let answer = self.answer(ctx, &req).await?;
        if !answer.chunks.is_empty() {
            self.record_retrieval(ctx, &answer).await?;
        }
        Ok(answer.chunks)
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
        Ok(self.answer(ctx, &req).await?.chunks)
    }

    /// The beliefs that answer `req`. It writes nothing.
    async fn answer(&self, ctx: &RunContext, req: &RecallRequest) -> Result<Answer> {
        if req.max_chunks > MAX_CHUNKS {
            return invalid(format!(
                "max_chunks: a recall returns at most {MAX_CHUNKS} beliefs, not {}",
                req.max_chunks
            ));
        }
        let mut snapshot = None;
        if req.edge_kind.is_some() {
            let snap = self.store.snapshot().await?;
            check_edge_kind(&*snap, req.edge_kind.as_deref()).await?;
            snapshot = Some(snap);
        }
        if req.max_chunks == 0 {
            return Ok(Answer::default());
        }

        let started = Instant::now();
        let past = (req.as_of.is_some() || req.known_at.is_some())
            .then(|| BitemporalPoint::resolve(req.as_of, req.known_at, ctx.occurred_at));
        let query = match (&self.embedder, past) {
            (Some(embedder), None) => {
                drop(snapshot.take());
                Some(embed_query(embedder, &req.text).await?)
            }
            _ => None,
        };
        let embed_ms = started.elapsed().as_millis() as u64;

        let snapshot = match snapshot {
            Some(snap) => snap,
            None => self.store.snapshot().await?,
        };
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
        let (order, terms) = match past {
            Some(_) => {
                let docs = tql::recall::every_read().run(&*snapshot).await?;
                (by_start(Candidate::from_docs(&docs)?), None)
            }
            None => {
                let similar_to = query.as_ref().map(|query| (query, self.thresholds.recall));
                let (candidates, terms) = present(
                    &*snapshot,
                    &ctx.actor,
                    &req.text,
                    similar_to,
                    ctx.occurred_at,
                )
                .await?;
                (candidates, Some(terms))
            }
        };
        let found = first_passing(&*snapshot, &order, |c| &c.id, &filter, req.max_chunks).await?;
        let similarities: Vec<Option<f64>> = found
            .iter()
            .map(|(place, _)| order[*place].similarity)
            .collect();
        let chunks: Vec<Chunk> = found
            .into_iter()
            .map(|(place, text)| {
                let candidate = &order[place];
                let matched_identifiers = terms
                    .as_ref()
                    .map(|terms| terms.expand_identifiers(candidate.matched.id_mask))
                    .unwrap_or_default();
                Chunk {
                    id: candidate.id.clone(),
                    text,
                    score: candidate.similarity.unwrap_or(0.0) as f32,
                    matched_identifiers,
                }
            })
            .collect();
        if tracing::enabled!(tracing::Level::INFO) {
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
        }
        Ok(Answer {
            chunks,
            similarities,
            method: if query.is_some() { "hybrid" } else { "typed" },
        })
    }

    /// Writes down that a recall of the run returned `answer`, and has the run remember it, so
    /// that a belief that cites one of its beliefs is linked to the recall.
    async fn record_retrieval(&self, ctx: &RunContext, answer: &Answer) -> Result<()> {
        let event = mint("mem/ep");
        let returned: Vec<(&MemId, Option<f64>)> = answer
            .chunks
            .iter()
            .map(|chunk| &chunk.id)
            .zip(answer.similarities.iter().copied())
            .collect();
        let mut ops = tql::run::ensure_ops(ctx);
        ops.extend(tql::recall::retrieval_ops(
            ctx,
            &event,
            answer.method,
            &returned,
        ));
        head::commit_beside(&*self.store, &ops).await?;
        let surfaced: HashSet<ConceptId> = answer
            .chunks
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
        if !self.compares() {
            return Ok(None);
        }
        let similar = closest(
            snapshot,
            &ctx.actor,
            embedding,
            self.thresholds.near_duplicate,
        )
        .await?;
        duplicates_among(snapshot, ctx, &similar).await
    }

    /// Whether the embedder's similarities say anything about meaning.
    fn compares(&self) -> bool {
        self.embedder.as_ref().is_some_and(|e| e.is_semantic())
    }

    /// The similarity of every belief there is now to each of `embeddings`, of which one that is
    /// `None` is compared with nothing. `None` when the embedder's similarities say nothing about
    /// meaning.
    pub(crate) async fn compare_all(
        &self,
        embeddings: &[Option<Embedding>],
    ) -> Result<Option<Scanned>> {
        if !self.compares() {
            return Ok(None);
        }
        let snapshot = self.store.snapshot().await?;
        let snapshot = &*snapshot;
        let mut scans = Vec::with_capacity(embeddings.len());
        for embedding in embeddings {
            scans.push(async move {
                match embedding {
                    Some(query) => similar(snapshot, query, NO_FLOOR).await,
                    None => Ok(Vec::new()),
                }
            });
        }
        let similar = stream::iter(scans)
            .buffered(SCANS_AT_ONCE)
            .try_collect()
            .await?;
        Ok(Some(Scanned { similar }))
    }

    /// Compares text `place` of those `scanned` compared, which `embedding` was computed from,
    /// with the beliefs in `snapshot` that the actor of `ctx` can see.
    pub(crate) async fn compare(
        &self,
        snapshot: &dyn GraphReader,
        ctx: &RunContext,
        embedding: &Embedding,
        scanned: &Scanned,
        place: usize,
    ) -> Result<Comparison> {
        let mut closest = scanned.similar[place].clone();
        let (unscanned, hidden) = tokio::try_join!(
            unscanned(snapshot, &embedding.model, &closest),
            hidden(snapshot, &ctx.actor)
        )?;
        if unscanned.len() > MAX_LOOKED_UP {
            closest = similar(snapshot, embedding, NO_FLOOR).await?;
        } else if !unscanned.is_empty() {
            let read = tql::recall::similar_among_read(embedding, &unscanned);
            closest.extend(similarities(&read.run(snapshot).await?)?);
        }
        let closest = visible_closest(closest, &hidden);
        let near = closest.partition_point(|(_, s)| *s >= self.thresholds.near_duplicate);
        if let Some(near) = duplicates_among(snapshot, ctx, &closest[..near]).await? {
            return Ok(Comparison::Near(near));
        }
        let related = first_holding(snapshot, ctx, &closest, MAX_RELATED).await?;
        let related = related.into_iter().map(|(id, text, similarity)| Related {
            id,
            text,
            similarity,
        });
        Ok(Comparison::Related(related.collect()))
    }
}

/// How similar each of some texts is to every belief that had an embedding at one moment.
pub(crate) struct Scanned {
    /// One for each text, in no order, whoever can see the beliefs.
    similar: Vec<Vec<(MemId, f64)>>,
}

/// What a new text is like.
pub(crate) enum Comparison {
    /// It is nearly the same as these beliefs.
    Near(NearDuplicates),
    /// It is nearly the same as none. These beliefs that hold are the closest, the most similar
    /// first.
    Related(Vec<Related>),
}

/// Those of [`similar`] that `actor` can see, the most similar first, then by id.
async fn closest(
    snapshot: &dyn GraphReader,
    actor: &ActorId,
    query: &Embedding,
    threshold: f64,
) -> Result<Vec<(MemId, f64)>> {
    let (similar, hidden) =
        tokio::try_join!(similar(snapshot, query, threshold), hidden(snapshot, actor))?;
    Ok(visible_closest(similar, &hidden))
}

/// Those of `similar` that are not `hidden`, the most similar first.
fn visible_closest(mut similar: Vec<(MemId, f64)>, hidden: &HashSet<MemId>) -> Vec<(MemId, f64)> {
    similar.retain(|(id, _)| !hidden.contains(id));
    similar.sort_by(|(a, a_similarity), (b, b_similarity)| {
        b_similarity.total_cmp(a_similarity).then_with(|| a.cmp(b))
    });
    similar
}

/// The first `wanted` beliefs of `closest` that hold and the actor of `ctx` can see, each with
/// its text and its similarity.
async fn first_holding(
    snapshot: &dyn GraphReader,
    ctx: &RunContext,
    closest: &[(MemId, f64)],
    wanted: usize,
) -> Result<Vec<(MemId, String, f64)>> {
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
    let holding = first_passing(snapshot, closest, |(id, _)| id, &filter, wanted).await?;
    let described = holding.into_iter().map(|(place, text)| {
        let (id, similarity) = &closest[place];
        (id.clone(), text, *similarity)
    });
    Ok(described.collect())
}

/// Those of the beliefs `closest` that make a text like them all a near duplicate for the actor
/// of `ctx`; `None` when there are none.
async fn duplicates_among(
    snapshot: &dyn GraphReader,
    ctx: &RunContext,
    closest: &[(MemId, f64)],
) -> Result<Option<NearDuplicates>> {
    // One past the list says whether there are more.
    let holding = first_holding(snapshot, ctx, closest, MAX_DUPLICATES + 1).await?;
    let mut beliefs: Vec<NearDuplicate> = holding
        .into_iter()
        .map(|(id, text, similarity)| NearDuplicate {
            id,
            text,
            similarity,
            retracted: None,
        })
        .collect();
    if ctx.class == ActorClass::Agent {
        beliefs.extend(retracted(snapshot, &ctx.actor, closest).await?);
        beliefs
            .sort_by(|a, b| (b.similarity.total_cmp(&a.similarity)).then_with(|| a.id.cmp(&b.id)));
    }
    let more = beliefs.len() > MAX_DUPLICATES;
    beliefs.truncate(MAX_DUPLICATES);
    Ok((!beliefs.is_empty()).then_some(NearDuplicates { beliefs, more }))
}

/// What a recall found, before it is written down.
#[derive(Default)]
struct Answer {
    chunks: Vec<Chunk>,
    /// The similarity of each chunk, if it has one. A chunk's score is 0 without one, which is
    /// also a similarity.
    similarities: Vec<Option<f64>>,
    /// The `retrieval-method` it is recorded with.
    method: &'static str,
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

/// A candidate belief ready to rank.
#[derive(Debug, Clone)]
struct Candidate {
    id: MemId,
    created: DateTime,
    confidence: Option<f64>,
    from: DateTime,
    similarity: Option<f64>,
    matched: MatchedMask,
}

impl Candidate {
    /// The candidate of a row, compared with nothing.
    fn from_doc(doc: &Value) -> Result<Self> {
        Ok(Self {
            id: row::string(doc, "id")?.into(),
            created: row::datetime(doc, "created")?,
            confidence: row::optional(doc, "confidence", row::double)?,
            from: row::datetime(doc, "from")?,
            similarity: None,
            matched: MatchedMask::default(),
        })
    }

    fn from_docs(docs: &[Value]) -> Result<Vec<Self>> {
        docs.iter().map(Self::from_doc).collect()
    }
}

/// The similarity of each row of `docs`.
fn similarities(docs: &[Value]) -> Result<Vec<(MemId, f64)>> {
    docs.iter()
        .map(|doc| {
            // Rounding can take a cosine just past its range.
            let similarity = row::double(doc, "similarity")?.clamp(-1.0, 1.0);
            Ok((row::string(doc, "id")?.into(), similarity))
        })
        .collect()
}

/// The beliefs that `actor` cannot see.
async fn hidden(snapshot: &dyn GraphReader, actor: &ActorId) -> Result<HashSet<MemId>> {
    let docs = tql::recall::hidden_read(actor).run(snapshot).await?;
    docs.iter()
        .map(|doc| Ok(row::string(doc, "id")?.into()))
        .collect()
}

/// The beliefs that `model` embedded and that are not among the `scanned`. A belief can be older
/// than the scan and have its embedding since: a rebuild gives it one, and so does a withdrawal.
async fn unscanned(
    snapshot: &dyn GraphReader,
    model: &str,
    scanned: &[(MemId, f64)],
) -> Result<Vec<MemId>> {
    let docs = tql::recall::embedded_read(model).run(snapshot).await?;
    let scanned: HashSet<&str> = scanned.iter().map(|(id, _)| id.as_str()).collect();
    let mut unscanned = Vec::new();
    for doc in &docs {
        let id = row::string(doc, "id")?;
        if !scanned.contains(id) {
            unscanned.push(id.into());
        }
    }
    Ok(unscanned)
}

/// The beliefs of the model of `query` that are at least as similar to it as `threshold`, each
/// with its similarity, in no order, whoever can see them.
async fn similar(
    snapshot: &dyn GraphReader,
    query: &Embedding,
    threshold: f64,
) -> Result<Vec<(MemId, f64)>> {
    let read = tql::recall::similar_read(query, threshold);
    let mut found = similarities(&read.run(snapshot).await?)?;
    found.retain(|(_, similarity)| *similarity >= threshold);
    Ok(found)
}

/// The beliefs visible to `actor` that hold at `now` and could answer a recall of `text`, the
/// best first, together with the parsed recall terms.
///
/// With `similar_to`, the embedded text and the least similarity that answers, they are those as
/// similar as that and those that contain an identifier of `text`; without it, all of them.
async fn present(
    snapshot: &dyn GraphReader,
    actor: &ActorId,
    text: &str,
    similar_to: Option<(&Embedding, f64)>,
    now: DateTime,
) -> Result<(Vec<Candidate>, Terms)> {
    let holding = tql::recall::holding_read(now);
    let holding = async { matched(text, holding.run(snapshot).await?).await };
    let Some((query, floor)) = similar_to else {
        let ((mut candidates, terms), hidden) = tokio::try_join!(holding, hidden(snapshot, actor))?;
        candidates.retain(|c| !hidden.contains(&c.id));
        return Ok((by_rank(candidates, 0.0, now), terms));
    };
    let ((mut candidates, terms), similar, hidden) = tokio::try_join!(
        holding,
        similar(snapshot, query, floor),
        hidden(snapshot, actor),
    )?;
    let mut similarity: HashMap<MemId, f64> = similar.into_iter().collect();
    candidates.retain(|c| {
        (similarity.contains_key(&c.id) || c.matched.id_mask != 0) && !hidden.contains(&c.id)
    });

    let unknown: Vec<&MemId> = candidates
        .iter()
        .map(|candidate| &candidate.id)
        .filter(|id| !similarity.contains_key(*id))
        .collect();
    if !unknown.is_empty() {
        let read = tql::recall::similar_among_read(query, unknown);
        similarity.extend(similarities(&read.run(snapshot).await?)?);
    }
    for candidate in &mut candidates {
        candidate.similarity = similarity.get(&candidate.id).copied();
    }
    Ok((by_rank(candidates, floor.max(0.0), now), terms))
}

/// The candidates of `docs`, rows with a text, each matched with the terms of the recall's
/// `text`, on the blocking pool.
async fn matched(text: &str, docs: Vec<Value>) -> Result<(Vec<Candidate>, Terms)> {
    let text = text.to_owned();
    tokio::task::spawn_blocking(move || {
        let terms = Terms::of(&text);
        let candidates = docs
            .iter()
            .map(|doc| {
                Ok(Candidate {
                    matched: terms.matched_mask(row::string(doc, "text")?),
                    ..Candidate::from_doc(doc)?
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((candidates, terms))
    })
    .await
    .unwrap_or_else(|panic| {
        Err(EpistemicError::Index(format!(
            "matching the recall's text failed: {panic}"
        )))
    })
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

/// What orders `candidate` in a recall at `now`, `stand_in` being the similarity of one that has
/// none.
fn rank(candidate: &Candidate, stand_in: f64, now: DateTime) -> f64 {
    candidate.similarity.unwrap_or(stand_in)
        + boost(candidate.confidence, candidate.created, now)
        + WORDS_WEIGHT * candidate.matched.words
        + IDENTIFIERS_WEIGHT * candidate.matched.identifier_share
}

/// `candidates` by [`rank`], then by similarity, both descending, then by id.
fn by_rank(candidates: Vec<Candidate>, stand_in: f64, now: DateTime) -> Vec<Candidate> {
    let mut ranked: Vec<(f64, Candidate)> = candidates
        .into_iter()
        .map(|c| (rank(&c, stand_in, now), c))
        .collect();
    ranked.sort_by(|(a_rank, a), (b_rank, b)| {
        b_rank
            .total_cmp(a_rank)
            .then_with(|| descending(a.similarity, b.similarity))
            .then_with(|| a.id.cmp(&b.id))
    });
    ranked.into_iter().map(|(_, candidate)| candidate).collect()
}

/// `candidates` by the start of their window, the latest first, then by id.
fn by_start(mut candidates: Vec<Candidate>) -> Vec<Candidate> {
    candidates.sort_by(|a, b| b.from.cmp(&a.from).then_with(|| a.id.cmp(&b.id)));
    candidates
}

/// The first `wanted` of `order` that `filter` lets through, in that order: the place of each in
/// `order`, and its text.
async fn first_passing<T>(
    snapshot: &dyn GraphReader,
    order: &[T],
    id_of: impl Fn(&T) -> &MemId,
    filter: &Filter<'_>,
    wanted: usize,
) -> Result<Vec<(usize, String)>> {
    let mut found = Vec::new();
    let mut looked_at = 0;
    let mut step = FIRST_STEP;
    while looked_at < order.len() && found.len() < wanted {
        let end = order.len().min(looked_at + step);
        let next = &order[looked_at..end];
        let docs = tql::recall::passing_read(filter, next.iter().map(&id_of))
            .run(snapshot)
            .await?;
        let mut texts: HashMap<&str, &str> = HashMap::with_capacity(docs.len());
        for doc in &docs {
            texts.insert(row::string(doc, "id")?, row::string(doc, "text")?);
        }
        let passing = next.iter().enumerate().filter_map(|(i, item)| {
            let text = texts.get(id_of(item).as_str())?;
            Some((looked_at + i, (*text).to_owned()))
        });
        found.extend(passing.take(wanted - found.len()));
        looked_at = end;
        step *= STEP_GROWTH;
    }
    Ok(found)
}

/// Those of the beliefs `similar` that a person retracted and `actor` can see, in no order.
async fn retracted(
    snapshot: &dyn GraphReader,
    actor: &ActorId,
    similar: &[(MemId, f64)],
) -> Result<Vec<NearDuplicate>> {
    let similarities: HashMap<&str, f64> = similar
        .iter()
        .map(|(id, similarity)| (id.as_str(), *similarity))
        .collect();
    let ids = similar.iter().map(|(id, _)| id);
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
            matched: MatchedMask::default(),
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
            0.0,
            at(NOW),
        );
        let ids: Vec<&str> = ranked.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(
            ids,
            ["boosted", "closest", "closer", "tied-a", "tied-b", "far"]
        );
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
