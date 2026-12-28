//! The ledger against the model, one sequence at a time: what each step answers, what it
//! leaves behind, and what every reader believes afterwards.

use std::collections::BTreeSet;

use gecko_extension_api::ledger::{EdgedEnd, Ended, UnderminedBeliefs, Withdrawn};
use gecko_extension_api::{Embedder, EndedBelief, EndedState, EpistemicError, MemId};
use gecko_semantic_index::StubEmbedder;

use crate::cases::{Failure, Taken, Trace, Walk};
use crate::common::{Counts, Db};
use crate::coverage::Coverage;
use crate::harness::{Dial, Ids, Live, reading, unexpected};
use crate::instants::Instants;
use crate::model::{Kind, Link, Model, Op, Refusal, Reply, T};
use crate::ops::{Plan, READERS};
use crate::views::{self, Shown};

/// The views are compared after every so many steps, and after the last.
const VIEWED: usize = 7;

/// How much was compared.
#[derive(Debug, Default)]
pub struct Tally {
    pub cases: usize,
    pub steps: Coverage,
    pub believed_at: usize,
    pub believed_as_of: usize,
    pub blast_radius: usize,
    /// Reads that answered at least one belief.
    pub inhabited: usize,
    /// Blast radii with a member.
    pub dependents: usize,
    pub views: Shown,
    /// Comparisons in which a belief that a person retracted kept its embedding.
    pub kept_retracted: usize,
    /// Comparisons in which a belief had lost its embedding.
    pub lost: usize,
}

impl Tally {
    pub fn add(&mut self, other: &Tally) {
        self.cases += other.cases;
        self.steps.add(&other.steps);
        self.believed_at += other.believed_at;
        self.believed_as_of += other.believed_as_of;
        self.blast_radius += other.blast_radius;
        self.inhabited += other.inhabited;
        self.dependents += other.dependents;
        self.views.add(&other.views);
        self.kept_retracted += other.kept_retracted;
        self.lost += other.lost;
    }
}

pub fn differ(what: impl std::fmt::Display, model: impl std::fmt::Debug, store: String) -> Failure {
    Failure::Mismatch(format!(
        "{what}\n  the model: {model:?}\n  the store: {store}"
    ))
}

/// Runs `plans` through the model and an empty ledger in `db`.
pub async fn compare(
    db: &Db,
    plans: &[Plan],
    final_pairs: usize,
    trace: &mut Trace,
    tally: &mut Tally,
) -> Result<(), Failure> {
    let mut live = Live::start(db, Dial::new()).await;
    let mut walk = Walk::new();
    let mut last = None;
    let mut contents = db.counts().await;
    for (i, plan) in plans.iter().enumerate() {
        trace.begin();
        let step = walk.resolve(plan);
        last = Some(step.time);
        let taken = walk.take(step);
        trace.push(&taken);
        let answer = live.apply(&taken.step).await;
        compare_answers(&mut live, &walk.model, &taken, answer).await?;
        contents = compare_contents(db, &taken, &walk.model, &contents).await?;
        compare_embedded(&live, &walk.model, tally).await?;
        tally.steps.record(&taken, &walk.model);
        let times = Instants::after(&taken, &walk.model);
        compare_reads(&live, &walk.model, &times, tally).await?;
        tally.views.replies(&taken.outcome);
        if i % VIEWED == VIEWED - 1 {
            views::compare(&live, &walk.model, taken.step.time, 3, &mut tally.views).await?;
        }
    }
    if let Some(time) = last {
        let times = Instants::all(&walk.model, time, final_pairs);
        compare_reads(&live, &walk.model, &times, tally).await?;
        compare_single_reads(&live, &walk.model, time).await?;
        views::compare(&live, &walk.model, time, 8, &mut tally.views).await?;
        views::compare_single(&live, &walk.model, time).await?;
        compare_rebuild(&live, &walk.model, time).await?;
    }
    tally.cases += 1;
    Ok(())
}

// ── what a step answers ──────────────────────────────────────────────────────

/// Compares the store's `answer` with the model's, and pairs the ids they minted.
async fn compare_answers(
    live: &mut Live,
    after: &Model,
    taken: &Taken,
    answer: Result<Reply, EpistemicError>,
) -> Result<(), Failure> {
    let what = "the answer to the last step";
    match (&taken.outcome, answer) {
        (_, Err(e @ EpistemicError::Unreachable(_))) => Err(unexpected(what, &e)),
        (Err(refusal), Err(e)) if is_refusal(live, taken, refusal, &e) => Ok(()),
        (Err(refusal), answer) => Err(differ(what, refusal, format!("{answer:?}"))),
        (Ok(reply), Err(e)) => Err(differ(what, reply, format!("{e:?}"))),
        (Ok(reply), Ok(stored)) => {
            let text = format!("{stored:?}");
            if pair_replies(live, reply, stored)? {
                compare_extension_edges(live, after, reply).await?;
                pair_copies(live, after, reply).await
            } else {
                Err(differ(what, reply, text))
            }
        }
    }
}

/// Whether `err` is what `refusal` asks for: variant, field, the ids in question and how
/// the belief ended.
fn is_refusal(live: &Live, taken: &Taken, refusal: &Refusal, err: &EpistemicError) -> bool {
    let ids = &live.ids;
    match (&refusal.kind, err) {
        (Kind::InvalidInput, EpistemicError::InvalidInput(_))
        | (Kind::EntrenchmentViolation, EpistemicError::EntrenchmentViolation(_)) => true,
        (
            Kind::NotFound { field, ids: named },
            EpistemicError::NotFound {
                field: found,
                ids: missing,
                ..
            },
        ) => field == found && missing.iter().cloned().eq(ids.stores(named)),
        (
            Kind::Refused { field, ended },
            EpistemicError::Refused {
                field: found,
                ended: stored,
                ..
            },
        ) => {
            let expected = ended.as_ref().map(|how| {
                let (Op::End(request) | Op::EndWithEdges(EdgedEnd { end: request, .. })) =
                    &taken.step.op
                else {
                    unreachable!("only `end` is refused for an ending")
                };
                EndedBelief {
                    id: ids.store(&request.id),
                    state: if how.superseded {
                        EndedState::Superseded {
                            successor: how.successor.as_ref().map(|s| ids.store(s)),
                        }
                    } else {
                        EndedState::Retracted
                    },
                    edge: Some(ids.store(&how.edge).0.into()),
                    effective_at: how.effective,
                }
            });
            field == found && stored.as_deref() == expected.as_ref()
        }
        _ => false,
    }
}

/// Whether `stored` says what `reply` does. Ids new to the model are paired.
fn pair_replies(live: &mut Live, reply: &Reply, stored: Reply) -> Result<bool, Failure> {
    let ids = &mut live.ids;
    Ok(match (reply, stored) {
        (Reply::Observed(new), Reply::Observed(id))
        | (Reply::Asserted(new), Reply::Asserted(id)) => {
            ids.pair(new, id)?;
            true
        }
        (
            Reply::Ingested { belief, episodes },
            Reply::Ingested {
                belief: id,
                episodes: stored,
            },
        ) => {
            ids.pair(belief, id)?;
            let same = stored.len() == episodes.len();
            for (new, id) in episodes.iter().zip(stored) {
                ids.pair(new, id)?;
            }
            same
        }
        (Reply::Ended(ended), Reply::Ended(stored)) => {
            let Ended {
                id,
                edge,
                successor,
                effective_at,
                undermined,
            } = stored;
            ids.pair(&ended.edge, edge)?;
            let paired = match (&ended.successor, successor) {
                (Some(new), Some(id)) => ids.pair(new, id).map(|()| true)?,
                (None, None) => true,
                _ => false,
            };
            paired
                && id == ids.store(&ended.id)
                && effective_at == ended.effective_at
                && same_undermined(ids, &ended.undermined, &undermined)
        }
        (Reply::Withdrawn(withdrawn), Reply::Withdrawn(stored)) => {
            let Withdrawn {
                edge,
                kind,
                restored,
                ended_successor,
                undermined,
            } = stored;
            let paired = match (&withdrawn.ended_successor, ended_successor) {
                (Some((successor, new)), Some((id, edge))) => {
                    ids.pair(new, edge)?;
                    id == ids.store(successor)
                }
                (None, None) => true,
                _ => false,
            };
            paired
                && edge.as_str() == ids.store(&withdrawn.edge).as_str()
                && kind == withdrawn.kind
                && restored == withdrawn.restored.as_ref().map(|b| ids.store(b))
                && same_undermined(ids, &withdrawn.undermined, &undermined)
        }
        (Reply::Contested(contested), Reply::Contested(stored)) => {
            ids.pair(&contested.anomaly, stored.anomaly)?;
            ids.pair(&contested.edge, stored.edge)?;
            true
        }
        (Reply::RestsOn(edges), Reply::RestsOn(stored)) => {
            let mut same = edges.len() == stored.len();
            for ((assumption, edge), (id, stored)) in edges.iter().zip(stored) {
                if !ids.knows(edge) {
                    ids.pair(edge, &stored)?;
                }
                same &= id == ids.store(assumption);
                same &= stored.as_str() == ids.store(edge).as_str();
            }
            same
        }
        _ => false,
    })
}

/// Whether a reply names the undermined beliefs of the `model`, sorted by its own ids.
fn same_undermined(
    ids: &Ids,
    model: &Result<UnderminedBeliefs, String>,
    stored: &Result<UnderminedBeliefs, String>,
) -> bool {
    let expected = model.clone().map(|mut named| {
        for (id, _) in &mut named.beliefs {
            *id = ids.store(&*id);
        }
        named.beliefs.sort_by(|(a, _), (b, _)| a.cmp(b));
        named
    });
    *stored == expected
}

/// Compares the relations of the extension edges of a new belief.
async fn compare_extension_edges(live: &Live, after: &Model, reply: &Reply) -> Result<(), Failure> {
    let (Reply::Asserted(new)
    | Reply::Ended(Ended {
        successor: Some(new),
        ..
    })) = reply
    else {
        return Ok(());
    };
    let (expected, stored) = (&after.beliefs[new].relations, live.relations(new).await?);
    if stored == *expected {
        Ok(())
    } else {
        let what = format!("the extension edges of {new}");
        Err(differ(what, expected, format!("{stored:?}")))
    }
}

/// Pairs the rests-on edges that a successor took over, which no reply names,
/// and compares what the successor assumes.
async fn pair_copies(live: &mut Live, after: &Model, reply: &Reply) -> Result<(), Failure> {
    let Reply::Ended(Ended {
        successor: Some(successor),
        ..
    }) = reply
    else {
        return Ok(());
    };
    let expected = after.assumptions(successor);
    let stored = live.assumptions(successor).await?;
    let named: Vec<MemId> = stored.iter().map(|(a, _)| a.clone()).collect();
    if live.ids.models(&named)? != expected {
        let what = format!("what the successor {successor} assumes");
        return Err(differ(what, expected, format!("{stored:?}")));
    }
    for (assumption, edge) in stored {
        let assumption = live.ids.model(assumption);
        let copy = after.edges.iter().find(|e| {
            matches!(&e.link, Link::RestsOn { resting, assumption: a }
                if resting == successor && a.as_str() == assumption)
        });
        live.ids
            .pair(&copy.expect("an assumption's edge").id, edge)?;
    }
    Ok(())
}

// ── what a step leaves behind ────────────────────────────────────────────────

/// Compares which beliefs have an embedding.
async fn compare_embedded(live: &Live, model: &Model, tally: &mut Tally) -> Result<(), Failure> {
    let (expected, stored) = (model.embedded(), live.embedded().await?);
    if stored != expected {
        let what = "the beliefs with an embedding";
        return Err(differ(what, expected, format!("{stored:?}")));
    }
    let kept = expected.iter().any(|b| model.retracted_by_person(b));
    tally.kept_retracted += usize::from(kept);
    tally.lost += usize::from(expected.len() < model.beliefs.len());
    Ok(())
}

/// Compares what a rebuild at `now` finds to do, and which beliefs have an embedding after it.
async fn compare_rebuild(live: &Live, model: &Model, now: T) -> Result<(), Failure> {
    let (before, expected) = (model.embedded(), model.embedded_by_rebuild(now));
    let todo = [
        expected.difference(&before).count() as u64,
        before.difference(&expected).count() as u64,
    ];
    let fault = |e| unexpected("the rebuild of the embeddings", &e);
    let status = live
        .ledger
        .embedding_status(StubEmbedder::new(1024).model_id(), now)
        .await;
    let status = status.map_err(fault)?;
    let done = live.ledger.rebuild_embeddings(false, now).await;
    let done = done.map_err(fault)?;
    if [status.missing + status.mismatched, status.stale] != todo
        || [done.reembedded + done.failures, done.pruned] != todo
    {
        let what = format!("what a rebuild at {now} embeds and prunes");
        return Err(differ(what, todo, format!("{status:?}, {done:?}")));
    }
    let stored = live.embedded().await?;
    if stored == expected {
        Ok(())
    } else {
        let what = format!("the beliefs with an embedding after a rebuild at {now}");
        Err(differ(what, expected, format!("{stored:?}")))
    }
}

/// Compares how much the graph holds and where its head is, and returns that. It held
/// `earlier` before the step.
async fn compare_contents(
    db: &Db,
    taken: &Taken,
    after: &Model,
    earlier: &Counts,
) -> Result<Counts, Failure> {
    let stored = db.counts().await;
    let written = after.observations.values();
    let written = written.filter(|o| o.pending_in.is_none()).count();
    let contradictions = after.edges.iter();
    let contradictions = contradictions.filter(|e| matches!(e.link, Link::Contradiction { .. }));
    let items = after.beliefs.len() + after.episodes.len() + written + contradictions.count();
    let withdrawn = after.edges.iter().filter(|e| e.withdrawn.is_some());
    let derived = after.beliefs.values().filter(|b| !b.evidence.is_empty());
    let expected = Counts {
        items: items as u64,
        edges: after.edges.len() as u64,
        withdrawals: withdrawn.count() as u64,
        derivations: derived.count() as u64,
        head: Some(after.head.unwrap_or(T::UNIX_EPOCH)),
        // The model does not say who has written yet, only that a refused step does not.
        ..if taken.outcome.is_err() {
            earlier
        } else {
            &stored
        }
        .clone()
    };
    if stored == expected {
        Ok(stored)
    } else {
        let what = format!("what the graph holds after {:?}", taken.step.op);
        Err(differ(what, expected, format!("{stored:?}")))
    }
}

// ── what is believed afterwards ──────────────────────────────────────────────

async fn compare_reads(
    live: &Live,
    model: &Model,
    times: &Instants,
    tally: &mut Tally,
) -> Result<(), Failure> {
    let readers = || READERS.into_iter();
    let calls: Vec<(&str, T)> = readers()
        .flat_map(|r| times.world.iter().map(move |t| (r, *t)))
        .collect();
    let answers = live
        .ask(&calls, async |ledger, (reader, t)| {
            ledger.believed_at(&reading(reader, *t), *t).await
        })
        .await?;
    for ((reader, t), answer) in calls.iter().zip(answers) {
        let what = || format!("believed_at({t}) for {reader}");
        compare_set(live, what, &model.believed_at(reader, *t), answer, tally)?;
    }
    tally.believed_at += calls.len();

    let calls: Vec<(&str, T, T)> = readers()
        .flat_map(|r| times.pairs.iter().map(move |(t, c)| (r, *t, *c)))
        .collect();
    let answers = live
        .ask(&calls, async |ledger, (reader, t, c)| {
            ledger.believed_as_of(&reading(reader, *t), *t, *c).await
        })
        .await?;
    for ((reader, t, c), answer) in calls.iter().zip(answers) {
        let what = || format!("believed_as_of({t}, {c}) for {reader}");
        let expected = model.believed_as_of(reader, *t, *c);
        compare_set(live, what, &expected, answer, tally)?;
    }
    tally.believed_as_of += calls.len();

    let calls: Vec<(&str, &MemId, T)> = readers()
        .flat_map(|r| model.beliefs.keys().map(move |b| (r, b)))
        .flat_map(|(r, b)| times.now.iter().map(move |t| (r, b, *t)))
        .collect();
    let answers = live
        .ask(&calls, async |ledger, (reader, root, t)| {
            let root = live.ids.store(root);
            ledger.blast_radius(&reading(reader, *t), &root).await
        })
        .await?;
    for ((reader, root, t), answer) in calls.iter().zip(answers) {
        let what = || format!("blast_radius({root}) for {reader} at {t}");
        compare_radius(live, model, what, (reader, root, *t), answer, tally)?;
    }
    tally.blast_radius += calls.len();
    Ok(())
}

fn compare_radius(
    live: &Live,
    model: &Model,
    what: impl Fn() -> String,
    (reader, root, t): (&str, &MemId, T),
    answer: Result<Vec<MemId>, EpistemicError>,
    tally: &mut Tally,
) -> Result<(), Failure> {
    match (model.blast_radius(reader, root, t), answer) {
        (
            Err(_),
            Err(EpistemicError::NotFound {
                field: "id", ids, ..
            }),
        ) if ids.iter().eq([&live.ids.store(root)]) => Ok(()),
        (Err(refusal), answer) => Err(differ(what(), refusal, format!("{answer:?}"))),
        (Ok(expected), answer) => {
            if let Ok(stored) = &answer
                && !stored.is_sorted()
            {
                return Err(differ(what(), "sorted by id", format!("{stored:?}")));
            }
            tally.dependents += usize::from(!expected.is_empty());
            compare_set(live, what, &expected, answer, tally)
        }
    }
}

fn compare_set(
    live: &Live,
    what: impl Fn() -> String,
    expected: &BTreeSet<MemId>,
    answer: Result<Vec<MemId>, EpistemicError>,
    tally: &mut Tally,
) -> Result<(), Failure> {
    let stored = answer.map_err(|e| unexpected(&what(), &e))?;
    let stored = live.ids.models(&stored)?;
    tally.inhabited += usize::from(!stored.is_empty());
    if stored == *expected {
        Ok(())
    } else {
        Err(differ(what(), expected, format!("{stored:?}")))
    }
}

/// Repeats a few of the reads as plain calls of the ledger, without the batching.
async fn compare_single_reads(live: &Live, model: &Model, time: T) -> Result<(), Failure> {
    let tally = &mut Tally::default();
    let head = model.head.unwrap_or(time);
    for reader in READERS {
        let ctx = &reading(reader, time);
        let answer = live.ledger.believed_at(ctx, time).await;
        let what = || format!("a single believed_at({time}) for {reader}");
        compare_set(live, what, &model.believed_at(reader, time), answer, tally)?;
        let answer = live.ledger.believed_as_of(ctx, time, head).await;
        let what = || format!("a single believed_as_of({time}, {head}) for {reader}");
        let expected = model.believed_as_of(reader, time, head);
        compare_set(live, what, &expected, answer, tally)?;
        if let Some(root) = model.beliefs.keys().next() {
            let answer = live.ledger.blast_radius(ctx, &live.ids.store(root)).await;
            let what = || format!("a single blast_radius({root}) for {reader} at {time}");
            compare_radius(live, model, what, (reader, root, time), answer, tally)?;
        }
    }
    Ok(())
}
