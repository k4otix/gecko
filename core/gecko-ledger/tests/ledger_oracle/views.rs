//! What the views show against the model: the list with its statuses, the diff, the anomaly
//! queue and the timeline, each compared whole, field by field.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::num::NonZeroUsize;

use gecko_extension_api::ledger::{UnderminedBeliefs, WithdrawnKind};
use gecko_extension_api::{ActorId, EpistemicError, GraphReader, GraphSnapshots, MemId};
use gecko_ledger::reads::{
    self, AddedBelief, AddedCause, AnomalyPage, AnomalyQuery, AnomalyRow, AnomalyStatus,
    BeliefDiff, BeliefListRow, BeliefPage, BeliefQuery, BeliefRow, DiffQuery, MAX_PAGE, ReadScope,
    RemovedBelief, RemovedCause, TimelineEvent, TimelinePage, TimelineQuery,
};

use crate::answers::{Change, Event, Status};
use crate::batched;
use crate::cases::Failure;
use crate::check::differ;
use crate::harness::{Live, unexpected};
use crate::model::{Link, Model, Refusal, Reply, T};
use crate::ops::READERS;

const WHOLE: NonZeroUsize = NonZeroUsize::new(MAX_PAGE).unwrap();

/// Everything a comparison has to have shown, so that it cannot pass on empty answers.
const SHOWN: [&str; 24] = [
    "added BecameEffective",
    "added Learned",
    "added Restored",
    "anomaly Active",
    "anomaly Active, as of",
    "anomaly Dismissed",
    "anomaly Dismissed, as of",
    "anomaly Resolved",
    "anomaly Resolved, as of",
    "contested",
    "event End",
    "event Withdrawal Contradiction",
    "event Withdrawal Ending",
    "event Withdrawal RestsOn",
    "removed Expired",
    "removed Retracted",
    "removed Superseded",
    "reply Expired",
    "reply Refuted",
    "supported false",
    "supported true",
    "undermined Expired",
    "undermined Refuted",
    "undermined for some",
];

/// How often the views and the replies showed what.
#[derive(Debug, Default)]
pub struct Shown(BTreeMap<String, usize>);

impl Shown {
    fn note(&mut self, what: String) {
        *self.0.entry(what).or_default() += 1;
    }

    pub fn add(&mut self, other: &Self) {
        for (what, n) in &other.0 {
            *self.0.entry(what.clone()).or_default() += n;
        }
    }

    /// Those of [`SHOWN`] never met.
    pub fn unmet(&self) -> Vec<&'static str> {
        let unmet = SHOWN.into_iter().filter(|what| !self.0.contains_key(*what));
        unmet.collect()
    }

    /// Notes what the reply `outcome` says it undermined.
    pub fn replies(&mut self, outcome: &Result<Reply, Refusal>) {
        let undermined = match outcome {
            Ok(Reply::Ended(ended)) => &ended.undermined,
            Ok(Reply::Withdrawn(withdrawn)) => &withdrawn.undermined,
            _ => return,
        };
        let Ok(UnderminedBeliefs { beliefs, .. }) = undermined else {
            unreachable!("the model's replies are whole")
        };
        for (_, how) in beliefs {
            self.note(format!("reply {how:?}"));
        }
    }
}

/// At most `n` of `all`, evenly spread, the last among them.
fn spread<X: Clone>(all: &[X], n: usize) -> Vec<X> {
    let stride = all.len().div_ceil(n).max(1);
    all.iter().rev().step_by(stride).cloned().collect()
}

// ── the questions ────────────────────────────────────────────────────────────

/// What a view gave.
type Answer<X> = Result<X, EpistemicError>;

async fn list(graph: &dyn GraphReader, (reader, now): (&str, T)) -> Answer<BeliefPage> {
    let actor = ActorId::new(reader);
    let query = BeliefQuery {
        limit: WHOLE,
        ..BeliefQuery::default()
    };
    reads::belief_list(&ReadScope::new(graph, &actor, now), &query).await
}

/// What a diff is asked: its reader, the time it is asked at, and the query.
type DiffCall = (&'static str, T, DiffQuery);

async fn diff(graph: &dyn GraphReader, (reader, now, query): &DiffCall) -> Answer<BeliefDiff> {
    let actor = ActorId::new(*reader);
    reads::belief_diff(&ReadScope::new(graph, &actor, *now), query).await
}

/// What the queue is asked: its reader, the time it is asked at, `known_at` and the status.
type QueueCall = (&'static str, T, Option<T>, Option<AnomalyStatus>);

async fn queue(
    graph: &dyn GraphReader,
    &(reader, now, known_at, status): &QueueCall,
) -> Answer<AnomalyPage> {
    let actor = ActorId::new(reader);
    let query = AnomalyQuery {
        status,
        known_at,
        limit: WHOLE,
        cursor: None,
    };
    reads::anomaly_list(&ReadScope::new(graph, &actor, now), &query).await
}

async fn timeline(
    graph: &dyn GraphReader,
    reader: &str,
    query: &TimelineQuery,
) -> Answer<TimelinePage> {
    let actor = ActorId::new(reader);
    // A timeline does not look at the time.
    reads::timeline(&ReadScope::new(graph, &actor, T::UNIX_EPOCH), query).await
}

const WHOLE_TIMELINE: TimelineQuery = TimelineQuery {
    limit: WHOLE,
    after: None,
};

// ── the expected answers ─────────────────────────────────────────────────────

/// The row of belief `b` at `now`, contested by what was recorded up to `known_at`.
fn row(
    live: &Live,
    model: &Model,
    b: &MemId,
    (reader, now): (&str, T),
    known_at: Option<T>,
) -> BeliefRow {
    let belief = &model.beliefs[b];
    BeliefRow {
        id: live.ids.store(b).0,
        text: Some(belief.text.clone()),
        method: belief.method,
        entrenchment: belief.method.tier(),
        confidence: belief.confidence,
        visibility: belief.visibility,
        owners: vec![belief.owner.to_string()],
        recorded_from: Some(belief.created),
        state: model.state(b),
        holds_now: model.holds(b, now),
        contested: model.contested(b, reader, known_at),
    }
}

fn expected_list(live: &Live, model: &Model, reader: &str, now: T) -> BeliefPage {
    let seen = model
        .beliefs
        .keys()
        .filter(|b| model.sees_belief(reader, b));
    let mut beliefs: Vec<BeliefListRow> = seen
        .map(|b| BeliefListRow {
            row: row(live, model, b, (reader, now), None),
            supported: model.supported(b),
            undermined: model.undermined(b, reader, now),
            messages: None,
            other_sources: None,
        })
        .collect();
    beliefs.sort_by_key(|b| Reverse(b.row.id.clone()));
    BeliefPage {
        beliefs,
        has_more: false,
        next_cursor: None,
    }
}

fn expected_diff(
    live: &Live,
    model: &Model,
    (reader, now, query): &DiffCall,
    changes: &BTreeMap<MemId, Change>,
) -> BeliefDiff {
    let (mut added, mut removed) = (Vec::new(), Vec::new());
    for (b, change) in changes {
        let row = row(live, model, b, (reader, *now), query.to);
        let mut add = |row, cause| added.push(AddedBelief { row, cause });
        let mut remove = |row, cause| removed.push(RemovedBelief { row, cause });
        match change {
            Change::Learned => add(row, AddedCause::Learned),
            Change::Restored => add(row, AddedCause::Restored),
            Change::BecameEffective => add(row, AddedCause::BecameEffective),
            Change::Superseded => remove(row, RemovedCause::Superseded),
            Change::Retracted => remove(row, RemovedCause::Retracted),
            Change::Expired => remove(row, RemovedCause::Expired),
        }
    }
    added.sort_by_key(|b| Reverse(b.row.id.clone()));
    removed.sort_by_key(|b| Reverse(b.row.id.clone()));
    BeliefDiff {
        added_total: added.len() as u64,
        removed_total: removed.len() as u64,
        added,
        removed,
        truncated: false,
    }
}

fn expected_queue(
    live: &Live,
    model: &Model,
    &(reader, now, known_at, wanted): &QueueCall,
) -> AnomalyPage {
    let mut anomalies = Vec::new();
    for (id, anomaly) in model.anomalies(reader, now, known_at) {
        let status = match anomaly.status {
            Status::Active => AnomalyStatus::Active,
            Status::Resolved => AnomalyStatus::Resolved,
            Status::Dismissed => AnomalyStatus::Dismissed,
        };
        if wanted.is_some_and(|wanted| wanted != status) {
            continue;
        }
        let blast: BTreeSet<MemId> = (anomaly.claims.iter())
            .flat_map(|claim| model.blast_radius(reader, claim, now).expect("it is seen"))
            .collect();
        let mut claims: Vec<BeliefRow> = (anomaly.claims.iter())
            .map(|claim| row(live, model, claim, (reader, now), known_at))
            .collect();
        claims.sort_by(|a, b| a.id.cmp(&b.id));
        anomalies.push(AnomalyRow {
            id: live.ids.store(&id).0,
            edge_id: live.ids.store(&anomaly.edge.id).0,
            status,
            created_at: anomaly.edge.created,
            run_id: live.runs.id(anomaly.edge.run),
            blast_radius_size: known_at.is_none().then_some(blast.len() as u64),
            claims,
        });
    }
    anomalies.sort_by_key(|row| Reverse(row.id.clone()));
    AnomalyPage {
        anomalies,
        has_more: false,
        next_cursor: None,
    }
}

fn expected_timeline(live: &Live, model: &Model, reader: &str) -> Vec<TimelineEvent> {
    let mut events = Vec::new();
    for event in model.timeline(reader) {
        let (at, kind, event) = match event {
            Event::End(edge) => {
                let Link::Ending {
                    ended,
                    successor,
                    effective,
                    same_claim,
                } = &edge.link
                else {
                    unreachable!("only an ending is an end")
                };
                let end = TimelineEvent::End {
                    edge_id: live.ids.store(&edge.id).0,
                    belief: live.ids.store(ended).0,
                    successor: successor.as_ref().map(|s| live.ids.store(s).0),
                    effective_at: *effective,
                    same_claim: *same_claim,
                    reason: edge.reason.clone(),
                    actor: edge.actor.to_string(),
                    run_id: live.runs.id(edge.run),
                    created_at: edge.created,
                };
                (edge.created, 0, end)
            }
            Event::Withdrawal(edge, items) => {
                let withdrawal = edge.withdrawn.expect("it was withdrawn");
                let mut beliefs: Vec<String> = items.iter().map(|i| live.ids.store(i).0).collect();
                beliefs.sort();
                let event = TimelineEvent::Withdrawal {
                    edge_id: live.ids.store(&edge.id).0,
                    edge_kind: match edge.link {
                        Link::Ending { .. } => WithdrawnKind::Ending,
                        Link::RestsOn { .. } => WithdrawnKind::RestsOn,
                        Link::Contradiction { .. } => WithdrawnKind::Contradiction,
                    },
                    beliefs,
                    // The generator's withdrawals give none.
                    reason: None,
                    actor: withdrawal.actor.to_string(),
                    run_id: live.runs.id(withdrawal.run),
                    created_at: withdrawal.at,
                };
                (withdrawal.at, 1, event)
            }
        };
        events.push(((Reverse(at), kind, Reverse(event.key().edge_id)), event));
    }
    events.sort_by(|(a, _), (b, _)| a.cmp(b));
    events.into_iter().map(|(_, event)| event).collect()
}

// ── the comparison ───────────────────────────────────────────────────────────

/// Requires `answer` to be `expected`, whole.
fn same<X: PartialEq + Debug>(
    what: impl FnOnce() -> String,
    expected: &X,
    answer: Answer<X>,
) -> Result<(), Failure> {
    match answer {
        Err(e) => Err(unexpected(&what(), &e)),
        Ok(stored) if stored == *expected => Ok(()),
        Ok(stored) => Err(differ(what(), expected, format!("{stored:?}"))),
    }
}

/// Compares the views of every reader in the state `model`, whose last step was at `time`,
/// at up to `samples` instants or pairs of them.
pub async fn compare(
    live: &Live,
    model: &Model,
    time: T,
    samples: usize,
    shown: &mut Shown,
) -> Result<(), Failure> {
    let boundaries = model.boundaries();
    let world = Vec::from_iter(boundaries.world.iter().copied());
    let recorded = Vec::from_iter(boundaries.recorded.iter().copied());
    let mut nows = spread(&world, samples);
    nows.push(time);
    let fault = |e: EpistemicError| unexpected("a batch of views", &e);

    let calls: Vec<(&str, T)> = readers(&nows).collect();
    let answers = batched::views(&*live.store, &calls, async |graph, call| {
        list(graph, *call).await
    });
    for ((reader, now), answer) in calls.iter().zip(answers.await.map_err(fault)?) {
        let expected = expected_list(live, model, reader, *now);
        note_list(model, &expected, *now, live, shown);
        same(
            || format!("the list for {reader} at {now}"),
            &expected,
            answer,
        )?;
    }

    let calls: Vec<DiffCall> = readers(&diffs(model, &nows, samples))
        .map(|(reader, (now, query))| (reader, now, query))
        .collect();
    let answers = batched::views(&*live.store, &calls, diff);
    for (call, answer) in calls.iter().zip(answers.await.map_err(fault)?) {
        let (reader, now, query) = call;
        let before = (query.as_of.unwrap_or(query.from), query.from);
        let after = (query.as_of.or(query.to).unwrap_or(*now), query.to);
        let changes = model.diff(reader, before, after);
        let expected = expected_diff(live, model, call, &changes);
        for b in &expected.added {
            shown.note(format!("added {:?}", b.cause));
        }
        for b in &expected.removed {
            shown.note(format!("removed {:?}", b.cause));
        }
        let what = || format!("the diff {query:?} for {reader} at {now}");
        same(what, &expected, answer)?;
    }

    let mut asked: Vec<(T, Option<T>, Option<AnomalyStatus>)> =
        nows.iter().map(|now| (*now, None, None)).collect();
    asked.extend(
        spread(&recorded, samples)
            .iter()
            .map(|c| (time, Some(*c), None)),
    );
    let c = recorded.get(recorded.len() / 2).copied();
    for status in [
        AnomalyStatus::Active,
        AnomalyStatus::Resolved,
        AnomalyStatus::Dismissed,
    ] {
        asked.extend([(time, None, Some(status)), (time, c, Some(status))]);
    }
    let calls: Vec<QueueCall> = readers(&asked)
        .map(|(reader, (now, known_at, status))| (reader, now, known_at, status))
        .collect();
    let answers = batched::views(&*live.store, &calls, queue);
    for (call, answer) in calls.iter().zip(answers.await.map_err(fault)?) {
        let (reader, now, known_at, status) = call;
        let expected = expected_queue(live, model, call);
        for row in &expected.anomalies {
            let then = known_at.map_or("", |_| ", as of");
            shown.note(format!("anomaly {:?}{then}", row.status));
        }
        let what = || format!("the {status:?} queue for {reader} at {now}, as of {known_at:?}");
        same(what, &expected, answer)?;
    }

    let answers = batched::views(&*live.store, &READERS, async |graph, reader| {
        timeline(graph, reader, &WHOLE_TIMELINE).await
    });
    for (reader, answer) in READERS.iter().zip(answers.await.map_err(fault)?) {
        let events = expected_timeline(live, model, reader);
        for event in &events {
            shown.note(match event {
                TimelineEvent::End { .. } => "event End".into(),
                TimelineEvent::Withdrawal { edge_kind, .. } => {
                    format!("event Withdrawal {edge_kind:?}")
                }
            });
        }
        let expected = TimelinePage {
            events,
            has_more: false,
            next_cursor: None,
        };
        same(|| format!("the timeline for {reader}"), &expected, answer)?;
    }
    Ok(())
}

/// Each of `asked` for each reader.
fn readers<X: Clone>(asked: &[X]) -> impl Iterator<Item = (&'static str, X)> {
    let each = |reader| asked.iter().map(move |x| (reader, x.clone()));
    READERS.into_iter().flat_map(each)
}

/// Up to `samples` diffs of each form, with the time each is asked at.
fn diffs(model: &Model, nows: &[T], samples: usize) -> Vec<(T, DiffQuery)> {
    let boundaries = model.boundaries();
    let recorded = Vec::from_iter(boundaries.recorded.iter().copied());
    let all = Vec::from_iter(boundaries.all());
    let pairs = |instants: &[T]| {
        let pairs: Vec<(T, T)> = (instants.iter().enumerate())
            .flat_map(|(i, from)| instants[i..].iter().map(move |to| (*from, *to)))
            .collect();
        spread(&pairs, samples)
    };
    let mut asked = Vec::new();
    // The world times taken in turn, so that one form meets several.
    let mut turns = nows.iter().copied().cycle();
    let mut now = || turns.next().expect("the time of the last step");
    for (from, to) in pairs(&all) {
        let query = DiffQuery {
            from,
            to: Some(to),
            as_of: None,
        };
        asked.push((now(), query));
    }
    for (from, to) in pairs(&recorded) {
        let query = DiffQuery {
            from,
            to: Some(to),
            as_of: Some(now()),
        };
        asked.push((now(), query));
    }
    for from in spread(&recorded, samples) {
        let now = now();
        asked.push((now, DiffQuery::changed_since(from, now)));
    }
    asked
}

fn note_list(model: &Model, expected: &BeliefPage, now: T, live: &Live, shown: &mut Shown) {
    for b in &expected.beliefs {
        if b.row.contested {
            shown.note("contested".into());
        }
        if let Some(supported) = b.supported {
            shown.note(format!("supported {supported}"));
        }
        if let Some(undermined) = b.undermined {
            shown.note(format!("undermined {undermined:?}"));
            let id = MemId::new(live.ids.model(&b.row.id));
            let differs = |reader: &&str| {
                model.sees_belief(reader, &id)
                    && model.undermined(&id, reader, now) != Some(undermined)
            };
            if READERS.iter().any(differs) {
                shown.note("undermined for some".into());
            }
        }
    }
}

/// Asks each view once for every reader of a snapshot of the store, without the batching,
/// and walks the timeline in small pages.
pub async fn compare_single(live: &Live, model: &Model, time: T) -> Result<(), Failure> {
    let snapshot = live.store.snapshot().await;
    let snapshot = &*snapshot.map_err(|e| unexpected("a snapshot", &e))?;
    let recorded = Vec::from_iter(model.boundaries().recorded);
    for reader in READERS {
        let what = |view: &str| format!("a single {view} for {reader} at {time}");
        let expected = expected_list(live, model, reader, time);
        same(
            || what("list"),
            &expected,
            list(snapshot, (reader, time)).await,
        )?;
        if let Some(from) = recorded.get(recorded.len() / 2) {
            let call = (reader, time, DiffQuery::changed_since(*from, time));
            let changes = model.diff(reader, (time, *from), (time, None));
            let expected = expected_diff(live, model, &call, &changes);
            same(|| what("diff"), &expected, diff(snapshot, &call).await)?;
        }
        let call = (reader, time, None, None);
        let expected = expected_queue(live, model, &call);
        same(|| what("queue"), &expected, queue(snapshot, &call).await)?;

        let expected = expected_timeline(live, model, reader);
        let mut query = TimelineQuery {
            limit: NonZeroUsize::new(3).unwrap(),
            after: None,
        };
        let mut events = Vec::new();
        loop {
            let page = timeline(snapshot, reader, &query).await;
            let page = page.map_err(|e| unexpected("a page of the timeline", &e))?;
            query.after = page.events.last().map(TimelineEvent::key);
            events.extend(page.events);
            if !page.has_more || events.len() > expected.len() {
                break;
            }
        }
        same(|| what("timeline by threes"), &expected, Ok(events))?;
    }
    Ok(())
}
