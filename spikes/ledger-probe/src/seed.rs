//! One belief history, written to the shipped store and to the candidate schema.
//!
//! [`seed_old`] writes it through the shipped `MemWriter`, whose stamps an injected
//! clock sets; [`seed_new`] writes the same beliefs, endings and stamps in batches.
//! Each belief's [`key`] is its title in the shipped store and its `item-id` in the
//! candidate one, so reads of the two compare by it.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use anyhow::{Context, ensure};
use chrono::{DateTime, Duration, TimeZone, Utc};
use gecko_engine::db::{RouterGraphStore, run_graph_writes};
use gecko_extension_api::{
    ActorId, BeliefDraft, DerivationMethod, EpistemicWriter, GraphValue, GraphWrite, MemId,
    ProvenanceSource, RunContext, SupersedeMode, Visibility, WriteClock,
};
use mem_gecko::MemWriter;

use crate::ProbeDb;

/// The agent that owns every seeded belief.
pub const OWNER: &str = "agent:ledger-probe";

/// The beliefs one seeded run writes.
const BELIEFS_PER_RUN: usize = 100;

/// The rows one batched insert carries.
const BATCH: usize = 500;

/// A belief of a [`History`], recorded at `created_at` and drafted to hold over
/// `[valid_from, valid_to)`.
pub struct SeedBelief {
    pub created_at: DateTime<Utc>,
    pub valid_from: DateTime<Utc>,
    pub valid_to: Option<DateTime<Utc>>,
}

/// The end of the belief at index `ended`: a world change when it has an
/// `effective_at`, else a correction when it has a `successor`, else a retraction. It
/// is recorded at `created_at`, the successor's own stamp when there is one.
pub struct SeedEnding {
    pub ended: usize,
    pub successor: Option<usize>,
    pub effective_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl SeedEnding {
    /// When this ending is withdrawn, for one that is.
    fn withdrawn_at(&self) -> DateTime<Utc> {
        self.created_at + Duration::days(2)
    }
}

/// Beliefs in stamp order, their endings in stamp order, and the indices of the
/// endings that are withdrawn.
pub struct History {
    pub beliefs: Vec<SeedBelief>,
    pub endings: Vec<SeedEnding>,
    pub withdrawals: Vec<usize>,
}

impl History {
    /// An instant after every stamp of the history.
    pub fn now(&self) -> DateTime<Utc> {
        self.median_stamp() + Duration::hours(self.beliefs.len() as i64 / 2) + Duration::days(7)
    }

    /// The stamp of the middle belief.
    pub fn median_stamp(&self) -> DateTime<Utc> {
        self.beliefs[self.beliefs.len() / 2].created_at
    }

    /// Whether belief `i` holds at world time `t`, as recorded at `known`, or as recorded
    /// after the whole history when that is `None`.
    pub fn holds(&self, i: usize, t: DateTime<Utc>, known: Option<DateTime<Utc>>) -> bool {
        let recorded = |at: DateTime<Utc>| known.is_none_or(|known| at <= known);
        let belief = &self.beliefs[i];
        let ended = self.endings.iter().enumerate().any(|(e, ending)| {
            ending.ended == i
                && recorded(ending.created_at)
                && !(self.withdrawals.contains(&e) && recorded(ending.withdrawn_at()))
                && ending.effective_at.is_none_or(|effective| effective <= t)
        });
        recorded(belief.created_at)
            && belief.valid_from <= t
            && belief.valid_to.is_none_or(|valid_to| t < valid_to)
            && !ended
    }

    /// The beliefs whose ending is withdrawn, which the shipped store holds un-ended.
    pub fn withdrawn_beliefs(&self) -> HashSet<usize> {
        self.withdrawals
            .iter()
            .map(|&i| self.endings[i].ended)
            .collect()
    }
}

/// The key of belief `i`, as long as an id the shipped store mints.
pub fn key(i: usize) -> String {
    format!("mem/bel/{i:026}")
}

/// A splitmix64 generator.
struct Rng(u64);

impl Rng {
    /// A number in `0..bound`.
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % bound as u64) as usize
    }

    /// `count` distinct numbers of `range`, in random order.
    fn sample(&mut self, range: std::ops::Range<usize>, count: usize) -> Vec<usize> {
        let mut pool: Vec<usize> = range.collect();
        for i in 0..count {
            let j = i + self.below(pool.len() - i);
            pool.swap(i, j);
        }
        pool.truncate(count);
        pool
    }
}

/// `n` beliefs stamped an hour apart, half of them ended: 60% of the endings are
/// corrections, 20% retractions and 20% world changes effective inside the ended
/// belief's window, some of them after [`History::now`]. One ending in fifty is
/// withdrawn. The successors of corrections and world changes are among the `n`. The
/// same `n` and `seed` give the same history.
pub fn history(n: usize, seed: u64) -> History {
    let mut rng = Rng(seed);
    let endings_total = n / 2;
    let retractions = endings_total / 5;
    let world_changes = endings_total / 5;
    let first = Utc
        .with_ymd_and_hms(2025, 1, 1, 0, 0, 0)
        .single()
        .expect("a valid instant");

    // What ends a belief in each hour: a successor recorded on the hour, or a
    // retraction half past it. None comes before one belief in fifty is recorded.
    let warm_up = (n / 50).max(1);
    let successors = rng.sample(warm_up..n, endings_total - retractions);
    let changes: HashSet<usize> = successors[..world_changes].iter().copied().collect();
    let successors: HashSet<usize> = successors.into_iter().collect();
    let retracting: HashSet<usize> = rng.sample(warm_up..n, retractions).into_iter().collect();

    let mut beliefs: Vec<SeedBelief> = Vec::with_capacity(n);
    let mut endings: Vec<SeedEnding> = Vec::with_capacity(endings_total);
    let mut live: Vec<usize> = Vec::new();
    for i in 0..n {
        let created_at = first + Duration::hours(i as i64);
        let mut valid_from = created_at - Duration::minutes(rng.below(30 * 24 * 60) as i64);
        if successors.contains(&i) {
            let ended = live.swap_remove(rng.below(live.len()));
            let effective_at = changes.contains(&i).then(|| {
                let old = &beliefs[ended];
                let drawn = created_at + Duration::minutes(rng.below(80 * 24 * 60) as i64)
                    - Duration::days(20);
                let last = old.valid_to.map_or(drawn, |vt| vt - Duration::minutes(1));
                drawn.min(last).max(old.valid_from + Duration::minutes(1))
            });
            valid_from = effective_at.unwrap_or(valid_from);
            endings.push(SeedEnding {
                ended,
                successor: Some(i),
                effective_at,
                created_at,
            });
        }
        // One belief in five has an end of its own.
        let valid_to = (rng.below(5) == 0)
            .then(|| valid_from + Duration::minutes((60 + rng.below(540)) as i64 * 24 * 60));
        beliefs.push(SeedBelief {
            created_at,
            valid_from,
            valid_to,
        });
        live.push(i);
        if retracting.contains(&i) {
            endings.push(SeedEnding {
                ended: live.swap_remove(rng.below(live.len())),
                successor: None,
                effective_at: None,
                created_at: created_at + Duration::minutes(30),
            });
        }
    }
    let withdrawals = rng.sample(0..endings.len(), endings.len() / 50);
    History {
        beliefs,
        endings,
        withdrawals,
    }
}

/// A clock that reads the instant it was last set to.
struct SetClock(Mutex<DateTime<Utc>>);

impl SetClock {
    fn set(&self, now: DateTime<Utc>) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = now;
    }
}

impl WriteClock for SetClock {
    fn now(&self) -> DateTime<Utc> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Writes `history` through the shipped writer, one write at a time in stamp order,
/// and returns the id each belief was given. A withdrawn ending is not written: its
/// belief stays un-ended and its successor is written as a belief of its own.
pub async fn seed_old(db: &ProbeDb, history: &History) -> anyhow::Result<Vec<MemId>> {
    let clock = Arc::new(SetClock(Mutex::new(DateTime::UNIX_EPOCH)));
    let handle = db.router().graph_handle().await?.with_clock(clock.clone());
    let writer = MemWriter::without_embedder(Arc::new(RouterGraphStore::from_handle(handle)))
        .with_clock(clock.clone());

    let withdrawn: HashSet<usize> = history.withdrawals.iter().copied().collect();
    let mut by_successor: HashMap<usize, &SeedEnding> = HashMap::new();
    let mut retractions = Vec::new();
    for (i, ending) in history.endings.iter().enumerate() {
        if withdrawn.contains(&i) {
            continue;
        }
        match ending.successor {
            Some(successor) => {
                by_successor.insert(successor, ending);
            }
            None => retractions.push(ending),
        }
    }
    let mut retractions = retractions.into_iter().peekable();

    let mut ids: Vec<MemId> = Vec::with_capacity(history.beliefs.len());
    let mut run = None;
    for (i, belief) in history.beliefs.iter().enumerate() {
        if i % BELIEFS_PER_RUN == 0 {
            run = None;
        }
        let ctx = run.get_or_insert_with(|| {
            RunContext::new(
                ActorId(OWNER.to_string()),
                ProvenanceSource::Manual,
                belief.created_at,
            )
        });
        ctx.occurred_at = belief.created_at;
        clock.set(belief.created_at);
        let draft = BeliefDraft {
            text: key(i),
            visibility: Some(Visibility::Team),
            confidence: Some(0.8),
            entrenchment: None,
            valid_from: Some(belief.valid_from),
            valid_to: belief.valid_to,
        };
        let id = match by_successor.get(&i) {
            Some(ending) => {
                let mode = match ending.effective_at {
                    Some(_) => SupersedeMode::WorldChange,
                    None => SupersedeMode::Correction,
                };
                let old = ids[ending.ended].clone();
                let written = writer.supersede(ctx, old, draft, "seeded", mode).await?;
                ensure!(
                    written.mode == mode,
                    "belief {i} was applied as another mode"
                );
                written.id
            }
            None => {
                writer
                    .assert_belief(ctx, draft, &[], DerivationMethod::LlmSynthesis)
                    .await?
            }
        };
        ids.push(id);
        let next = history.beliefs.get(i + 1).map(|b| b.created_at);
        while let Some(ending) =
            retractions.next_if(|e| next.is_none_or(|next| e.created_at < next))
        {
            ctx.occurred_at = ending.created_at;
            clock.set(ending.created_at);
            writer.retract(ctx, ids[ending.ended].clone(), None).await?;
        }
    }
    Ok(ids)
}

/// A batched insert: its `given` variables, the query after them, and its rows.
struct Insert {
    given: Vec<(&'static str, &'static str)>,
    query: String,
    rows: Vec<Vec<GraphValue>>,
}

impl Insert {
    fn new(given: &[(&'static str, &'static str)], query: impl Into<String>) -> Self {
        Self {
            given: given.to_vec(),
            query: query.into(),
            rows: Vec::new(),
        }
    }

    /// Writes the rows in batches, each in a transaction of its own, requiring one
    /// answer per row.
    async fn write(self, db: &ProbeDb) -> anyhow::Result<()> {
        let decls: Vec<String> = self
            .given
            .iter()
            .map(|(name, ty)| format!("${name}: {ty}"))
            .collect();
        let query = format!("given {};\n{}", decls.join(", "), self.query);
        let mut router = db.router();
        for rows in self.rows.chunks(BATCH) {
            let write = GraphWrite {
                query: query.clone(),
                vars: self
                    .given
                    .iter()
                    .map(|(name, _)| name.to_string())
                    .collect(),
                rows: rows.to_vec(),
                expect_rows: Some(1),
            };
            let tx = router.begin_write().await?;
            run_graph_writes(&tx, &[write])
                .await
                .with_context(|| query.clone())?;
            tx.commit().await?;
        }
        Ok(())
    }
}

/// Writes `history` to the candidate schema with the read probe's additions: each
/// belief with its team-visible ownership, each ending, each withdrawal, and an
/// `ended-marker` on every belief with an ending that is not withdrawn.
pub async fn seed_new(db: &ProbeDb, history: &History) -> anyhow::Result<()> {
    let text = |s: String| GraphValue::String(s);
    let at = GraphValue::Datetime;

    let mut owner = Insert::new(
        &[("aid", "string")],
        "insert $a isa agent, has agent-id == $aid;",
    );
    owner.rows.push(vec![text(OWNER.to_string())]);
    owner.write(db).await?;

    const BELIEF: [(&str, &str); 4] = [
        ("id", "string"),
        ("ca", "datetime"),
        ("vf", "datetime"),
        ("aid", "string"),
    ];
    let belief = |valid_to: &str| {
        format!(
            "match $a isa agent, has agent-id $ai; $ai == $aid;
             insert $b isa belief, has item-id == $id, has created-at == $ca,
                 has valid-from == $vf{valid_to}, has method == \"llm-synthesis\";
               ownership (owned: $b, owner: $a), has visibility == \"team\";"
        )
    };
    let mut open = Insert::new(&BELIEF, belief(""));
    let mut bounded = Insert::new(
        &[&BELIEF[..], &[("vt", "datetime")]].concat(),
        belief(", has valid-to == $vt"),
    );
    for (i, b) in history.beliefs.iter().enumerate() {
        let mut row = vec![
            text(key(i)),
            at(b.created_at),
            at(b.valid_from),
            text(OWNER.to_string()),
        ];
        match b.valid_to {
            Some(valid_to) => {
                row.push(at(valid_to));
                bounded.rows.push(row);
            }
            None => open.rows.push(row),
        }
    }
    open.write(db).await?;
    bounded.write(db).await?;

    const ENDING: [(&str, &str); 3] = [("eid", "string"), ("ca", "datetime"), ("old", "string")];
    const SUCCESSOR: (&str, &str) = ("new", "string");
    let successor_match = "$n isa belief, has item-id $ni; $ni == $new;";
    let ending = |matched: &str, role: &str, effective: &str| {
        format!(
            "match $o isa belief, has item-id $oi; $oi == $old; {matched}
             insert ending (ended: $o{role}), has edge-id == $eid, has created-at == $ca{effective};"
        )
    };
    let mut retractions = Insert::new(&ENDING, ending("", "", ""));
    let mut corrections = Insert::new(
        &[&ENDING[..], &[SUCCESSOR]].concat(),
        ending(successor_match, ", successor: $n", ""),
    );
    let mut world_changes = Insert::new(
        &[&ENDING[..], &[SUCCESSOR, ("eff", "datetime")]].concat(),
        ending(
            successor_match,
            ", successor: $n",
            ", has effective-at == $eff",
        ),
    );
    let mut markers = Insert::new(
        &[("old", "string")],
        "match $o isa belief, has item-id $oi; $oi == $old;
         insert $o has ended-marker == true;",
    );
    let mut withdrawals = Insert::new(
        &[("eid", "string"), ("ca", "datetime")],
        "match $e isa ending, has edge-id $ei; $ei == $eid;
         insert withdrawal (withdrawn: $e), has created-at == $ca;",
    );
    let withdrawn: HashSet<usize> = history.withdrawals.iter().copied().collect();
    for (i, e) in history.endings.iter().enumerate() {
        let edge_id = format!("mem/end/{i:026}");
        let mut row = vec![text(edge_id.clone()), at(e.created_at), text(key(e.ended))];
        row.extend(e.successor.map(|s| text(key(s))));
        row.extend(e.effective_at.map(at));
        match (e.successor, e.effective_at) {
            (None, _) => &mut retractions,
            (Some(_), None) => &mut corrections,
            (Some(_), Some(_)) => &mut world_changes,
        }
        .rows
        .push(row);
        if withdrawn.contains(&i) {
            withdrawals
                .rows
                .push(vec![text(edge_id), at(e.withdrawn_at())]);
        } else {
            markers.rows.push(vec![text(key(e.ended))]);
        }
    }
    for insert in [
        retractions,
        corrections,
        world_changes,
        markers,
        withdrawals,
    ] {
        insert.write(db).await?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seed_mix_matches_the_recorded_benchmark() {
        let h = history(10_000, 7);
        assert_eq!(h.beliefs.len(), 10_000);
        assert_eq!(h.endings.len(), 5_000);
        assert_eq!(h.withdrawals.len(), 100);
        let successors = h.endings.iter().filter(|e| e.successor.is_some()).count();
        assert_eq!(successors, 4_000);
        let mut world_changes = 0;
        for ending in &h.endings {
            let Some(effective_at) = ending.effective_at else {
                continue;
            };
            world_changes += 1;
            let ended = &h.beliefs[ending.ended];
            assert!(ended.valid_from < effective_at);
            assert!(ended.valid_to.is_none_or(|vt| effective_at < vt));
        }
        assert_eq!(world_changes, 1_000);
    }
}
