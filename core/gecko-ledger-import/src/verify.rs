//! Comparing what is believed in the old database and in the new one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use gecko_extension_api::{ActorId, DateTime, GraphReader, ProvenanceSource, RunContext};
use gecko_ledger::Ledger;
use serde_json::Value;

use crate::export::{storage, string};
use crate::import::datetime;
use crate::plan::{Plan, plan};
use crate::tql::{new, old};
use crate::{Result, Source, export};

/// An actor of the comparison that neither database knows, and so sees only what is shared.
const STRANGER: &str = "an actor with no node";

/// An instant to compare at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Point {
    /// What holds at `t`, by all that is recorded.
    At { t: DateTime },
    /// What held at `t`, by what was recorded up to `c`.
    AsOf { t: DateTime, c: DateTime },
}

impl fmt::Display for Point {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::At { t } => write!(f, "at {}", t.to_rfc3339()),
            Self::AsOf { t, c } => {
                write!(f, "at {} as recorded by {}", t.to_rfc3339(), c.to_rfc3339())
            }
        }
    }
}

/// What a comparison found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verification {
    /// The actors compared for, one that neither database knows among them.
    pub actors: Vec<String>,
    pub points: Vec<Point>,
    /// How many beliefs the old database holds.
    pub beliefs: usize,
    /// One for each belief that is not believed alike, by its id.
    pub differences: Vec<Difference>,
}

/// A belief that is not believed alike in the two databases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    pub belief: String,
    /// What the two databases record differently of it.
    pub cause: String,
    /// The actors that believe it in one database alone, and when, among the points compared.
    /// Empty when what differs shows at none of them.
    pub seen: Vec<(String, Point)>,
}

impl fmt::Display for Verification {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "compared {} beliefs for {} actors at {} points: {} difference(s)",
            self.beliefs,
            self.actors.len(),
            self.points.len(),
            self.differences.len()
        )?;
        for difference in &self.differences {
            writeln!(f, "{}: {}", difference.belief, difference.cause)?;
            for (actor, point) in &difference.seen {
                writeln!(f, "  believed in one alone by `{actor}` {point}")?;
            }
        }
        Ok(())
    }
}

/// Compares what each actor believes in `source`, an old database, and in `target`, the new
/// one, at `now` and at up to `points` instants each of world and recorded time, spread over
/// those at which something changed in the old one.
///
/// Each database answers by its own rules. What the two record of every belief is compared
/// besides, so that a difference that shows at none of those instants is found, and one that
/// does has its cause.
pub async fn verify(
    source: Source<'_>,
    target: Arc<dyn gecko_ledger::Store>,
    now: DateTime,
    points: usize,
) -> Result<Verification> {
    let plan = plan(&export(source).await?)?;
    let was = planned(&plan);
    let is = stored(&*target.snapshot().await?).await?;
    let actors: Vec<String> = plan
        .agents
        .iter()
        .cloned()
        .chain([STRANGER.to_owned()])
        .collect();
    let points = instants(&was, now, points);

    let ledger = Ledger::new(target, None);
    let mut seen: BTreeMap<String, Vec<(String, Point)>> = BTreeMap::new();
    for actor in &actors {
        let ctx = RunContext::new(ActorId::new(&**actor), ProvenanceSource::Manual, now);
        for &point in &points {
            let (t, c) = match point {
                Point::At { t } => (t, None),
                Point::AsOf { t, c } => (t, Some(c)),
            };
            let before = old::believed_read(actor, t, c).run(source.snapshot).await?;
            let before = before
                .iter()
                .map(|doc| string(doc, "id").map(str::to_owned))
                .collect::<Result<BTreeSet<_>>>()?;
            let after = match c {
                None => ledger.believed_at(&ctx, t).await?,
                Some(c) => ledger.believed_as_of(&ctx, t, c).await?,
            };
            let after: BTreeSet<String> = after.into_iter().map(|id| id.0).collect();
            for id in before.symmetric_difference(&after) {
                let found = seen.entry(id.clone()).or_default();
                found.push((actor.clone(), point));
            }
        }
    }

    let ids: BTreeSet<&String> = was.keys().chain(is.keys()).collect();
    let mut differences = Vec::new();
    for id in ids {
        let seen = seen.remove(id).unwrap_or_default();
        let cause = match cause(was.get(id), is.get(id)) {
            Some(cause) => cause,
            None if seen.is_empty() => continue,
            None => "both databases record the same of it, so one of them misreads it".to_owned(),
        };
        differences.push(Difference {
            belief: id.clone(),
            cause,
            seen,
        });
    }
    Ok(Verification {
        actors,
        points,
        beliefs: was.len(),
        differences,
    })
}

/// What decides who believes a belief, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Facts {
    owner: String,
    visibility: String,
    created: DateTime,
    from: DateTime,
    to: Option<DateTime>,
    endings: Vec<End>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct End {
    at: DateTime,
    effective: Option<DateTime>,
    withdrawn: Option<DateTime>,
}

/// What the new database should record.
fn planned(plan: &Plan) -> BTreeMap<String, Facts> {
    let mut facts: BTreeMap<String, Facts> = plan
        .beliefs
        .iter()
        .map(|belief| {
            let facts = Facts {
                owner: belief.item.owner.clone(),
                visibility: belief.item.audience.as_str().to_owned(),
                created: belief.item.created,
                from: belief.from,
                to: belief.to,
                endings: Vec::new(),
            };
            (belief.item.id.clone(), facts)
        })
        .collect();
    for ending in &plan.endings {
        if let Some(facts) = facts.get_mut(&ending.ended) {
            facts.endings.push(End {
                at: ending.edge.created,
                effective: ending.effective_at,
                withdrawn: None,
            });
        }
    }
    facts
}

/// What the new database records.
async fn stored(snapshot: &dyn GraphReader) -> Result<BTreeMap<String, Facts>> {
    let time = |doc: &Value, key: &str| datetime(string(doc, key)?);
    let optional = |doc: &Value, key: &str| match &doc[key] {
        Value::Null => Ok(None),
        _ => time(doc, key).map(Some),
    };
    let list = |doc: &Value, key: &str| {
        let list = doc[key].as_array().cloned();
        list.ok_or_else(|| storage(format!("a graph document lacks a list `{key}`: {doc}")))
    };
    let mut facts = BTreeMap::new();
    for doc in new::beliefs_read().run(snapshot).await? {
        let mut endings = Vec::new();
        for ending in list(&doc, "endings")? {
            endings.push(End {
                at: time(&ending, "at")?,
                effective: optional(&ending, "effective")?,
                withdrawn: match list(&ending, "withdrawn")?.first() {
                    Some(withdrawal) => Some(time(withdrawal, "at")?),
                    None => None,
                },
            });
        }
        endings.sort();
        let belief = Facts {
            owner: string(&doc, "owner")?.to_owned(),
            visibility: string(&doc, "visibility")?.to_owned(),
            created: time(&doc, "created")?,
            from: time(&doc, "from")?,
            to: optional(&doc, "to")?,
            endings,
        };
        facts.insert(string(&doc, "id")?.to_owned(), belief);
    }
    Ok(facts)
}

/// What differs between what the old database records of a belief and what the new one does.
fn cause(was: Option<&Facts>, is: Option<&Facts>) -> Option<String> {
    let (was, is) = match (was, is) {
        (Some(was), Some(is)) => (was, is),
        (Some(was), None) => {
            let at = was.created.to_rfc3339();
            return Some(format!("recorded at {at} in the old database alone"));
        }
        (None, Some(is)) => {
            let at = is.created.to_rfc3339();
            return Some(format!("recorded at {at} in the new database alone"));
        }
        (None, None) => return None,
    };
    let window = |f: &Facts| (f.from, f.to);
    let differs = [
        ("owner", was.owner != is.owner, &was.owner, &is.owner),
        (
            "visibility",
            was.visibility != is.visibility,
            &was.visibility,
            &is.visibility,
        ),
        (
            "stamp",
            was.created != is.created,
            &was.created.to_rfc3339(),
            &is.created.to_rfc3339(),
        ),
        (
            "window",
            window(was) != window(is),
            &shown_window(was),
            &shown_window(is),
        ),
        (
            "ending",
            was.endings != is.endings,
            &shown_endings(was),
            &shown_endings(is),
        ),
    ];
    let differs: Vec<String> = differs
        .iter()
        .filter(|(_, differs, ..)| *differs)
        .map(|(what, _, was, is)| format!("{what}: {was} in the old database, {is} in the new"))
        .collect();
    (!differs.is_empty()).then(|| differs.join("; "))
}

fn shown_window(facts: &Facts) -> String {
    let to = facts.to.map_or("open".to_owned(), |to| to.to_rfc3339());
    format!("{} to {to}", facts.from.to_rfc3339())
}

fn shown_endings(facts: &Facts) -> String {
    let endings: Vec<String> = facts
        .endings
        .iter()
        .map(|end| {
            let mut shown = format!("recorded at {}", end.at.to_rfc3339());
            if let Some(at) = end.effective {
                shown.push_str(&format!(", effective {}", at.to_rfc3339()));
            }
            if let Some(at) = end.withdrawn {
                shown.push_str(&format!(", withdrawn at {}", at.to_rfc3339()));
            }
            shown
        })
        .collect();
    if endings.is_empty() {
        "none".to_owned()
    } else {
        endings.join(" and ")
    }
}

/// The points to compare at: up to `n` of the world times and `n` of the recorded times at
/// which something changes, and `now`. Each recorded time is paired with itself, with `now`
/// and with every world time chosen.
fn instants(facts: &BTreeMap<String, Facts>, now: DateTime, n: usize) -> Vec<Point> {
    let (mut world, mut recorded) = (BTreeSet::new(), BTreeSet::new());
    for f in facts.values() {
        world.extend([Some(f.from), f.to].into_iter().flatten());
        recorded.insert(f.created);
        for end in &f.endings {
            world.extend(end.effective);
            recorded.insert(end.at);
        }
    }
    let world = spread(&Vec::from_iter(world), n);
    let mut points = BTreeSet::from([Point::At { t: now }]);
    points.extend(world.iter().map(|&t| Point::At { t }));
    for c in spread(&Vec::from_iter(recorded), n) {
        points.extend([c, now].map(|t| Point::AsOf { t, c }));
        points.extend(world.iter().map(|&t| Point::AsOf { t, c }));
    }
    points.into_iter().collect()
}

/// Up to `n` of `all`, evenly spread, the first and the last among them.
fn spread(all: &[DateTime], n: usize) -> Vec<DateTime> {
    if all.len() <= n {
        return all.to_vec();
    }
    match n {
        0 => Vec::new(),
        1 => vec![all[all.len() - 1]],
        _ => (0..n).map(|i| all[i * (all.len() - 1) / (n - 1)]).collect(),
    }
}
