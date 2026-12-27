//! The beliefs behind the matrix and the Detection Rules workbench: which claims hold and
//! which ended, how, and which verdicts count with what they rest on; now, and by what was
//! recorded before a withdrawal.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use cyber_gecko::detect::{
    self, CellStatus, DetectError, DetectionDetail, DetectionVerdict, EndReason, Matrix,
    MatrixRequest, PrecisionRequest, PrecisionWindow, TelemetryMapRequest,
};
use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};

use crate::check::{Digest, mismatch};
use crate::graph::*;
use crate::harness::{CaseError, Written};
use crate::model::{BeliefModel, Eval, FollowUp, Point, present};
use crate::now;

/// The precision window, which every verdict but an old one starts in.
const WINDOW: Duration = Duration::hours(3);

/// The claims and verdicts of a graph with the ids the ledger gave them.
struct Beliefs<'a> {
    g: &'a GenGraph,
    claims: &'a [Written],
    verdicts: &'a [Written],
}

/// An ended claim: its id, how it ended, until when it held, and the ending with its stamp.
type Ended = (
    String,
    &'static str,
    Option<DateTime<Utc>>,
    Option<(String, DateTime<Utc>)>,
);

/// What one rule's detail says of its beliefs.
#[derive(Debug, PartialEq, Eq)]
struct Rule {
    holding: BTreeSet<String>,
    ended: BTreeSet<Ended>,
    /// Each verdict listed, with the ids it rests on.
    verdicts: BTreeSet<(String, &'static str, Vec<String>)>,
    /// True positives, false positives and benign trues.
    counts: [u64; 3],
}

fn tally<'a>(verdicts: impl Iterator<Item = &'a DetectionVerdict>) -> [u64; 3] {
    let mut counts = [0; 3];
    for v in verdicts {
        counts[*v as usize] += 1;
    }
    counts
}

fn counts(p: &detect::RulePrecision) -> [u64; 3] {
    let c = &p.totals;
    [c.true_positives, c.false_positives, c.benign_true]
}

impl Beliefs<'_> {
    /// Every claim `actor` sees, with its id and history.
    fn claims<'s>(
        &'s self,
        actor: &'s str,
    ) -> impl Iterator<Item = (&'s GenClaim, &'s Written, BeliefModel)> {
        let claims = self.g.claims.iter().zip(self.claims).enumerate();
        claims
            .filter(move |(_, (c, _))| c.is_visible_to(actor))
            .map(|(i, (c, w))| (c, w, BeliefModel::claim(i, c.state)))
    }

    /// Every verdict `actor` sees, likewise.
    fn verdicts<'s>(
        &'s self,
        actor: &'s str,
    ) -> impl Iterator<Item = (&'s GenVerdict, &'s Written, BeliefModel)> {
        let verdicts = self.g.verdicts.iter().zip(self.verdicts).enumerate();
        verdicts
            .filter(move |(_, (v, _))| {
                v.visibility == gecko_extension_api::ledger::Audience::Team
                    || WRITERS[v.writer] == actor
            })
            .map(|(i, (v, w))| (v, w, BeliefModel::verdict(i, v.state)))
    }

    /// The verdicts on `logic` that count at `p`.
    fn counted<'s>(
        &'s self,
        actor: &'s str,
        logic: usize,
        p: Point,
    ) -> impl Iterator<Item = (&'s GenVerdict, &'s Written, BeliefModel)> {
        self.verdicts(actor).filter(move |(v, _, m)| {
            v.logic == logic && m.holds_at(p) && m.valid_from >= p.valid - WINDOW
        })
    }

    fn rule(&self, actor: &str, logic: usize, p: Point) -> Rule {
        let mut rule = Rule {
            holding: BTreeSet::new(),
            ended: BTreeSet::new(),
            verdicts: BTreeSet::new(),
            counts: tally(self.counted(actor, logic, p).map(|(v, _, _)| &v.verdict)),
        };
        for (c, written, model) in self.claims(actor) {
            if c.logic != logic || !model.exists_at(p) {
                continue;
            }
            let id = written.id.0.clone();
            if model.holds_at(p) {
                rule.holding.insert(id);
                continue;
            }
            let Some(ending) = model.ending_at(p) else {
                rule.ended.insert((id, "expired", model.valid_to, None));
                continue;
            };
            let (how, until) = match ending.how {
                FollowUp::Retract => ("retracted", model.valid_to),
                FollowUp::Correct => ("superseded", model.valid_to),
                FollowUp::WorldChange { eff } => ("superseded", Some(eff)),
            };
            let edge = written.ending.clone().expect("an ended claim has its edge");
            rule.ended
                .insert((id, how, until, Some((edge.0, ending.at))));
        }
        for (v, written, model) in self.counted(actor, logic, p) {
            let mut rests_on: Vec<String> = v
                .assumptions
                .iter()
                .filter(|a| self.g.claims[a.claim].is_visible_to(actor))
                .filter(|a| match p.recorded {
                    None => !a.withdrawn,
                    Some(c) => {
                        model.assumed_at() <= c && !(a.withdrawn && model.unassumed_at() <= c)
                    }
                })
                .map(|a| self.claims[a.claim].id.0.clone())
                .collect();
            rests_on.sort();
            rule.verdicts
                .insert((written.id.0.clone(), v.verdict.as_str(), rests_on));
        }
        rule
    }

    /// Each rule of the list with how many claims it has and its counts.
    fn list(&self, actor: &str, p: Point) -> BTreeMap<String, (u32, [u64; 3])> {
        (0..self.g.logics)
            .filter(|&l| {
                self.claims(actor)
                    .any(|(c, _, m)| c.logic == l && m.exists_at(p))
                    || self
                        .verdicts(actor)
                        .any(|(v, _, m)| v.logic == l && m.exists_at(p))
            })
            .map(|l| {
                let rule = self.rule(actor, l, p);
                let holding = u32::try_from(rule.holding.len()).expect("a few claims");
                (concept_id("logic", l), (holding, rule.counts))
            })
            .collect()
    }

    /// The claims holding at `p`, each with its technique.
    fn cells(&self, actor: &str, p: Point) -> BTreeSet<(String, String)> {
        self.claims(actor)
            .filter(|(_, _, m)| m.holds_at(p))
            .map(|(c, w, _)| (technique_concept_id(self.g, c.technique), w.id.0.clone()))
            .collect()
    }
}

/// The part of `d` that [`Rule`] predicts.
fn observed(d: &DetectionDetail) -> Rule {
    Rule {
        holding: d.claims.iter().map(|c| c.belief_id.clone()).collect(),
        ended: d
            .ended_claims
            .iter()
            .map(|c| {
                let how = match c.reason {
                    EndReason::Retracted => "retracted",
                    EndReason::Superseded => "superseded",
                    EndReason::Expired => "expired",
                };
                let edge = c.edge_id.clone().zip(c.ended_recorded_at);
                (c.belief_id.clone(), how, c.valid_to, edge)
            })
            .collect(),
        verdicts: d
            .dispositions
            .iter()
            .map(|v| (v.belief_id.clone(), v.verdict.as_str(), v.rests_on.clone()))
            .collect(),
        counts: counts(&d.precision),
    }
}

/// The points a case is read at: now; `NOW` as recorded once the first claim whose ending
/// was withdrawn had ended, and once the last verdict had; each with the rule it is about.
fn points(g: &GenGraph) -> Vec<(Point, Vec<usize>)> {
    let restored = g.claims.iter().enumerate().find_map(|(i, c)| {
        let model = BeliefModel::claim(i, c.state);
        model.ending?.withdrawn_at?;
        Some((model.before_withdrawals(), c.logic))
    });
    let last = g.verdicts.iter().enumerate().next_back().map(|(i, v)| {
        let model = BeliefModel::verdict(i, v.state);
        (model.before_withdrawals(), v.logic)
    });
    let past: Vec<_> = restored.into_iter().chain(last).collect();
    let rules: BTreeSet<usize> = past.iter().map(|(_, l)| *l).collect();
    let mut points = vec![(present(now()), rules.into_iter().collect())];
    points.extend(past.into_iter().map(|(c, l)| {
        let p = Point {
            valid: now(),
            recorded: Some(c),
        };
        (p, vec![l])
    }));
    points
}

/// Each claimed technique of the telemetry map on platform `p`, by concept id: its status
/// and the logics that claim it; `None` when the read refuses the platform.
type MapCells = Option<BTreeMap<String, (CellStatus, BTreeSet<String>)>>;

async fn map_cells(
    store: &dyn GraphReader,
    who: &ActorId,
    point: &BitemporalPoint,
    p: usize,
) -> Result<MapCells, CaseError> {
    let req = TelemetryMapRequest::new(Some(PLATFORMS[p].to_string()), None)?;
    match detect::telemetry_map(store, who, point, &req).await {
        Ok(map) => Ok(Some(
            map.techniques
                .into_iter()
                .map(|t| {
                    let logics = t.claims.into_iter().map(|c| c.logic_id).collect();
                    (t.concept_id, (t.status, logics))
                })
                .collect(),
        )),
        Err(DetectError::InvalidInput { field, .. }) if field == "platform" => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn statuses(cells: &MapCells) -> Option<BTreeMap<String, CellStatus>> {
    let cells = cells.as_ref()?;
    Some(cells.iter().map(|(t, (s, _))| (t.clone(), *s)).collect())
}

/// The claimed cells of the matrix narrowed to platform `p`, each with its status; `None`
/// when the read refuses the platform.
async fn narrowed_matrix(
    store: &dyn GraphReader,
    who: &ActorId,
    point: &BitemporalPoint,
    p: usize,
) -> Result<Option<BTreeMap<String, CellStatus>>, CaseError> {
    let req = MatrixRequest {
        platform: Some(PLATFORMS[p].to_string()),
        overlay: None,
    };
    match detect::matrix(store, who, point, &req).await {
        Ok(m) => Ok(Some(
            m.techniques
                .into_iter()
                .filter(|c| c.status != CellStatus::Undetected)
                .map(|c| (c.concept_id, c.status))
                .collect(),
        )),
        Err(DetectError::InvalidInput { field, .. }) if field == "platform" => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// The techniques that list platform `p`, by concept id.
fn listing(g: &GenGraph, p: usize) -> BTreeSet<String> {
    (0..g.techniques.len())
        .filter(|&t| technique_platforms(t).contains(&p))
        .map(|t| technique_concept_id(g, t))
        .collect()
}

/// The claimed cells of `matrix` whose technique lists platform `p`, each with its status
/// there, which is unassessed on a platform the matrix does not evaluate.
fn matrix_on(g: &GenGraph, matrix: &Matrix, p: usize) -> BTreeMap<String, CellStatus> {
    let listing = listing(g, p);
    let cells = matrix.techniques.iter();
    cells
        .filter(|c| c.status != CellStatus::Undetected && listing.contains(&c.concept_id))
        .map(|c| {
            let there = c.platforms.iter().find(|x| x.platform == PLATFORMS[p]);
            let status = there.map_or(CellStatus::Unassessed, |x| x.status);
            (c.concept_id.clone(), status)
        })
        .collect()
}

/// The (logic, technique) pairs `blinded` has blind on platform `p` whose technique lists
/// it; `None` when `blinded` cannot judge.
fn blinded_on(g: &GenGraph, actor: &str, p: usize) -> Option<BTreeSet<(String, String)>> {
    let e = Eval::new(g);
    let blinded = e.blinded(actor).ok()?;
    let listing = listing(g, p);
    let pairs = blinded.blinded_detections.into_iter();
    Some(
        pairs
            .filter(|d| d.blind_platforms.iter().any(|b| b.platform == PLATFORMS[p]))
            .filter(|d| listing.contains(&d.technique_concept_id))
            .map(|d| (d.concept_id, d.technique_concept_id))
            .collect(),
    )
}

/// Compares the telemetry map with `matrix`, on every platform now and on
/// [`past_platform`] at a past point, and its blind pairs with `blinded`'s.
async fn check_map(
    store: &dyn GraphReader,
    g: &GenGraph,
    actor: &str,
    point: &BitemporalPoint,
    matrix: &Matrix,
    digest: &mut Digest,
) -> Result<(), CaseError> {
    let who = ActorId::new(actor);
    let now = matches!(point, BitemporalPoint::Present { .. });
    let platforms = if now {
        (0..PLATFORMS.len()).collect()
    } else {
        vec![past_platform(g)]
    };
    let declared = Eval::new(g).declared();
    for p in platforms {
        let at = format!("({actor}, {point:?}, {})", PLATFORMS[p]);
        let cells = map_cells(store, &who, point, p).await?;
        let got = statuses(&cells);
        if now && is_known_platform(g, p) {
            let want = Some(matrix_on(g, matrix, p));
            if got != want {
                return Err(mismatch(&format!("telemetry map{at}"), &got, &want, g));
            }
        } else {
            let want = narrowed_matrix(store, &who, point, p).await?;
            if got != want || (now && got.is_some()) {
                return Err(mismatch(&format!("telemetry map{at}"), &got, &want, g));
            }
        }
        if now
            && declared.contains(PLATFORMS[p])
            && let Some(want) = blinded_on(g, actor, p)
        {
            let blind = cells
                .iter()
                .flatten()
                .filter(|(_, (s, _))| *s == CellStatus::Blind);
            let got: BTreeSet<(String, String)> = blind
                .flat_map(|(t, (_, logics))| logics.iter().map(|l| (l.clone(), t.clone())))
                .collect();
            if got != want {
                return Err(mismatch(
                    &format!("the map's blind pairs{at}"),
                    &got,
                    &want,
                    g,
                ));
            }
        }
        digest.insert(format!("telemetry map{at}"), format!("{cells:?}"));
    }
    Ok(())
}

/// Compares the matrix, the telemetry map, the rules list, the details of the rules
/// [`points`] names and their precision, for each actor at each point.
pub async fn check(
    store: &dyn GraphReader,
    g: &GenGraph,
    claims: &[Written],
    verdicts: &[Written],
    digest: &mut Digest,
) -> Result<(), CaseError> {
    let beliefs = Beliefs {
        g,
        claims,
        verdicts,
    };
    let seconds = u64::try_from(WINDOW.num_seconds()).expect("a positive window");
    let window = PrecisionWindow::new(seconds)?;
    for (p, rules) in points(g) {
        let point = match p.recorded {
            None => BitemporalPoint::Present { now: p.valid },
            Some(recorded_at) => BitemporalPoint::AsRecorded {
                valid_at: p.valid,
                recorded_at,
            },
        };
        for actor in WRITERS.into_iter().chain([FRESH]) {
            let who = ActorId::new(actor);
            let at = format!("({actor}, {point:?})");

            let matrix = detect::matrix(store, &who, &point, &MatrixRequest::default()).await?;
            let live = matrix.techniques.iter().flat_map(|cell| {
                let claims = cell.claims.iter();
                claims.map(|c| (cell.concept_id.clone(), c.belief_id.clone()))
            });
            let retired = matrix.retired_claims.iter();
            let retired = retired.map(|c| (c.technique_concept_id.clone(), c.belief_id.clone()));
            let got: BTreeSet<_> = live.chain(retired).collect();
            let want = beliefs.cells(actor, p);
            if got != want {
                return Err(mismatch(&format!("matrix{at}"), &got, &want, g));
            }
            check_map(store, g, actor, &point, &matrix, digest).await?;

            let list = detect::detections(store, &who, &point, window).await?;
            let got: BTreeMap<_, _> = list
                .rules
                .iter()
                .map(|(id, r)| (id.clone(), (r.claim_count, counts(&r.precision))))
                .collect();
            let want = beliefs.list(actor, p);
            if got != want {
                return Err(mismatch(&format!("detections{at}"), &got, &want, g));
            }
            digest.insert(format!("detections{at}"), format!("{got:?}"));

            for &logic in &rules {
                let id = concept_id("logic", logic);
                let detail = detect::detection(store, &who, &point, window, &id).await?;
                let got = observed(&detail);
                let want = beliefs.rule(actor, logic, p);
                if got != want {
                    return Err(mismatch(&format!("detection {id}{at}"), &got, &want, g));
                }
                if p.recorded.is_none() {
                    let req = PrecisionRequest::new(id.clone(), window)?;
                    let precision = detect::precision(store, &who, p.valid, req).await?;
                    if counts(&precision.counts) != want.counts {
                        return Err(mismatch(
                            &format!("precision {id}{at}"),
                            &counts(&precision.counts),
                            &want.counts,
                            g,
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}
