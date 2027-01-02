//! The belief card: one belief with its computed intervals, its edges in force and the edges
//! of extensions, as one reader sees them.

use std::collections::{BTreeMap, BTreeSet};
use std::slice;

use gecko_extension_api::ledger::Undermined;
use gecko_extension_api::{DateTime, EpistemicError, MemId, kebab};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ReadScope;
use super::domain_edges::{DomainEdge, domain_edges};
use super::rows::{BeliefListRow, BeliefRow, list_rows};
use crate::draft::Window;
use crate::items::{self, Kind};
use crate::{Result, row, tql};

/// One belief and everything linked to it that the reader can see. Only edges in force are
/// listed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefCardView {
    #[serde(flatten)]
    pub row: BeliefRow,
    /// Whether it cites a call that succeeded; `None` unless its method claims that.
    pub supported: Option<bool>,
    /// What became of the supports the reader can see; `None` when all are intact.
    #[serde(default, with = "kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabUndermined>")
    )]
    pub undermined: Option<Undermined>,
    /// What it held over and while which was recorded, in recorded order.
    pub intervals: Vec<IntervalView>,
    pub ending: Option<EndingView>,
    /// The endings that name it as successor, by the id of the ended belief.
    pub replaces: Vec<ReplacedView>,
    /// Its assumptions, by id.
    pub rests_on: Vec<AssumptionView>,
    /// The contradictions with at least one other claim the reader can see, oldest first.
    pub contradictions: Vec<ContradictionView>,
    /// How the recalls it drew on found their beliefs: their distinct methods in order,
    /// `none` when it drew on no recall, and `None` when none of them recorded its method.
    pub retrieval_provenance: Option<String>,
    pub domain_edges: Vec<DomainEdge>,
}

/// A window of world time, and the stretch of recorded time over which it was the belief's.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IntervalView {
    pub valid_from: DateTime,
    pub valid_to: Option<DateTime>,
    pub recorded_from: DateTime,
    pub recorded_to: Option<DateTime>,
}

/// How the belief ended.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndingView {
    pub edge_id: String,
    /// The actor that ended it.
    pub ender: String,
    pub at: DateTime,
    pub run_id: String,
    pub reason: Option<String>,
    /// Until when it holds; `None` says that it never held.
    pub effective_at: Option<DateTime>,
    /// The belief that replaced it. When the state is superseded, `None` says that the
    /// reader cannot see which.
    pub successor: Option<String>,
    /// Whether the successor restates the same claim.
    pub same_claim: bool,
}

/// A belief that this one replaced.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ReplacedView {
    pub edge_id: String,
    pub id: String,
    pub at: DateTime,
    pub reason: Option<String>,
    pub effective_at: Option<DateTime>,
    pub same_claim: bool,
}

/// An item the belief rests on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AssumptionView {
    pub edge_id: String,
    pub id: String,
    /// The actor that declared it. The ledger's schema requires one.
    pub declarer: Option<String>,
    pub created_at: DateTime,
}

/// A contradiction over the belief, by its other claims that the reader can see.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContradictionView {
    pub anomaly: String,
    pub edge_id: String,
    pub created_at: DateTime,
    pub peers: Vec<String>,
}

/// The card of belief `id` (SPEC 5.9). An `id` that is hidden, missing or no belief is
/// `NotFound`.
pub async fn belief_card(scope: &ReadScope<'_>, id: &MemId) -> Result<BeliefCardView> {
    let ids = slice::from_ref(id);
    let seen = items::visible(scope.snapshot, scope.actor, Kind::BELIEF, ids).await?;
    items::require("id", Kind::BELIEF, ids, |id| seen.contains(id))?;
    let absent = |what| EpistemicError::Storage(format!("belief `{id}` has no {what}"));
    let card_read = tql::reads::card::card_read(scope.actor, id);
    let (mut list, docs, domain_edges) = tokio::try_join!(
        list_rows(scope, ids, None),
        card_read.run(scope.snapshot),
        domain_edges(scope, id),
    )?;
    let BeliefListRow {
        row,
        supported,
        undermined,
        ..
    } = list.pop().ok_or_else(|| absent("row"))?;
    let doc = docs.first().ok_or_else(|| absent("card"))?;

    let mut endings = row::list(doc, "endings")?
        .iter()
        .map(Ending::from_doc)
        .collect::<Result<Vec<_>>>()?;
    endings.sort_by_key(|ending| ending.view.at);
    let window = Window {
        from: row::datetime(doc, "from")?,
        to: row::optional(doc, "to", row::datetime)?,
    };
    Ok(BeliefCardView {
        row,
        supported,
        undermined,
        intervals: intervals(&window, row::datetime(doc, "created")?, &endings),
        ending: endings
            .into_iter()
            .find(|ending| ending.withdrawn.is_none())
            .map(|ending| ending.view),
        replaces: replaces(doc)?,
        rests_on: rests_on(doc)?,
        contradictions: contradictions(doc)?,
        retrieval_provenance: retrieval_provenance(doc)?,
        domain_edges,
    })
}

/// An ending, in force or withdrawn.
struct Ending {
    view: EndingView,
    withdrawn: Option<DateTime>,
}

impl Ending {
    fn from_doc(doc: &Value) -> Result<Self> {
        let withdrawal = row::list(doc, "withdrawal")?.first();
        let successor = row::list(doc, "successor")?.first();
        Ok(Self {
            view: EndingView {
                edge_id: row::string(doc, "edge")?.to_owned(),
                ender: row::string(doc, "actor")?.to_owned(),
                at: row::datetime(doc, "at")?,
                run_id: row::string(doc, "run")?.to_owned(),
                reason: reason(doc)?,
                effective_at: row::optional(doc, "effective", row::datetime)?,
                successor: successor
                    .map(|doc| row::string(doc, "id").map(str::to_owned))
                    .transpose()?,
                same_claim: same_claim(doc)?,
            },
            withdrawn: withdrawal.map(|doc| row::datetime(doc, "at")).transpose()?,
        })
    }
}

fn reason(doc: &Value) -> Result<Option<String>> {
    Ok(row::optional(doc, "reason", row::string)?.map(str::to_owned))
}

/// The mark is present on an ending or absent, which is false.
fn same_claim(doc: &Value) -> Result<bool> {
    Ok(row::optional(doc, "same_claim", row::boolean)?.unwrap_or(false))
}

/// The rows of SPEC 5.9 for a belief with `window`, written at `created`, whose `endings`,
/// withdrawn ones included, are in the order written. At most one is in force at a time.
fn intervals(window: &Window, created: DateTime, endings: &[Ending]) -> Vec<IntervalView> {
    let mut rows = Vec::new();
    let mut push = |valid_to, recorded_from, recorded_to: Option<DateTime>| {
        if recorded_to.is_none_or(|to| recorded_from < to) {
            rows.push(IntervalView {
                valid_from: window.from,
                valid_to,
                recorded_from,
                recorded_to,
            });
        }
    };
    // Since when no ending has been in force; `None` while one is.
    let mut open = Some(created);
    for Ending { view, withdrawn } in endings {
        if let Some(since) = open {
            push(window.to, since, Some(view.at));
        }
        if let Some(effective_at) = view.effective_at {
            push(Some(effective_at), view.at, *withdrawn);
        }
        open = *withdrawn;
    }
    if let Some(since) = open {
        push(window.to, since, None);
    }
    rows
}

fn replaces(doc: &Value) -> Result<Vec<ReplacedView>> {
    let mut replaced = row::list(doc, "replaces")?
        .iter()
        .map(|doc| {
            Ok(ReplacedView {
                edge_id: row::string(doc, "edge")?.to_owned(),
                id: row::string(doc, "id")?.to_owned(),
                at: row::datetime(doc, "at")?,
                reason: reason(doc)?,
                effective_at: row::optional(doc, "effective", row::datetime)?,
                same_claim: same_claim(doc)?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    replaced.sort_by(|a, b| (&a.id, &a.edge_id).cmp(&(&b.id, &b.edge_id)));
    Ok(replaced)
}

fn rests_on(doc: &Value) -> Result<Vec<AssumptionView>> {
    let mut assumptions = row::list(doc, "rests_on")?
        .iter()
        .map(|doc| {
            Ok(AssumptionView {
                edge_id: row::string(doc, "edge")?.to_owned(),
                id: row::string(doc, "id")?.to_owned(),
                declarer: Some(row::string(doc, "actor")?.to_owned()),
                created_at: row::datetime(doc, "at")?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    assumptions.sort_by(|a, b| (&a.id, &a.edge_id).cmp(&(&b.id, &b.edge_id)));
    Ok(assumptions)
}

/// One view per contradiction; the document has one entry per other claim.
fn contradictions(doc: &Value) -> Result<Vec<ContradictionView>> {
    let mut by_edge: BTreeMap<&str, ContradictionView> = BTreeMap::new();
    for doc in row::list(doc, "contradictions")? {
        let edge = row::string(doc, "edge")?;
        let peer = row::string(doc, "peer")?.to_owned();
        if let Some(view) = by_edge.get_mut(edge) {
            view.peers.push(peer);
        } else {
            let view = ContradictionView {
                anomaly: row::string(doc, "anomaly")?.to_owned(),
                edge_id: edge.to_owned(),
                created_at: row::datetime(doc, "at")?,
                peers: vec![peer],
            };
            by_edge.insert(edge, view);
        }
    }
    let mut views: Vec<ContradictionView> = by_edge.into_values().collect();
    for view in &mut views {
        view.peers.sort();
    }
    views.sort_by(|a, b| (a.created_at, &a.edge_id).cmp(&(b.created_at, &b.edge_id)));
    Ok(views)
}

fn retrieval_provenance(doc: &Value) -> Result<Option<String>> {
    let recalls = row::list(doc, "retrievals")?;
    if recalls.is_empty() {
        return Ok(Some("none".to_owned()));
    }
    let mut methods = BTreeSet::new();
    for recall in recalls {
        methods.extend(row::optional(recall, "method", row::string)?);
    }
    let methods = Vec::from_iter(methods).join(", ");
    Ok((!methods.is_empty()).then_some(methods))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A distinct instant for each `n`, in order.
    fn t(n: u32) -> DateTime {
        DateTime::from_timestamp(i64::from(n), 0).expect("an instant")
    }

    fn ending(at: u32, effective_at: Option<u32>, withdrawn: Option<u32>) -> Ending {
        Ending {
            view: EndingView {
                edge_id: String::new(),
                ender: String::new(),
                at: t(at),
                run_id: String::new(),
                reason: None,
                effective_at: effective_at.map(t),
                successor: None,
                same_claim: false,
            },
            withdrawn: withdrawn.map(t),
        }
    }

    /// The table of SPEC 5.9 for a belief written at 100 with the window `[10, 20)`.
    /// catches: a boundary missing or on the wrong axis, a row for a belief that never held,
    /// and a withdrawn ending that still cuts, or that never cut.
    #[test]
    fn intervals_follow_the_endings() {
        // `(valid_to, recorded_from, recorded_to)`; every row starts at 10 in world time.
        type Row = (u32, u32, Option<u32>);
        let cases: [(&str, Vec<Ending>, &[Row]); 6] = [
            ("never ended", vec![], &[(20, 100, None)]),
            (
                "ended undated",
                vec![ending(200, None, None)],
                &[(20, 100, Some(200))],
            ),
            (
                "ended at 15",
                vec![ending(200, Some(15), None)],
                &[(20, 100, Some(200)), (15, 200, None)],
            ),
            (
                "ended undated, withdrawn",
                vec![ending(200, None, Some(300))],
                &[(20, 100, Some(200)), (20, 300, None)],
            ),
            (
                "ended at 15, withdrawn, ended undated",
                vec![ending(200, Some(15), Some(300)), ending(400, None, None)],
                &[
                    (20, 100, Some(200)),
                    (15, 200, Some(300)),
                    (20, 300, Some(400)),
                ],
            ),
            (
                "ended undated, withdrawn, ended at 12",
                vec![ending(200, None, Some(300)), ending(400, Some(12), None)],
                &[(20, 100, Some(200)), (20, 300, Some(400)), (12, 400, None)],
            ),
        ];
        let window = Window {
            from: t(10),
            to: Some(t(20)),
        };
        for (case, endings, expected) in cases {
            let expected: Vec<IntervalView> = expected
                .iter()
                .map(|&(valid_to, recorded_from, recorded_to)| IntervalView {
                    valid_from: t(10),
                    valid_to: Some(t(valid_to)),
                    recorded_from: t(recorded_from),
                    recorded_to: recorded_to.map(t),
                })
                .collect();
            assert_eq!(intervals(&window, t(100), &endings), expected, "{case}");
        }
    }
}
