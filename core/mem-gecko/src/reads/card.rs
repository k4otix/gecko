//! The belief card: one belief with its intervals, lineage, assumptions,
//! contradictions, retraction and domain edges, as one actor sees them.

use std::collections::BTreeMap;

use gecko_extension_api::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::edges::{DomainEdge, domain_edges};
use super::list::{BeliefRow, Contested, rows};
use super::{ReadScope, Result, need_dt, target_visible};
use crate::tql::visible_to_actor;
use crate::writer::{dt_field, required_str};
use gecko_extension_api::EpistemicError;

/// One belief and everything linked to it that the actor can see.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefCardView {
    #[serde(flatten)]
    pub row: BeliefRow,
    /// The write-once summary of how retrieval informed it.
    pub retrieval_provenance: Option<String>,
    /// Every `belief-validity` row, by `(recorded_from, valid_from)`.
    pub intervals: Vec<IntervalView>,
    /// The beliefs it replaced.
    pub supersedes: Vec<SupersessionLink>,
    /// The belief that replaced it.
    pub superseded_by: Option<SupersessionLink>,
    /// The memory items it rests on.
    pub rests_on: Vec<String>,
    /// The contradictions over it with at least one other visible claim.
    pub contradictions: Vec<ContradictionView>,
    pub retraction: Option<RetractionView>,
    pub domain_edges: Vec<DomainEdge>,
}

/// One interval of a belief's bitemporal history.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IntervalView {
    pub valid_from: DateTime,
    pub valid_to: Option<DateTime>,
    pub recorded_from: DateTime,
    pub recorded_to: Option<DateTime>,
}

/// The other side of a supersession.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SupersessionLink {
    pub id: String,
    pub reason: Option<String>,
    pub created_at: DateTime,
}

/// A contradiction over the belief, by its visible other claims.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ContradictionView {
    pub peers: Vec<String>,
    pub created_at: DateTime,
}

/// Who withdrew the belief, when, why and in which run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RetractionView {
    pub at: DateTime,
    pub reason: Option<String>,
    pub retractor: String,
    pub run_id: String,
}

/// The card of belief `id`; `None` when it does not exist, is hidden from the actor,
/// or is not a belief.
pub async fn belief_card(scope: &ReadScope<'_>, id: &str) -> Result<Option<BeliefCardView>> {
    if !target_visible(scope, id).await? {
        return Ok(None);
    }
    let ids = [id.to_string()];
    let mut row = rows(scope, &ids, Contested::Skip)
        .await?
        .pop()
        .ok_or_else(|| EpistemicError::Storage(format!("belief `{id}` has no row")))?;
    let own = one(scope, id, OWN).await?;
    let own = own
        .first()
        .ok_or_else(|| EpistemicError::Storage(format!("belief `{id}` has no card")))?;
    let mut intervals = own
        .get("iv")
        .and_then(Value::as_array)
        .map(|items| items.iter().map(interval).collect::<Result<Vec<_>>>())
        .transpose()?
        .unwrap_or_default();
    intervals.sort_by_key(|i| (i.recorded_from, i.valid_from));
    let supersedes = links(scope, id, "superseding", "superseded").await?;
    let superseded_by = links(scope, id, "superseded", "superseding").await?.pop();
    // The list's rule, read once: contested when a contradiction shown here exists.
    let contradictions = contradictions(scope, id).await?;
    row.contested = !contradictions.is_empty();
    Ok(Some(BeliefCardView {
        row,
        retrieval_provenance: own.get("rp").and_then(Value::as_str).map(str::to_string),
        intervals,
        supersedes,
        superseded_by,
        rests_on: rests_on(scope, id).await?,
        contradictions,
        retraction: retraction(scope, id).await?,
        domain_edges: domain_edges(scope, id).await?,
    }))
}

const OWN: &str = "match $b isa belief, has concept-id $bid; $bid == $id;
     fetch {
       \"rp\": $b.retrieval-provenance,
       \"iv\": [ match $iv isa belief-validity, links (subject: $b),
                   has valid-from $vf, has recorded-from $rf;
                 fetch { \"vf\": $vf, \"vt\": $iv.valid-to, \"rf\": $rf, \"rt\": $iv.recorded-to }; ]
     };";

/// Runs `body` with `$id` bound to `id` and `$aid` to the actor.
async fn one(scope: &ReadScope<'_>, id: &str, body: &str) -> Result<Vec<Value>> {
    let mut p = scope.params();
    p.s("id", id.to_string());
    let (q, v, r) = p.read(body);
    scope.graph.read(&q, &v, &r).await
}

pub(super) fn interval(d: &Value) -> Result<IntervalView> {
    let need = |k: &str| {
        dt_field(d, k)
            .ok_or_else(|| EpistemicError::Storage(format!("an interval lacks `{k}`: {d}")))
    };
    Ok(IntervalView {
        valid_from: need("vf")?,
        valid_to: dt_field(d, "vt"),
        recorded_from: need("rf")?,
        recorded_to: dt_field(d, "rt"),
    })
}

/// The visible beliefs on the `other` side of supersessions where the card's belief
/// plays `this`, sorted by id.
async fn links(
    scope: &ReadScope<'_>,
    id: &str,
    this: &str,
    other: &str,
) -> Result<Vec<SupersessionLink>> {
    let body = format!(
        "match $b isa belief, has concept-id $bid; $bid == $id;
               $s isa supersession, links ({this}: $b, {other}: $o), has created-at $ca;
               $o has concept-id $oid;
               {}
         fetch {{ \"id\": $oid, \"reason\": $s.supersession-reason, \"at\": $ca }};",
        visible_to_actor("$o", "o")
    );
    let mut out = one(scope, id, &body)
        .await?
        .iter()
        .map(|d| {
            Ok(SupersessionLink {
                id: required_str(d, "id")?,
                reason: d.get("reason").and_then(Value::as_str).map(str::to_string),
                created_at: dt_field(d, "at").ok_or_else(|| {
                    EpistemicError::Storage(format!("a supersession lacks `created-at`: {d}"))
                })?,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out.dedup_by(|a, b| a.id == b.id);
    Ok(out)
}

/// The visible memory items the belief rests on, sorted.
async fn rests_on(scope: &ReadScope<'_>, id: &str) -> Result<Vec<String>> {
    let body = format!(
        "match $b isa belief, has concept-id $bid; $bid == $id;
               rests-on (resting: $b, assumption: $a);
               $a has concept-id $asid;
               {}
         fetch {{ \"id\": $asid }};",
        visible_to_actor("$a", "a")
    );
    let mut out = one(scope, id, &body)
        .await?
        .iter()
        .map(|d| required_str(d, "id"))
        .collect::<Result<Vec<_>>>()?;
    out.sort();
    out.dedup();
    Ok(out)
}

/// Each contradiction over the belief with its visible other claims; one with none
/// visible is left out.
async fn contradictions(scope: &ReadScope<'_>, id: &str) -> Result<Vec<ContradictionView>> {
    let body = format!(
        "match $b isa belief, has concept-id $bid; $bid == $id;
               $c isa contradiction, links (claim: $b, claim: $p);
               not {{ $p is $b; }};
               $p has concept-id $pid;
               {}
         fetch {{ \"c\": iid($c), \"peer\": $pid, \"at\": $c.created-at }};",
        visible_to_actor("$p", "p")
    );
    let mut by_contradiction: BTreeMap<String, ContradictionView> = BTreeMap::new();
    for d in one(scope, id, &body).await? {
        let created_at = need_dt(&d, "at", "a contradiction")?;
        let entry = by_contradiction
            .entry(required_str(&d, "c")?)
            .or_insert_with(|| ContradictionView {
                peers: Vec::new(),
                created_at,
            });
        entry.peers.push(required_str(&d, "peer")?);
    }
    let mut out: Vec<ContradictionView> = by_contradiction
        .into_values()
        .map(|mut c| {
            c.peers.sort();
            c.peers.dedup();
            c
        })
        .collect();
    out.sort_by(|a, b| (a.created_at, &a.peers).cmp(&(b.created_at, &b.peers)));
    Ok(out)
}

async fn retraction(scope: &ReadScope<'_>, id: &str) -> Result<Option<RetractionView>> {
    let body = "match $b isa belief, has concept-id $bid; $bid == $id;
               $r isa retraction, links (retracted: $b, retractor: $ag, run: $run),
                 has created-at $at;
               $ag has agent-id $agid;
               $run has run-id $rid;
         fetch { \"at\": $at, \"reason\": $r.retraction-reason, \"by\": $agid, \"run\": $rid };";
    let docs = one(scope, id, body).await?;
    docs.first()
        .map(|d| {
            Ok(RetractionView {
                at: dt_field(d, "at").ok_or_else(|| {
                    EpistemicError::Storage(format!("a retraction lacks `created-at`: {d}"))
                })?,
                reason: d.get("reason").and_then(Value::as_str).map(str::to_string),
                retractor: required_str(d, "by")?,
                run_id: required_str(d, "run")?,
            })
        })
        .transpose()
}
