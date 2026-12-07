//! The anomaly queue: the contradiction hubs whose claims the actor may see, newest
//! first, each `active` or `resolved` by its claims' intervals.

use std::collections::HashMap;
use std::num::NonZeroUsize;

use gecko_extension_api::{DateTime, EpistemicError};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::list::{BeliefRow, Contested, rows};
use super::{IdParams, ReadScope, Result, need_dt, per_id, sub_strings};
use crate::tql::visible_to_actor;
use crate::writer::required_str;

/// Whether an anomaly's conflict still stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AnomalyStatus {
    /// At least two visible claims hold.
    Active,
    /// Fewer than two visible claims hold.
    Resolved,
}

impl AnomalyStatus {
    /// The status's kebab-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            AnomalyStatus::Active => "active",
            AnomalyStatus::Resolved => "resolved",
        }
    }
}

/// Which page of the anomaly queue to read.
#[derive(Debug, Clone)]
pub struct AnomalyQuery {
    pub status: Option<AnomalyStatus>,
    /// Recorded time: only contradictions recorded at or before it count, and
    /// status is read as recorded then.
    pub known_at: Option<DateTime>,
    pub limit: NonZeroUsize,
    /// The last anomaly id of the previous page; this page starts below it.
    pub cursor: Option<String>,
}

/// One anomaly in the queue. Its claim rows are present state: with `known_at` in
/// the past, an anomaly `active` then can show claims that no longer hold.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AnomalyRow {
    pub id: String,
    pub condition: Option<String>,
    /// The earliest `created-at` among the counted contradictions with a visible
    /// claim.
    pub created_at: DateTime,
    pub status: AnomalyStatus,
    /// The visible claims, sorted by id.
    pub claims: Vec<BeliefRow>,
    /// The least run the anomaly is sourced from, when it has one.
    pub run_id: Option<String>,
}

/// One page of the anomaly queue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AnomalyPage {
    pub anomalies: Vec<AnomalyRow>,
    pub has_more: bool,
    /// The last anomaly id of the page, when more follow.
    pub next_cursor: Option<String>,
}

/// The anomalies with two visible claims, newest id first, from below `q.cursor`.
pub async fn anomaly_list(scope: &ReadScope<'_>, q: &AnomalyQuery) -> Result<AnomalyPage> {
    let mut ids = page_ids(scope, q).await?;
    let limit = q.limit.get();
    let has_more = ids.len() > limit;
    ids.truncate(limit);
    let next_cursor = if has_more { ids.last().cloned() } else { None };
    let details = details(scope, &ids, q.known_at).await?;
    // A status filter already holds every listed anomaly to that status.
    let active = match q.status {
        Some(status) => Status::Known(status),
        None => Status::Read(active(scope, &ids, q.known_at).await?),
    };
    let mut found = Vec::with_capacity(ids.len());
    for id in &ids {
        let d = details
            .get(id)
            .and_then(|d| d.first())
            .ok_or_else(|| EpistemicError::Storage(format!("anomaly `{id}` has no row")))?;
        let created_at = d
            .get("claims")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|c| need_dt(c, "at", "a contradiction"))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .min()
            .ok_or_else(|| EpistemicError::Storage(format!("anomaly `{id}` has no claim")))?;
        let mut claim_ids = sub_strings(d, "claims", "id");
        claim_ids.sort();
        claim_ids.dedup();
        found.push((d, created_at, claim_ids));
    }
    let mut all_claims: Vec<String> = found.iter().flat_map(|f| f.2.iter().cloned()).collect();
    all_claims.sort();
    all_claims.dedup();
    let claim_rows: HashMap<String, BeliefRow> = rows(scope, &all_claims, Contested::Skip)
        .await?
        .into_iter()
        .map(|mut r| {
            // Every listed claim has a visible peer, so each one is contested.
            r.contested = true;
            (r.id.clone(), r)
        })
        .collect();
    let mut anomalies = Vec::with_capacity(found.len());
    for (d, created_at, claim_ids) in found {
        let id = required_str(d, "id")?;
        let claims = claim_ids
            .iter()
            .map(|c| {
                claim_rows
                    .get(c)
                    .cloned()
                    .ok_or_else(|| EpistemicError::Storage(format!("belief `{c}` has no row")))
            })
            .collect::<Result<Vec<_>>>()?;
        anomalies.push(AnomalyRow {
            status: active.of(&id),
            condition: d.get("cond").and_then(Value::as_str).map(str::to_string),
            created_at,
            claims,
            run_id: sub_strings(d, "runs", "r").into_iter().min(),
            id,
        });
    }
    Ok(AnomalyPage {
        anomalies,
        has_more,
        next_cursor,
    })
}

/// A contradiction `$c{tag}` on hub `$x` with claim `$cl{tag}` visible to the actor;
/// when `dated`, one recorded at or before `$kt`.
fn claim_clause(tag: &str, dated: bool) -> String {
    let date = if dated {
        format!("$c{tag} has created-at $cat{tag}; $cat{tag} <= $kt;\n")
    } else {
        String::new()
    };
    format!(
        "$c{tag} isa contradiction, links (hub: $x, claim: $cl{tag});\n{date}{}",
        visible_to_actor(&format!("$cl{tag}"), &format!("cl{tag}"))
    )
}

/// Requires two distinct visible claims across hub `$x`'s counted contradictions,
/// both holding when `holding`: at `$now`, or as recorded at `$kt` when `dated`.
/// `tag` names the clause's variables apart, since TypeQL reads a name shared by
/// two sibling negations as one variable. Wrapped in a double negation, it gives
/// one row however many claim pairs match.
fn two_claims(tag: &str, dated: bool, holding: bool) -> String {
    let (a, b) = (format!("{tag}a"), format!("{tag}b"));
    let holds = match (holding, dated) {
        (false, _) => String::new(),
        (true, false) => {
            format!("true == holds-at($cl{a}, $now); true == holds-at($cl{b}, $now);\n")
        }
        (true, true) => {
            format!("true == held-as-of($cl{a}, $kt, $kt); true == held-as-of($cl{b}, $kt, $kt);\n")
        }
    };
    format!(
        "{}{}not {{ $cl{a} is $cl{b}; }};\n{holds}",
        claim_clause(&a, dated),
        claim_clause(&b, dated)
    )
}

/// The ids of the page, one more than `q.limit` when more follow.
async fn page_ids(scope: &ReadScope<'_>, q: &AnomalyQuery) -> Result<Vec<String>> {
    let mut p = scope.params();
    let dated = q.known_at.is_some();
    let mut body = String::from("match $x isa anomaly, has concept-id $xid;\n");
    if let Some(cursor) = &q.cursor {
        p.s("cursor", cursor.clone());
        body.push_str("$xid < $cursor;\n");
    }
    if let Some(kt) = q.known_at {
        p.dt("kt", kt);
    }
    body.push_str(&format!(
        "not {{ not {{ {} }}; }};\n",
        two_claims("s", dated, false)
    ));
    match q.status {
        Some(AnomalyStatus::Active) => {
            body.push_str(&format!(
                "not {{ not {{ {} }}; }};\n",
                two_claims("h", dated, true)
            ));
        }
        Some(AnomalyStatus::Resolved) => {
            body.push_str(&format!("not {{ {} }};\n", two_claims("h", dated, true)));
        }
        None => {}
    }
    if q.status.is_some() && !dated {
        p.dt("now", scope.now);
    }
    // `limit` is a validated integer; TypeQL takes it inline, not as a parameter.
    body.push_str(&format!(
        "sort $xid desc; limit {};\nfetch {{ \"id\": $xid }};",
        // One row past the page says whether more follow; capped to TypeQL's range.
        q.limit.get().saturating_add(1).min(i64::MAX as usize)
    ));
    let (query, vars, row) = p.read(&body);
    let docs = scope.graph.read(&query, &vars, &row).await?;
    docs.iter().map(|d| required_str(d, "id")).collect()
}

/// Parameters binding the actor as `$aid` and, when given, `known_at` as `$kt`.
fn hub_params(scope: &ReadScope<'_>, known_at: Option<DateTime>) -> IdParams {
    let mut p = IdParams::new();
    p.s("aid", scope.actor.0.clone());
    if let Some(kt) = known_at {
        p.dt("kt", kt);
    }
    p
}

/// Each anomaly's condition, its counted contradictions' visible claims with their
/// `created-at`, and the runs it is sourced from.
async fn details(
    scope: &ReadScope<'_>,
    ids: &[String],
    known_at: Option<DateTime>,
) -> Result<HashMap<String, Vec<Value>>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let body = format!(
        "match $x isa anomaly, has concept-id $xid; $xid == $id;
         fetch {{
           \"id\": $xid, \"cond\": $x.condition,
           \"claims\": [ match {}$clx has concept-id $clid;
                         fetch {{ \"id\": $clid, \"at\": $cx.created-at }}; ],
           \"runs\": [ match source-link (memory: $x, origin: $r);
                       $r isa doc-run, has run-id $rid;
                       fetch {{ \"r\": $rid }}; ]
         }};",
        claim_clause("x", known_at.is_some())
    );
    per_id(scope, ids, hub_params(scope, known_at), &body).await
}

/// Each listed anomaly's status: the filter's, or read per anomaly.
enum Status {
    Known(AnomalyStatus),
    Read(HashMap<String, Vec<Value>>),
}

impl Status {
    fn of(&self, id: &str) -> AnomalyStatus {
        match self {
            Status::Known(status) => *status,
            Status::Read(active) if active.contains_key(id) => AnomalyStatus::Active,
            Status::Read(_) => AnomalyStatus::Resolved,
        }
    }
}

/// The anomalies among `ids` whose status is active, by the predicate the
/// `status` filter uses.
async fn active(
    scope: &ReadScope<'_>,
    ids: &[String],
    known_at: Option<DateTime>,
) -> Result<HashMap<String, Vec<Value>>> {
    if ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut p = hub_params(scope, known_at);
    if known_at.is_none() {
        p.dt("now", scope.now);
    }
    let body = format!(
        "match $x isa anomaly, has concept-id $xid; $xid == $id;
         not {{ not {{ {} }}; }};
         fetch {{ \"id\": $xid }};",
        two_claims("h", known_at.is_some(), true)
    );
    per_id(scope, ids, p, &body).await
}
