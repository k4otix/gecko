//! The belief list: the beliefs visible to the actor, filtered and paged newest first.

use std::num::NonZeroUsize;

use gecko_extension_api::{ActorId, BeliefState, DateTime, Entrenchment, Visibility, kebab};
use serde::{Deserialize, Serialize};

use super::{
    IdParams, ReadScope, Result, opt_parsed, per_id, state_of, sub_datetimes, sub_strings,
    widest_visibility,
};
use crate::tql::visible_to_actor;
use crate::writer::{f64_field, required_str};
use gecko_extension_api::EpistemicError;

/// The page size of a [`BeliefQuery::default`].
pub const DEFAULT_PAGE: NonZeroUsize = NonZeroUsize::new(25).expect("25 is positive");

/// What to list. Every filter is optional and they combine with AND.
#[derive(Debug, Clone)]
pub struct BeliefQuery {
    /// The raw `belief-state` lineage label.
    pub state: Option<BeliefState>,
    pub entrenchment: Option<Entrenchment>,
    /// A belief this actor owns; visibility still applies.
    pub owner: Option<ActorId>,
    /// `Private` matches an absent visibility too.
    pub visibility: Option<Visibility>,
    /// `true`: a contradiction over it has another claim visible to the actor;
    /// `false`: none has.
    pub contested: Option<bool>,
    /// World time: beliefs that held then.
    pub as_of: Option<DateTime>,
    /// Recorded time: beliefs as the system knew them then.
    pub known_at: Option<DateTime>,
    /// The most rows to return.
    pub limit: NonZeroUsize,
    /// The last id of the previous page; this page starts below it.
    pub cursor: Option<String>,
}

impl Default for BeliefQuery {
    /// No filter, the first page of [`DEFAULT_PAGE`] rows.
    fn default() -> Self {
        BeliefQuery {
            state: None,
            entrenchment: None,
            owner: None,
            visibility: None,
            contested: None,
            as_of: None,
            known_at: None,
            limit: DEFAULT_PAGE,
            cursor: None,
        }
    }
}

/// One belief in a list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefRow {
    pub id: String,
    /// The belief's `title`.
    pub text: Option<String>,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabBeliefState")
    )]
    pub state: BeliefState,
    /// Whether a currently believed interval holds at the scope's time.
    pub holds_now: bool,
    pub confidence: Option<f64>,
    #[serde(default, with = "kebab::option")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<gecko_extension_api::kebab::KebabEntrenchment>")
    )]
    pub entrenchment: Option<Entrenchment>,
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabVisibility")
    )]
    pub visibility: Visibility,
    pub owners: Vec<String>,
    /// Whether a contradiction over it has another claim visible to the actor.
    pub contested: bool,
    /// The earliest `recorded-from` across all its intervals; `None` only for a
    /// belief stored without one, which the schema forbids.
    pub recorded_from: Option<DateTime>,
}

/// One page of the list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefPage {
    pub beliefs: Vec<BeliefRow>,
    pub has_more: bool,
    /// The cursor for the next page, when there is one.
    pub next_cursor: Option<String>,
}

/// The beliefs visible to the scope's actor matching `q`, newest first by id.
pub async fn belief_list(scope: &ReadScope<'_>, q: &BeliefQuery) -> Result<BeliefPage> {
    let mut ids = page_ids(scope, q).await?;
    let limit = q.limit.get();
    let has_more = ids.len() > limit;
    ids.truncate(limit);
    let beliefs = rows(
        scope,
        &ids,
        Contested::Read {
            known_at: q.known_at,
        },
    )
    .await?;
    let next_cursor = if has_more { ids.last().cloned() } else { None };
    Ok(BeliefPage {
        beliefs,
        has_more,
        next_cursor,
    })
}

/// The ids of the page, one more than `q.limit` when more follow. A time filter
/// binds `$b` through `believed-at` / `believed-as-of`, which inline the interval
/// window instead of calling a check function per belief.
async fn page_ids(scope: &ReadScope<'_>, q: &BeliefQuery) -> Result<Vec<String>> {
    let mut p = scope.params();
    let mut body = match (q.as_of, q.known_at) {
        (None, None) => String::from("match $b isa belief, has concept-id $bid;\n"),
        (Some(vt), None) => {
            p.dt("vt", vt);
            String::from("match let $b in believed-at($vt);\n$b has concept-id $bid;\n")
        }
        (vt, Some(kt)) => {
            p.dt("vt", vt.unwrap_or(kt));
            p.dt("kt", kt);
            String::from("match let $b in believed-as-of($vt, $kt);\n$b has concept-id $bid;\n")
        }
    };
    body.push_str(&visible_to_actor("$b", "v"));
    if let Some(state) = q.state {
        p.s("state", state.as_str());
        body.push_str("$b has belief-state $fst; $fst == $state;\n");
    }
    if let Some(ent) = q.entrenchment {
        p.s("ent", ent.as_str());
        body.push_str("$b has entrenchment $fen; $fen == $ent;\n");
    }
    if let Some(owner) = &q.owner {
        p.s("owner", owner.0.clone());
        body.push_str(
            "not { not { $fo isa ownership, links (owned: $b, owner: $fag);
               $fag isa agent, has agent-id $foa; $foa == $owner; }; };\n",
        );
    }
    match q.visibility {
        Some(Visibility::Shared) => body.push_str(&scope_with("$b", "shared")),
        Some(Visibility::Team) => {
            body.push_str(&scope_with("$b", "team"));
            body.push_str(&format!(
                "not {{ {} }};\n",
                scope_clause("$b", "shared", "ns")
            ));
        }
        Some(Visibility::Private) => {
            body.push_str(&format!(
                "not {{ {} }};\n",
                scope_clause("$b", "team", "nt")
            ));
            body.push_str(&format!(
                "not {{ {} }};\n",
                scope_clause("$b", "shared", "nsh")
            ));
        }
        None => {}
    }
    let dated = q.known_at.is_some();
    match q.contested {
        Some(true) => body.push_str(&format!(
            "not {{ not {{ {} }}; }};\n",
            contested_clause(dated)
        )),
        Some(false) => body.push_str(&format!("not {{ {} }};\n", contested_clause(dated))),
        None => {}
    }
    if let Some(cursor) = &q.cursor {
        p.s("cursor", cursor.clone());
        body.push_str("$bid < $cursor;\n");
    }
    // `limit` is a validated integer; TypeQL takes it inline, not as a parameter.
    body.push_str(&format!(
        "sort $bid desc; limit {};\nfetch {{ \"id\": $bid }};",
        // One row past the page says whether more follow; capped to TypeQL's range.
        q.limit.get().saturating_add(1).min(i64::MAX as usize)
    ));
    let (query, vars, row) = p.read(&body);
    let docs = scope.graph.read(&query, &vars, &row).await?;
    docs.iter().map(|d| required_str(d, "id")).collect()
}

/// A contradiction over `$b` with another claim visible to the actor; when `dated`,
/// one recorded at or before `$kt` (a contradiction with no `created-at` is then
/// excluded).
fn contested_clause(dated: bool) -> String {
    let date = if dated {
        "$cc has created-at $cca; $cca <= $kt;\n"
    } else {
        ""
    };
    format!(
        "$cc isa contradiction, links (claim: $b, claim: $cpeer); not {{ $cpeer is $b; }};\n{}{date}",
        visible_to_actor("$cpeer", "cp")
    )
}

/// An ownership of `var` with visibility `value`.
fn scope_clause(var: &str, value: &str, tag: &str) -> String {
    format!("$o{tag} isa ownership, links (owned: {var}), has visibility \"{value}\";")
}

/// Requires an ownership of `var` with visibility `value`, once however many match.
fn scope_with(var: &str, value: &str) -> String {
    format!("not {{ not {{ {} }}; }};\n", scope_clause(var, value, "w"))
}

/// Whether [`rows`] reads each row's `contested`, and as of when.
#[derive(Debug, Clone, Copy)]
pub(super) enum Contested {
    /// Not read; every row says `false`. For a caller that does not show it.
    Skip,
    /// Read present-state, or as of `known_at` when given.
    Read { known_at: Option<DateTime> },
}

/// The rows for `ids`, in the order of `ids`.
pub(super) async fn rows(
    scope: &ReadScope<'_>,
    ids: &[String],
    contested: Contested,
) -> Result<Vec<BeliefRow>> {
    if ids.is_empty() {
        return Ok(Vec::new());
    }
    let details = per_id(
        scope,
        ids,
        IdParams::new(),
        "match $b isa belief, has concept-id $bid; $bid == $id;
         fetch {
           \"id\": $bid, \"text\": $b.title, \"state\": $b.belief-state,
           \"confidence\": $b.confidence, \"entrenchment\": $b.entrenchment,
           \"owners\": [ match $o isa ownership, links (owned: $b, owner: $oag);
                         $oag has agent-id $oid; fetch { \"a\": $oid }; ],
           \"vis\": [ match $ov isa ownership, links (owned: $b), has visibility $v;
                      fetch { \"v\": $v }; ],
           \"rf\": [ match $iv isa belief-validity, links (subject: $b), has recorded-from $r;
                     fetch { \"r\": $r }; ]
         };",
    )
    .await?;
    let mut p = IdParams::new();
    p.dt("now", scope.now);
    let holding = per_id(
        scope,
        ids,
        p,
        "match $b isa belief, has concept-id $bid; $bid == $id; true == holds-at($b, $now);
         fetch { \"id\": $bid };",
    )
    .await?;
    let contested = match contested {
        Contested::Skip => Default::default(),
        Contested::Read { known_at } => {
            let mut p = IdParams::new();
            p.s("aid", scope.actor.0.clone());
            if let Some(kt) = known_at {
                p.dt("kt", kt);
            }
            per_id(
                scope,
                ids,
                p,
                &format!(
                    "match $b isa belief, has concept-id $bid; $bid == $id;
                     not {{ not {{ {} }}; }};
                     fetch {{ \"id\": $bid }};",
                    contested_clause(known_at.is_some())
                ),
            )
            .await?
        }
    };
    ids.iter()
        .map(|id| {
            let d = details
                .get(id)
                .and_then(|docs| docs.first())
                .ok_or_else(|| EpistemicError::Storage(format!("belief `{id}` has no row")))?;
            row(d, holding.contains_key(id), contested.contains_key(id))
        })
        .collect()
}

fn row(d: &serde_json::Value, holds_now: bool, contested: bool) -> Result<BeliefRow> {
    let id = required_str(d, "id")?;
    let mut owners = sub_strings(d, "owners", "a");
    owners.sort();
    owners.dedup();
    let recorded_from = sub_datetimes(d, "rf", "r").into_iter().min();
    Ok(BeliefRow {
        text: d.get("text").and_then(|v| v.as_str()).map(str::to_string),
        state: state_of(d, "state")?,
        holds_now,
        confidence: f64_field(d, "confidence"),
        entrenchment: opt_parsed(d, "entrenchment", Entrenchment::from_str)?,
        visibility: widest_visibility(&sub_strings(d, "vis", "v"))?,
        owners,
        contested,
        recorded_from,
        id,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::row;

    /// The schema requires an interval on every belief, but a damaged database may
    /// hold one without; it lists with no `recorded_from` instead of failing the page.
    #[test]
    fn a_belief_without_an_interval_lists_with_no_recorded_from() {
        let doc = json!({
            "id": "mem/bel/1", "text": null, "state": "asserted", "confidence": null,
            "entrenchment": null, "owners": [], "vis": [], "rf": [],
        });
        let row = row(&doc, false, false).expect("the row reads");
        assert_eq!(row.recorded_from, None);
    }
}
