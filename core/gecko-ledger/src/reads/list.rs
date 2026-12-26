//! The belief list: the beliefs the reader can see, filtered and paged newest first.

use std::num::NonZeroUsize;

use gecko_extension_api::ledger::{Audience, Method, Tier};
use gecko_extension_api::{ActorId, BeliefState, DateTime, EpistemicError, GraphReader};
use serde::{Deserialize, Serialize};

use super::rows::{BeliefListRow, list_rows};
use super::{ReadScope, ids, page_size};
use crate::{Result, schema, tql};

/// The page size of a [`BeliefQuery::default`].
pub const DEFAULT_PAGE: NonZeroUsize = NonZeroUsize::new(25).expect("25 is positive");

/// The most rows one page may ask for.
pub const MAX_PAGE: usize = 100;

/// What to list. Every filter is optional and they combine with AND.
#[derive(Debug, Clone)]
pub struct BeliefQuery {
    /// The computed state, by all that is recorded now.
    pub state: Option<BeliefState>,
    /// Exactly this tier.
    pub entrenchment: Option<Tier>,
    /// This tier or a higher one.
    pub min_tier: Option<Tier>,
    /// A belief this actor owns; visibility still applies.
    pub owner: Option<ActorId>,
    pub visibility: Option<Audience>,
    /// Whether a contradiction in force has another claim the reader can see.
    pub contested: Option<bool>,
    /// A belief with an edge of this relation, which an extension defines, that links no
    /// item hidden from the reader. A relation that no belief can have in this database is
    /// refused.
    pub edge_kind: Option<String>,
    /// World time: beliefs that held then.
    pub as_of: Option<DateTime>,
    /// Recorded time: beliefs, and contradictions, as they were recorded then.
    pub known_at: Option<DateTime>,
    /// The most rows to return, at most [`MAX_PAGE`].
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
            min_tier: None,
            owner: None,
            visibility: None,
            contested: None,
            edge_kind: None,
            as_of: None,
            known_at: None,
            limit: DEFAULT_PAGE,
            cursor: None,
        }
    }
}

/// One page of the list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefPage {
    pub beliefs: Vec<BeliefListRow>,
    pub has_more: bool,
    /// The cursor for the next page, when there is one.
    pub next_cursor: Option<String>,
}

/// Refuses to filter by a relation that is no extension's edge: one of the ledger's own, since
/// whether a belief has one can tell of what the reader cannot see, and one that the database
/// does not have or that no belief plays a role in.
pub(crate) async fn check_edge_kind(snapshot: &dyn GraphReader, kind: Option<&str>) -> Result<()> {
    let Some(kind) = kind else {
        return Ok(());
    };
    let why = if schema::is_own_relation(kind) {
        "is the ledger's own relation, not an extension's edge"
    } else if tql::reads::list::edge_kind_read(kind)
        .run(snapshot)
        .await?
        .is_empty()
    {
        "is no relation that a belief can have in this database"
    } else {
        return Ok(());
    };
    Err(EpistemicError::InvalidInput(format!(
        "edge_kind: `{kind}` {why}"
    )))
}

/// The beliefs the scope's actor can see that match `query`, newest first by id.
///
/// Its number of queries does not depend on the size of the page.
pub async fn belief_list(scope: &ReadScope<'_>, query: &BeliefQuery) -> Result<BeliefPage> {
    let limit = page_size(query.limit, "beliefs")?;
    check_edge_kind(scope.snapshot, query.edge_kind.as_deref()).await?;
    let methods: Vec<Method> = Method::ALL
        .into_iter()
        .filter(|method| {
            query.entrenchment.is_none_or(|tier| method.tier() == tier)
                && query.min_tier.is_none_or(|tier| method.tier() >= tier)
        })
        .collect();
    if methods.is_empty() {
        return Ok(BeliefPage {
            beliefs: Vec::new(),
            has_more: false,
            next_cursor: None,
        });
    }
    // One row past the page says whether more follow.
    let read = tql::reads::list::page_read(scope.actor, scope.now, query, &methods, limit + 1);
    let mut ids = ids(scope.snapshot, read).await?;
    let has_more = ids.len() > limit;
    ids.truncate(limit);
    Ok(BeliefPage {
        beliefs: list_rows(scope, &ids, query.known_at).await?,
        has_more,
        next_cursor: ids.pop().filter(|_| has_more).map(|id| id.0),
    })
}
