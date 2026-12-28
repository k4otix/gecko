//! The belief list: the beliefs the reader can see, filtered and paged newest first.

use std::collections::{BTreeSet, HashMap};
use std::num::NonZeroUsize;

use gecko_extension_api::ledger::{Audience, Method, Tier};
use gecko_extension_api::{ActorId, BeliefState, DateTime, EpistemicError, GraphReader, MemId};
use serde::{Deserialize, Serialize};

use super::provenance::hop;
use super::rows::{BeliefListRow, CitedMessage, list_rows};
use super::{ReadScope, ids, page_size};
use crate::{Result, row, schema, tql};

/// The page size of a [`BeliefQuery::default`].
pub const DEFAULT_PAGE: NonZeroUsize = NonZeroUsize::new(25).expect("25 is positive");

/// The most rows one page may ask for.
pub const MAX_PAGE: usize = 100;

/// What the beliefs listed cite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Cited {
    /// A message or another record of what happened, but not a receipt.
    Episode,
}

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
    /// A belief that cites, directly, an item of this kind that the reader can see.
    pub cites: Option<Cited>,
    /// Whether each row has the messages its belief cites.
    pub messages: bool,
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
            cites: None,
            messages: false,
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
    let mut beliefs = list_rows(scope, &ids, query.known_at).await?;
    if query.messages {
        add_messages(scope, &ids, &mut beliefs).await?;
    }
    Ok(BeliefPage {
        beliefs,
        has_more,
        next_cursor: ids.pop().filter(|_| has_more).map(|id| id.0),
    })
}

/// Gives `rows`, the beliefs `ids`, the messages they cite. The reader is told of the sources
/// that provenance names to them, and of no other.
async fn add_messages(
    scope: &ReadScope<'_>,
    ids: &[MemId],
    rows: &mut [BeliefListRow],
) -> Result<()> {
    let sources: HashMap<String, Vec<String>> = hop(scope, ids)
        .await?
        .into_iter()
        .map(|edge| (edge.derived, edge.sources))
        .collect();
    let distinct: BTreeSet<&String> = sources.values().flatten().collect();
    let distinct: Vec<String> = distinct.into_iter().cloned().collect();
    let mut said = HashMap::new();
    for doc in tql::reads::runs::episodes_read(&distinct)
        .run(scope.snapshot)
        .await?
    {
        let message = CitedMessage {
            id: row::string(&doc, "id")?.to_owned(),
            text: row::string(&doc, "title")?.to_owned(),
            event_time: row::datetime(&doc, "event")?,
        };
        said.insert(message.id.clone(), message);
    }
    for listed in rows {
        let cited = sources.get(&listed.row.id).map_or(&[][..], Vec::as_slice);
        let mut messages: Vec<CitedMessage> = cited
            .iter()
            .filter_map(|id| said.get(id).cloned())
            .collect();
        messages.sort_by(|a, b| (a.event_time, &a.id).cmp(&(b.event_time, &b.id)));
        listed.other_sources = Some(cited.len() - messages.len());
        listed.messages = Some(messages);
    }
    Ok(())
}
