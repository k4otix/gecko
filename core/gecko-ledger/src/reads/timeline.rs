//! The timeline (SPEC 5.12): every ending and every withdrawal the reader can see, newest
//! first.

use std::cmp::Ordering;
use std::num::NonZeroUsize;

use gecko_extension_api::ledger::WithdrawnKind;
use gecko_extension_api::{DateTime, kebab};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{ReadScope, page_size};
use crate::{Result, row, tql};

/// One event on the timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum TimelineEvent {
    /// `belief` ended. The event stays when its ending is withdrawn.
    End {
        edge_id: String,
        belief: String,
        /// The belief that replaced it.
        successor: Option<String>,
        /// Until when it holds; `None` says that it never held.
        effective_at: Option<DateTime>,
        /// Whether the successor restates the same claim.
        same_claim: bool,
        reason: Option<String>,
        actor: String,
        /// The ledger's schema requires one.
        run_id: Option<String>,
        created_at: DateTime,
    },
    /// The edge `edge_id` was withdrawn.
    Withdrawal {
        /// The edge withdrawn. A withdrawal has no id of its own.
        edge_id: String,
        #[serde(with = "kebab")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "gecko_extension_api::kebab::KebabWithdrawnKind")
        )]
        edge_kind: WithdrawnKind,
        /// The items the edge links that the reader can see, by id. All are beliefs, except
        /// that a rests-on can assume an episode or an observation.
        beliefs: Vec<String>,
        reason: Option<String>,
        actor: String,
        /// The ledger's schema requires one.
        run_id: Option<String>,
        created_at: DateTime,
    },
}

impl TimelineEvent {
    /// The event's position on the timeline.
    pub fn key(&self) -> TimelineKey {
        let (kind, edge_id, created_at) = match self {
            Self::End {
                edge_id,
                created_at,
                ..
            } => (EventKind::End, edge_id, created_at),
            Self::Withdrawal {
                edge_id,
                created_at,
                ..
            } => (EventKind::Withdrawal, edge_id, created_at),
        };
        TimelineKey {
            created_at: *created_at,
            kind,
            edge_id: edge_id.clone(),
        }
    }

    fn end(doc: &Value) -> Result<Self> {
        Ok(Self::End {
            edge_id: row::string(doc, "edge")?.to_owned(),
            belief: row::string(doc, "belief")?.to_owned(),
            successor: row::list(doc, "successor")?
                .first()
                .map(|doc| row::string(doc, "id").map(str::to_owned))
                .transpose()?,
            effective_at: row::optional(doc, "effective", row::datetime)?,
            // The mark is present on an ending or absent, which is false.
            same_claim: row::optional(doc, "same_claim", row::boolean)?.unwrap_or(false),
            reason: row::optional(doc, "reason", row::string)?.map(str::to_owned),
            actor: row::string(doc, "actor")?.to_owned(),
            run_id: Some(row::string(doc, "run")?.to_owned()),
            created_at: row::datetime(doc, "at")?,
        })
    }

    fn withdrawal(doc: &Value) -> Result<Self> {
        let mut beliefs = row::list(doc, "items")?
            .iter()
            .map(|doc| row::string(doc, "id").map(str::to_owned))
            .collect::<Result<Vec<_>>>()?;
        beliefs.sort();
        Ok(Self::Withdrawal {
            edge_id: row::string(doc, "edge")?.to_owned(),
            edge_kind: row::parsed(doc, "kind", WithdrawnKind::from_str)?,
            beliefs,
            reason: row::optional(doc, "reason", row::string)?.map(str::to_owned),
            actor: row::string(doc, "actor")?.to_owned(),
            run_id: Some(row::string(doc, "run")?.to_owned()),
            created_at: row::datetime(doc, "at")?,
        })
    }
}

/// The kind of a timeline event. In one batch, endings come first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    End,
    Withdrawal,
}

/// An event's position: `created_at` descending, then kind, then edge id descending. An
/// edge is written once and withdrawn at most once, so a key names one event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineKey {
    pub created_at: DateTime,
    pub kind: EventKind,
    pub edge_id: String,
}

impl TimelineKey {
    /// The key as self-delimiting JSON.
    pub fn encode(&self) -> String {
        serde_json::to_string(self).expect("a timeline key serializes")
    }

    /// The key [`TimelineKey::encode`] wrote, or `None` for anything else.
    pub fn decode(text: &str) -> Option<Self> {
        serde_json::from_str(text).ok()
    }

    /// Timeline order: newest first.
    fn order(&self, other: &Self) -> Ordering {
        (other.created_at.cmp(&self.created_at))
            .then(self.kind.cmp(&other.kind))
            .then_with(|| other.edge_id.cmp(&self.edge_id))
    }
}

/// Which page of the timeline to read.
#[derive(Debug, Clone)]
pub struct TimelineQuery {
    /// The most events to return, at most [`MAX_PAGE`](super::MAX_PAGE).
    pub limit: NonZeroUsize,
    /// The key of the previous page's last event; this page starts behind it.
    pub after: Option<TimelineKey>,
}

/// One page of the timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TimelinePage {
    pub events: Vec<TimelineEvent>,
    pub has_more: bool,
    /// The encoded [`TimelineKey`] of the page's last event, when more follow.
    pub next_cursor: Option<String>,
}

/// The endings and withdrawals the scope's actor can see, newest first, from behind
/// `query.after`.
///
/// An ending shows when its belief and its successor are visible, also when it was
/// withdrawn since. A withdrawal shows with the edge it withdrew: a contradiction when two
/// of its claims are visible, any other edge when every item it links is.
pub async fn timeline(scope: &ReadScope<'_>, query: &TimelineQuery) -> Result<TimelinePage> {
    let limit = page_size(query.limit, "events")?;
    let after = query.after.as_ref();
    // Either kind can fill the page, and one event past it says whether more follow.
    let most = limit + 1;
    let ends = tql::reads::timeline::ends_read(scope.actor, after, most)
        .run(scope.snapshot)
        .await?;
    let withdrawals = tql::reads::timeline::withdrawals_read(scope.actor, after, most)
        .run(scope.snapshot)
        .await?;
    let mut found = (ends.iter().map(TimelineEvent::end))
        .chain(withdrawals.iter().map(TimelineEvent::withdrawal))
        .map(|event| event.map(|event| (event.key(), event)))
        .collect::<Result<Vec<_>>>()?;
    found.sort_by(|(a, _), (b, _)| a.order(b));
    let has_more = found.len() > limit;
    found.truncate(limit);
    Ok(TimelinePage {
        next_cursor: (found.last())
            .filter(|_| has_more)
            .map(|(key, _)| key.encode()),
        events: found.into_iter().map(|(_, event)| event).collect(),
        has_more,
    })
}
