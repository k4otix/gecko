//! The audit reads: the timeline of endings and withdrawals, the belief diff between
//! two recorded times, and the anomaly queue, each answered as the handle's actor
//! from one read transaction.

use std::num::NonZeroUsize;

use chrono::{DateTime, SecondsFormat, Utc};
use gecko_extension_api::ActorId;
use gecko_ledger::reads::{
    self, AnomalyPage, AnomalyQuery, AnomalyStatus, BeliefDiff, DiffQuery, ReadScope, TimelineKey,
    TimelinePage, TimelineQuery,
};
use serde::{Deserialize, Serialize};

use crate::Database;
use crate::error::RuntimeError;
use crate::ops::cursor::{CursorDomain, CursorScope, CursorSeal, invalid_cursor};
use crate::ops::{at_most, non_blank};

/// The most entries one timeline or anomaly page may ask for.
pub const MAX_AUDIT_PAGE: usize = 100;
/// The page size when a timeline or anomaly list does not ask for one.
pub const DEFAULT_AUDIT_PAGE: usize = 25;

const DEFAULT_LIMIT: NonZeroUsize = NonZeroUsize::new(DEFAULT_AUDIT_PAGE).unwrap();

/// Which page of the timeline to read.
#[derive(Debug, Clone, Default)]
pub struct TimelineOpts {
    /// The page size; [`DEFAULT_AUDIT_PAGE`] when absent, at most [`MAX_AUDIT_PAGE`].
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page: opaque, and valid only in this runtime
    /// for the timeline of the same database and actor.
    pub cursor: Option<String>,
}

/// One page of the timeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TimelineOutcome {
    pub database: String,
    /// The actor the timeline is read as.
    pub actor: String,
    #[serde(flatten)]
    pub page: TimelinePage,
}

/// The two recorded times to compare.
#[derive(Debug, Clone)]
pub struct DiffOpts {
    /// The earlier recorded time.
    pub from: DateTime<Utc>,
    /// The later recorded time; must not be before `from`.
    pub to: DateTime<Utc>,
    /// The world time both sides are read at; when absent each side is read at its
    /// own recorded time.
    pub as_of: Option<DateTime<Utc>>,
}

/// The beliefs added and removed between two recorded times.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DiffOutcome {
    pub database: String,
    /// The actor the diff is read as.
    pub actor: String,
    #[serde(flatten)]
    pub diff: BeliefDiff,
}

/// Which page of the anomaly queue to read.
#[derive(Debug, Clone, Default)]
pub struct AnomalyListOpts {
    /// Only anomalies in this status.
    pub status: Option<AnomalyStatus>,
    /// Recorded time: only contradictions recorded at or before it count, and status
    /// is read as recorded then.
    pub known_at: Option<DateTime<Utc>>,
    /// The page size; [`DEFAULT_AUDIT_PAGE`] when absent, at most [`MAX_AUDIT_PAGE`].
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page: opaque, and valid only in this runtime
    /// for the anomaly queue of the same database, actor and filters.
    pub cursor: Option<String>,
}

/// One page of the anomaly queue.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AnomalyListOutcome {
    pub database: String,
    /// The actor the queue is read as.
    pub actor: String,
    #[serde(flatten)]
    pub page: AnomalyPage,
}

/// Refuses a blank cursor and a limit over [`MAX_AUDIT_PAGE`]; the page size.
fn page_limit(
    limit: Option<NonZeroUsize>,
    cursor: Option<&str>,
) -> Result<NonZeroUsize, RuntimeError> {
    if let Some(c) = cursor {
        non_blank("cursor", c)?;
    }
    let limit = limit.unwrap_or(DEFAULT_LIMIT);
    at_most("limit", limit.get(), MAX_AUDIT_PAGE)?;
    Ok(limit)
}

/// The timeline key `token` seals for `bound`; an invalid cursor when it does not
/// open or opens to anything but a key.
fn open_timeline_cursor(
    seal: &CursorSeal,
    bound: &CursorScope<'_>,
    token: &str,
) -> Result<TimelineKey, RuntimeError> {
    let bytes = seal.open(bound, token)?;
    String::from_utf8(bytes)
        .ok()
        .and_then(|s| TimelineKey::decode(&s))
        .ok_or_else(invalid_cursor)
}

impl Database {
    /// The endings and withdrawals visible to this handle's actor, newest first.
    pub async fn memory_timeline(
        &self,
        opts: TimelineOpts,
    ) -> Result<TimelineOutcome, RuntimeError> {
        let limit = page_limit(opts.limit, opts.cursor.as_deref())?;
        let seal = self.inner.cursor_seal()?;
        let bound = CursorScope {
            domain: CursorDomain::Timeline,
            database: &self.name,
            reader: self.actor.as_str(),
            filters: &[],
        };
        let after = opts
            .cursor
            .as_deref()
            .map(|c| open_timeline_cursor(seal, &bound, c))
            .transpose()?;
        let doing = "reading the timeline";
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let mut page = reads::timeline(&scope, &TimelineQuery { limit, after })
            .await
            .map_err(|e| self.read_error(e, doing))?;
        // Every cursor leaves sealed, so none names a belief, hidden or not.
        page.next_cursor = page
            .next_cursor
            .map(|c| seal.seal(&bound, c.as_bytes()))
            .transpose()?;
        Ok(TimelineOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            page,
        })
    }

    /// The beliefs visible to this handle's actor that were added and removed between
    /// the recorded times `from` and `to`.
    pub async fn memory_diff(&self, opts: DiffOpts) -> Result<DiffOutcome, RuntimeError> {
        if opts.from > opts.to {
            return Err(RuntimeError::InvalidInput {
                field: "to".to_string(),
                message: "to must not be before from".to_string(),
            });
        }
        let doing = "reading the belief diff";
        let outcome = |diff: BeliefDiff| DiffOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            diff,
        };
        // Opened before the empty case returns, so a lost server or a missing database
        // fails every diff alike.
        let reader = self.snapshot(doing).await?;
        if opts.from == opts.to {
            return Ok(outcome(BeliefDiff {
                added: Vec::new(),
                removed: Vec::new(),
                added_total: 0,
                removed_total: 0,
                truncated: false,
            }));
        }
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let query = DiffQuery {
            from: opts.from,
            to: Some(opts.to),
            as_of: opts.as_of,
        };
        let diff = reads::belief_diff(&scope, &query)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        Ok(outcome(diff))
    }

    /// The anomalies with at least two claims visible to this handle's actor that
    /// match `opts`, newest first.
    pub async fn anomaly_list(
        &self,
        opts: AnomalyListOpts,
    ) -> Result<AnomalyListOutcome, RuntimeError> {
        let limit = page_limit(opts.limit, opts.cursor.as_deref())?;
        let seal = self.inner.cursor_seal()?;
        let known_at = opts
            .known_at
            .map(|t| t.to_rfc3339_opts(SecondsFormat::Nanos, true));
        let filters = [opts.status.map(AnomalyStatus::as_str), known_at.as_deref()];
        let bound = CursorScope {
            domain: CursorDomain::Anomalies,
            database: &self.name,
            reader: self.actor.as_str(),
            filters: &filters,
        };
        let cursor = opts
            .cursor
            .as_deref()
            .map(|c| {
                let bytes = seal.open(&bound, c)?;
                String::from_utf8(bytes).map_err(|_| invalid_cursor())
            })
            .transpose()?;
        let doing = "listing anomalies";
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let query = AnomalyQuery {
            status: opts.status,
            known_at: opts.known_at,
            limit,
            cursor,
        };
        let mut page = reads::anomaly_list(&scope, &query)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        // Every cursor leaves sealed, so none names an anomaly, hidden or not.
        page.next_cursor = page
            .next_cursor
            .map(|c| seal.seal(&bound, c.as_bytes()))
            .transpose()?;
        Ok(AnomalyListOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            page,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An empty diff (`from == to`) still opens its snapshot, so a lost server is
    /// reported as it is for every other diff.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_diff_still_reaches_the_server() {
        let db =
            crate::tests::runtime_at("127.0.0.1:1", crate::GeckoConfig::default()).database("d");
        let at = Utc::now();
        let err = db
            .memory_diff(DiffOpts {
                from: at,
                to: at,
                as_of: None,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::TypeDbUnreachable { .. }),
            "{err}"
        );
    }

    fn timeline() -> CursorScope<'static> {
        CursorScope {
            domain: CursorDomain::Timeline,
            database: "db",
            reader: "alice",
            filters: &[],
        }
    }

    fn refused(r: Result<TimelineKey, RuntimeError>) -> String {
        match r {
            Err(RuntimeError::InvalidInput { field, .. }) => field,
            other => panic!("expected InvalidInput, got {other:?}"),
        }
    }

    #[test]
    fn a_timeline_cursor_must_open_to_a_key() {
        let seal = CursorSeal::new().unwrap();
        let bound = timeline();
        let key = TimelineKey {
            created_at: Utc::now(),
            kind: reads::EventKind::End,
            edge_id: "mem/edge/x".to_string(),
        };
        let token = seal.seal(&bound, key.encode().as_bytes()).unwrap();
        assert_eq!(open_timeline_cursor(&seal, &bound, &token).unwrap(), key);
        for plain in [&[0xff, 0xfe][..], b"not a key", b"{\"edge_id\":\"x\"}"] {
            let token = seal.seal(&bound, plain).unwrap();
            assert_eq!(seal.open(&bound, &token).unwrap(), plain);
            assert_eq!(
                refused(open_timeline_cursor(&seal, &bound, &token)),
                "cursor",
                "{plain:?}"
            );
        }
    }
}
