//! The audit reads: the timeline of endings and withdrawals, the belief diff
//! between two recorded times, and the anomaly queue, each read as `view_as` when given.

use std::num::NonZeroUsize;

use chrono::{DateTime, Utc};
use gecko_runtime::{
    AnomalyListOpts, AnomalyListOutcome, AnomalyStatus, DiffOpts, DiffOutcome, TimelineOpts,
    TimelineOutcome,
};
use schemars::JsonSchema;
use serde::Deserialize;

use crate::db::ReadDb;
use crate::extract::{ApiJson, ApiQuery, ApiResult};
use crate::openapi::{ApiRouter, Op};
use crate::routes::GRAPH_READ_ERRORS;

const TAG: &str = "memory";

/// Which page of the timeline to read.
#[derive(Deserialize, JsonSchema)]
pub struct TimelineQuery {
    /// The page size, at most 100; 25 when absent.
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page: opaque, and valid only until the server
    /// restarts, for the timeline of the same database and `view_as`.
    pub cursor: Option<String>,
}

/// The two recorded times to compare.
#[derive(Deserialize, JsonSchema)]
pub struct DiffQuery {
    /// Recorded time, RFC 3339: the earlier side.
    pub from: DateTime<Utc>,
    /// Recorded time, RFC 3339: the later side; must not be before `from`.
    pub to: DateTime<Utc>,
    /// World time, RFC 3339, both sides are read at; when absent each side is read at
    /// its own recorded time.
    pub as_of: Option<DateTime<Utc>>,
}

/// Which page of the anomaly queue to read.
#[derive(Deserialize, JsonSchema)]
pub struct AnomalyListQuery {
    /// Only anomalies in this status.
    pub status: Option<AnomalyStatus>,
    /// Recorded time, RFC 3339: only contradictions recorded by then count, and status
    /// is read as recorded then.
    pub known_at: Option<DateTime<Utc>>,
    /// The page size, at most 100; 25 when absent.
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page: opaque, and valid only until the server
    /// restarts, for the queue of the same database, `view_as` and filters.
    pub cursor: Option<String>,
}

/// Adds the audit read routes to `r`.
pub fn routes(r: ApiRouter) -> ApiRouter {
    r.get(
        "/api/v1/db/{db}/memory/timeline",
        Op {
            id: "memoryTimeline",
            summary: "One page of the endings and withdrawals the actor can see, newest \
                      first by recorded time",
            tag: TAG,
            errors: &GRAPH_READ_ERRORS,
        },
        timeline,
    )
    .get(
        "/api/v1/db/{db}/memory/diff",
        Op {
            id: "memoryDiff",
            summary: "The beliefs the actor can see that were added and removed between \
                      two recorded times, and why",
            tag: TAG,
            errors: &GRAPH_READ_ERRORS,
        },
        diff,
    )
    .get(
        "/api/v1/db/{db}/memory/anomalies",
        Op {
            id: "listAnomalies",
            summary: "One page of the anomalies with at least two claims the actor can \
                      see, newest first, each active, resolved or dismissed",
            tag: TAG,
            errors: &GRAPH_READ_ERRORS,
        },
        anomaly_list,
    )
}

async fn timeline(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<TimelineQuery>,
) -> ApiResult<TimelineOutcome> {
    let opts = TimelineOpts {
        limit: q.limit,
        cursor: q.cursor,
    };
    Ok(ApiJson(db.memory_timeline(opts).await?))
}

async fn diff(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<DiffQuery>,
) -> ApiResult<DiffOutcome> {
    let opts = DiffOpts {
        from: q.from,
        to: q.to,
        as_of: q.as_of,
    };
    Ok(ApiJson(db.memory_diff(opts).await?))
}

async fn anomaly_list(
    ReadDb { db, .. }: ReadDb,
    ApiQuery(q): ApiQuery<AnomalyListQuery>,
) -> ApiResult<AnomalyListOutcome> {
    let opts = AnomalyListOpts {
        status: q.status,
        known_at: q.known_at,
        limit: q.limit,
        cursor: q.cursor,
    };
    Ok(ApiJson(db.anomaly_list(opts).await?))
}
