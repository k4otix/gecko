//! The knowledge watermark: counts and latest stamps over everything that is
//! knowledge in a database, and nothing that only records an audit trail.

use gecko_extension_api::{DateTime, EpistemicError, GraphReader};

use super::Result;
use crate::tql;
use crate::writer::{count_field, max_field};

/// A fingerprint of the knowledge in a database: the belief tier the semantic index
/// is built from, the contradiction and dependency edges, and the synced bundles.
/// Runs, retrieval events, surfaced edges and agent nodes are not part of it.
///
/// A retraction moves it because an asserted belief always has at least one open
/// validity row, so retracting closes one and raises `closed_validity_rows`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnowledgeWatermark {
    /// `belief-validity` rows.
    pub validity_rows: u64,
    /// `belief-validity` rows whose `recorded-to` is set.
    pub closed_validity_rows: u64,
    /// The latest `recorded-from` of any `belief-validity` row.
    pub last_recorded_from: Option<DateTime>,
    /// The latest `recorded-to` of any `belief-validity` row.
    pub last_recorded_to: Option<DateTime>,
    /// Episodes other than retrieval-events.
    pub episodes: u64,
    /// The latest `ingest-time` of an episode other than a retrieval-event.
    pub last_episode_ingest: Option<DateTime>,
    /// Anomaly hubs.
    pub anomalies: u64,
    /// `rests-on` edges.
    pub rests_on: u64,
    /// Synced bundles.
    pub bundles: u64,
    /// The latest bundle `synced-at`.
    pub last_bundle_sync: Option<DateTime>,
}

/// Reads the [`KnowledgeWatermark`] in one read.
pub async fn knowledge_watermark(graph: &dyn GraphReader) -> Result<KnowledgeWatermark> {
    let docs = graph
        .read(tql::knowledge_watermark_read(), &[], &[])
        .await?;
    let [d] = docs.as_slice() else {
        return Err(EpistemicError::Storage(format!(
            "the knowledge watermark read returned {} documents, not one",
            docs.len()
        )));
    };
    Ok(KnowledgeWatermark {
        validity_rows: count_field(d, "rows")?,
        closed_validity_rows: count_field(d, "closed")?,
        last_recorded_from: max_field(d, "last_from")?,
        last_recorded_to: max_field(d, "last_to")?,
        episodes: count_field(d, "episodes")?,
        last_episode_ingest: max_field(d, "last_ingest")?,
        anomalies: count_field(d, "anomalies")?,
        rests_on: count_field(d, "rests_on")?,
        bundles: count_field(d, "bundles")?,
        last_bundle_sync: max_field(d, "last_sync")?,
    })
}
