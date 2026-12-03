//! The knowledge watermark: a token that changes exactly when the knowledge in a
//! database does.

use mem_gecko::reads::{KnowledgeWatermark, knowledge_watermark};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Database;
use crate::error::RuntimeError;

/// A change token over the knowledge in a database.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Watermark {
    pub database: String,
    /// Lowercase hex SHA-256 of the knowledge counts and latest stamps; two reads
    /// with equal tokens saw the same knowledge.
    pub token: String,
}

/// The lowercase hex SHA-256 of `w`'s fields in declaration order, each written as
/// its decimal count, its RFC 3339 time or `-` for none, joined by `|`.
fn token_of(w: &KnowledgeWatermark) -> String {
    let time = |t: Option<chrono::DateTime<chrono::Utc>>| {
        t.map_or_else(
            || "-".to_string(),
            |t| t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
        )
    };
    let text = [
        w.validity_rows.to_string(),
        w.closed_validity_rows.to_string(),
        time(w.last_recorded_from),
        time(w.last_recorded_to),
        w.episodes.to_string(),
        time(w.last_episode_ingest),
        w.anomalies.to_string(),
        w.rests_on.to_string(),
        w.bundles.to_string(),
        time(w.last_bundle_sync),
    ]
    .join("|");
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Database {
    /// The change token over this database's knowledge: beliefs and their validity
    /// intervals, episodes, anomalies, `rests-on` edges and synced bundles. Runs,
    /// retrieval events, surfaced edges and agent nodes are audit records and do not
    /// move it.
    pub async fn watermark(&self) -> Result<Watermark, RuntimeError> {
        let doing = "reading the watermark";
        let reader = self.snapshot(doing).await?;
        let w = knowledge_watermark(&reader)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        Ok(Watermark {
            database: self.name.clone(),
            token: token_of(&w),
        })
    }
}
