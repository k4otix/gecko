//! The knowledge watermark: a token that changes exactly when the knowledge in a
//! database does.

use gecko_ledger::reads::{KnowledgeWatermark, Measure, knowledge_watermark};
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

/// The lowercase hex SHA-256 of `w`'s measures in declaration order, each written as its
/// decimal count and its RFC 3339 time, or `-` for none, all joined by `|`.
fn token_of(w: &KnowledgeWatermark) -> String {
    let KnowledgeWatermark {
        beliefs,
        endings,
        withdrawals,
        rests_on,
        anomalies,
        episodes,
        bundles,
    } = w;
    let measures = [
        beliefs,
        endings,
        withdrawals,
        rests_on,
        anomalies,
        episodes,
        bundles,
    ];
    let text = measures
        .map(|Measure { count, latest }| {
            let latest = latest.map_or_else(
                || "-".to_string(),
                |t| t.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true),
            );
            format!("{count}|{latest}")
        })
        .join("|");
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Database {
    /// The change token over this database's knowledge: beliefs, endings, withdrawals,
    /// `rests-on` edges, anomalies, episodes with observations, and synced bundles. Runs
    /// and recalls are audit records and do not move it, and neither does the ledger's
    /// head.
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
