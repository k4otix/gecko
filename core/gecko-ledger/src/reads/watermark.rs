//! The knowledge watermark (SPEC 5.11): counts and latest stamps over everything that is
//! knowledge in a database, and nothing that only records how it was used.

use gecko_extension_api::{DateTime, EpistemicError, GraphReader};
use serde_json::Value;

use crate::{Result, row, tql};

/// A fingerprint of the knowledge in a database, whoever can see it: two that are equal
/// were taken of the same knowledge. Runs, recalls, agent nodes and the head are not part of
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnowledgeWatermark {
    pub beliefs: Measure,
    pub endings: Measure,
    pub withdrawals: Measure,
    pub rests_on: Measure,
    pub anomalies: Measure,
    /// Episodes, observations included.
    pub episodes: Measure,
    /// The synced bundles, by the time of their sync.
    pub bundles: Measure,
}

/// How many of one kind there are, and the latest stamp among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measure {
    pub count: u64,
    pub latest: Option<DateTime>,
}

/// Reads the [`KnowledgeWatermark`] in one query.
pub async fn knowledge_watermark(graph: &dyn GraphReader) -> Result<KnowledgeWatermark> {
    let docs = tql::reads::watermark::watermark_read().run(graph).await?;
    let [doc] = docs.as_slice() else {
        return Err(EpistemicError::Storage(format!(
            "the watermark read returned {} documents, not one",
            docs.len()
        )));
    };
    let measure = |name| {
        let doc = doc.get(name).unwrap_or(&Value::Null);
        Ok(Measure {
            count: row::count(doc, "count")?,
            latest: row::optional(doc, "latest", row::datetime)?,
        })
    };
    Ok(KnowledgeWatermark {
        beliefs: measure("beliefs")?,
        endings: measure("endings")?,
        withdrawals: measure("withdrawals")?,
        rests_on: measure("rests_on")?,
        anomalies: measure("anomalies")?,
        episodes: measure("episodes")?,
        bundles: measure("bundles")?,
    })
}
