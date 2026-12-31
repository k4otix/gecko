//! The scopes that were off for a run, on a database that may lack the attribute for them.

use gecko_extension_api::{EpistemicError, GraphReader};

use crate::tql::reads::runs;
use crate::{Result, row};

/// Whether `error` says that the database lacks the attribute. Its label is read from the
/// text of TypeDB's message, so a mismatch that names none is taken for it too: the reads
/// here name no other type that a database with a ledger can lack.
fn is_missing(error: &EpistemicError) -> bool {
    matches!(
        error,
        EpistemicError::SchemaMismatch { label, .. }
            if label.as_deref().is_none_or(|l| l == "run-scope-off")
    )
}

/// Whether the database can record the scopes that were off for a run. One whose schema is
/// of an earlier version cannot, and a batch that names them there fails.
pub async fn keeps_revoked_scopes(reader: &dyn GraphReader) -> Result<bool> {
    match runs::keeps_scopes_off_read().run(reader).await {
        Err(e) if is_missing(&e) => Ok(false),
        read => read.map(|_| true),
    }
}

/// The scopes that were off for run `run_id`, sorted; none on a database that cannot
/// record them.
pub(crate) async fn revoked_scopes(reader: &dyn GraphReader, run_id: &str) -> Result<Vec<String>> {
    let docs = match runs::scopes_off_read(run_id).run(reader).await {
        Err(e) if is_missing(&e) => return Ok(Vec::new()),
        read => read?,
    };
    let mut scopes = docs
        .iter()
        .map(|doc| row::string(doc, "scope").map(str::to_owned))
        .collect::<Result<Vec<_>>>()?;
    scopes.sort();
    Ok(scopes)
}

#[cfg(test)]
mod tests {
    use async_trait::async_trait;
    use gecko_extension_api::GraphValue;
    use serde_json::Value;

    use super::*;

    /// A graph whose every read fails.
    struct Failing(fn() -> EpistemicError);

    #[async_trait]
    impl GraphReader for Failing {
        async fn read(&self, _: &str, _: &[String], _: &[GraphValue]) -> Result<Vec<Value>> {
            Err((self.0)())
        }
    }

    fn mismatch(label: Option<&str>) -> EpistemicError {
        EpistemicError::SchemaMismatch {
            label: label.map(str::to_string),
            message: "[INF2]".into(),
        }
    }

    /// catches: a failed read taken for "nothing was off", or a run stopped, and a page
    /// lost, by a message that is worded another way.
    #[tokio::test]
    async fn only_the_missing_attribute_reads_as_not_kept() {
        let missing: [fn() -> EpistemicError; 2] =
            [|| mismatch(Some("run-scope-off")), || mismatch(None)];
        for error in missing {
            let reader = Failing(error);
            assert!(matches!(keeps_revoked_scopes(&reader).await, Ok(false)));
            let scopes = revoked_scopes(&reader, "r").await;
            assert!(matches!(&scopes, Ok(s) if s.is_empty()), "{scopes:?}");
        }
        let others: [fn() -> EpistemicError; 3] = [
            || mismatch(Some("doc-run")),
            || EpistemicError::Storage("disk".into()),
            || EpistemicError::Unreachable("gone".into()),
        ];
        for error in others {
            let want = format!("{:?}", error());
            let reader = Failing(error);
            let kept = keeps_revoked_scopes(&reader).await.expect_err(&want);
            assert_eq!(format!("{kept:?}"), want);
            let scopes = revoked_scopes(&reader, "r").await.expect_err(&want);
            assert_eq!(format!("{scopes:?}"), want);
        }
    }
}
