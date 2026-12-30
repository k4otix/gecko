//! The bundles synced into a database.

use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use crate::Database;
use crate::error::RuntimeError;
use crate::ops::query::{document_json, drain_limited};

/// The bundles synced into the database.
pub(crate) const STATUS_QUERY: &str =
    r#"match $b isa bundle, has bundle-name $name; fetch {"name": $name, "path": $b.bundle-path};"#;

/// One synced bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BundleStatus {
    pub name: String,
    /// The path of its last sync, when one was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

/// The result of `status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct StatusOutcome {
    pub database: String,
    pub bundles: Vec<BundleStatus>,
}

/// A bundle document of the status query as a [`BundleStatus`].
pub(crate) fn bundle_status(doc: Json) -> Result<BundleStatus, RuntimeError> {
    let malformed = || RuntimeError::Internal {
        message: format!("unexpected bundle document: {doc}"),
        source: None,
    };
    let name = doc
        .get("name")
        .and_then(Json::as_str)
        .ok_or_else(malformed)?
        .to_string();
    let path = match doc.get("path") {
        None | Some(Json::Null) => None,
        Some(Json::String(path)) => Some(path.clone()),
        Some(_) => return Err(malformed()),
    };
    Ok(BundleStatus { name, path })
}

impl Database {
    /// The bundles synced into this database.
    pub async fn status(&self) -> Result<StatusOutcome, RuntimeError> {
        let open = self.open_query(STATUS_QUERY).await?;
        let mut bundles = Vec::new();
        if open.answer.is_document_stream() {
            drain_limited(
                open.answer.into_documents(),
                None,
                |e| {
                    self.inner
                        .stream_error(&open.db, "error reading bundle document stream", e)
                },
                |doc| {
                    bundles.push(bundle_status(document_json(doc)?)?);
                    Ok(())
                },
            )
            .await?;
        }
        Ok(StatusOutcome {
            database: self.name.clone(),
            bundles,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::lifecycle::tests::assert_shape;
    use serde_json::json;

    #[test]
    fn status_outcome_shape_snapshot() {
        assert_shape(
            &StatusOutcome {
                database: "d".into(),
                bundles: vec![
                    BundleStatus {
                        name: "a".into(),
                        path: None,
                    },
                    BundleStatus {
                        name: "b".into(),
                        path: Some("/bundles/b".into()),
                    },
                ],
            },
            json!({
                "database": "d",
                "bundles": [{ "name": "a" }, { "name": "b", "path": "/bundles/b" }],
            }),
        );
    }
}
