//! The bundles synced into a database, with their metadata and concept counts, and
//! the database's schema text.

use chrono::{DateTime, Utc};
use gecko_engine::db::router::TypeDbRouter;
use serde::{Deserialize, Serialize};
use serde_json::Value as Json;

use super::{ConceptAttrs, datetime, optional_str, read_schema};
use crate::Database;
use crate::error::RuntimeError;
use crate::ops::query::{document_json, drain_limited};

/// One bundle: its stored metadata and how many concepts it contains.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BundleInfo {
    pub name: String,
    /// The path the bundle was synced from: machine-local provenance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The OKF version its root index declares, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub okf_version: Option<String>,
    /// The license its root index declares, as written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub okf_license: Option<String>,
    /// When it was last synced.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synced_at: Option<DateTime<Utc>>,
    /// The concepts it contains with no `retired-at`.
    pub live_concepts: u64,
    /// The concepts it contains with a `retired-at`.
    pub retired_concepts: u64,
}

/// Every bundle of a database, in `name` order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BundleListOutcome {
    pub database: String,
    pub bundles: Vec<BundleInfo>,
}

/// A database's schema as TypeDB reports it: the live TypeQL `define`, with its
/// `@doc` annotations and functions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SchemaOutcome {
    pub database: String,
    pub schema: String,
}

/// The bundle read: one document per bundle, its counts `return count` sub-queries,
/// naming only the labels `attrs` says are defined.
fn bundles_query(attrs: ConceptAttrs) -> String {
    let member = "match $k isa containment, links (container: $b, member: $c);";
    let (live, retired) = if attrs.retired_at {
        (
            format!("( {member} not {{ $c has retired-at $r; }}; return count; )"),
            format!(r#", "retired": ( {member} $c has retired-at $r; return count; )"#),
        )
    } else {
        (format!("( {member} return count; )"), String::new())
    };
    let version = if attrs.okf_version {
        r#", "okf_version": $b.okf-version"#
    } else {
        ""
    };
    let license = if attrs.okf_license {
        r#", "okf_license": $b.okf-license"#
    } else {
        ""
    };
    format!(
        r#"match $b isa bundle, has bundle-name $name;
fetch {{
  "name": $name,
  "path": $b.bundle-path,
  "title": $b.title,
  "description": $b.description,
  "synced_at": $b.synced-at{version}{license},
  "live": {live}{retired}
}};"#
    )
}

/// The noun naming a bundle document in a read error.
const BUNDLE: &str = "bundle";

/// The count `field` of a bundle document. An absent one is 0 when `absent_is_zero`
/// (the query emits it only when its label is defined), an internal error otherwise.
fn count(doc: &Json, field: &str, absent_is_zero: bool) -> Result<u64, RuntimeError> {
    match doc.get(field) {
        None if absent_is_zero => Ok(0),
        None => Err(RuntimeError::Internal {
            message: format!("bundle field `{field}` is missing: {doc}"),
            source: None,
        }),
        Some(v) => v.as_u64().ok_or_else(|| RuntimeError::Internal {
            message: format!("bundle field `{field}` is not a count: {v}"),
            source: None,
        }),
    }
}

/// A document of [`bundles_query`] as a [`BundleInfo`].
fn bundle_info(doc: &Json) -> Result<BundleInfo, RuntimeError> {
    let name = optional_str(doc, "name", BUNDLE)?.ok_or_else(|| RuntimeError::Internal {
        message: format!("bundle document without a name: {doc}"),
        source: None,
    })?;
    Ok(BundleInfo {
        name,
        path: optional_str(doc, "path", BUNDLE)?,
        title: optional_str(doc, "title", BUNDLE)?,
        description: optional_str(doc, "description", BUNDLE)?,
        okf_version: optional_str(doc, "okf_version", BUNDLE)?,
        okf_license: optional_str(doc, "okf_license", BUNDLE)?,
        synced_at: datetime(doc, "synced_at")?,
        live_concepts: count(doc, "live", false)?,
        retired_concepts: count(doc, "retired", true)?,
    })
}

/// A refusal of the bundle read's own query: an internal error, since the caller
/// sent no query.
fn refused_read(err: typedb_driver::Error) -> RuntimeError {
    RuntimeError::internal("the bundle read query failed", err)
}

impl Database {
    /// A failed bundle read over `db`: a lost connection as such, anything else an
    /// internal error, since the caller sent no query.
    fn bundle_read_error(&self, db: &TypeDbRouter, err: typedb_driver::Error) -> RuntimeError {
        self.inner
            .request_error(db, Some("reading bundles"), err, refused_read)
    }

    /// Every bundle of this database, in `name` order, with its stored metadata and
    /// its live and retired concept counts.
    pub async fn bundles(&self) -> Result<BundleListOutcome, RuntimeError> {
        let mut db = self.inner.router(&self.name);
        let attrs = ConceptAttrs::read(&self.inner, &mut db).await?;
        let tql = bundles_query(attrs);
        let open = self.open_query_on(db, &tql, None, refused_read).await?;
        if !open.answer.is_document_stream() {
            return Err(RuntimeError::Internal {
                message: "the bundle query returned no document stream".to_string(),
                source: None,
            });
        }
        let mut bundles = Vec::new();
        drain_limited(
            open.answer.into_documents(),
            None,
            |e| self.bundle_read_error(&open.db, e),
            |doc| {
                bundles.push(bundle_info(&document_json(doc)?)?);
                Ok(())
            },
        )
        .await?;
        bundles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(BundleListOutcome {
            database: self.name.clone(),
            bundles,
        })
    }

    /// This database's schema text, as TypeDB reports it.
    pub async fn schema_text(&self) -> Result<SchemaOutcome, RuntimeError> {
        let mut db = self.inner.router(&self.name);
        Ok(SchemaOutcome {
            database: self.name.clone(),
            schema: read_schema(&self.inner, &mut db).await?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ops::lifecycle::tests::assert_shape;
    use serde_json::json;

    #[test]
    fn bundles_query_names_only_defined_labels() {
        let now = bundles_query(ConceptAttrs::from_schema(gecko_engine::db::CORE_SCHEMA));
        assert!(
            now.contains("okf-version") && now.contains("okf-license"),
            "{now}"
        );
        assert!(
            now.contains("retired-at") && now.contains(r#""retired""#),
            "{now}"
        );
        let old = bundles_query(ConceptAttrs::from_schema(include_str!(
            "../../../tests/fixtures/core_schema_pre_o2.tql"
        )));
        assert!(
            !old.contains("okf-version") && !old.contains("okf-license"),
            "{old}"
        );
        let bare = bundles_query(ConceptAttrs {
            retired_at: false,
            ..ConceptAttrs::from_schema(gecko_engine::db::CORE_SCHEMA)
        });
        assert!(!bare.contains("retired"), "{bare}");
    }

    #[test]
    fn bundle_info_reads_a_document() {
        let info = bundle_info(&json!({
            "name": "kb", "path": null, "title": "T", "synced_at": "2026-12-04T02:50:23",
            "live": 2, "retired": 1
        }))
        .unwrap();
        assert_eq!(info.title.as_deref(), Some("T"));
        assert_eq!((info.live_concepts, info.retired_concepts), (2, 1));
        assert!(info.synced_at.is_some() && info.path.is_none());
        assert_eq!(count(&json!({}), "retired", true).unwrap(), 0);
        match bundle_info(&json!({ "name": "kb" })) {
            Err(RuntimeError::Internal { message, .. }) => {
                assert!(message.contains("`live`"), "{message}")
            }
            other => panic!("expected Internal naming `live`, got {other:?}"),
        }
        for bad in [
            json!({ "live": 1 }),
            json!({ "name": "kb", "live": "x" }),
            json!({ "name": "kb", "retired": 1 }),
        ] {
            assert!(
                matches!(bundle_info(&bad), Err(RuntimeError::Internal { .. })),
                "{bad}"
            );
        }
    }

    #[test]
    fn bundle_list_shape() {
        let at = "2026-12-04T02:50:23Z".parse().unwrap();
        assert_shape(
            &BundleListOutcome {
                database: "db".into(),
                bundles: vec![
                    BundleInfo {
                        name: "a".into(),
                        path: Some("/b/a".into()),
                        title: Some("T".into()),
                        description: None,
                        okf_version: Some("0.3".into()),
                        okf_license: None,
                        synced_at: Some(at),
                        live_concepts: 2,
                        retired_concepts: 1,
                    },
                    BundleInfo {
                        name: "b".into(),
                        path: None,
                        title: None,
                        description: None,
                        okf_version: None,
                        okf_license: None,
                        synced_at: None,
                        live_concepts: 0,
                        retired_concepts: 0,
                    },
                ],
            },
            json!({
                "database": "db",
                "bundles": [
                    {
                        "name": "a", "path": "/b/a", "title": "T", "okf_version": "0.3",
                        "synced_at": "2026-12-04T02:50:23Z",
                        "live_concepts": 2, "retired_concepts": 1
                    },
                    { "name": "b", "live_concepts": 0, "retired_concepts": 0 }
                ]
            }),
        );
    }
}
