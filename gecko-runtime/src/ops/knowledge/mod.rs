//! Knowledge and schema reads.

mod bundles;
mod concept;
mod concepts;

pub use bundles::{BundleInfo, BundleListOutcome, SchemaOutcome};
pub use concept::{
    Citation, CitationTarget, ConceptDetail, ConceptDoc, ConceptLink, MAX_CONCEPT_EDGES,
    MAX_LINKED_BELIEFS, Verification,
};
pub use concepts::{
    ConceptListOpts, ConceptListOutcome, ConceptRow, DEFAULT_CONCEPT_PAGE, MAX_CONCEPT_PAGE,
    TrustTierFilter,
};

use chrono::{DateTime, NaiveDateTime, Utc};
use gecko_engine::db::router::TypeDbRouter;

use crate::RuntimeInner;
use crate::error::RuntimeError;
use serde_json::Value as Json;

/// The database's schema text, read once over `db`.
pub(crate) async fn read_schema(
    inner: &RuntimeInner,
    db: &mut TypeDbRouter,
) -> Result<String, RuntimeError> {
    db.database_schema()
        .await
        .map_err(|e| inner.db_error(e, Some("Failed to read schema")))
}

/// The datetime `field` of the fetched document `doc`: absent or null is `None`; a
/// string in the driver's naive-UTC form (`2026-12-04T02:50:23.272376000`, fraction
/// optional) is read as UTC. Anything else is an internal error naming the field.
pub(crate) fn datetime(doc: &Json, field: &str) -> Result<Option<DateTime<Utc>>, RuntimeError> {
    let malformed = |v: &Json| RuntimeError::Internal {
        message: format!("field `{field}` is not a driver datetime: {v}"),
        source: None,
    };
    match doc.get(field) {
        None | Some(Json::Null) => Ok(None),
        Some(v @ Json::String(s)) => NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
            .map(|naive| Some(naive.and_utc()))
            .map_err(|_| malformed(v)),
        Some(v) => Err(malformed(v)),
    }
}

/// The required `field` of the `noun` document `doc`, read by `read`; missing or
/// malformed is an internal error naming the entry and the field.
pub(super) fn required<'a, T>(
    doc: &'a Json,
    field: &str,
    noun: &str,
    read: impl Fn(&'a Json) -> Option<T>,
) -> Result<T, RuntimeError> {
    doc.get(field)
        .and_then(read)
        .ok_or_else(|| RuntimeError::Internal {
            message: format!("{noun} field `{field}` is missing or malformed: {doc}"),
            source: None,
        })
}

/// `field` of the fetched `noun` document `doc` as an optional string: absent or null
/// is `None`; any other non-string is an internal error naming the field.
pub(crate) fn optional_str(
    doc: &Json,
    field: &str,
    noun: &str,
) -> Result<Option<String>, RuntimeError> {
    match doc.get(field) {
        None | Some(Json::Null) => Ok(None),
        Some(Json::String(s)) => Ok(Some(s.clone())),
        Some(other) => Err(RuntimeError::Internal {
            message: format!("{noun} field `{field}` is not a string: {other}"),
            source: None,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn datetime_reads_the_driver_form() {
        use chrono::{TimeZone, Utc};
        use serde_json::json;
        let doc = json!({
            "frac": "2026-12-04T02:50:23.272376000",
            "whole": "2026-12-04T02:50:23",
            "num": 5,
            "zoned": "2026-12-04T02:50:23Z",
            "null": null
        });
        let at = Utc.with_ymd_and_hms(2026, 12, 4, 2, 50, 23).unwrap();
        assert_eq!(
            datetime(&doc, "frac").unwrap(),
            Some(at + chrono::Duration::microseconds(272_376))
        );
        assert_eq!(datetime(&doc, "whole").unwrap(), Some(at));
        assert_eq!(datetime(&doc, "null").unwrap(), None);
        assert_eq!(datetime(&doc, "absent").unwrap(), None);
        for bad in ["num", "zoned"] {
            match datetime(&doc, bad) {
                Err(RuntimeError::Internal { message, .. }) => {
                    assert!(message.contains(bad), "{message}")
                }
                other => panic!("expected Internal for {bad}, got {other:?}"),
            }
        }
    }
}
