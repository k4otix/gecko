//! Knowledge and schema reads.

mod bundles;
mod concept;
mod concepts;

pub use bundles::{BundleInfo, BundleListOutcome, SchemaOutcome};
pub use concept::{
    Citation, CitationTarget, ConceptDetail, ConceptDoc, ConceptLink, MAX_LINKED_BELIEFS,
    Verification,
};
pub use concepts::{
    ConceptListOpts, ConceptListOutcome, ConceptRow, DEFAULT_CONCEPT_PAGE, MAX_CONCEPT_PAGE,
    TrustTierFilter,
};

use chrono::{DateTime, NaiveDateTime, Utc};
use gecko_engine::db::required::{
    defines_attribute, defines_entity, defines_relation, type_owns, type_plays,
};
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

/// Which optional schema labels this database defines. A query names one only when it is
/// defined: TypeDB refuses an unknown label, and refuses a type playing a role its schema
/// does not give it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConceptAttrs {
    pub retired_at: bool,
    pub timeout_ms: bool,
    pub okf_status: bool,
    pub generated_by: bool,
    pub trust_tier: bool,
    pub stale_after: bool,
    pub okf_version: bool,
    pub okf_license: bool,
    /// The `verification` relation.
    pub verification: bool,
    /// The `concept-supersession` relation.
    pub supersession: bool,
    /// The citation signal attributes, which are defined together (`source-id` stands for all).
    pub citation_signals: bool,
    /// `concept` plays `citation:cited-resource`.
    pub concept_cited: bool,
    /// The belief tier's root entity type is defined.
    pub belief_tier: bool,
    /// The `belief-validity` relation.
    pub belief_validity: bool,
    /// `doc-run` owns the run facts (`run-actor` stands for all four).
    pub run_facts: bool,
}

/// The note on a read whose memory schema has no belief-validity intervals.
pub(crate) const PRE_BITEMPORAL_NOTE: &str = "the memory schema predates belief-validity intervals; \
     run schema-init or a sync to migrate it";

impl ConceptAttrs {
    /// Reads which labels `schema` (the database's schema text) defines.
    pub(crate) fn from_schema(schema: &str) -> ConceptAttrs {
        ConceptAttrs {
            retired_at: defines_attribute(schema, "retired-at"),
            timeout_ms: defines_attribute(schema, "timeout-ms"),
            okf_status: defines_attribute(schema, "okf-status"),
            generated_by: defines_attribute(schema, "generated-by"),
            trust_tier: defines_attribute(schema, "trust-tier"),
            stale_after: defines_attribute(schema, "stale-after"),
            okf_version: defines_attribute(schema, "okf-version"),
            okf_license: defines_attribute(schema, "okf-license"),
            verification: defines_relation(schema, "verification"),
            supersession: defines_relation(schema, "concept-supersession"),
            citation_signals: defines_attribute(schema, "source-id"),
            concept_cited: type_plays(schema, "concept", "citation:cited-resource"),
            belief_tier: defines_entity(schema, mem_gecko::BELIEF_TIER_ROOT),
            belief_validity: defines_relation(schema, "belief-validity"),
            run_facts: type_owns(schema, "doc-run", "run-actor"),
        }
    }

    /// Reads the database's schema once over `db`.
    pub(crate) async fn read(
        inner: &RuntimeInner,
        db: &mut TypeDbRouter,
    ) -> Result<ConceptAttrs, RuntimeError> {
        Ok(ConceptAttrs::from_schema(&read_schema(inner, db).await?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concept_attrs_of_current_and_pre_o2_schemas() {
        let now = ConceptAttrs::from_schema(gecko_engine::db::CORE_SCHEMA);
        assert!(now.okf_status && now.trust_tier && now.stale_after && now.generated_by);
        assert!(now.okf_version && now.okf_license && now.verification && now.supersession);
        assert!(now.citation_signals && now.concept_cited && now.retired_at && now.timeout_ms);
        assert!(!now.belief_tier, "CORE_SCHEMA alone holds no mem types");
        let old = ConceptAttrs::from_schema(include_str!(
            "../../../tests/fixtures/core_schema_pre_o2.tql"
        ));
        assert!(!old.okf_status && !old.trust_tier && !old.stale_after && !old.generated_by);
        assert!(!old.okf_version && !old.okf_license && !old.verification && !old.supersession);
        assert!(!old.citation_signals && !old.concept_cited);
        assert!(old.retired_at && old.timeout_ms);
    }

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
