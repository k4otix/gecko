//! Knowledge and schema reads.

use gecko_engine::db::required::{defines_attribute, defines_entity, defines_relation, type_plays};
use gecko_engine::db::router::TypeDbRouter;

use crate::RuntimeInner;
use crate::error::RuntimeError;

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
}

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
        }
    }

    /// Reads the database's schema once over `db`.
    pub(crate) async fn read(
        inner: &RuntimeInner,
        db: &mut TypeDbRouter,
    ) -> Result<ConceptAttrs, RuntimeError> {
        let schema = db
            .database_schema()
            .await
            .map_err(|e| inner.db_error(e, Some("Failed to read schema")))?;
        Ok(ConceptAttrs::from_schema(&schema))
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
}
