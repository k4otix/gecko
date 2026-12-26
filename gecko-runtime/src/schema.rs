//! The JSON Schema side of the response types: the kebab-case schema types that the
//! `#[serde(with = "kebab")]` fields take theirs from.

pub use gecko_extension_api::kebab;
pub use gecko_extension_api::kebab::{
    KebabActorClass, KebabAudience, KebabBeliefState, KebabCallOutcome, KebabMethod, KebabTier,
    KebabUndermined, KebabWithdrawnKind,
};

#[cfg(test)]
mod tests {
    use schemars::generate::SchemaSettings;
    use schemars::{JsonSchema, Schema};
    use serde_json::{Value as Json, json};

    use crate::doctor::DoctorReport;
    use crate::{BeliefRow, BeliefState, ExecutionOutcome, PlaybookSummary};

    /// The serialize-side schema of `T`, with its definitions.
    fn schema_of<T: JsonSchema>() -> Schema {
        SchemaSettings::draft2020_12()
            .for_serialize()
            .into_generator()
            .into_root_schema_for::<T>()
    }

    fn required(schema: &Schema) -> Vec<&str> {
        schema
            .get("required")
            .and_then(Json::as_array)
            .map(|a| a.iter().filter_map(Json::as_str).collect())
            .unwrap_or_default()
    }

    fn properties(schema: &Schema) -> &serde_json::Map<String, Json> {
        schema
            .get("properties")
            .and_then(Json::as_object)
            .expect("an object schema has properties")
    }

    #[test]
    fn execution_outcome_schema_requires_success_and_logs() {
        let schema = schema_of::<ExecutionOutcome>();
        let required = required(&schema);
        for field in ["success", "output", "duration_ms", "logs", "logs_truncated"] {
            assert!(required.contains(&field), "{field} not in {required:?}");
        }
        assert!(!required.contains(&"failure"), "{required:?}");
        assert!(properties(&schema).contains_key("failure"));
    }

    #[test]
    fn belief_rows_spell_states_in_kebab_case() {
        let schema = schema_of::<BeliefRow>();
        let state = &properties(&schema)["state"];
        let expected: Vec<&str> = BeliefState::ALL.map(|s| s.as_str()).to_vec();
        assert_eq!(
            (&state["type"], &state["enum"]),
            (&json!("string"), &json!(expected))
        );
    }

    #[test]
    fn playbook_summary_schema_has_timeout_fields() {
        let schema = schema_of::<PlaybookSummary>();
        let props = properties(&schema);
        assert!(props.contains_key("timeout_ms"), "{props:?}");
        assert!(props.contains_key("timeout_error"), "{props:?}");
        let required = required(&schema);
        assert!(!required.contains(&"timeout_ms"), "{required:?}");
        assert!(!required.contains(&"timeout_error"), "{required:?}");
    }

    #[test]
    fn doctor_report_has_a_schema() {
        let schema = schema_of::<DoctorReport>();
        let props = properties(&schema);
        let required = required(&schema);
        for field in ["ok", "checks"] {
            assert!(props.contains_key(field), "{field} not in {props:?}");
            assert!(required.contains(&field), "{field} not in {required:?}");
        }
    }
}
