//! The cyber detection tools: four reads and four writes over the cyber-gecko
//! detect operations, listed when the config enables cyber.

use gecko_runtime::{
    ClaimOpts, DetectionVerdict, DispositionOpts, MAX_WINDOW_SECONDS, PrecisionOpts,
    PrecisionWindow, PromoteClaimOpts, ReviseDispositionOpts, RuntimeError, Visibility,
};
use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, JsonObject};
use rmcp::{ErrorData, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{GeckoMcp, kebab_value, mcp_method, mcp_visibility, parse_input};
use crate::result::{
    CollectingObserver, NoteKind, err_result, listed_result, noted_ok_result, ok_result,
};

/// The lists `cyber_coverage_gaps` cuts to the result limit, main list first.
const COVERAGE_LISTS: [&str; 2] = ["undetected_techniques", "by_tactic"];
/// The lists `cyber_blinded` cuts to the result limit, main list first.
const BLINDED_LISTS: [&str; 2] = ["blinded_detections", "stale_sensor_components"];
/// The lists `cyber_recommend_sources` cuts to the result limit, main list first.
const RECOMMENDATION_LISTS: [&str; 2] = ["steps", "unfixable"];

/// The arguments of the cyber reports that take none.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberReportInput {}

/// The arguments of `cyber_claim`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberClaimInput {
    /// The detection logic's concept id (e.g. `detections/encoded_powershell`).
    pub(crate) logic_id: String,
    /// The ATT&CK id of the technique it detects (e.g. `T1059.001`).
    pub(crate) technique_id: String,
    /// How sure, in [0, 1]; an `llm-synthesis` claim stays below 1.
    pub(crate) confidence: f64,
    /// Memory ids the claim is derived from, each named once. Ids recalled earlier in this
    /// session link the claim to that recall.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// How it was established: `llm-synthesis` (the default) or `external-tool`.
    #[serde(default)]
    #[schemars(extend("enum" = ["llm-synthesis", "external-tool", null]))]
    pub(crate) method: Option<String>,
    /// Who may see it: `private` (the default), `team` or `shared`.
    #[serde(default)]
    #[schemars(extend("enum" = ["private", "team", "shared", null]))]
    pub(crate) visibility: Option<String>,
}

/// The arguments of `cyber_disposition`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberDispositionInput {
    /// The detection logic's concept id.
    pub(crate) logic_id: String,
    /// The verdict on the detection's alert.
    #[schemars(extend("enum" = ["true-positive", "false-positive", "benign-true"]))]
    pub(crate) verdict: String,
    /// Memory ids the verdict is derived from, each named once. Ids recalled earlier
    /// in this session link the verdict to that recall.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// How it was reached: `llm-synthesis` (the default) or `external-tool`.
    #[serde(default)]
    #[schemars(extend("enum" = ["llm-synthesis", "external-tool", null]))]
    pub(crate) method: Option<String>,
    /// Who may see it: `private` (the default), `team` or `shared`.
    #[serde(default)]
    #[schemars(extend("enum" = ["private", "team", "shared", null]))]
    pub(crate) visibility: Option<String>,
}

/// The `visibility` argument: absent is private.
fn visibility(raw: Option<String>) -> Result<Visibility, RuntimeError> {
    Ok(kebab_value(
        "visibility",
        raw,
        Visibility::from_str,
        "private, team, shared",
    )?
    .unwrap_or(Visibility::Private))
}

/// The arguments of `cyber_promote_claim`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberPromoteClaimInput {
    /// The current detection claim to replace.
    pub(crate) belief_id: String,
    /// How the revised claim was established: `llm-synthesis` or `external-tool`.
    #[schemars(extend("enum" = ["llm-synthesis", "external-tool"]))]
    pub(crate) method: String,
    /// How sure, in [0, 1]; an `llm-synthesis` claim stays below 1.
    pub(crate) confidence: f64,
    /// Memory ids the revised claim is derived from, each named once.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// Who may see it: `private`, `team` or `shared`; the replaced claim's visibility
    /// when absent.
    #[serde(default)]
    #[schemars(extend("enum" = ["private", "team", "shared", null]))]
    pub(crate) visibility: Option<String>,
    /// Why the claim is replaced; required and not blank.
    pub(crate) reason: String,
}

/// The arguments of `cyber_revise_disposition`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberReviseDispositionInput {
    /// The current verdict to replace.
    pub(crate) belief_id: String,
    /// The revised verdict.
    #[schemars(extend("enum" = ["true-positive", "false-positive", "benign-true"]))]
    pub(crate) verdict: String,
    /// How the revised verdict was reached: `llm-synthesis` or `external-tool`.
    #[schemars(extend("enum" = ["llm-synthesis", "external-tool"]))]
    pub(crate) method: String,
    /// Memory ids the revised verdict is derived from, each named once.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// Who may see it: `private`, `team` or `shared`; the replaced verdict's
    /// visibility when absent.
    #[serde(default)]
    #[schemars(extend("enum" = ["private", "team", "shared", null]))]
    pub(crate) visibility: Option<String>,
    /// Why the verdict is replaced; required and not blank.
    pub(crate) reason: String,
}

/// The arguments of `cyber_precision`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberPrecisionInput {
    /// The detection logic's concept id.
    pub(crate) logic_id: String,
    /// The trailing window, in whole seconds, whose verdicts count.
    #[schemars(with = "u64", range(min = 1, max = MAX_WINDOW_SECONDS))]
    pub(crate) window: serde_json::Value,
}

/// The verdict an agent names, refused by name when unknown.
fn verdict(raw: String) -> Result<DetectionVerdict, RuntimeError> {
    DetectionVerdict::from_str(&raw).ok_or_else(|| RuntimeError::InvalidInput {
        field: "verdict".to_string(),
        message: format!(
            "verdict must be one of true-positive, false-positive, benign-true, got {}",
            gecko_runtime::shown(&serde_json::Value::String(raw))
        ),
    })
}

/// `value` as JSON, cut to the result limit along `lists`.
fn report<T: Serialize>(value: &T, lists: &[&str]) -> CallToolResult {
    match serde_json::to_value(value) {
        Ok(value) => listed_result(value, lists),
        Err(e) => err_result(&RuntimeError::internal("serializing the report", e), vec![]),
    }
}

#[tool_router(router = cyber_tool_router, vis = "pub(super)")]
impl GeckoMcp {
    /// Lists the live ATT&CK techniques no detection claim holding now covers, each
    /// with its tactics, and coverage by tactic. Counts only the claims the configured
    /// actor may see: `team` or `shared`, or its own.
    #[tool(
        input_schema = schema_for_type::<CyberReportInput>(),
        annotations(read_only_hint = true, idempotent_hint = true, destructive_hint = false)
    )]
    async fn cyber_coverage_gaps(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = parse_input::<CyberReportInput>(args) {
            return Ok(err_result(&e, vec![]));
        }
        Ok(match self.db.coverage_gaps().await {
            Ok(outcome) => report(&outcome, &COVERAGE_LISTS),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Lists the detection claims holding now that the synced sensors leave blind,
    /// or that ATT&CK cannot assess, on a declared platform, with what each blind
    /// analytic lacks. Counts only the claims the configured actor may see: `team` or
    /// `shared`, or its own.
    #[tool(
        input_schema = schema_for_type::<CyberReportInput>(),
        annotations(read_only_hint = true, idempotent_hint = true, destructive_hint = false)
    )]
    async fn cyber_blinded(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = parse_input::<CyberReportInput>(args) {
            return Ok(err_result(&e, vec![]));
        }
        Ok(match self.db.blinded().await {
            Ok(outcome) => report(&outcome, &BLINDED_LISTS),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Orders the ATT&CK log sources to collect so the most blind claims can run,
    /// and lists the claims no log source can fix. Counts only the claims the
    /// configured actor may see: `team` or `shared`, or its own.
    #[tool(
        input_schema = schema_for_type::<CyberReportInput>(),
        annotations(read_only_hint = true, idempotent_hint = true, destructive_hint = false)
    )]
    async fn cyber_recommend_sources(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        if let Err(e) = parse_input::<CyberReportInput>(args) {
            return Ok(err_result(&e, vec![]));
        }
        Ok(match self.db.recommend_sources().await {
            Ok(outcome) => report(&outcome, &RECOMMENDATION_LISTS),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// A detection's true-positive precision from the verdicts holding now that
    /// were recorded within the trailing window; null when there are none. Counts only
    /// the verdicts the configured actor may see: `team` or `shared`, or its own. Splits
    /// the counts into `human_verified` (user-stated or axiom), `not_human_verified` and
    /// per-tier `by_entrenchment`.
    #[tool(
        input_schema = schema_for_type::<CyberPrecisionInput>(),
        annotations(read_only_hint = true, idempotent_hint = true, destructive_hint = false)
    )]
    async fn cyber_precision(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<CyberPrecisionInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let window = match PrecisionWindow::from_json(&input.window) {
            Ok(window) => window,
            Err(e) => {
                let refused = RuntimeError::InvalidInput {
                    field: "window".to_string(),
                    message: e.to_string(),
                };
                return Ok(err_result(&refused, vec![]));
            }
        };
        let opts = PrecisionOpts {
            logic_id: input.logic_id,
            window,
        };
        Ok(match self.db.precision(opts).await {
            Ok(outcome) => ok_result(&outcome),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Records that a detection logic detects an ATT&CK technique, as a belief in
    /// this session's run. A technique ATT&CK has retired is refused, naming its
    /// replacement.
    #[tool(
        input_schema = schema_for_type::<CyberClaimInput>(),
        annotations(read_only_hint = false, idempotent_hint = false, destructive_hint = false)
    )]
    async fn cyber_claim(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<CyberClaimInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let parsed = mcp_method(input.method).and_then(|m| Ok((m, visibility(input.visibility)?)));
        let (method, visibility) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let obs = CollectingObserver::new(NoteKind::Run);
        let opts = ClaimOpts {
            logic_id: input.logic_id,
            technique_id: input.technique_id,
            method,
            confidence: input.confidence,
            evidence: input.evidence.unwrap_or_default(),
            visibility,
            source: super::tool("cyber_claim"),
        };
        Ok(
            match self.session.with_observer(obs.clone()).claim(opts).await {
                Ok(outcome) => noted_ok_result(&outcome, obs.notes()),
                Err(e) => err_result(&e, obs.notes()),
            },
        )
    }

    /// Records a verdict on a detection's alert, as a belief in this session's run;
    /// `cyber_precision` counts it. Evidence this session recalled links the verdict
    /// to that recall.
    #[tool(
        input_schema = schema_for_type::<CyberDispositionInput>(),
        annotations(read_only_hint = false, idempotent_hint = false, destructive_hint = false)
    )]
    async fn cyber_disposition(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<CyberDispositionInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let parsed = mcp_method(input.method)
            .and_then(|m| Ok((m, verdict(input.verdict)?, visibility(input.visibility)?)));
        let (method, verdict, visibility) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let obs = CollectingObserver::new(NoteKind::Run);
        let opts = DispositionOpts {
            logic_id: input.logic_id,
            verdict,
            method,
            evidence: input.evidence.unwrap_or_default(),
            visibility,
            source: super::tool("cyber_disposition"),
        };
        Ok(
            match self
                .session
                .with_observer(obs.clone())
                .disposition(opts)
                .await
            {
                Ok(outcome) => noted_ok_result(&outcome, obs.notes()),
                Err(e) => err_result(&e, obs.notes()),
            },
        )
    }

    /// Replaces a detection claim by a revised one in one write, keeping its
    /// lineage; plain `supersede` refuses a claim.
    #[tool(
        input_schema = schema_for_type::<CyberPromoteClaimInput>(),
        annotations(read_only_hint = false, idempotent_hint = false, destructive_hint = false)
    )]
    async fn cyber_promote_claim(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<CyberPromoteClaimInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let parsed =
            mcp_method(Some(input.method)).and_then(|m| Ok((m, mcp_visibility(input.visibility)?)));
        let (method, visibility) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let obs = CollectingObserver::new(NoteKind::Run);
        let opts = PromoteClaimOpts {
            belief_id: input.belief_id,
            method,
            confidence: input.confidence,
            evidence: input.evidence.unwrap_or_default(),
            visibility,
            reason: input.reason,
            source: super::tool("cyber_promote_claim"),
        };
        Ok(
            match self
                .session
                .with_observer(obs.clone())
                .promote_claim(opts)
                .await
            {
                Ok(outcome) => noted_ok_result(&outcome, obs.notes()),
                Err(e) => err_result(&e, obs.notes()),
            },
        )
    }

    /// Replaces a verdict by a revised one in one write, keeping its lineage and
    /// precision window; plain `supersede` refuses a verdict.
    #[tool(
        input_schema = schema_for_type::<CyberReviseDispositionInput>(),
        annotations(read_only_hint = false, idempotent_hint = false, destructive_hint = false)
    )]
    async fn cyber_revise_disposition(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<CyberReviseDispositionInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let parsed = mcp_method(Some(input.method)).and_then(|m| {
            Ok((
                m,
                verdict(input.verdict)?,
                mcp_visibility(input.visibility)?,
            ))
        });
        let (method, verdict, visibility) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let obs = CollectingObserver::new(NoteKind::Run);
        let opts = ReviseDispositionOpts {
            belief_id: input.belief_id,
            verdict,
            method,
            evidence: input.evidence.unwrap_or_default(),
            visibility,
            reason: input.reason,
            source: super::tool("cyber_revise_disposition"),
        };
        Ok(
            match self
                .session
                .with_observer(obs.clone())
                .revise_disposition(opts)
                .await
            {
                Ok(outcome) => noted_ok_result(&outcome, obs.notes()),
                Err(e) => err_result(&e, obs.notes()),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use gecko_runtime::{
        BlindedDetection, BlindedOutcome, ClaimRef, CoverageGaps, CoverageGapsOutcome,
        SourceRecommendation, SourceRecommendationOutcome, SourceStep, UndetectedTechnique,
    };
    use serde_json::Value;

    use super::*;

    // A regression guard: the schemas' enums are literals that cannot read the policy.
    #[test]
    fn cyber_method_enums_match_agent_methods() {
        use crate::server::tests::{agent_methods, listed_methods};
        assert_eq!(listed_methods::<CyberClaimInput>(), agent_methods());
        assert_eq!(listed_methods::<CyberDispositionInput>(), agent_methods());
        assert_eq!(listed_methods::<CyberPromoteClaimInput>(), agent_methods());
        assert_eq!(
            listed_methods::<CyberReviseDispositionInput>(),
            agent_methods()
        );
    }
    use crate::result::MAX_RESULT_BYTES;

    /// A concept id of about 1 KiB, distinct per `n`.
    fn long_id(n: usize) -> String {
        format!("{n}-{}", "x".repeat(1024))
    }

    fn body(result: &CallToolResult) -> Value {
        assert_ne!(result.is_error, Some(true), "{result:?}");
        result.structured_content.clone().expect("structured")
    }

    fn assert_cut(body: &Value, list: &str, total: usize) {
        assert_eq!(body[format!("{list}_truncated")], true, "{list}");
        assert_eq!(body[format!("{list}_total")], total, "{list}");
        assert!(serde_json::to_string(body).unwrap().len() <= MAX_RESULT_BYTES);
    }

    #[test]
    fn an_oversized_coverage_report_is_cut_along_its_own_lists() {
        let outcome = CoverageGapsOutcome {
            database: "d".into(),
            actor: "system".into(),
            report: CoverageGaps {
                undetected_techniques: (0..2000)
                    .map(|n| UndetectedTechnique {
                        concept_id: long_id(n),
                        attack_id: None,
                        sub_techniques: None,
                        tactics: vec![],
                    })
                    .collect(),
                by_tactic: vec![],
            },
        };
        assert_cut(
            &body(&report(&outcome, &COVERAGE_LISTS)),
            COVERAGE_LISTS[0],
            2000,
        );
    }

    #[test]
    fn an_oversized_blindness_report_is_cut_along_its_own_lists() {
        let outcome = BlindedOutcome {
            database: "d".into(),
            actor: "system".into(),
            report: gecko_runtime::Blinded {
                blinded_detections: (0..2000)
                    .map(|n| BlindedDetection {
                        concept_id: long_id(n),
                        technique: None,
                        technique_concept_id: "t".into(),
                        blind_platforms: vec![],
                        unassessed_platforms: vec![],
                        retired: None,
                    })
                    .collect(),
                stale_sensor_components: vec![],
            },
        };
        assert_cut(
            &body(&report(&outcome, &BLINDED_LISTS)),
            BLINDED_LISTS[0],
            2000,
        );
    }

    #[test]
    fn an_oversized_recommendation_is_cut_along_its_own_lists() {
        let outcome = SourceRecommendationOutcome {
            database: "d".into(),
            actor: "system".into(),
            report: SourceRecommendation {
                steps: (0..2000)
                    .map(|n| SourceStep {
                        platform: "Windows".into(),
                        add: vec![],
                        unblinds: vec![ClaimRef {
                            concept_id: long_id(n),
                            technique: None,
                            technique_concept_id: "t".into(),
                        }],
                        cumulative_unblinded: n as u64,
                    })
                    .collect(),
                unfixable: vec![],
            },
        };
        assert_cut(
            &body(&report(&outcome, &RECOMMENDATION_LISTS)),
            RECOMMENDATION_LISTS[0],
            2000,
        );
    }
}
