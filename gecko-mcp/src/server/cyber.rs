//! The cyber detection tools: five reads and four writes over the cyber-gecko
//! detect operations, listed when the config enables cyber.

use gecko_runtime::{
    Audience, ClaimOpts, DetectionVerdict, DispositionOpts, MAX_WINDOW_SECONDS, PrecisionOpts,
    PrecisionWindow, ProceduresOpts, PromoteClaimOpts, ReviseDispositionOpts, RuntimeError,
};
use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, JsonObject};
use rmcp::{ErrorData, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{GeckoMcp, mcp_visibility, parse_input};
use crate::result::{err_result, listed_result, ok_result, written_result};

/// The lists `cyber_coverage_gaps` cuts to the result limit, main list first.
const COVERAGE_LISTS: [&str; 2] = ["undetected_techniques", "by_tactic"];
/// The lists `cyber_blinded` cuts to the result limit, main list first.
const BLINDED_LISTS: [&str; 2] = ["blinded_detections", "stale_sensor_components"];
/// The lists `cyber_recommend_sources` cuts to the result limit, main list first.
const RECOMMENDATION_LISTS: [&str; 2] = ["steps", "unfixable"];
/// The lists `cyber_procedures` cuts to the result limit, main list first.
const PROCEDURE_LISTS: [&str; 2] = ["procedures", "unspecified_claims"];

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
    /// The procedure it detects the technique through, a concept id from `cyber_procedures`;
    /// leave it out when the rule is not tied to one.
    #[serde(default)]
    pub(crate) procedure_id: Option<String>,
    /// How sure, in [0, 1]; below 1 unless the evidence cites a successful call.
    pub(crate) confidence: f64,
    /// Memory ids the claim is derived from, each named once. Ids recalled earlier in this
    /// session link the claim to that recall.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// Who may see it: `private` (the default) or `team`.
    #[serde(default)]
    #[schemars(extend("enum" = ["private", "team", null]))]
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
    /// Who may see it: `private` (the default) or `team`.
    #[serde(default)]
    #[schemars(extend("enum" = ["private", "team", null]))]
    pub(crate) visibility: Option<String>,
}

/// The `visibility` argument: absent is private.
fn visibility(raw: Option<String>) -> Result<Audience, RuntimeError> {
    Ok(mcp_visibility(raw)?.unwrap_or(Audience::Private))
}

/// The arguments of `cyber_promote_claim`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberPromoteClaimInput {
    /// The current detection claim to replace.
    pub(crate) belief_id: String,
    /// Adds a procedure to a claim that has none, which narrows it. Naming the one it has
    /// says that you checked the claim against the present definition. Another one is refused.
    #[serde(default)]
    pub(crate) procedure_id: Option<String>,
    /// How sure, in [0, 1]; below 1 unless the evidence cites a successful call.
    pub(crate) confidence: f64,
    /// Memory ids the revised claim is derived from, each named once.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// Who may see it: `private` or `team`; the replaced claim's visibility when
    /// absent.
    #[serde(default)]
    #[schemars(extend("enum" = ["private", "team", null]))]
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
    /// Memory ids the revised verdict is derived from, each named once.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// Who may see it: `private` or `team`; the replaced verdict's visibility when
    /// absent.
    #[serde(default)]
    #[schemars(extend("enum" = ["private", "team", null]))]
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

/// The arguments of `cyber_procedures`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberProceduresInput {
    /// The ATT&CK id, live or retired, whose procedures to list (e.g. `T1053.005`); every
    /// procedure when absent. A parent's id does not select its sub-techniques'.
    #[serde(default)]
    pub(crate) technique: Option<String>,
    /// RFC 3339: reads the claims holding at this world time; the procedures are always as
    /// currently synced.
    #[serde(default)]
    pub(crate) as_of: Option<String>,
    /// RFC 3339: reads them as recorded at this time; alone, also the world time.
    #[serde(default)]
    pub(crate) known_at: Option<String>,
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
    /// actor may see: `team`, or its own.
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
    /// analytic lacks. Counts only the claims the configured actor may see: `team`, or
    /// its own.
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
    /// configured actor may see: `team`, or its own.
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
    /// the verdicts the configured actor may see: `team`, or its own. Splits
    /// the counts into `human_verified` (user-stated), `not_human_verified` and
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

    /// Lists the procedures the team has written down: each is one observable way to
    /// perform an ATT&CK technique, with the platforms it runs on and the log sources
    /// that can show it, with the detection claims on it that you may see. With
    /// `technique`, only that technique's, with `unspecified_claims`, the claims that name
    /// no procedure, and `other_ways` is `unknown`: the list is never every way to perform it.
    #[tool(
        input_schema = schema_for_type::<CyberProceduresInput>(),
        annotations(read_only_hint = true, idempotent_hint = true, destructive_hint = false)
    )]
    async fn cyber_procedures(
        &self,
        Parameters(args): Parameters<JsonObject>,
    ) -> Result<CallToolResult, ErrorData> {
        let input = match parse_input::<CyberProceduresInput>(args) {
            Ok(input) => input,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let parsed = super::rfc3339("as_of", input.as_of)
            .and_then(|as_of| Ok((as_of, super::rfc3339("known_at", input.known_at)?)));
        let (as_of, known_at) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let opts = ProceduresOpts {
            technique: input.technique,
            as_of,
            known_at,
        };
        Ok(match self.db.cyber_procedures(opts).await {
            Ok(outcome) => report(&outcome, &PROCEDURE_LISTS),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Records that a detection logic detects an ATT&CK technique, as a belief in
    /// this session's run. A technique ATT&CK has retired is refused, naming its
    /// replacement. A claim without a procedure does not say which ways of performing
    /// the technique the rule sees.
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
        let visibility = match visibility(input.visibility) {
            Ok(visibility) => visibility,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let opts = ClaimOpts {
            logic_id: input.logic_id,
            technique_id: input.technique_id,
            procedure_id: input.procedure_id,
            method: None,
            confidence: input.confidence,
            evidence: input.evidence.unwrap_or_default(),
            visibility,
            source: super::tool("cyber_claim"),
        };
        Ok(match self.session.claim(opts).await {
            Ok(outcome) => ok_result(&outcome),
            Err(e) => err_result(&e, vec![]),
        })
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
        let parsed = verdict(input.verdict).and_then(|v| Ok((v, visibility(input.visibility)?)));
        let (verdict, visibility) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let opts = DispositionOpts {
            logic_id: input.logic_id,
            verdict,
            method: None,
            evidence: input.evidence.unwrap_or_default(),
            visibility,
            source: super::tool("cyber_disposition"),
        };
        Ok(match self.session.disposition(opts).await {
            Ok(outcome) => ok_result(&outcome),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Replaces a detection claim by a revised one in one write, keeping its
    /// lineage, the assumptions you can see and what depends on it; `end` with a
    /// successor refuses a claim. The replacement cannot be withdrawn. When an added
    /// procedure narrows the claim, `undermined` lists what rested on the old one.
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
        let visibility = match mcp_visibility(input.visibility) {
            Ok(visibility) => visibility,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let opts = PromoteClaimOpts {
            belief_id: input.belief_id,
            procedure_id: input.procedure_id,
            method: None,
            confidence: input.confidence,
            evidence: input.evidence.unwrap_or_default(),
            visibility,
            reason: input.reason,
            source: super::tool("cyber_promote_claim"),
        };
        Ok(match self.session.promote_claim(opts).await {
            Ok(outcome) => written_result(&outcome),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Replaces a verdict by a revised one in one write, keeping its lineage,
    /// precision window and the assumptions you can see that it rests on; `end`
    /// with a successor refuses a verdict. The replacement cannot be withdrawn.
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
        let parsed =
            verdict(input.verdict).and_then(|v| Ok((v, mcp_visibility(input.visibility)?)));
        let (verdict, visibility) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let opts = ReviseDispositionOpts {
            belief_id: input.belief_id,
            verdict,
            method: None,
            evidence: input.evidence.unwrap_or_default(),
            visibility,
            reason: input.reason,
            source: super::tool("cyber_revise_disposition"),
        };
        Ok(match self.session.revise_disposition(opts).await {
            Ok(outcome) => ok_result(&outcome),
            Err(e) => err_result(&e, vec![]),
        })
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
