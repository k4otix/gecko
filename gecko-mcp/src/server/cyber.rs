//! The cyber detection tools: four reads and two writes over the cyber-gecko
//! detect operations, listed when the config enables cyber.

use gecko_runtime::{
    ClaimOpts, DetectionVerdict, DispositionOpts, MAX_WINDOW_SECONDS, PrecisionOpts,
    PrecisionWindow, RuntimeError,
};
use rmcp::handler::server::common::schema_for_type;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, JsonObject};
use rmcp::{ErrorData, tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{GeckoMcp, mcp_method, parse_input};
use crate::result::{
    CollectingObserver, NoteKind, err_result, listed_result, noted_ok_result, ok_result,
};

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
    /// Memory ids the claim rests on, each named once. Ids recalled earlier in this
    /// session link the claim to that recall.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// How it was established: `llm-synthesis` (the default) or `external-tool`.
    #[serde(default)]
    #[schemars(extend("enum" = ["llm-synthesis", "external-tool", null]))]
    pub(crate) method: Option<String>,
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
    /// Memory ids the verdict rests on, each named once.
    #[serde(default)]
    pub(crate) evidence: Option<Vec<String>>,
    /// How it was reached: `llm-synthesis` (the default) or `external-tool`.
    #[serde(default)]
    #[schemars(extend("enum" = ["llm-synthesis", "external-tool", null]))]
    pub(crate) method: Option<String>,
}

/// The arguments of `cyber_precision`.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CyberPrecisionInput {
    /// The detection logic's concept id.
    pub(crate) logic_id: String,
    /// The trailing window, in seconds, whose verdicts count.
    #[schemars(range(min = 1, max = MAX_WINDOW_SECONDS))]
    pub(crate) window: u64,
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
    /// with its tactics, and coverage by tactic.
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
            Ok(outcome) => report(&outcome, &["undetected_techniques", "by_tactic"]),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Lists the detection claims holding now that the synced sensors leave blind,
    /// or that ATT&CK cannot assess, on a declared platform, with what each blind
    /// analytic lacks.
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
            Ok(outcome) => report(&outcome, &["blinded_detections", "stale_sensor_components"]),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// Orders the ATT&CK log sources to collect so the most blind claims can run,
    /// and lists the claims no log source can fix.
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
            Ok(outcome) => report(&outcome, &["steps", "unfixable"]),
            Err(e) => err_result(&e, vec![]),
        })
    }

    /// A detection's true-positive precision from the verdicts holding now that
    /// were recorded within the trailing window; null when there are none.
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
        let window = match PrecisionWindow::new(input.window) {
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
        let method = match mcp_method(input.method) {
            Ok(method) => method,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let obs = CollectingObserver::new(NoteKind::Run);
        let opts = ClaimOpts {
            logic_id: input.logic_id,
            technique_id: input.technique_id,
            method,
            confidence: input.confidence,
            evidence: input.evidence.unwrap_or_default(),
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
    /// `cyber_precision` counts it.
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
        let parsed = mcp_method(input.method).and_then(|m| Ok((m, verdict(input.verdict)?)));
        let (method, verdict) = match parsed {
            Ok(parsed) => parsed,
            Err(e) => return Ok(err_result(&e, vec![])),
        };
        let obs = CollectingObserver::new(NoteKind::Run);
        let opts = DispositionOpts {
            logic_id: input.logic_id,
            verdict,
            method,
            evidence: input.evidence.unwrap_or_default(),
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
}
