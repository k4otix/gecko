//! Adapters from runtime results and errors to MCP tool results.

use std::sync::{Arc, Mutex};

use gecko_runtime::{Observer, RunOutcome, RuntimeError, RuntimeEvent};
use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;
use serde_json::{Value, json};

/// The most log lines a run result carries.
pub(crate) const MAX_RESULT_LOG_LINES: usize = 200;
/// The most log bytes (summed line lengths) a run result carries.
pub(crate) const MAX_RESULT_LOG_BYTES: usize = 32 * 1024;

/// Which operation's notes to read back from a [`CollectingObserver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoteKind {
    /// Notes from a run: an index that was kept in memory only.
    Run,
    /// Notes from a sync: bundle warnings.
    Sync,
}

/// An [`Observer`] that keeps every event so the notes can be read after the
/// operation finishes.
pub(crate) struct CollectingObserver {
    events: Mutex<Vec<RuntimeEvent>>,
}

impl CollectingObserver {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            events: Mutex::new(Vec::new()),
        })
    }

    /// The note lines for `kind`, in the order the events arrived.
    pub(crate) fn notes(&self, kind: NoteKind) -> Vec<String> {
        let events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        events
            .iter()
            .filter_map(|event| match (kind, event) {
                (NoteKind::Run, RuntimeEvent::IndexNotSaved { database, reason }) => Some(format!(
                    "index changes for '{database}' were kept in memory only: {reason}"
                )),
                (NoteKind::Sync, RuntimeEvent::BundleWarning { message }) => Some(message.clone()),
                _ => None,
            })
            .collect()
    }
}

impl Observer for CollectingObserver {
    fn event(&self, event: RuntimeEvent) {
        self.events
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(event);
    }

    fn wants_events(&self) -> bool {
        true
    }
}

/// A run outcome with the notes the run produced.
#[derive(Serialize)]
pub(crate) struct McpRunResult {
    #[serde(flatten)]
    outcome: RunOutcome,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

/// A successful tool result: the value as structured content and as text.
pub(crate) fn ok_result<T: Serialize>(value: &T) -> CallToolResult {
    match serde_json::to_value(value) {
        Ok(json) => CallToolResult::structured(json),
        Err(e) => err_result(&RuntimeError::internal("serializing the result", e), vec![]),
    }
}

/// A failed tool result: `{"error": envelope, "notes"?}` as text only.
pub(crate) fn err_result(err: &RuntimeError, notes: Vec<String>) -> CallToolResult {
    let mut body = json!({ "error": err.to_envelope() });
    if !notes.is_empty() {
        body["notes"] = json!(notes);
    }
    CallToolResult::error(vec![ContentBlock::text(body.to_string())])
}

/// The tool result of a run. A run that failed is an error result carrying its
/// full outcome as text; only a success carries structured content.
pub(crate) fn run_result(mut outcome: RunOutcome, notes: Vec<String>) -> CallToolResult {
    let (logs, truncated) = cap_logs(
        std::mem::take(&mut outcome.execution.logs),
        outcome.execution.logs_truncated,
    );
    outcome.execution.logs = logs;
    outcome.execution.logs_truncated = truncated;
    let success = outcome.execution.success();
    let result = McpRunResult { outcome, notes };
    let json: Value = match serde_json::to_value(&result) {
        Ok(json) => json,
        Err(e) => {
            return err_result(
                &RuntimeError::internal("serializing the run result", e),
                vec![],
            );
        }
    };
    if success {
        CallToolResult::structured(json)
    } else {
        CallToolResult::error(vec![ContentBlock::text(json.to_string())])
    }
}

/// Keeps the newest log lines within [`MAX_RESULT_LOG_LINES`] and
/// [`MAX_RESULT_LOG_BYTES`]. A newest line that alone exceeds the byte budget is
/// cut to its last bytes at a char boundary. The flag is true when the input was
/// already truncated or anything was dropped or cut.
pub(crate) fn cap_logs(logs: Vec<String>, already_truncated: bool) -> (Vec<String>, bool) {
    let mut kept: Vec<String> = Vec::new();
    let mut bytes = 0usize;
    let mut cut = false;
    for line in logs.iter().rev() {
        if kept.len() >= MAX_RESULT_LOG_LINES {
            cut = true;
            break;
        }
        if kept.is_empty() && line.len() > MAX_RESULT_LOG_BYTES {
            let mut start = line.len() - MAX_RESULT_LOG_BYTES;
            while !line.is_char_boundary(start) {
                start += 1;
            }
            bytes = line.len() - start;
            kept.push(line[start..].to_string());
            cut = true;
            continue;
        }
        if bytes + line.len() > MAX_RESULT_LOG_BYTES {
            cut = true;
            break;
        }
        bytes += line.len();
        kept.push(line.clone());
    }
    kept.reverse();
    (kept, already_truncated || cut)
}

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_runtime::{ExecutionFailure, ExecutionOutcome, FailureKind};

    fn lines(n: usize, f: impl Fn(usize) -> String) -> Vec<String> {
        (0..n).map(f).collect()
    }

    fn text(result: &CallToolResult) -> Value {
        let raw = result.content[0].as_text().expect("text content");
        serde_json::from_str(&raw.text).expect("json text")
    }

    fn outcome(execution: ExecutionOutcome) -> RunOutcome {
        RunOutcome {
            database: "d".into(),
            run_id: "r1".into(),
            actor: "a".into(),
            concept_id: "playbooks/p".into(),
            extensions: vec![],
            execution,
        }
    }

    #[test]
    fn few_logs_pass_through_with_the_flag_kept() {
        let logs = lines(3, |i| format!("l{i}"));
        let (kept, flag) = cap_logs(logs.clone(), true);
        assert_eq!(kept, logs);
        assert!(flag);
    }

    #[test]
    fn the_last_200_lines_are_kept() {
        let (kept, flag) = cap_logs(lines(250, |i| format!("l{i}")), false);
        assert_eq!(kept.len(), 200);
        assert_eq!(kept[0], "l50");
        assert!(flag);
    }

    #[test]
    fn the_byte_budget_keeps_the_newest_lines() {
        let logs = lines(10, |i| i.to_string().repeat(5000));
        let (kept, flag) = cap_logs(logs.clone(), false);
        assert_eq!(kept.len(), 6);
        assert_eq!(kept, logs[4..]);
        assert!(flag);
    }

    #[test]
    fn an_oversized_multibyte_line_is_cut_on_a_char_boundary() {
        let line = "€".repeat(20_000);
        let (kept, flag) = cap_logs(vec![line.clone()], false);
        assert_eq!(kept.len(), 1);
        assert!(kept[0].len() <= 32_768);
        assert_eq!(kept[0].len() % 3, 0);
        assert!(line.ends_with(&kept[0]));
        assert!(flag);
    }

    #[test]
    fn an_error_without_notes_is_just_the_envelope() {
        let err = RuntimeError::InvalidInput {
            field: "x".into(),
            message: "m".into(),
        };
        let result = err_result(&err, vec![]);
        assert_eq!(result.is_error, Some(true));
        assert!(result.structured_content.is_none());
        let body = text(&result);
        assert_eq!(body.as_object().unwrap().len(), 1);
        assert_eq!(body["error"]["code"], "INVALID_INPUT");
    }

    #[test]
    fn an_error_keeps_its_notes() {
        let err = RuntimeError::InvalidInput {
            field: "x".into(),
            message: "m".into(),
        };
        let body = text(&err_result(&err, vec!["n".into()]));
        assert_eq!(body["notes"], json!(["n"]));
    }

    #[test]
    fn a_failed_run_is_an_error_with_its_full_outcome() {
        let execution = ExecutionOutcome::failed(
            ExecutionFailure {
                kind: FailureKind::Script,
                message: "boom".into(),
            },
            Value::Null,
            5,
        )
        .with_logs(vec!["line".into()], false);
        let result = run_result(outcome(execution), vec![]);
        assert_eq!(result.is_error, Some(true));
        assert!(result.structured_content.is_none());
        let body = text(&result);
        assert_eq!(body["run_id"], "r1");
        assert!(body["execution"]["failure"]["kind"].is_string());
        assert_eq!(body["execution"]["logs"], json!(["line"]));
    }

    #[test]
    fn a_successful_run_is_structured() {
        let execution = ExecutionOutcome::succeeded(json!({"ok": 1}), 3);
        let result = run_result(outcome(execution), vec!["index changes …".into()]);
        assert_eq!(result.is_error, Some(false));
        let body = text(&result);
        assert_eq!(result.structured_content.as_ref(), Some(&body));
        assert_eq!(body["notes"], json!(["index changes …"]));
    }

    #[test]
    fn run_result_caps_the_logs() {
        let execution = ExecutionOutcome::succeeded(json!(null), 1)
            .with_logs(lines(250, |i| format!("l{i}")), false);
        let result = run_result(outcome(execution), vec![]);
        assert_eq!(result.is_error, Some(false));
        let body = text(&result);
        assert_eq!(body["execution"]["logs"].as_array().unwrap().len(), 200);
        assert_eq!(body["execution"]["logs_truncated"], json!(true));
    }

    #[test]
    fn ok_result_is_structured() {
        let result = ok_result(&json!({"a": 1}));
        assert_eq!(result.is_error, Some(false));
        assert_eq!(result.structured_content.as_ref(), Some(&text(&result)));
    }

    #[test]
    fn the_observer_keeps_only_the_notes_for_its_kind() {
        let observer = CollectingObserver::new();
        observer.event(RuntimeEvent::ExecutingPlaybook {
            concept_id: "c".into(),
        });
        observer.event(RuntimeEvent::IndexNotSaved {
            database: "d".into(),
            reason: "r".into(),
        });
        observer.event(RuntimeEvent::BundleWarning {
            message: "w".into(),
        });
        assert_eq!(
            observer.notes(NoteKind::Run),
            vec!["index changes for 'd' were kept in memory only: r"]
        );
        assert_eq!(observer.notes(NoteKind::Sync), vec!["w"]);
    }
}
