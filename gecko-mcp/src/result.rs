//! Adapters from runtime results and errors to MCP tool results.

use std::sync::{Arc, Mutex};

use gecko_runtime::{
    ExecutionFailure, ExecutionOutcome, Observer, QueryOutcome, RunOutcome, RuntimeError,
    RuntimeEvent,
};
use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;
use serde_json::{Value, json};

/// The most log lines a run result carries.
pub(crate) const MAX_RESULT_LOG_LINES: usize = 200;
/// The most log bytes (summed line lengths) a run result carries.
pub(crate) const MAX_RESULT_LOG_BYTES: usize = 32 * 1024;
/// The most bytes a tool result's serialized JSON text may hold.
pub const MAX_RESULT_BYTES: usize = 1024 * 1024;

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
/// full outcome as text; only a success carries structured content. A result whose
/// JSON text exceeds [`MAX_RESULT_BYTES`] leaves out `execution.output`, and a failed
/// run still over it has its failure message cut to the head that fits; each says so
/// in a note.
pub(crate) fn run_result(mut outcome: RunOutcome, notes: Vec<String>) -> CallToolResult {
    let (logs, truncated) = cap_logs(
        std::mem::take(&mut outcome.execution.logs),
        outcome.execution.logs_truncated,
    );
    outcome.execution.logs = logs;
    outcome.execution.logs_truncated = truncated;
    let success = outcome.execution.success();
    let mut result = McpRunResult { outcome, notes };
    let mut json = match serialize(&result, "serializing the run result") {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    if json.len() > MAX_RESULT_BYTES {
        let size = json.len();
        result.outcome.execution.output = Value::Null;
        let committed = if success {
            "; the run's writes are committed"
        } else {
            ""
        };
        result.notes.push(format!(
            "the run result of {size} bytes exceeds the {MAX_RESULT_BYTES}-byte result \
             limit, so `execution.output` was left out{committed}"
        ));
        json = match serialize(&result, "serializing the run result") {
            Ok(json) => json,
            Err(e) => return err_result(&e, vec![]),
        };
        if json.len() > MAX_RESULT_BYTES
            && let Some(failure) = result.outcome.execution.failure().cloned()
        {
            let original = failure.message.len();
            result.notes.push(format!(
                "failure message of {original} bytes exceeds the {MAX_RESULT_BYTES}-byte \
                 result limit and was cut to the head that fits"
            ));
            let with_note = match serialize(&result, "serializing the run result") {
                Ok(json) => json,
                Err(e) => return err_result(&e, vec![]),
            };
            // Each byte cut from the message removes at least one byte of its JSON text.
            let excess = with_note.len().saturating_sub(MAX_RESULT_BYTES);
            let message = cut_head(failure.message, original.saturating_sub(excess));
            let execution = &mut result.outcome.execution;
            let logs = std::mem::take(&mut execution.logs);
            *execution = ExecutionOutcome::failed(
                ExecutionFailure {
                    kind: failure.kind,
                    message,
                },
                Value::Null,
                execution.duration_ms,
            )
            .with_logs(logs, execution.logs_truncated);
            json = match serialize(&result, "serializing the run result") {
                Ok(json) => json,
                Err(e) => return err_result(&e, vec![]),
            };
        }
        if json.len() > MAX_RESULT_BYTES {
            let over = RuntimeError::Internal {
                message: format!(
                    "the run result is {} bytes without its output, over the \
                     {MAX_RESULT_BYTES}-byte result limit",
                    json.len()
                ),
                source: None,
            };
            return err_result(&over, vec![]);
        }
    }
    let value: Value = match serde_json::from_str(&json) {
        Ok(value) => value,
        Err(e) => {
            return err_result(
                &RuntimeError::internal("reading back the run result", e),
                vec![],
            );
        }
    };
    if success {
        CallToolResult::structured(value)
    } else {
        CallToolResult::error(vec![ContentBlock::text(json)])
    }
}

/// The tool result of a query. An answer whose JSON text exceeds
/// [`MAX_RESULT_BYTES`] is refused as `INVALID_INPUT` on `tql`, never cut.
pub(crate) fn query_result(outcome: &QueryOutcome) -> CallToolResult {
    let json = match serialize(outcome, "serializing the query answer") {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    if json.len() > MAX_RESULT_BYTES {
        let over = RuntimeError::InvalidInput {
            field: "tql".to_string(),
            message: format!(
                "the answer is {} bytes, over the {MAX_RESULT_BYTES}-byte result limit; \
                 narrow the query or lower limit",
                json.len()
            ),
        };
        return err_result(&over, vec![]);
    }
    ok_result(outcome)
}

/// The head of `text` within `max` bytes, cut back to a char boundary.
fn cut_head(mut text: String, max: usize) -> String {
    if text.len() > max {
        let mut end = max;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
    }
    text
}

/// `value` as compact JSON text, the form a tool result's text content takes.
fn serialize<T: Serialize>(value: &T, context: &str) -> Result<String, RuntimeError> {
    serde_json::to_string(value).map_err(|e| RuntimeError::internal(context, e))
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
    use gecko_runtime::FailureKind;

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

    /// The byte length of a result's text content.
    fn text_len(result: &CallToolResult) -> usize {
        result.content[0]
            .as_text()
            .expect("text content")
            .text
            .len()
    }

    #[test]
    fn an_oversized_run_output_is_left_out_with_a_note() {
        let output = json!({ "blob": "x".repeat(MAX_RESULT_BYTES + 10) });
        let size = serde_json::to_string(&McpRunResult {
            outcome: outcome(ExecutionOutcome::succeeded(output.clone(), 3)),
            notes: vec!["kept".into()],
        })
        .unwrap()
        .len();
        let result = run_result(
            outcome(ExecutionOutcome::succeeded(output, 3)),
            vec!["kept".into()],
        );
        assert_eq!(result.is_error, Some(false));
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let body = text(&result);
        assert_eq!(result.structured_content.as_ref(), Some(&body));
        assert_eq!(body["execution"]["output"], Value::Null);
        assert_eq!(body["run_id"], "r1");
        let notes = body["notes"].as_array().expect("notes");
        assert_eq!(notes[0], "kept");
        let note = notes[1].as_str().expect("a note");
        assert!(note.contains(&size.to_string()), "{note}");
        assert!(note.contains(&MAX_RESULT_BYTES.to_string()), "{note}");
        assert!(note.contains("committed"), "{note}");
    }

    #[test]
    fn an_oversized_failure_message_is_cut_with_a_note() {
        let message = "€".repeat(700_000);
        let execution = ExecutionOutcome::failed(
            ExecutionFailure {
                kind: FailureKind::Script,
                message: message.clone(),
            },
            json!("x".repeat(2_000_000)),
            7,
        )
        .with_logs(vec!["line".into()], false);
        let result = run_result(outcome(execution), vec![]);
        assert_eq!(result.is_error, Some(true));
        assert!(result.structured_content.is_none());
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let body = text(&result);
        assert_eq!(body["run_id"], "r1", "an outcome, not an INTERNAL envelope");
        assert_eq!(body["execution"]["success"], false);
        assert!(body["execution"]["failure"]["kind"].is_string());
        assert_eq!(body["execution"]["output"], Value::Null);
        assert_eq!(body["execution"]["logs"], json!(["line"]));
        assert_eq!(body["execution"]["duration_ms"], 7);
        let cut = body["execution"]["failure"]["message"]
            .as_str()
            .expect("a message");
        assert!(!cut.is_empty());
        assert!(cut.len() < message.len());
        assert_eq!(cut.len() % 3, 0, "cut on a char boundary");
        assert!(message.starts_with(cut), "the head is kept");
        let notes = body["notes"].as_array().expect("notes");
        assert_eq!(notes.len(), 2, "{notes:?}");
        let note = notes[1].as_str().expect("a note");
        assert!(note.contains(&message.len().to_string()), "{note}");
        assert!(note.contains(&MAX_RESULT_BYTES.to_string()), "{note}");
    }

    #[test]
    fn a_run_within_the_budget_keeps_its_output() {
        let output = json!("x".repeat(MAX_RESULT_BYTES / 2));
        let result = run_result(
            outcome(ExecutionOutcome::succeeded(output.clone(), 3)),
            vec![],
        );
        let body = text(&result);
        assert_eq!(body["execution"]["output"], output);
        assert!(body.get("notes").is_none(), "{body}");
    }

    fn documents(n: usize, each: usize) -> QueryOutcome {
        QueryOutcome {
            database: "d".into(),
            truncated: false,
            payload: gecko_runtime::QueryPayload::Documents {
                documents: (0..n).map(|_| json!("y".repeat(each))).collect(),
            },
        }
    }

    #[test]
    fn an_oversized_query_answer_is_invalid_input_on_tql() {
        let answer = documents(1000, 2000);
        let size = serde_json::to_string(&answer).unwrap().len();
        assert!(size > MAX_RESULT_BYTES);
        let result = query_result(&answer);
        assert_eq!(result.is_error, Some(true));
        assert!(result.structured_content.is_none());
        let error = &text(&result)["error"];
        assert_eq!(error["code"], "INVALID_INPUT", "{error}");
        assert_eq!(error["field"], "tql", "{error}");
        let message = error["message"].as_str().expect("a message");
        assert!(message.contains(&size.to_string()), "{message}");
        assert!(message.contains(&MAX_RESULT_BYTES.to_string()), "{message}");
    }

    #[test]
    fn a_query_answer_within_the_budget_is_structured() {
        let result = query_result(&documents(10, 100));
        assert_eq!(result.is_error, Some(false));
        let body = text(&result);
        assert_eq!(result.structured_content.as_ref(), Some(&body));
        assert_eq!(body["documents"].as_array().unwrap().len(), 10);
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
