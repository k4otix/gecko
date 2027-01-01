//! Adapters from runtime results and errors to MCP tool results.

use std::sync::{Arc, Mutex};

use gecko_runtime::{
    BeliefCard, BeliefListOutcome, BlastRadiusPreview, ErrorEnvelope, ExecutionFailure,
    ExecutionOutcome, Observer, PlaybookDetail, PlaybookListOutcome, ProvenanceOutcome,
    QueryOutcome, RecallOutcome, RunOutcome, RuntimeError, RuntimeEvent, SyncOkfOutcome,
};
use rmcp::model::{CallToolResult, ContentBlock};
use serde::Serialize;
use serde_json::Value;

/// The most log lines a run result carries.
pub(crate) const MAX_RESULT_LOG_LINES: usize = 200;
/// The most log bytes (summed line lengths) a run result carries.
pub(crate) const MAX_RESULT_LOG_BYTES: usize = 32 * 1024;
/// The most bytes a tool result's serialized JSON text may hold.
pub const MAX_RESULT_BYTES: usize = 1024 * 1024;

/// Which operation's notes a [`CollectingObserver`] keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoteKind {
    /// Notes from a sync: bundle warnings.
    Sync,
}

/// An [`Observer`] that keeps, as note lines, the events of one [`NoteKind`] and
/// drops every other event.
pub(crate) struct CollectingObserver {
    kind: NoteKind,
    notes: Mutex<Vec<String>>,
}

impl CollectingObserver {
    pub(crate) fn new(kind: NoteKind) -> Arc<Self> {
        Arc::new(Self {
            kind,
            notes: Mutex::new(Vec::new()),
        })
    }

    /// The note lines, in the order their events arrived.
    pub(crate) fn notes(&self) -> Vec<String> {
        self.notes.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Observer for CollectingObserver {
    fn event(&self, event: RuntimeEvent) {
        let note = match (self.kind, event) {
            (NoteKind::Sync, RuntimeEvent::BundleWarning { message }) => message,
            _ => return,
        };
        self.notes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(note);
    }

    /// True: the runtime sends a sync's `BundleWarning` only to an observer that
    /// wants events.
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

/// The note on a write whose follow-up read of what it undermined failed.
const UNDERMINED_UNREAD: &str =
    "the write committed; what it undermined could not be read (see `undermined_error`)";

/// The tool result of a write. One over [`MAX_RESULT_BYTES`] is cut, never an error:
/// an error would say that a committed write did not happen.
pub(crate) fn written_result<T: Serialize>(outcome: &T) -> CallToolResult {
    match fit_written(outcome) {
        Ok(value) => ok_result(&value),
        Err(e) => err_result(&e, vec![]),
    }
}

fn fit_written<T: Serialize>(outcome: &T) -> Result<Value, RuntimeError> {
    let size = |v: &Value| serialize(v, "serializing the result").map(|json| json.len());
    let mut value = serde_json::to_value(outcome)
        .map_err(|e| RuntimeError::internal("serializing the result", e))?;
    // An `assert` that replaced a belief reports what that undermined under `replaced`.
    let replaced = value["replaced"].is_object();
    let unread = |value: &mut Value| {
        let holder = if replaced {
            &mut value["replaced"]
        } else {
            value
        };
        match holder.get_mut("undermined_error") {
            Some(Value::String(error)) => Some(std::mem::take(error)),
            _ => None,
        }
    };
    if let Some(error) = unread(&mut value) {
        value["notes"] = Value::from(vec![UNDERMINED_UNREAD]);
        let budget = MAX_RESULT_BYTES.saturating_sub(size(&value)?);
        let holder = if replaced {
            &mut value["replaced"]
        } else {
            &mut value
        };
        holder["undermined_error"] = Value::String(cut_head(error, budget));
    }
    if size(&value)? <= MAX_RESULT_BYTES {
        return Ok(value);
    }
    if value.get("near_duplicates").is_some() {
        // Nothing was written; the reply's own flag says that the list goes on.
        value["near_duplicates_more"] = Value::Bool(true);
        return fit_lists(value, &["near_duplicates"]);
    }
    if value.get("results").is_some() {
        return fit_ingest(value);
    }
    if value.get("edges").is_some() {
        value["notes"] = Value::from(vec!["the write committed; its reply was cut"]);
        return fit_lists(value, &["edges"]);
    }
    Ok(value)
}

/// Cuts the reply of an `ingest` to [`MAX_RESULT_BYTES`]: the beliefs `related` to each written
/// candidate, then the near duplicates of each similar one, and the error of the candidate that
/// failed only when the reply is too long without those lists. What was written, with its ids, is
/// never cut.
fn fit_ingest(mut value: Value) -> Result<Value, RuntimeError> {
    let size = |v: &Value| serialize(v, "serializing the result").map(|json| json.len());
    let mut bare = value.clone();
    for list in INGEST_LISTS {
        cut_ingest_list(&mut bare, list, 0);
    }
    let error = if size(&bare)? > MAX_RESULT_BYTES {
        take_ingest_error(&mut value)
    } else {
        None
    };
    for list in INGEST_LISTS {
        let lens = value["results"].as_array().into_iter().flatten();
        let lens = lens.filter_map(|r| r[list].as_array()).map(Vec::len);
        let mut keep = lens.max().unwrap_or(0);
        while keep > 0 && size(&value)? > MAX_RESULT_BYTES {
            keep -= 1;
            cut_ingest_list(&mut value, list, keep);
        }
    }
    if let Some((failed, message)) = error {
        let budget = MAX_RESULT_BYTES.saturating_sub(size(&value)?);
        value["results"][failed]["error"]["message"] = Value::String(cut_head(message, budget));
    }
    Ok(value)
}

/// The lists of an `ingest`'s results, in the order they are cut.
const INGEST_LISTS: [&str; 2] = ["related", "near_duplicates"];

/// Leaves at most `keep` entries in each `list` of the results.
fn cut_ingest_list(value: &mut Value, list: &str, keep: usize) {
    for result in value["results"].as_array_mut().into_iter().flatten() {
        let Some(items) = result.get_mut(list).and_then(Value::as_array_mut) else {
            continue;
        };
        let cut = items.len() > keep;
        items.truncate(keep);
        if cut && list == "near_duplicates" {
            result["near_duplicates_more"] = Value::Bool(true);
        }
    }
    add_note(
        value,
        format!("the reply was too long, so `{list}` was cut"),
    );
}

/// Takes the message of the failed candidate's error, with the candidate's place, and drops the
/// error's details.
fn take_ingest_error(value: &mut Value) -> Option<(usize, String)> {
    let results = value["results"].as_array_mut()?;
    let failed = results.iter().position(|r| r["error"].is_object())?;
    let error = results[failed]["error"].as_object_mut()?;
    error.remove("details");
    let Some(Value::String(message)) = error.insert("message".to_owned(), Value::from("")) else {
        return None;
    };
    add_note(
        value,
        "the reply was too long, so the error was cut".to_owned(),
    );
    Some((failed, message))
}

/// Adds `note` to the reply's, once.
fn add_note(value: &mut Value, note: String) {
    let mut notes = value["notes"].as_array().cloned().unwrap_or_default();
    if !notes.iter().any(|n| *n == note) {
        notes.push(note.into());
    }
    value["notes"] = Value::Array(notes);
}

/// `value` as a tool result, or, over [`MAX_RESULT_BYTES`], an `INVALID_INPUT` on
/// `field`, the argument that bounds the result's size.
fn bounded<T: Serialize>(value: &T, what: &str, field: &str, advice: &str) -> CallToolResult {
    let json = match serialize(value, &format!("serializing the {what}")) {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    if json.len() > MAX_RESULT_BYTES {
        let over = RuntimeError::InvalidInput {
            field: field.to_string(),
            message: format!(
                "the {what} is {} bytes, over the {MAX_RESULT_BYTES}-byte result limit; {advice}",
                json.len()
            ),
        };
        return err_result(&over, vec![]);
    }
    structured(json)
}

/// A belief-list page, or `INVALID_INPUT` on `limit` when it is over the result limit.
pub(crate) fn beliefs_result(outcome: &BeliefListOutcome) -> CallToolResult {
    bounded(outcome, "belief list", "limit", "lower limit")
}

/// A belief card, or `INVALID_INPUT` on `id` when it is over the result limit.
pub(crate) fn belief_result(outcome: &BeliefCard) -> CallToolResult {
    bounded(
        outcome,
        "belief card",
        "id",
        "the belief has too many links to show",
    )
}

/// A playbook-list page with the call's notes.
#[derive(Serialize)]
struct McpPlaybooksResult {
    #[serde(flatten)]
    outcome: PlaybookListOutcome,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

/// The note saying a page was cut by `dropped` playbooks.
fn page_cut(dropped: usize) -> String {
    let rows = if dropped == 1 {
        "playbook"
    } else {
        "playbooks"
    };
    format!(
        "{dropped} {rows} left out to fit the {MAX_RESULT_BYTES}-byte result limit; \
         next_cursor continues after the last one listed"
    )
}

/// The note saying the description of `concept_id` was cut.
fn description_cut(concept_id: &str) -> String {
    format!(
        "the description of `{concept_id}` was cut to fit the {MAX_RESULT_BYTES}-byte result \
         limit"
    )
}

/// The bytes one more string takes in a JSON array that already holds one: its
/// escaped text, its quotes and a comma.
fn json_item_len(text: &str) -> usize {
    escaped_len(text) + 3
}

/// The `INVALID_INPUT` on `limit` for a first playbook too large to list.
fn row_too_large(concept_id: &str, why: &str) -> CallToolResult {
    let over = RuntimeError::InvalidInput {
        field: "limit".to_string(),
        message: format!(
            "playbook `{concept_id}` is over the {MAX_RESULT_BYTES}-byte result limit {why}; \
             page past it with it as the cursor"
        ),
    };
    err_result(&over, vec![])
}

/// A playbook-list page; one whose result would exceed [`MAX_RESULT_BYTES`] keeps
/// the leading playbooks that fit, with `has_more`, a `next_cursor` after the last
/// one kept, and a note. When not even the first fits, its description is cut; a
/// first playbook still over the limit without one is `INVALID_INPUT` on `limit`,
/// naming it.
///
/// Each playbook is measured with its own id as the cursor and, for the first, its
/// own description note, so nothing is charged for a playbook left out.
pub(crate) fn playbooks_result(outcome: PlaybookListOutcome) -> CallToolResult {
    let what = "serializing the playbook list";
    let json = match serialize(&outcome, what) {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    if json.len() <= MAX_RESULT_BYTES {
        return structured(json);
    }
    if outcome.playbooks.is_empty() {
        return bounded(&outcome, "playbook list", "limit", "lower limit");
    }
    let had_more = outcome.has_more;
    let mut result = McpPlaybooksResult {
        outcome,
        notes: Vec::new(),
    };
    let rows = std::mem::take(&mut result.outcome.playbooks);
    let total = rows.len();
    // The envelope with no playbook, the longer `has_more`, an empty cursor and the
    // longest page note the cut can give. A row adds itself, a comma and its id.
    result.outcome.has_more = true;
    result.outcome.next_cursor = Some(String::new());
    result.notes = vec![page_cut(total)];
    let mut used = match serialize(&result, what) {
        Ok(json) => json.len(),
        Err(e) => return err_result(&e, vec![]),
    };
    let mut kept = Vec::new();
    let mut cut_description = None;
    for mut row in rows {
        let row_len = match serialize(&row, "serializing a playbook") {
            Ok(json) => json.len() + 1,
            Err(e) => return err_result(&e, vec![]),
        };
        let cursor = escaped_len(&row.concept_id);
        if used + row_len + cursor <= MAX_RESULT_BYTES {
            used += row_len;
            kept.push(row);
            continue;
        }
        if kept.is_empty() {
            let Some(description) = row.description.take().filter(|d| !d.is_empty()) else {
                return row_too_large(&row.concept_id, "and has no description to cut");
            };
            row.description = Some(String::new());
            let bare = match serialize(&row, "serializing a playbook") {
                Ok(json) => json.len() + 1,
                Err(e) => return err_result(&e, vec![]),
            };
            let note = json_item_len(&description_cut(&row.concept_id));
            let Some(budget) = MAX_RESULT_BYTES.checked_sub(used + bare + cursor + note) else {
                return row_too_large(&row.concept_id, "even without its description");
            };
            row.description = Some(cut_head(description, budget));
            cut_description = Some(row.concept_id.clone());
            kept.push(row);
        }
        break;
    }
    let has_more = had_more || kept.len() < total;
    result.outcome.has_more = has_more;
    result.outcome.next_cursor = kept
        .last()
        .filter(|_| has_more)
        .map(|r| r.concept_id.clone());
    result.notes.clear();
    if kept.len() < total {
        result.notes.push(page_cut(total - kept.len()));
    }
    if let Some(id) = cut_description {
        result.notes.push(description_cut(&id));
    }
    result.outcome.playbooks = kept;
    ok_result(&result)
}

/// A playbook with its body, cut to the result limit when one was needed, and the
/// call's notes.
#[derive(Serialize)]
struct McpPlaybookResult {
    #[serde(flatten)]
    outcome: PlaybookDetail,
    #[serde(skip_serializing_if = "Option::is_none")]
    body_truncated: Option<bool>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

/// The `INVALID_INPUT` on `concept_id` for a playbook of `size` bytes too large to
/// return, `why` saying why it could not be cut.
fn playbook_too_large(size: usize, why: &str) -> CallToolResult {
    let over = RuntimeError::InvalidInput {
        field: "concept_id".to_string(),
        message: format!(
            "the playbook is {size} bytes, over the {MAX_RESULT_BYTES}-byte result limit {why}"
        ),
    };
    err_result(&over, vec![])
}

/// A playbook; one whose result would exceed [`MAX_RESULT_BYTES`] keeps the head of
/// its body that fits, with `body_truncated` and a note. One over the limit without
/// its body is `INVALID_INPUT` on `concept_id`.
pub(crate) fn playbook_result(mut outcome: PlaybookDetail) -> CallToolResult {
    // The body holds the code; the text apart is for a person who approves it.
    outcome.program = None;
    let mut result = McpPlaybookResult {
        outcome,
        body_truncated: None,
        notes: Vec::new(),
    };
    let json = match serialize(&result, "serializing the playbook") {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    if json.len() <= MAX_RESULT_BYTES {
        return structured(json);
    }
    let body = match result.outcome.body.take() {
        Some(body) if !body.is_empty() => body,
        _ => return playbook_too_large(json.len(), "and has no body to cut"),
    };
    // Measured with an empty body, the flag and the note.
    result.outcome.body = Some(String::new());
    result.body_truncated = Some(true);
    result.notes.push(format!(
        "the body was cut to fit the {MAX_RESULT_BYTES}-byte result limit"
    ));
    let used = match serialize(&result, "serializing the playbook") {
        Ok(json) => json.len(),
        Err(e) => return err_result(&e, vec![]),
    };
    if used > MAX_RESULT_BYTES {
        return playbook_too_large(used, "with its body cut to nothing and the note saying so");
    }
    result.outcome.body = Some(cut_head(body, MAX_RESULT_BYTES - used));
    ok_result(&result)
}

/// A provenance DAG, or `INVALID_INPUT` on `max_nodes` when it is over the result limit.
pub(crate) fn provenance_result(outcome: &ProvenanceOutcome) -> CallToolResult {
    bounded(outcome, "provenance", "max_nodes", "lower max_nodes")
}

/// A blast-radius preview with its dependents.
#[derive(Serialize)]
struct McpBlastResult {
    #[serde(flatten)]
    outcome: BlastRadiusPreview,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

/// The note saying a preview's dependents were cut by `dropped`.
fn dependents_cut(dropped: usize) -> String {
    format!("{dropped} dependents were left out to fit the {MAX_RESULT_BYTES}-byte result limit")
}

/// A blast-radius preview; one whose result would exceed [`MAX_RESULT_BYTES`] keeps
/// the leading dependents that fit, with `truncated` and a note.
pub(crate) fn blast_radius_result(outcome: BlastRadiusPreview) -> CallToolResult {
    let mut result = McpBlastResult {
        outcome,
        notes: Vec::new(),
    };
    let json = match serialize(&result, "serializing the blast-radius preview") {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    // Nothing to cut: an oversized preview with no dependents is the over-limit error
    // for its own size, never reported as a cut.
    if json.len() <= MAX_RESULT_BYTES || result.outcome.preview.dependents.is_empty() {
        return structured(json);
    }
    let dependents = std::mem::take(&mut result.outcome.preview.dependents);
    let total = dependents.len();
    // Measured with none kept and the longest note the cut can give.
    result.outcome.preview.truncated = true;
    result.notes.push(dependents_cut(total));
    let mut used = match serialize(&result, "serializing the blast-radius preview") {
        Ok(json) => json.len(),
        Err(e) => return err_result(&e, vec![]),
    };
    let mut kept = Vec::new();
    for dependent in dependents {
        let add = match serialize(&dependent, "serializing a dependent") {
            Ok(json) => json.len() + 1,
            Err(e) => return err_result(&e, vec![]),
        };
        if used + add > MAX_RESULT_BYTES {
            break;
        }
        used += add;
        kept.push(dependent);
    }
    result.notes[0] = dependents_cut(total - kept.len());
    result.outcome.preview.dependents = kept;
    ok_result(&result)
}

/// The body of a failed tool result.
#[derive(Serialize)]
struct ErrorBody {
    error: ErrorEnvelope,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    notes: Vec<String>,
}

/// A successful tool result: the value as structured content and as text. A value
/// whose JSON text exceeds [`MAX_RESULT_BYTES`] is an `INTERNAL` error instead.
pub(crate) fn ok_result<T: Serialize>(value: &T) -> CallToolResult {
    match serialize(value, "serializing the result") {
        Ok(json) => structured(json),
        Err(e) => err_result(&e, vec![]),
    }
}

/// `value` as a tool result, cut to fit [`MAX_RESULT_BYTES`]. Over the cap, the
/// arrays `lists` names (main list first) are cut, each keeping its leading entries
/// that fit and gaining `<list>_truncated: true`, `<list>_total` and a note saying
/// how many it left out; a list cut to nothing passes the cut on to the next. The
/// main list is cut first unless the result is over the cap even without it, so a
/// small main list stays whole beside an oversized later one. An empty list is never
/// cut, so it never reports `_truncated`.
#[cfg(feature = "cyber")]
pub(crate) fn listed_result(value: Value, lists: &[&str]) -> CallToolResult {
    match fit_lists(value, lists) {
        Ok(value) => ok_result(&value),
        Err(e) => err_result(&e, vec![]),
    }
}

fn fit_lists(mut value: Value, lists: &[&str]) -> Result<Value, RuntimeError> {
    let size = |v: &Value| serialize(v, "serializing the result").map(|json| json.len());
    if size(&value)? <= MAX_RESULT_BYTES {
        return Ok(value);
    }
    let mut order = lists.to_vec();
    if let Some(main) = lists.first() {
        // Measured with the main list taken out and then put back, not with a copy of
        // the whole result.
        let taken = value
            .get_mut(*main)
            .and_then(Value::as_array_mut)
            .map(std::mem::take);
        let over_without_main = size(&value);
        if let Some(items) = taken {
            value[*main] = Value::Array(items);
        }
        if over_without_main? > MAX_RESULT_BYTES {
            order.reverse();
        }
    }
    for list in order {
        cut_list(&mut value, list)?;
        if size(&value)? <= MAX_RESULT_BYTES {
            break;
        }
    }
    Ok(value)
}

/// `value` as a tool result, cut to fit [`MAX_RESULT_BYTES`] along `lists` in the order given:
/// one is cut only when the reply is too long without all those before it.
#[cfg(feature = "cyber")]
pub(crate) fn ordered_result(value: Value, lists: &[&str]) -> CallToolResult {
    match fit_ordered(value, lists) {
        Ok(value) => ok_result(&value),
        Err(e) => err_result(&e, vec![]),
    }
}

#[cfg(feature = "cyber")]
fn fit_ordered(mut value: Value, lists: &[&str]) -> Result<Value, RuntimeError> {
    for list in lists {
        if serialize(&value, "serializing the result")?.len() <= MAX_RESULT_BYTES {
            break;
        }
        cut_list(&mut value, list)?;
    }
    Ok(value)
}

/// A threat as a tool result, cut to fit [`MAX_RESULT_BYTES`] as [`listed_result`] cuts, but
/// what is held for related techniques goes before any list, and after the first of `lists` the
/// largest goes first, so that the small ones stay whole. Every
/// source keeps its id and marking: when the reply is too long without the lists, only what the
/// sources call the threat is shortened, with a note. A report's sources have no such words, so a
/// report that is still too long is an error.
#[cfg(feature = "cyber")]
pub(crate) fn threat_result(value: Value, lists: &[&str]) -> CallToolResult {
    match fit_threat(value, lists) {
        Ok(value) => ok_result(&value),
        Err(e) => err_result(&e, vec![]),
    }
}

#[cfg(feature = "cyber")]
fn fit_threat(mut value: Value, lists: &[&str]) -> Result<Value, RuntimeError> {
    let size = |v: &Value| serialize(v, "serializing the result").map(|json| json.len());
    if size(&value)? <= MAX_RESULT_BYTES {
        return Ok(value);
    }
    cut_related(&mut value);
    let whole = size(&value)?;
    if whole <= MAX_RESULT_BYTES {
        return Ok(value);
    }
    let mut order = Vec::new();
    for list in lists {
        order.push((size(&value[*list])?, *list));
    }
    let fits_without_first = order
        .first()
        .is_some_and(|(first, _)| whole - first <= MAX_RESULT_BYTES);
    order.sort_by_key(|(size, list)| {
        let is_first = fits_without_first && lists.first() == Some(list);
        (!is_first, std::cmp::Reverse(*size))
    });
    for (_, list) in order {
        cut_list(&mut value, list)?;
        if size(&value)? <= MAX_RESULT_BYTES {
            return Ok(value);
        }
    }
    for source in value["sources"].as_array_mut().into_iter().flatten() {
        if let Some(says) = source.get_mut("says").and_then(Value::as_object_mut) {
            says.remove("quote");
            says.remove("also_known_as");
        }
    }
    let note = "the reply was too long, so `says` has no `quote` and no `also_known_as`";
    add_note(&mut value, note.to_owned());
    Ok(value)
}

/// Leaves `related_techniques` out of every technique of `value`, and says so when one had any.
#[cfg(feature = "cyber")]
fn cut_related(value: &mut Value) {
    let techniques = value.get_mut("techniques").and_then(Value::as_array_mut);
    let techniques = techniques.into_iter().flatten();
    let fields = techniques.filter_map(Value::as_object_mut);
    let removed = fields.filter_map(|fields| fields.remove("related_techniques"));
    if removed.count() > 0 {
        value["related_techniques_truncated"] = Value::Bool(true);
        let note = "the reply was too long, so `related_techniques` was left out of every \
                    technique; that does not mean that nothing is held for them";
        add_note(value, note.to_owned());
    }
}

/// Cuts the array `list` of `value`, unless it is empty, to the leading entries with which
/// `value` fits [`MAX_RESULT_BYTES`], and says so in `<list>_truncated`, `<list>_total` and a
/// note.
fn cut_list(value: &mut Value, list: &str) -> Result<(), RuntimeError> {
    let size = |v: &Value| serialize(v, "serializing the result").map(|json| json.len());
    let mut notes: Vec<Value> = value["notes"].as_array().cloned().unwrap_or_default();
    let Some(items) = value
        .get_mut(list)
        .and_then(Value::as_array_mut)
        .filter(|items| !items.is_empty())
        .map(std::mem::take)
    else {
        return Ok(());
    };
    let total = items.len();
    let noun = format!("`{list}` entries");
    value[format!("{list}_truncated")] = Value::Bool(true);
    value[format!("{list}_total")] = Value::from(total);
    // Measured with none kept and the longest note the cut can give.
    notes.push(Value::from(left_out(total, &noun)));
    value["notes"] = Value::from(notes.clone());
    let mut used = size(value)?;
    let mut kept = Vec::new();
    for item in items {
        // The item and the comma before the next one.
        let add = size(&item)? + 1;
        if used + add > MAX_RESULT_BYTES {
            break;
        }
        used += add;
        kept.push(item);
    }
    if let Some(note) = notes.last_mut() {
        *note = Value::from(left_out(total - kept.len(), &noun));
    }
    value[list] = Value::Array(kept);
    value["notes"] = Value::from(notes);
    Ok(())
}

/// A failed tool result: `{"error": envelope, "notes"?}` as text only, within
/// [`MAX_RESULT_BYTES`] (see [`error_text`]).
pub(crate) fn err_result(err: &RuntimeError, notes: Vec<String>) -> CallToolResult {
    CallToolResult::error(vec![ContentBlock::text(error_text(
        err.to_envelope(),
        notes,
    ))])
}

/// The JSON text of an error body within [`MAX_RESULT_BYTES`]. Over the cap,
/// `error.details` is left out when the body is over it even without notes, with a
/// first note naming the details' size; then the leading notes that fit are kept,
/// followed by one saying how many were left out. If that is still over the cap with
/// `details` kept, it is tried once more with `details` left out. A body still over
/// the cap becomes an `INTERNAL` envelope naming its size.
fn error_text(envelope: ErrorEnvelope, notes: Vec<String>) -> String {
    let body = ErrorBody {
        error: envelope,
        notes,
    };
    let json = match serialize(&body, "serializing the error") {
        Ok(json) => json,
        Err(e) => return internal_text(e.to_string()),
    };
    if json.len() <= MAX_RESULT_BYTES {
        return json;
    }
    let ErrorBody { error, notes } = body;
    let bare = ErrorBody {
        error: error.clone(),
        notes: Vec::new(),
    };
    let bare = match serialize(&bare, "serializing the error") {
        Ok(json) => json.len(),
        Err(e) => return internal_text(e.to_string()),
    };
    let mut attempts = vec![bare > MAX_RESULT_BYTES];
    if bare <= MAX_RESULT_BYTES && error.details.is_some() {
        attempts.push(true);
    }
    let mut size = json.len();
    for drop_details in attempts {
        match fit_notes(error.clone(), notes.clone(), drop_details) {
            Ok(json) if json.len() <= MAX_RESULT_BYTES => return json,
            Ok(json) => size = json.len(),
            Err(e) => return internal_text(e.to_string()),
        }
    }
    over_limit("the error result", size)
}

/// The JSON text of `error` with `notes`, `details` left out when `drop_details`
/// (with a first note naming its size), and the notes cut to the leading ones that
/// fit. The text may still exceed [`MAX_RESULT_BYTES`].
fn fit_notes(
    mut error: ErrorEnvelope,
    notes: Vec<String>,
    drop_details: bool,
) -> Result<String, RuntimeError> {
    let mut all = Vec::with_capacity(notes.len() + 1);
    if drop_details && let Some(details) = error.details.take() {
        let size = details.to_string().len();
        all.push(format!(
            "error.details of {size} bytes were left out to fit the {MAX_RESULT_BYTES}-byte \
             result limit"
        ));
    }
    all.extend(notes);
    let mut body = ErrorBody { error, notes: all };
    let json = serialize(&body, "serializing the error")?;
    if json.len() <= MAX_RESULT_BYTES || body.notes.is_empty() {
        return Ok(json);
    }
    let notes = std::mem::take(&mut body.notes);
    body.notes = vec![left_out(notes.len(), "notes")];
    let base = serialize(&body, "serializing the error")?.len();
    body.notes = keep_leading(notes, base, "notes");
    serialize(&body, "serializing the error")
}

/// The text of an `INTERNAL` envelope saying `what` is `size` bytes, over the cap.
fn over_limit(what: &str, size: usize) -> String {
    internal_text(format!(
        "{what} is {size} bytes, over the {MAX_RESULT_BYTES}-byte result limit"
    ))
}

/// `{"error": INTERNAL envelope}` with `message`, built without any cap check: its
/// callers pass messages far below [`MAX_RESULT_BYTES`].
fn internal_text(message: String) -> String {
    let envelope = RuntimeError::Internal {
        message,
        source: None,
    }
    .to_envelope();
    serde_json::json!({ "error": envelope }).to_string()
}

/// A successful result from its JSON text, or an `INTERNAL` error when the text
/// exceeds [`MAX_RESULT_BYTES`].
fn structured(json: String) -> CallToolResult {
    if json.len() > MAX_RESULT_BYTES {
        return CallToolResult::error(vec![ContentBlock::text(over_limit(
            "the result",
            json.len(),
        ))]);
    }
    match serde_json::from_str::<Value>(&json) {
        Ok(value) => CallToolResult::structured(value),
        Err(e) => err_result(
            &RuntimeError::internal("reading back the result", e),
            vec![],
        ),
    }
}

/// The note or warning ending a list cut to fit: how many `noun` were left out.
fn left_out(count: usize, noun: &str) -> String {
    format!("{count} more {noun} were left out to fit the {MAX_RESULT_BYTES}-byte result limit")
}

/// The leading `items` that fit, followed by [`left_out`] for the rest. `base` is
/// the JSON text length of the enclosing value with the list holding only the
/// `left_out` line for all of `items`.
fn keep_leading(items: Vec<String>, base: usize, noun: &str) -> Vec<String> {
    let total = items.len();
    let mut used = base;
    let mut kept = Vec::new();
    for item in items {
        // The item's quotes and the comma before the next element.
        let add = escaped_len(&item) + 3;
        if used + add > MAX_RESULT_BYTES {
            break;
        }
        used += add;
        kept.push(item);
    }
    let dropped = total - kept.len();
    if dropped > 0 {
        kept.push(left_out(dropped, noun));
    }
    kept
}

/// The tool result of a successful sync. An outcome whose JSON text exceeds
/// [`MAX_RESULT_BYTES`] keeps the leading warnings that fit, followed by one saying
/// how many were left out.
pub(crate) fn sync_result(mut outcome: SyncOkfOutcome) -> CallToolResult {
    let json = match serialize(&outcome, "serializing the sync outcome") {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    if json.len() <= MAX_RESULT_BYTES || outcome.warnings.is_empty() {
        return structured(json);
    }
    let warnings = std::mem::take(&mut outcome.warnings);
    outcome.warnings = vec![left_out(warnings.len(), "warnings")];
    let base = match serialize(&outcome, "serializing the sync outcome") {
        Ok(json) => json.len(),
        Err(e) => return err_result(&e, vec![]),
    };
    outcome.warnings = keep_leading(warnings, base, "warnings");
    ok_result(&outcome)
}

/// The tool result of a run. A run that failed is an error result carrying its
/// full outcome as text; only a success carries structured content. A result whose
/// JSON text exceeds [`MAX_RESULT_BYTES`] leaves out a non-null `execution.output`,
/// and a failed run still over it has its failure message cut to the head that
/// fits; each says so in a note.
pub(crate) fn run_result(mut outcome: RunOutcome) -> CallToolResult {
    let (logs, truncated) = cap_logs(
        std::mem::take(&mut outcome.execution.logs),
        outcome.execution.logs_truncated,
    );
    outcome.execution.logs = logs;
    outcome.execution.logs_truncated = truncated;
    let success = outcome.execution.success();
    let mut result = McpRunResult {
        outcome,
        notes: Vec::new(),
    };
    let mut json = match serialize(&result, "serializing the run result") {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    if json.len() > MAX_RESULT_BYTES && !result.outcome.execution.output.is_null() {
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
    }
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
        let excess = with_note.len().saturating_sub(MAX_RESULT_BYTES);
        let budget = escaped_len(&failure.message).saturating_sub(excess);
        let message = cut_head(failure.message, budget);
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
    if success {
        structured(json)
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
    structured(json)
}

/// The tool result of a recall. A result whose JSON text exceeds
/// [`MAX_RESULT_BYTES`] is refused as `INVALID_INPUT` on `max_chunks`, never cut.
pub(crate) fn recall_result(outcome: &RecallOutcome) -> CallToolResult {
    let json = match serialize(outcome, "serializing the recall result") {
        Ok(json) => json,
        Err(e) => return err_result(&e, vec![]),
    };
    if json.len() > MAX_RESULT_BYTES {
        let over = RuntimeError::InvalidInput {
            field: "max_chunks".to_string(),
            message: format!(
                "the recall result is {} bytes, over the {MAX_RESULT_BYTES}-byte result \
                 limit; lower max_chunks",
                json.len()
            ),
        };
        return err_result(&over, vec![]);
    }
    structured(json)
}

/// The bytes `c` takes inside a JSON string as `serde_json` writes it.
fn escaped_char_len(c: char) -> usize {
    match c {
        '"' | '\\' | '\u{08}' | '\u{0c}' | '\n' | '\r' | '\t' => 2,
        c if u32::from(c) < 0x20 => 6,
        c => c.len_utf8(),
    }
}

/// The bytes `text` takes inside a JSON string, without the quotes.
fn escaped_len(text: &str) -> usize {
    text.chars().map(escaped_char_len).sum()
}

/// The longest head of `text`, on a char boundary, whose JSON-escaped length is at
/// most `budget`.
fn cut_head(mut text: String, budget: usize) -> String {
    let mut used = 0usize;
    let mut end = 0usize;
    for (i, c) in text.char_indices() {
        let width = escaped_char_len(c);
        if used + width > budget {
            break;
        }
        used += width;
        end = i + c.len_utf8();
    }
    text.truncate(end);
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
            kept.push(line[start..].to_string());
            cut = true;
            break;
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
    use serde_json::json;

    mod playbook {
        use super::*;
        use gecko_runtime::{PlaybookListOutcome, PlaybookSummary, PlaybookTimeout};

        fn detail(description: Option<String>, body: Option<String>) -> PlaybookDetail {
            PlaybookDetail {
                database: "db".into(),
                permissions: vec![],
                playbook: PlaybookSummary {
                    concept_id: "playbooks/a".into(),
                    title: None,
                    description,
                    okf_status: None,
                    superseded_by: vec![],
                    stale_after: None,
                    is_stale: false,
                    bundles: vec![],
                    scopes: vec![],
                    timeout: PlaybookTimeout::Default,
                },
                program: None,
                body,
            }
        }

        fn ok_body(result: &CallToolResult) -> Value {
            assert_ne!(result.is_error, Some(true), "{result:?}");
            let body = result.structured_content.clone().expect("structured");
            assert!(serde_json::to_string(&body).unwrap().len() <= MAX_RESULT_BYTES);
            body
        }

        fn invalid_field(result: &CallToolResult) -> Value {
            assert_eq!(result.is_error, Some(true), "{result:?}");
            let body = text(result);
            assert_eq!(body["error"]["code"], "INVALID_INPUT", "{body}");
            assert!(body.get("body_truncated").is_none(), "{body}");
            body["error"]["field"].clone()
        }

        #[test]
        fn a_small_playbook_is_returned_whole() {
            let body = ok_body(&playbook_result(detail(None, Some("# A".into()))));
            assert_eq!(body["body"], "# A");
            assert!(body.get("body_truncated").is_none() && body.get("notes").is_none());
        }

        #[test]
        fn an_oversized_body_is_cut_to_fit() {
            let text = "x".repeat(MAX_RESULT_BYTES + 10);
            let body = ok_body(&playbook_result(detail(None, Some(text))));
            assert_eq!(body["body_truncated"], true);
            assert_eq!(
                body["notes"].as_array().unwrap().len(),
                1,
                "{}",
                body["notes"]
            );
            let kept = body["body"].as_str().unwrap().len();
            assert!(kept > MAX_RESULT_BYTES / 2, "{kept}");
        }

        #[test]
        fn a_multibyte_body_is_cut_on_a_char_boundary() {
            let text = "é".repeat(MAX_RESULT_BYTES);
            let body = ok_body(&playbook_result(detail(None, Some(text))));
            assert_eq!(body["body_truncated"], true);
            assert!(body["body"].as_str().unwrap().chars().all(|c| c == 'é'));
        }

        #[test]
        fn an_oversized_playbook_without_a_body_is_invalid_input() {
            let huge = Some("d".repeat(MAX_RESULT_BYTES + 10));
            assert_eq!(
                invalid_field(&playbook_result(detail(huge.clone(), None))),
                "concept_id"
            );
            assert_eq!(
                invalid_field(&playbook_result(detail(huge, Some(String::new())))),
                "concept_id"
            );
        }

        /// Regression: the cut budgets by escaped length, so a body of newlines and
        /// quotes (two bytes each in JSON) still fits.
        #[test]
        fn an_escaped_body_is_cut_to_fit() {
            let text = "line \"q\"\n".repeat(MAX_RESULT_BYTES / 4);
            let body = ok_body(&playbook_result(detail(None, Some(text))));
            assert_eq!(body["body_truncated"], true);
            assert!(body["body"].as_str().unwrap().starts_with("line \"q\"\n"));
        }

        fn invalid_message(result: &CallToolResult) -> String {
            text(result)["error"]["message"]
                .as_str()
                .expect("message")
                .to_string()
        }

        #[test]
        fn the_too_large_error_says_why() {
            let huge = Some("d".repeat(MAX_RESULT_BYTES + 10));
            let none = invalid_message(&playbook_result(detail(huge.clone(), None)));
            assert!(none.contains("has no body to cut"), "{none}");
            let cut = invalid_message(&playbook_result(detail(huge, Some("# A".into()))));
            assert!(cut.contains("with its body cut to nothing"), "{cut}");
            let size: usize = cut
                .split_whitespace()
                .find_map(|w| w.parse().ok())
                .expect("a size");
            let bare = serde_json::to_string(&detail(
                Some("d".repeat(MAX_RESULT_BYTES + 10)),
                Some(String::new()),
            ))
            .unwrap()
            .len();
            assert!(size >= bare, "{cut}");
        }

        /// A playbook that fits with an empty body but not with the truncation flag
        /// and note is reported at a size over the limit, never under it.
        #[test]
        fn the_too_large_size_is_over_the_limit() {
            let envelope = serde_json::to_string(&detail(Some(String::new()), Some(String::new())))
                .unwrap()
                .len();
            let description = "d".repeat(MAX_RESULT_BYTES - 10 - envelope);
            let bare =
                serde_json::to_string(&detail(Some(description.clone()), Some(String::new())))
                    .unwrap()
                    .len();
            assert!(bare <= MAX_RESULT_BYTES, "{bare}");
            let cut = invalid_message(&playbook_result(detail(
                Some(description),
                Some("# A".repeat(100)),
            )));
            let size: usize = cut
                .split_whitespace()
                .find_map(|w| w.parse().ok())
                .expect("a size");
            assert!(size > MAX_RESULT_BYTES, "{cut}");
        }

        #[test]
        fn a_lone_oversized_last_row_claims_no_more() {
            let body = ok_body(&playbooks_result(rows(1, MAX_RESULT_BYTES + 10)));
            assert_eq!(body["playbooks"].as_array().unwrap().len(), 1, "{body}");
            assert_eq!(body["has_more"], false);
            assert_eq!(body["next_cursor"], Value::Null);
            let notes = body["notes"].as_array().unwrap();
            assert_eq!(notes.len(), 1, "{notes:?}");
            assert!(notes[0].as_str().unwrap().contains("description"));
        }

        /// A page whose first id escapes long in JSON is charged for that id as its
        /// cursor, and the result still fits.
        #[test]
        fn a_kept_rows_escaped_cursor_is_charged() {
            let mut page = rows(2, 0);
            page.playbooks[0].concept_id = "\u{1}".repeat(30_000);
            page.playbooks[0].description = Some("d".repeat(750_000));
            page.playbooks[1].concept_id = "a".repeat(40_000);
            page.playbooks[1].description = Some("d".repeat(200_000));
            let body = ok_body(&playbooks_result(page));
            assert_eq!(
                body["playbooks"].as_array().unwrap().len(),
                1,
                "{}",
                body["notes"]
            );
            assert_eq!(body["next_cursor"], "\u{1}".repeat(30_000));
            assert_eq!(body["has_more"], true);
        }

        /// A small first playbook is kept whole, whatever the length of an id later
        /// on the page.
        #[test]
        fn a_small_first_row_is_not_charged_for_a_later_long_id() {
            let mut page = rows(3, 0);
            page.playbooks[0].concept_id = "a".into();
            page.playbooks[0].description = Some("d".repeat(100));
            page.playbooks[1].concept_id = "b".repeat(600_000);
            page.playbooks[2].description = Some("d".repeat(500_000));
            let body = ok_body(&playbooks_result(page));
            let kept = body["playbooks"].as_array().unwrap();
            assert_eq!(kept[0]["concept_id"], "a", "{}", body["notes"]);
            assert_eq!(kept[0]["description"], "d".repeat(100));
            assert!(
                !body["notes"].to_string().contains("description"),
                "{}",
                body["notes"]
            );
            assert_eq!(body["has_more"], true);
        }

        fn rows(n: usize, description_len: usize) -> PlaybookListOutcome {
            PlaybookListOutcome {
                database: "db".into(),
                playbooks: (0..n)
                    .map(|i| PlaybookSummary {
                        concept_id: format!("playbooks/p{i}"),
                        title: None,
                        description: Some("d".repeat(description_len)),
                        okf_status: None,
                        superseded_by: vec![],
                        stale_after: None,
                        is_stale: false,
                        bundles: vec![],
                        scopes: vec![],
                        timeout: PlaybookTimeout::Default,
                    })
                    .collect(),
                has_more: false,
                next_cursor: None,
            }
        }

        #[test]
        fn a_small_page_is_returned_whole() {
            let body = ok_body(&playbooks_result(rows(3, 10)));
            assert_eq!(body["playbooks"].as_array().unwrap().len(), 3);
            assert_eq!(body["has_more"], false);
            assert!(body.get("notes").is_none());
        }

        #[test]
        fn an_oversized_page_keeps_the_rows_that_fit() {
            let body = ok_body(&playbooks_result(rows(3, MAX_RESULT_BYTES * 2 / 5)));
            let kept = body["playbooks"].as_array().unwrap();
            assert_eq!(kept.len(), 2, "{}", body["notes"]);
            assert_eq!(body["has_more"], true);
            assert_eq!(body["next_cursor"], "playbooks/p1");
            assert_eq!(
                body["notes"].as_array().unwrap().len(),
                1,
                "{}",
                body["notes"]
            );
            assert!(body["notes"][0].as_str().unwrap().contains("1 playbook"));
        }

        #[test]
        fn a_lone_oversized_row_has_its_description_cut() {
            let body = ok_body(&playbooks_result(rows(2, MAX_RESULT_BYTES + 10)));
            let kept = body["playbooks"].as_array().unwrap();
            assert_eq!(kept.len(), 1, "{body}");
            assert_eq!(kept[0]["concept_id"], "playbooks/p0");
            assert!(kept[0]["description"].as_str().unwrap().len() < MAX_RESULT_BYTES);
            assert_eq!(body["has_more"], true);
            assert_eq!(body["next_cursor"], "playbooks/p0");
            let notes = body["notes"].to_string();
            assert!(
                notes.contains("playbooks/p0") && notes.contains("description"),
                "{notes}"
            );
        }

        #[test]
        fn a_row_over_the_limit_without_its_description_is_invalid_input() {
            let mut page = rows(1, 0);
            page.playbooks[0].scopes = vec!["s".repeat(MAX_RESULT_BYTES + 10)];
            let result = playbooks_result(page);
            assert_eq!(invalid_field(&result), "limit");
            assert!(invalid_message(&result).contains("playbooks/p0"));
        }

        #[test]
        fn an_oversized_playbook_whose_cut_still_overflows_is_invalid_input() {
            let huge = Some("d".repeat(MAX_RESULT_BYTES + 10));
            assert_eq!(
                invalid_field(&playbook_result(detail(huge, Some("# A".into())))),
                "concept_id"
            );
        }
    }

    #[cfg(feature = "cyber")]
    mod listed {
        use super::*;

        /// `n` strings of 1 KiB each.
        fn kib_strings(n: usize) -> Value {
            json!(vec!["x".repeat(1024); n])
        }

        fn body(result: &CallToolResult) -> Value {
            assert_ne!(result.is_error, Some(true), "{result:?}");
            result.structured_content.clone().expect("structured")
        }

        #[test]
        fn a_report_under_the_cap_is_untouched() {
            let value = json!({ "main": [1, 2], "secondary": [3] });
            assert_eq!(
                body(&listed_result(value.clone(), &["main", "secondary"])),
                value
            );
        }

        #[test]
        fn an_oversized_report_cuts_its_main_list() {
            let value = json!({ "main": kib_strings(2000), "secondary": [] });
            let result = listed_result(value, &["main", "secondary"]);
            let body = body(&result);
            assert_eq!(body["main_truncated"], true);
            assert_eq!(body["main_total"], 2000);
            let kept = body["main"].as_array().unwrap().len();
            assert!(kept > 0 && kept < 2000, "{kept}");
            assert!(serde_json::to_string(&body).unwrap().len() <= MAX_RESULT_BYTES);
            assert_eq!(
                body["notes"].as_array().unwrap().len(),
                1,
                "{}",
                body["notes"]
            );
            assert!(body.get("secondary_truncated").is_none());
        }

        #[test]
        fn an_oversized_secondary_list_is_cut_too() {
            let value = json!({ "main": [], "secondary": kib_strings(2000) });
            let body = body(&listed_result(value, &["main", "secondary"]));
            assert_eq!(body["secondary_truncated"], true);
            assert_eq!(body["secondary_total"], 2000);
            assert!(serde_json::to_string(&body).unwrap().len() <= MAX_RESULT_BYTES);
            assert!(body.get("main_truncated").is_none(), "{}", body["notes"]);
        }

        #[test]
        fn the_main_list_is_cut_before_the_secondary() {
            let value = json!({ "main": kib_strings(600), "secondary": kib_strings(600) });
            let body = body(&listed_result(value, &["main", "secondary"]));
            assert_eq!(body["main_truncated"], true);
            let kept = body["main"].as_array().unwrap().len();
            assert!(kept > 0 && kept < 600, "{kept}");
            assert_eq!(body["secondary"].as_array().unwrap().len(), 600);
            assert!(body.get("secondary_truncated").is_none());
            assert!(serde_json::to_string(&body).unwrap().len() <= MAX_RESULT_BYTES);
        }

        #[test]
        fn a_small_main_list_stays_whole_when_the_secondary_is_oversized() {
            let value = json!({ "main": kib_strings(3), "secondary": kib_strings(2000) });
            let body = body(&listed_result(value, &["main", "secondary"]));
            assert_eq!(body["main"].as_array().unwrap().len(), 3);
            assert!(body.get("main_truncated").is_none(), "{}", body["notes"]);
            assert_eq!(body["secondary_truncated"], true);
            assert_eq!(body["secondary_total"], 2000);
            assert_eq!(body["notes"].as_array().unwrap().len(), 1);
            assert!(serde_json::to_string(&body).unwrap().len() <= MAX_RESULT_BYTES);
        }

        #[test]
        fn a_main_list_too_big_alone_is_cut_after_the_secondary_is_emptied() {
            let value = json!({ "main": kib_strings(2000), "secondary": kib_strings(2000) });
            let body = body(&listed_result(value, &["main", "secondary"]));
            assert_eq!(body["secondary"], json!([]));
            assert_eq!(body["secondary_truncated"], true);
            assert_eq!(body["main_truncated"], true);
            let kept = body["main"].as_array().unwrap().len();
            assert!(kept > 0 && kept < 2000, "{kept}");
            assert!(serde_json::to_string(&body).unwrap().len() <= MAX_RESULT_BYTES);
        }
    }

    fn big_row(i: usize) -> gecko_runtime::BeliefRow {
        gecko_runtime::BeliefRow {
            id: format!("mem/bel/{i:026}"),
            text: Some("x".repeat(4096)),
            method: gecko_runtime::Method::LlmSynthesis,
            state: gecko_runtime::BeliefState::Asserted,
            holds_now: true,
            confidence: None,
            entrenchment: gecko_runtime::Tier::Llm,
            visibility: gecko_runtime::Audience::Team,
            owners: vec!["a".into()],
            contested: false,
            recorded_from: Some(chrono::Utc::now()),
        }
    }

    #[test]
    fn an_oversized_blast_preview_is_cut_not_an_error() {
        let dependents: Vec<_> = (0..1000)
            .map(|i| {
                let row = big_row(i);
                gecko_runtime::BlastDependent {
                    id: row.id,
                    text: row.text,
                    method: row.method,
                    entrenchment: row.entrenchment,
                    visibility: row.visibility,
                    owners: row.owners,
                }
            })
            .collect();
        let preview = gecko_runtime::BlastRadiusPreview {
            database: "d".into(),
            actor: "a".into(),
            preview: gecko_runtime::BlastPreviewView {
                target: gecko_runtime::BlastTarget {
                    id: "mem/bel/t".into(),
                    state: gecko_runtime::BeliefState::Asserted,
                    holds_now: true,
                    method: gecko_runtime::Method::LlmSynthesis,
                    entrenchment: gecko_runtime::Tier::Llm,
                },
                dependents,
                dependents_total: 1000,
                truncated: false,
            },
        };
        let result = blast_radius_result(preview);
        assert_eq!(result.is_error, Some(false), "{result:?}");
        let body = result.structured_content.clone().expect("structured");
        assert!(body.to_string().len() <= MAX_RESULT_BYTES);
        assert_eq!(body["truncated"], json!(true));
        assert_eq!(body["dependents_total"], json!(1000));
        let kept = body["dependents"].as_array().unwrap().len();
        assert!(kept > 0 && kept < 1000, "{kept}");
        assert!(
            body["notes"][0]
                .as_str()
                .unwrap()
                .contains(&format!("{} dependents", 1000 - kept))
        );
    }

    #[test]
    fn an_empty_preview_is_never_reported_as_cut() {
        let preview = gecko_runtime::BlastRadiusPreview {
            database: "d".into(),
            actor: "a".into(),
            preview: gecko_runtime::BlastPreviewView {
                target: gecko_runtime::BlastTarget {
                    id: "i".repeat(2 * MAX_RESULT_BYTES),
                    state: gecko_runtime::BeliefState::Asserted,
                    holds_now: true,
                    method: gecko_runtime::Method::LlmSynthesis,
                    entrenchment: gecko_runtime::Tier::Llm,
                },
                dependents: vec![],
                dependents_total: 0,
                truncated: false,
            },
        };
        let size = serde_json::to_string(&preview).unwrap().len();
        let result = blast_radius_result(preview);
        assert_eq!(
            result.is_error,
            Some(true),
            "over the limit with nothing to cut"
        );
        let text = result.content[0].as_text().expect("text").text.clone();
        assert!(
            text.contains(&size.to_string()),
            "the error names the preview's own size, with no cut fields added: {text}"
        );
    }

    #[test]
    fn an_oversized_belief_page_names_limit() {
        let page = gecko_runtime::BeliefListOutcome {
            database: "d".into(),
            actor: "a".into(),
            page: gecko_runtime::BeliefPage {
                beliefs: (0..400)
                    .map(|i| gecko_runtime::BeliefListRow {
                        row: big_row(i),
                        supported: None,
                        undermined: None,
                        messages: None,
                        other_sources: None,
                    })
                    .collect(),
                has_more: false,
                next_cursor: None,
            },
        };
        let result = beliefs_result(&page);
        assert_eq!(result.is_error, Some(true));
        assert_eq!(text(&result)["error"]["field"], json!("limit"));
    }

    use gecko_runtime::AssertOutcome;

    fn end_outcome(undermined: gecko_runtime::UnderminedList) -> gecko_runtime::EndOutcome {
        gecko_runtime::EndOutcome {
            database: "d".into(),
            actor: "system".into(),
            run_id: "r".into(),
            id: "mem/bel/x".into(),
            edge_id: "mem/edge/e".into(),
            successor: None,
            effective_at: None,
            undermined,
        }
    }

    /// catches: a committed ending whose follow-up read failed reported without saying so,
    /// or as a failure.
    #[test]
    fn an_unread_undermined_list_is_a_success_with_a_note() {
        let unread = gecko_runtime::UnderminedList {
            undermined: None,
            undermined_more: false,
            undermined_error: Some("reading failed".into()),
        };
        let result = written_result(&end_outcome(unread));
        assert_eq!(result.is_error, Some(false), "{result:?}");
        let body = result.structured_content.clone().expect("structured");
        assert_eq!(body["undermined_error"], json!("reading failed"));
        let note = body["notes"][0].as_str().unwrap_or_default();
        assert!(note.contains("the write committed"), "{body}");
    }

    /// catches: a committed assert that replaced a belief turned into an error by the
    /// failure of the read after it, nested in `replaced`.
    #[test]
    fn an_oversized_error_of_a_replaced_belief_is_cut_not_an_error() {
        let huge = "x".repeat(2 * MAX_RESULT_BYTES);
        let outcome = AssertOutcome::Written {
            database: "d".into(),
            actor: "system".into(),
            run_id: "r".into(),
            id: "mem/bel/y".into(),
            replaced: Some(gecko_runtime::Replaced {
                id: "mem/bel/x".into(),
                edge_id: "mem/edge/e".into(),
                undermined: gecko_runtime::UnderminedList {
                    undermined: None,
                    undermined_more: false,
                    undermined_error: Some(huge.clone()),
                },
            }),
        };
        let result = written_result(&outcome);
        assert_eq!(result.is_error, Some(false), "the assert committed");
        let body = result.structured_content.clone().expect("structured");
        assert!(body.to_string().len() <= MAX_RESULT_BYTES);
        assert_eq!(body["id"], "mem/bel/y");
        let kept = body["replaced"]["undermined_error"].as_str().unwrap();
        assert!(!kept.is_empty() && huge.starts_with(kept) && kept.len() < huge.len());
    }

    /// catches: a near-duplicate reply too large to send refused, which would hide that
    /// nothing was written, or cut without saying there are more.
    #[test]
    fn an_oversized_near_duplicate_reply_is_cut_and_says_there_are_more() {
        let outcome = AssertOutcome::NearDuplicate {
            database: "d".into(),
            actor: "system".into(),
            run_id: "r".into(),
            near_duplicates: (0..400)
                .map(|i| gecko_runtime::NearDuplicateRow {
                    belief: big_row(i),
                    similarity: 0.99,
                    retracted: None,
                })
                .collect(),
            near_duplicates_more: false,
        };
        let result = written_result(&outcome);
        assert_eq!(result.is_error, Some(false), "{result:?}");
        let body = result.structured_content.clone().expect("structured");
        assert!(body.to_string().len() <= MAX_RESULT_BYTES);
        assert_eq!(body["outcome"], "near-duplicate");
        assert_eq!(body["near_duplicates_more"], true);
        assert!(!body["near_duplicates"].as_array().unwrap().is_empty());
    }

    /// catches: a committed write told as an error because its reply is long, a cut id, and a
    /// cut that reads as "nothing was compared" or as "there are no more".
    #[test]
    fn an_oversized_ingest_reply_keeps_what_was_written() {
        use gecko_runtime::{CandidateResult, ErrorCode, RelatedBelief, SimilarBelief};
        let small = 10;
        let half = MAX_RESULT_BYTES / 2;
        for (related, near, error, cut) in [
            (half, small, small, [true, false, false]),
            (half, half, small, [true, true, false]),
            // Too long by less than the error, which is not what makes it long.
            (MAX_RESULT_BYTES / 3 - 250, small, 300, [true, false, false]),
            (small, small, 2 * MAX_RESULT_BYTES, [false, false, true]),
            (half, small, 2 * MAX_RESULT_BYTES, [true, false, true]),
            (half, half, 2 * MAX_RESULT_BYTES, [true, true, true]),
        ] {
            let written = CandidateResult::Written {
                id: "mem/bel/1".into(),
                sources: vec!["mem/ep/1".into()],
                related: Some(vec![
                    RelatedBelief {
                        id: "mem/bel/r".into(),
                        text: "x".repeat(related),
                        similarity: 0.5,
                    };
                    3
                ]),
            };
            let similar = CandidateResult::Similar {
                near_duplicates: vec![
                    SimilarBelief {
                        id: "mem/bel/n".into(),
                        text: "x".repeat(near),
                        similarity: 0.95,
                        retracted: None,
                    };
                    3
                ],
                near_duplicates_more: false,
            };
            let failed = CandidateResult::Failed {
                error: ErrorEnvelope {
                    code: ErrorCode::StorageError,
                    field: None,
                    message: "y".repeat(error),
                    details: Some(json!("d")),
                },
            };
            let outcome = gecko_runtime::IngestOutcome {
                database: "d".into(),
                actor: "system".into(),
                run_id: "r".into(),
                uncited_messages: 0,
                results: vec![written, similar, failed, CandidateResult::NotTried],
            };
            let result = written_result(&outcome);
            assert_eq!(result.is_error, Some(false), "a candidate was written");
            let body = result.structured_content.expect("structured");
            assert!(body.to_string().len() <= MAX_RESULT_BYTES);
            let results = &body["results"];
            assert_eq!(results[0]["id"], "mem/bel/1");
            assert_eq!(results[0]["sources"], json!(["mem/ep/1"]));
            assert_eq!(results[1]["outcome"], "similar");
            assert_eq!(results[2]["error"]["code"], "STORAGE_ERROR");
            assert_eq!(results[3]["outcome"], "not-tried");
            let kept = |list: &Value| list.as_array().expect("a list, not null").len();
            let fewer = [
                kept(&results[0]["related"]) < 3,
                kept(&results[1]["near_duplicates"]) < 3,
                results[2]["error"]["message"].as_str().unwrap().len() < error,
            ];
            assert_eq!(fewer, cut);
            assert_eq!(results[1]["near_duplicates_more"], cut[1]);
            let notes = body["notes"].as_array().expect("notes").len();
            assert_eq!(notes, cut.iter().filter(|cut| **cut).count());
        }
    }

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
            lifecycle: None,
            revoked_scopes: vec![],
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
        let result = run_result(outcome(execution));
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
        let result = run_result(outcome(execution));
        assert_eq!(result.is_error, Some(false));
        let body = text(&result);
        assert_eq!(result.structured_content.as_ref(), Some(&body));
        assert!(body.get("notes").is_none(), "{body}");
    }

    #[test]
    fn run_result_caps_the_logs() {
        let execution = ExecutionOutcome::succeeded(json!(null), 1)
            .with_logs(lines(250, |i| format!("l{i}")), false);
        let result = run_result(outcome(execution));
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

    /// catches: a result cut to its limit that no longer says what the run could not do.
    #[test]
    fn a_cut_run_still_names_the_scopes_that_were_off() {
        let output = json!({ "blob": "x".repeat(MAX_RESULT_BYTES + 10) });
        let result = run_result(RunOutcome {
            revoked_scopes: vec!["mem:assert".into()],
            ..outcome(ExecutionOutcome::succeeded(output, 3))
        });
        let body = text(&result);
        assert_eq!(body["execution"]["output"], Value::Null);
        assert_eq!(body["revoked_scopes"], json!(["mem:assert"]));
    }

    #[test]
    fn an_oversized_run_output_is_left_out_with_a_note() {
        let output = json!({ "blob": "x".repeat(MAX_RESULT_BYTES + 10) });
        let size = serde_json::to_string(&McpRunResult {
            outcome: outcome(ExecutionOutcome::succeeded(output.clone(), 3)),
            notes: Vec::new(),
        })
        .unwrap()
        .len();
        let result = run_result(outcome(ExecutionOutcome::succeeded(output, 3)));
        assert_eq!(result.is_error, Some(false));
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let body = text(&result);
        assert_eq!(result.structured_content.as_ref(), Some(&body));
        assert_eq!(body["execution"]["output"], Value::Null);
        assert_eq!(body["run_id"], "r1");
        let notes = body["notes"].as_array().expect("notes");
        let note = notes[0].as_str().expect("a note");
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
        let result = run_result(outcome(execution));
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
        let result = run_result(outcome(ExecutionOutcome::succeeded(output.clone(), 3)));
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
    fn an_oversized_recall_is_invalid_input_on_max_chunks() {
        let chunk = gecko_runtime::RecallChunk {
            id: "mem/bel/x".into(),
            text: "x".repeat(20_000),
            score: 0.5,
            matched_identifiers: Vec::new(),
        };
        let outcome = gecko_runtime::RecallOutcome {
            database: "d".into(),
            actor: "a".into(),
            run_id: Some("r".into()),
            ranking: gecko_runtime::RecallRanking::Similarity,
            identifiers: Vec::new(),
            chunks: vec![chunk; 100],
        };
        let size = serde_json::to_string(&outcome).unwrap().len();
        assert!(size > MAX_RESULT_BYTES);
        let result = recall_result(&outcome);
        let error = &text(&result)["error"];
        assert_eq!(error["code"], "INVALID_INPUT", "{error}");
        assert_eq!(error["field"], "max_chunks", "{error}");
        let message = error["message"].as_str().expect("a message");
        assert!(message.contains(&size.to_string()), "{message}");
    }

    #[test]
    fn a_recall_within_the_budget_is_structured() {
        let outcome = gecko_runtime::RecallOutcome {
            database: "d".into(),
            actor: "a".into(),
            run_id: Some("r".into()),
            ranking: gecko_runtime::RecallRanking::Time,
            identifiers: Vec::new(),
            chunks: Vec::new(),
        };
        let result = recall_result(&outcome);
        assert_eq!(result.is_error, Some(false));
        assert_eq!(text(&result)["ranking"], json!("time"));
    }

    #[test]
    fn ok_result_is_structured() {
        let result = ok_result(&json!({"a": 1}));
        assert_eq!(result.is_error, Some(false));
        assert_eq!(result.structured_content.as_ref(), Some(&text(&result)));
    }

    #[test]
    fn the_observer_keeps_only_the_notes_for_its_kind() {
        let events = || {
            [
                RuntimeEvent::ExecutingPlaybook {
                    concept_id: "c".into(),
                },
                RuntimeEvent::BundleWarning {
                    message: "w".into(),
                },
            ]
        };
        let sync = CollectingObserver::new(NoteKind::Sync);
        for event in events() {
            sync.event(event);
        }
        assert_eq!(sync.notes(), vec!["w"]);
    }

    fn failed(message: String, output: Value) -> ExecutionOutcome {
        ExecutionOutcome::failed(
            ExecutionFailure {
                kind: FailureKind::Script,
                message,
            },
            output,
            7,
        )
    }

    #[test]
    fn an_oversized_failure_message_with_null_output_gets_one_note() {
        let message = "m".repeat(2_000_000);
        let result = run_result(outcome(failed(message.clone(), Value::Null)));
        assert_eq!(result.is_error, Some(true));
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let body = text(&result);
        assert_eq!(body["run_id"], "r1", "an outcome, not an INTERNAL envelope");
        assert!(body["execution"]["failure"]["kind"].is_string());
        let notes = body["notes"].as_array().expect("notes");
        assert_eq!(notes.len(), 1, "{notes:?}");
        let note = notes[0].as_str().expect("a note");
        assert!(note.contains("failure message"), "{note}");
        assert!(note.contains(&message.len().to_string()), "{note}");
    }

    #[test]
    fn a_failure_message_dense_in_escapes_keeps_a_head() {
        let message = format!("{}tail", "\u{1}".repeat(400_000));
        let result = run_result(outcome(failed(message.clone(), Value::Null)));
        assert_eq!(result.is_error, Some(true));
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let body = text(&result);
        assert_eq!(body["run_id"], "r1", "an outcome, not an INTERNAL envelope");
        let cut = body["execution"]["failure"]["message"]
            .as_str()
            .expect("a message");
        assert!(!cut.is_empty(), "the head is kept");
        assert!(message.starts_with(cut), "the head is kept");
    }

    fn sync_outcome(warnings: Vec<String>) -> SyncOkfOutcome {
        SyncOkfOutcome {
            database: "d".into(),
            bundle_name: "b".into(),
            concepts_found: 1,
            warnings,
            result: gecko_runtime::SyncResult::default(),
        }
    }

    #[test]
    fn an_oversized_sync_keeps_the_leading_warnings_that_fit() {
        let warnings = lines(3000, |i| format!("w{i:04}{}", "x".repeat(1000)));
        let result = sync_result(sync_outcome(warnings.clone()));
        assert_eq!(result.is_error, Some(false));
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let body = text(&result);
        assert_eq!(result.structured_content.as_ref(), Some(&body));
        assert_eq!(body["bundle_name"], "b");
        let kept = body["warnings"].as_array().expect("warnings");
        let (last, head) = kept.split_last().expect("a warning");
        assert!(!head.is_empty());
        for (i, w) in head.iter().enumerate() {
            assert_eq!(w, &json!(warnings[i]));
        }
        let last = last.as_str().expect("a warning");
        let left = warnings.len() - head.len();
        assert!(
            last.contains(&format!("{left} more warnings were left out")),
            "{last}"
        );
        assert!(last.contains(&MAX_RESULT_BYTES.to_string()), "{last}");
    }

    #[test]
    fn a_sync_within_the_budget_keeps_every_warning() {
        let result = sync_result(sync_outcome(vec!["w".into()]));
        assert_eq!(text(&result)["warnings"], json!(["w"]));
    }

    fn invalid(message: &str) -> RuntimeError {
        RuntimeError::InvalidInput {
            field: "x".into(),
            message: message.into(),
        }
    }

    #[test]
    fn an_error_keeps_the_leading_notes_that_fit() {
        let notes = lines(3000, |i| format!("n{i:04}{}", "x".repeat(1000)));
        let result = err_result(&invalid("m"), notes.clone());
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let body = text(&result);
        assert_eq!(body["error"]["code"], "INVALID_INPUT");
        let kept = body["notes"].as_array().expect("notes");
        let (last, head) = kept.split_last().expect("a note");
        assert!(!head.is_empty());
        for (i, n) in head.iter().enumerate() {
            assert_eq!(n, &json!(notes[i]));
        }
        let left = notes.len() - head.len();
        let last = last.as_str().expect("a note");
        assert!(
            last.contains(&format!("{left} more notes were left out")),
            "{last}"
        );
        assert!(last.contains(&MAX_RESULT_BYTES.to_string()), "{last}");
    }

    #[test]
    fn oversized_error_details_are_left_out_with_a_note() {
        let mut envelope = invalid("m").to_envelope();
        let details = json!({ "blob": "d".repeat(2_000_000) });
        let size = details.to_string().len();
        envelope.details = Some(details);
        let text = error_text(envelope, vec!["kept".into()]);
        assert!(text.len() <= MAX_RESULT_BYTES);
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["error"]["code"], "INVALID_INPUT");
        assert!(body["error"].get("details").is_none(), "{}", body["error"]);
        let notes = body["notes"].as_array().expect("notes");
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert_eq!(
            notes[1], "kept",
            "a small note is not dropped for the details"
        );
        let note = notes[0].as_str().expect("a note");
        assert!(note.contains("error.details"), "{note}");
        assert!(note.contains(&size.to_string()), "{note}");
        assert!(note.contains(&MAX_RESULT_BYTES.to_string()), "{note}");
    }

    #[test]
    fn details_are_left_out_when_they_leave_no_room_for_any_note() {
        let details = json!("d".repeat(500_000));
        let with_message = |message: &str| {
            let mut envelope = invalid(message).to_envelope();
            envelope.details = Some(details.clone());
            envelope
        };
        let base = serde_json::to_string(&ErrorBody {
            error: with_message(""),
            notes: vec![],
        })
        .unwrap()
        .len();
        // Under the cap without notes, but too full for even a "left out" note.
        let envelope = with_message(&"m".repeat(MAX_RESULT_BYTES - 10 - base));
        let text = error_text(envelope, vec!["n".into()]);
        assert!(text.len() <= MAX_RESULT_BYTES);
        let body: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(body["error"]["code"], "INVALID_INPUT", "not INTERNAL");
        assert!(body["error"].get("details").is_none());
        let notes = body["notes"].as_array().expect("notes");
        assert_eq!(notes.len(), 2, "{notes:?}");
        assert!(
            notes[0].as_str().unwrap().contains("error.details"),
            "{notes:?}"
        );
        assert_eq!(notes[1], "n");
    }

    #[test]
    fn an_error_still_over_the_cap_becomes_internal() {
        let huge = "e".repeat(2_000_000);
        let result = err_result(&invalid(&huge), vec![]);
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let error = &text(&result)["error"];
        assert_eq!(error["code"], "INTERNAL", "{error}");
        let message = error["message"].as_str().expect("a message");
        assert!(message.contains(&MAX_RESULT_BYTES.to_string()), "{message}");
    }

    #[test]
    fn a_success_over_the_cap_becomes_internal() {
        let value = json!({ "blob": "x".repeat(2_000_000) });
        let size = value.to_string().len();
        let result = ok_result(&value);
        assert_eq!(result.is_error, Some(true));
        assert!(result.structured_content.is_none());
        assert!(text_len(&result) <= MAX_RESULT_BYTES);
        let error = &text(&result)["error"];
        assert_eq!(error["code"], "INTERNAL", "{error}");
        let message = error["message"].as_str().expect("a message");
        assert!(message.contains(&size.to_string()), "{message}");
        assert!(message.contains(&MAX_RESULT_BYTES.to_string()), "{message}");
    }
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use proptest::prelude::*;

    /// A line built from a short unit repeated, so large lines cost no per-char
    /// generation.
    fn line(max_repeat: usize) -> impl Strategy<Value = String> {
        (
            proptest::sample::select(vec!["", "a", "é", "😀", "ab", "x\u{7f}"]),
            0..=max_repeat,
        )
            .prop_map(|(unit, n)| unit.repeat(n))
    }

    /// A line over the byte budget whose cut may land inside a char: an ASCII prefix
    /// of 0-3 bytes, then a multi-byte unit repeated past the budget.
    fn over_budget_line() -> impl Strategy<Value = String> {
        (
            proptest::sample::select(vec!["", "a", "ab", "abc"]),
            proptest::sample::select(vec!["é", "😀", "z"]),
            1usize..=4,
        )
            .prop_map(|(prefix, unit, extra)| {
                format!(
                    "{prefix}{}",
                    unit.repeat(MAX_RESULT_LOG_BYTES / unit.len() + extra)
                )
            })
    }

    /// Many short lines (around the line limit) or a few long ones (around the byte
    /// limit), sometimes one over the byte limit alone.
    fn logs() -> impl Strategy<Value = Vec<String>> {
        prop_oneof![
            proptest::collection::vec(line(200), 0..=MAX_RESULT_LOG_LINES + 40),
            proptest::collection::vec(line(MAX_RESULT_LOG_BYTES / 3), 0..=8),
            (
                proptest::collection::vec(line(4), 0..=3),
                over_budget_line(),
            )
                .prop_map(|(mut v, last)| {
                    v.push(last);
                    v
                }),
        ]
    }

    /// Characters JSON escaping treats differently: the short escapes, other
    /// control characters (six bytes each), and multi-byte characters.
    pub(super) fn escape_heavy_char() -> impl Strategy<Value = char> {
        prop_oneof![
            proptest::sample::select(vec![
                '"', '\\', '\u{08}', '\u{0c}', '\n', '\r', '\t', '\u{7f}', '/', 'é', '\u{2028}',
                '😀', 'a',
            ]),
            proptest::char::range('\u{0}', '\u{1f}'),
            any::<char>(),
        ]
    }

    pub(super) fn escape_heavy_string(max: usize) -> impl Strategy<Value = String> {
        proptest::collection::vec(escape_heavy_char(), 0..=max)
            .prop_map(|cs| cs.into_iter().collect())
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        #[test]
        fn escaped_len_matches_serde_json(s in escape_heavy_string(64)) {
            prop_assert_eq!(escaped_len(&s) + 2, serde_json::to_string(&s).unwrap().len());
        }

        #[test]
        fn cut_head_keeps_the_longest_head_within_budget(
            s in escape_heavy_string(64),
            budget in 0usize..=400,
        ) {
            let cut = cut_head(s.clone(), budget);
            prop_assert!(s.starts_with(&cut));
            prop_assert!(escaped_len(&cut) <= budget);
            if escaped_len(&s) <= budget {
                prop_assert_eq!(&cut, &s);
            } else {
                let next = s[cut.len()..].chars().next().expect("a cut string has more");
                let mut longer = cut.clone();
                longer.push(next);
                prop_assert!(escaped_len(&longer) > budget);
            }
        }
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(64))]

        #[test]
        fn cap_logs_keeps_a_contiguous_newest_suffix(logs in logs(), already in any::<bool>()) {
            let (kept, flag) = cap_logs(logs.clone(), already);
            let n = kept.len();
            prop_assert!(n <= MAX_RESULT_LOG_LINES);
            let bytes: usize = kept.iter().map(String::len).sum();
            prop_assert!(bytes <= MAX_RESULT_LOG_BYTES, "{} bytes", bytes);
            prop_assert_eq!(n == 0, logs.is_empty());
            prop_assert_eq!(flag, already || kept != logs);
            if n == 0 {
                return Ok(());
            }
            let first = logs.len() - n;
            prop_assert_eq!(&kept[1..], &logs[first + 1..]);
            let whole = kept[0] == logs[first];
            prop_assert!(logs[first].ends_with(&kept[0]));
            if !whole {
                prop_assert_eq!(n, 1, "only a lone newest line is cut");
                prop_assert!(logs[first].len() > MAX_RESULT_LOG_BYTES);
                // The tail is as long as the budget allows, short only of a char.
                prop_assert!(kept[0].len() > MAX_RESULT_LOG_BYTES - 4, "{} bytes", kept[0].len());
            } else if first > 0 {
                let older = logs[first - 1].len();
                prop_assert!(
                    n + 1 > MAX_RESULT_LOG_LINES || bytes + older > MAX_RESULT_LOG_BYTES,
                    "line {} would still fit",
                    first - 1
                );
            }
        }
    }

    #[test]
    fn cap_logs_never_keeps_a_line_older_than_a_cut_one() {
        let mid_char = "é".repeat(MAX_RESULT_LOG_BYTES / 2 + 1) + "a";
        let over = "z".repeat(MAX_RESULT_LOG_BYTES + 10);
        for (older, newest) in [("x", &mid_char), ("", &mid_char), ("", &over)] {
            let (kept, cut) = cap_logs(vec![older.to_string(), newest.clone()], false);
            assert_eq!(kept.len(), 1, "older {older:?} kept beside a cut line");
            assert!(newest.ends_with(&kept[0]));
            assert!(cut);
        }
    }

    /// The 1 MiB result routines, each over outcomes sized around the limit.
    mod limits {
        use super::*;
        use gecko_runtime::{FailureKind, PlaybookSummary, PlaybookTimeout};
        use serde_json::json;

        /// A result's JSON body and its text length: the structured content, or the
        /// text content of an error.
        fn body(r: &CallToolResult) -> (Value, usize) {
            match &r.structured_content {
                Some(v) => (v.clone(), serde_json::to_string(v).unwrap().len()),
                None => {
                    let raw = &r.content[0].as_text().expect("text content").text;
                    (serde_json::from_str(raw).expect("valid JSON"), raw.len())
                }
            }
        }

        /// A successful result's body, within the limit.
        fn fitted(r: &CallToolResult) -> std::result::Result<Value, TestCaseError> {
            prop_assert_ne!(r.is_error, Some(true), "{:?}", r.content);
            let (v, len) = body(r);
            prop_assert!(len <= MAX_RESULT_BYTES, "{} bytes", len);
            Ok(v)
        }

        /// How many items of `item_len` bytes bring a result near the limit: within
        /// 64 KiB of it most of the time, sometimes far below.
        fn count_near(item_len: usize, delta: i64) -> usize {
            ((MAX_RESULT_BYTES as i64 + delta).max(0) as usize) / item_len.max(1)
        }

        /// Room a cut may leave unused: a note's count shrinking by a digit, a comma,
        /// a cursor's length.
        const SLACK: usize = 64;

        /// A cut that dropped `next_len` bytes' worth of item was needed: keeping it
        /// would have broken the limit.
        fn needed(len: usize, next_len: usize) -> bool {
            len + next_len + SLACK > MAX_RESULT_BYTES
        }

        fn delta() -> impl Strategy<Value = i64> {
            prop_oneof![5 => -65_536i64..65_536, 1 => Just(-1_000_000i64)]
        }

        /// A short escape-heavy unit, never empty.
        fn unit() -> impl Strategy<Value = String> {
            escape_heavy_string(8).prop_filter("non-empty", |s| !s.is_empty())
        }

        fn strs(v: &Value) -> Vec<String> {
            v.as_array()
                .map(|a| a.iter().map(|x| x.as_str().unwrap().to_string()).collect())
                .unwrap_or_default()
        }

        fn notes(v: &Value) -> Vec<String> {
            strs(&v["notes"])
        }

        proptest! {
            #![proptest_config(crate::prop::prop_config(4))]

            #[test]
            fn a_committed_rests_on_reply_fits_the_limit(
                unit in unit(),
                rep in 1usize..=40,
                delta in delta(),
            ) {
                let edge = |i: usize| gecko_runtime::RestsOnEdge {
                    edge_id: format!("mem/edge/{i}"),
                    assumption: format!("mem/bel/{i}-{}", unit.repeat(rep)),
                };
                let item = serde_json::to_string(&edge(0)).unwrap().len() + 1;
                let n = count_near(item, delta);
                let r = written_result(&gecko_runtime::RestsOnOutcome {
                    database: "d".into(),
                    actor: "a".into(),
                    run_id: "r".into(),
                    resting: "mem/bel/x".into(),
                    edges: (0..n).map(edge).collect(),
                });
                let v = fitted(&r)?;
                let kept = v["edges"].as_array().unwrap();
                for (i, row) in kept.iter().enumerate() {
                    prop_assert_eq!(&row["edge_id"], &json!(format!("mem/edge/{i}")));
                }
                match v.get("edges_truncated") {
                    Some(_) => {
                        prop_assert_eq!(&v["edges_total"], &json!(n));
                        prop_assert!(kept.len() < n);
                        prop_assert!(notes(&v)[0].contains("the write committed"), "{:?}", notes(&v));
                        // The next edge's id may be a few digits longer than the first's.
                        prop_assert!(needed(body(&r).1, item + 16), "over-cut at {}", body(&r).1);
                    }
                    None => {
                        prop_assert_eq!(kept.len(), n);
                        prop_assert!(v.get("notes").is_none());
                    }
                }
            }

            #[test]
            fn an_unread_undermined_error_is_cut_to_the_head_that_fits(
                unit in unit(),
                over in 0i64..65_536,
            ) {
                let error = unit.repeat(count_near(escaped_len(&unit), over));
                let r = written_result(&gecko_runtime::EndOutcome {
                    database: "d".into(),
                    actor: "a".into(),
                    run_id: "r".into(),
                    id: "mem/bel/x".into(),
                    edge_id: "mem/edge/e".into(),
                    successor: None,
                    effective_at: None,
                    undermined: gecko_runtime::UnderminedList {
                        undermined: None,
                        undermined_more: false,
                        undermined_error: Some(error.clone()),
                    },
                });
                let v = fitted(&r)?;
                let (_, len) = body(&r);
                let got = v["undermined_error"].as_str().unwrap();
                prop_assert!(error.starts_with(got));
                if got.len() < error.len() {
                    let next = error[got.len()..].chars().next().unwrap();
                    prop_assert!(needed(len, escaped_char_len(next)), "over-cut at {}", len);
                }
            }
        }

        proptest! {
            #![proptest_config(crate::prop::prop_config(6))]

            #[test]
            fn blast_radius_result_fits_the_limit(unit in unit(), rep in 1usize..=200, delta in delta()) {
                let text = unit.repeat(rep);
                let dependent = |i: usize| gecko_runtime::BlastDependent {
                    id: format!("mem/bel/{i}"),
                    text: Some(text.clone()),
                    method: gecko_runtime::Method::LlmSynthesis,
                    entrenchment: gecko_runtime::Tier::Llm,
                    visibility: gecko_runtime::Audience::Team,
                    owners: vec!["a".into()],
                };
                let item = serde_json::to_string(&dependent(0)).unwrap().len() + 1;
                let n = count_near(item, delta);
                let preview = BlastRadiusPreview {
                    database: "d".into(),
                    actor: "a".into(),
                    preview: gecko_runtime::BlastPreviewView {
                        target: gecko_runtime::BlastTarget {
                            id: "mem/bel/t".into(),
                            state: gecko_runtime::BeliefState::Asserted,
                            holds_now: true,
                            method: gecko_runtime::Method::LlmSynthesis,
                    entrenchment: gecko_runtime::Tier::Llm,
                        },
                        dependents: (0..n).map(dependent).collect(),
                        dependents_total: n as u64,
                        truncated: false,
                    },
                };
                let r = blast_radius_result(preview);
                let v = fitted(&r)?;
                let kept: Vec<String> = v["dependents"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|d| d["id"].as_str().unwrap().to_string())
                    .collect();
                let want: Vec<String> = (0..kept.len()).map(|i| format!("mem/bel/{i}")).collect();
                prop_assert_eq!(&kept, &want);
                match v["truncated"].as_bool() {
                    Some(true) => {
                        prop_assert_eq!(&v["dependents_total"], &json!(n));
                        prop_assert!(kept.len() < n);
                        prop_assert!(needed(body(&r).1, item), "over-cut at {}", body(&r).1);
                        prop_assert_eq!(
                            &notes(&v),
                            &vec![format!("{} dependents were left out to fit the {MAX_RESULT_BYTES}-byte result limit", n - kept.len())]
                        );
                    }
                    _ => {
                        prop_assert_eq!(kept.len(), n);
                        prop_assert!(v.get("notes").is_none());
                    }
                }
            }

            #[test]
            fn playbooks_result_fits_the_limit(
                unit in unit(),
                rep in 1usize..=4096,
                delta in delta(),
                had_more in any::<bool>(),
                huge in prop_oneof![2 => Just(false), 1 => Just(true)],
                over in 0i64..65_536,
            ) {
                // A huge first row has its description cut; otherwise rows are dropped.
                let rep = if huge { count_near(escaped_len(&unit), over) } else { rep };
                let row = |i: usize| PlaybookSummary {
                    concept_id: format!("playbooks/p{i}"),
                    title: None,
                    description: Some(unit.repeat(rep)),
                    okf_status: None,
                    superseded_by: vec![],
                    stale_after: None,
                    is_stale: false,
                    bundles: vec![],
                    scopes: vec![],
                    timeout: PlaybookTimeout::Default,
                };
                let item = serde_json::to_string(&row(0)).unwrap().len() + 1;
                let n = count_near(item, delta).max(1);
                let playbooks: Vec<PlaybookSummary> = (0..n).map(row).collect();
                let outcome = PlaybookListOutcome {
                    database: "db".into(),
                    next_cursor: had_more.then(|| playbooks[n - 1].concept_id.clone()),
                    playbooks,
                    has_more: had_more,
                };
                let input = outcome.clone();
                let r = playbooks_result(outcome);
                let v = fitted(&r)?;
                let rows = v["playbooks"].as_array().unwrap();
                let k = rows.len();
                prop_assert!(k >= 1);
                for (i, r) in rows.iter().enumerate() {
                    prop_assert_eq!(r["concept_id"].as_str().unwrap(), &input.playbooks[i].concept_id);
                }
                let notes = notes(&v);
                let description_cut = notes.iter().any(|n| n.starts_with("the description of"));
                let first = rows[0]["description"].as_str().unwrap();
                let original = input.playbooks[0].description.as_deref().unwrap();
                prop_assert!(original.starts_with(first));
                prop_assert_eq!(description_cut, first.len() < original.len());
                let (_, len) = body(&r);
                if description_cut {
                    prop_assert_eq!(k, 1);
                    let next = original[first.len()..].chars().next().unwrap();
                    // The cut reserves room for a page note and a cursor it may not
                    // emit, so it may stop short by those as well.
                    let reserved = json_item_len(&page_cut(n))
                        + escaped_len(&input.playbooks[0].concept_id)
                        + "true".len();
                    prop_assert!(
                        needed(len, escaped_char_len(next) + reserved),
                        "over-cut at {}",
                        len
                    );
                }
                if k < n {
                    prop_assert_eq!(&v["has_more"], &json!(true));
                    prop_assert_eq!(v["next_cursor"].as_str(), Some(input.playbooks[k - 1].concept_id.as_str()));
                    let page_cut = format!("{} playbook", n - k);
                    prop_assert!(notes.iter().any(|x| x.starts_with(&page_cut)), "{:?}", notes);
                    prop_assert!(needed(len, item), "over-cut at {}", len);
                } else {
                    prop_assert_eq!(&v["has_more"], &json!(had_more));
                    prop_assert_eq!(v["next_cursor"].as_str(), input.next_cursor.as_deref());
                    prop_assert!(!notes.iter().any(|x| x.contains("left out")));
                }
            }

            #[test]
            fn playbook_result_fits_the_limit(unit in unit(), delta in delta()) {
                let text = unit.repeat(count_near(escaped_len(&unit), delta));
                let permissions = vec![gecko_runtime::PlaybookPermission {
                    scope: "mem:assert".into(),
                    allowed: false,
                    description: Some("Write a new belief".into()),
                    reason: None,
                    connection: None,
                    folder: None,
                    review: None,
                }];
                let detail = PlaybookDetail {
                    database: "db".into(),
                    permissions: permissions.clone(),
                    playbook: PlaybookSummary {
                        concept_id: "playbooks/a".into(),
                        title: None,
                        description: None,
                        okf_status: None,
                        superseded_by: vec![],
                        stale_after: None,
                        is_stale: false,
                        bundles: vec![],
                        scopes: vec![],
                        timeout: PlaybookTimeout::Default,
                    },
                    program: Some("1".into()),
                    body: Some(text.clone()),
                };
                let r = playbook_result(detail);
                let v = fitted(&r)?;
                prop_assert_eq!(&v["permissions"], &json!(permissions));
                let got = v["body"].as_str().unwrap();
                prop_assert!(text.starts_with(got));
                let cut = got.len() < text.len();
                prop_assert_eq!(v.get("body_truncated").is_some(), cut);
                prop_assert_eq!(v.get("notes").is_some(), cut);
                if cut {
                    let next = text[got.len()..].chars().next().unwrap();
                    prop_assert!(needed(body(&r).1, escaped_char_len(next)));
                }
            }

            #[test]
            fn sync_result_fits_the_limit(unit in unit(), rep in 1usize..=500, delta in delta()) {
                let warning = |i: usize| format!("w{i} {}", unit.repeat(rep));
                let n = count_near(escaped_len(&warning(0)) + 3, delta);
                let warnings: Vec<String> = (0..n).map(warning).collect();
                let outcome = SyncOkfOutcome {
                    database: "d".into(),
                    bundle_name: "b".into(),
                    concepts_found: 1,
                    warnings: warnings.clone(),
                    result: gecko_runtime::SyncResult::default(),
                };
                let r = sync_result(outcome);
                let v = fitted(&r)?;
                let len = body(&r).1;
                prop_assert!(v.get("notes").is_none());
                let got = strs(&v["warnings"]);
                if got == warnings {
                    return Ok(());
                }
                let (last, kept) = got.split_last().expect("a cut keeps its left-out line");
                prop_assert_eq!(kept, &warnings[..kept.len()]);
                prop_assert_eq!(last, &left_out(n - kept.len(), "warnings"));
                prop_assert!(needed(len, escaped_len(&warnings[kept.len()]) + 3), "over-cut at {}", len);
            }

            #[test]
            fn run_result_fits_the_limit(
                unit in unit(),
                output_delta in delta(),
                message_delta in delta(),
                success in any::<bool>(),
            ) {
                let output = json!(unit.repeat(count_near(escaped_len(&unit), output_delta)));
                let message = unit.repeat(count_near(escaped_len(&unit), message_delta));
                let execution = if success {
                    ExecutionOutcome::succeeded(output.clone(), 3)
                } else {
                    ExecutionOutcome::failed(
                        ExecutionFailure { kind: FailureKind::Script, message: message.clone() },
                        output.clone(),
                        3,
                    )
                };
                let outcome = RunOutcome {
                    database: "d".into(),
                    run_id: "r1".into(),
                    actor: "a".into(),
                    concept_id: "playbooks/p".into(),
                    extensions: vec![],
                    execution: execution.with_logs(vec!["line".into()], false),
                    lifecycle: None,
                    revoked_scopes: vec![],
                };
                let r = run_result(outcome);
                prop_assert_eq!(r.is_error, Some(!success));
                let (v, len) = body(&r);
                prop_assert!(len <= MAX_RESULT_BYTES, "{} bytes", len);
                prop_assert_eq!(&v["run_id"], &json!("r1"), "an outcome, not a fallback: {}", v);
                let notes = notes(&v);
                let output_cut = v["execution"]["output"].is_null() && !output.is_null();
                if !output_cut {
                    prop_assert_eq!(&v["execution"]["output"], &output);
                }
                prop_assert_eq!(
                    output_cut,
                    notes.iter().any(|n| n.contains("`execution.output` was left out"))
                );
                if !success {
                    let got = v["execution"]["failure"]["message"].as_str().unwrap();
                    prop_assert!(message.starts_with(got));
                    prop_assert_eq!(
                        got.len() < message.len(),
                        notes.iter().any(|n| n.starts_with("failure message of"))
                    );
                    if got.len() < message.len() {
                        let next = message[got.len()..].chars().next().unwrap();
                        prop_assert!(needed(len, escaped_char_len(next)), "over-cut at {}", len);
                    }
                }
            }
        }

        proptest! {
            // Each case walks every class of details, so few cases cover them all.
            #![proptest_config(crate::prop::prop_config(3))]

            #[test]
            fn err_result_fits_the_limit(
                unit in unit(),
                rep in 1usize..=500,
                delta in delta(),
                gap in prop_oneof![0usize..=160, 0usize..=65_536],
            ) {
                let note = |i: usize| format!("n{i} {}", unit.repeat(rep));
                let n = count_near(escaped_len(&note(0)) + 3, delta);
                let notes_in: Vec<String> = (0..n).map(note).collect();
                let blob = |len: usize| json!({ "blob": unit.repeat(len / escaped_len(&unit)) });
                let envelope = |details: Option<Value>| ErrorEnvelope {
                    code: gecko_runtime::ErrorCode::InvalidInput,
                    field: Some("f".into()),
                    message: "bad".into(),
                    details,
                };
                // Details that leave the bare body `gap` bytes under the limit: near it,
                // and at times so near that the notes' left-out line no longer fits.
                let bare = |details| {
                    serde_json::to_string(&ErrorBody { error: envelope(details), notes: vec![] })
                        .unwrap()
                        .len()
                };
                let pad = MAX_RESULT_BYTES - gap - bare(Some(json!({ "blob": "" })));
                // No details, small ones, ones near the limit, and ones over it alone.
                for details in [
                    None,
                    Some(blob(64)),
                    Some(json!({ "blob": "a".repeat(pad) })),
                    Some(blob(MAX_RESULT_BYTES + 1024)),
                ] {
                    let envelope = envelope(details.clone());
                    let r = CallToolResult::error(vec![ContentBlock::text(error_text(
                        envelope.clone(),
                        notes_in.clone(),
                    ))]);
                    let (v, len) = body(&r);
                    prop_assert!(len <= MAX_RESULT_BYTES, "{} bytes", len);
                    prop_assert_eq!(&v["error"]["code"], &json!("INVALID_INPUT"), "{}", v["error"]);
                    let mut got = notes(&v);
                    // Details are left out exactly when the body cannot hold them with
                    // the caller's notes whole, nor with every one of them cut.
                    let len_with = |notes: Vec<String>| {
                        let body = ErrorBody { error: envelope.clone(), notes };
                        serde_json::to_string(&body).unwrap().len()
                    };
                    let all_cut = if n == 0 { vec![] } else { vec![left_out(n, "notes")] };
                    let least = len_with(notes_in.clone()).min(len_with(all_cut));
                    let dropped = v["error"].get("details").is_none() && details.is_some();
                    prop_assert_eq!(dropped, least > MAX_RESULT_BYTES, "least {}", least);
                    if dropped {
                        let size = details.as_ref().unwrap().to_string().len();
                        let first = got.remove(0);
                        let want = format!("error.details of {size} bytes were left out");
                        prop_assert!(first.starts_with(&want), "{}", first);
                    } else {
                        prop_assert_eq!(v["error"].get("details"), details.as_ref());
                    }
                    if got == notes_in {
                        continue;
                    }
                    let (last, kept) = got.split_last().expect("a cut keeps its left-out line");
                    prop_assert_eq!(kept, &notes_in[..kept.len()]);
                    prop_assert_eq!(last, &left_out(n - kept.len(), "notes"));
                    prop_assert!(needed(len, escaped_len(&notes_in[kept.len()]) + 3), "over-cut at {}", len);
                }
                // `err_result` is `error_text` over the error's own envelope.
                let err = RuntimeError::InvalidInput { field: "f".into(), message: "bad".into() };
                let r = err_result(&err, notes_in.clone());
                prop_assert_eq!(r.is_error, Some(true));
                let want = error_text(err.to_envelope(), notes_in);
                prop_assert_eq!(&r.content[0].as_text().unwrap().text, &want);
            }
        }

        #[cfg(feature = "cyber")]
        proptest! {
            #![proptest_config(crate::prop::prop_config(4))]

            #[test]
            fn listed_result_fits_the_limit(
                unit in unit(),
                rep in 1usize..=500,
                main_delta in delta(),
                secondary_delta in delta(),
            ) {
                let item = |i: usize, l: &str| format!("{l}{i} {}", unit.repeat(rep));
                let len = escaped_len(&item(0, "m")) + 3;
                let main: Vec<String> = (0..count_near(len, main_delta)).map(|i| item(i, "m")).collect();
                let secondary: Vec<String> =
                    (0..count_near(len, secondary_delta)).map(|i| item(i, "s")).collect();
                let value = json!({ "main": main, "secondary": secondary });
                let v = fitted(&listed_result(value, &["main", "secondary"]))?;
                let notes = notes(&v);
                let mut cut_any = false;
                for (name, input) in [("main", &main), ("secondary", &secondary)] {
                    let kept = strs(&v[name]);
                    prop_assert_eq!(&kept[..], &input[..kept.len()], "{}", name);
                    let note = left_out(input.len() - kept.len(), &format!("`{name}` entries"));
                    match v.get(format!("{name}_truncated")) {
                        Some(t) => {
                            cut_any = true;
                            prop_assert_eq!(t, &json!(true));
                            prop_assert_eq!(&v[format!("{name}_total")], &json!(input.len()));
                            prop_assert!(kept.len() < input.len(), "{}", name);
                            prop_assert!(notes.contains(&note), "{} {:?}", name, notes);
                        }
                        None => prop_assert_eq!(kept.len(), input.len(), "{}", name),
                    }
                }
                prop_assert_eq!(!notes.is_empty(), cut_any);
                // A small main list stays whole beside a secondary too big for the
                // limit alone; the secondary is cut first.
                let main_len: usize = main.iter().map(|m| escaped_len(m) + 3).sum();
                let secondary_len: usize = secondary.iter().map(|m| escaped_len(m) + 3).sum();
                if secondary_len > MAX_RESULT_BYTES && main_len + SLACK < MAX_RESULT_BYTES / 2 {
                    prop_assert!(v.get("main_truncated").is_none(), "main cut before secondary");
                }
            }

            #[test]
            fn listed_result_cuts_an_oversized_secondary_before_a_small_main(
                unit in unit(),
                main_items in 1usize..=20,
                over in 0i64..65_536,
            ) {
                let item = |i: usize, l: &str| format!("{l}{i} {}", unit.repeat(64));
                let len = escaped_len(&item(0, "m")) + 3;
                let main: Vec<String> = (0..main_items).map(|i| item(i, "m")).collect();
                let secondary: Vec<String> =
                    (0..count_near(len, over)).map(|i| item(i, "s")).collect();
                let value = json!({ "main": main, "secondary": secondary });
                let v = fitted(&listed_result(value, &["main", "secondary"]))?;
                prop_assert_eq!(strs(&v["main"]), main);
                prop_assert!(v.get("main_truncated").is_none());
                prop_assert_eq!(&v["secondary_truncated"], &json!(true));
            }
        }
    }
}
