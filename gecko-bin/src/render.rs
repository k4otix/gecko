//! Renders the runtime's progress events and outcomes as the text the CLI prints.

use gecko_runtime::{
    BundleKind, DatabasesOutcome, DownReport, DownStatus, InitOutcome, ModelFetchOutcome,
    ModelFetchStatus, Observer, QueryStreamItem, RunOutcome, RuntimeError, RuntimeEvent,
    SchemaInitOutcome, StatusOutcome, SyncResult, UpReport, UpStatus,
};
use indicatif::{ProgressBar, ProgressStyle};
use serde_json::Value as Json;
use std::borrow::Cow;
use std::sync::Mutex;

/// The progress bar of the model file downloading, drawn on stderr.
static MODEL_PROGRESS: Mutex<Option<ProgressBar>> = Mutex::new(None);

/// Moves the model download's progress bar to `received` of `total` bytes,
/// drawing it on the first call.
fn model_progress(received: u64, total: Option<u64>) {
    let mut slot = MODEL_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
    let bar = slot.get_or_insert_with(|| {
        let bar = ProgressBar::new(total.unwrap_or(0));
        bar.set_style(
            ProgressStyle::with_template(
                "{spinner} [{elapsed_precise}] [{bar:40}] {bytes}/{total_bytes} ({bytes_per_sec}, {eta})",
            )
            .unwrap_or_else(|_| ProgressStyle::default_bar())
            .progress_chars("=>-"),
        );
        bar
    });
    bar.set_position(received);
}

/// Removes the model download's progress bar, if one is drawn.
fn clear_model_progress() {
    let mut slot = MODEL_PROGRESS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(bar) = slot.take() {
        bar.finish_and_clear();
    }
}

/// Text an untrusted playbook wrote, made safe to print: every control character but
/// tab and newline is shown escaped (`\u{1b}`, `\r`), so the text cannot move the
/// cursor, restyle or retitle the terminal, or overwrite a line already printed.
fn terminal_safe(text: &str) -> Cow<'_, str> {
    let unsafe_char = |c: char| c.is_control() && c != '\t' && c != '\n';
    if !text.chars().any(unsafe_char) {
        return Cow::Borrowed(text);
    }
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        if unsafe_char(c) {
            safe.extend(c.escape_default());
        } else {
            safe.push(c);
        }
    }
    Cow::Owned(safe)
}

/// An [`Observer`] that prints each event as the CLI shows it: progress and
/// notices on stdout; index-cleanup warnings and a playbook's logs on stderr.
pub struct CliObserver;

impl Observer for CliObserver {
    fn event(&self, event: RuntimeEvent) {
        match event {
            RuntimeEvent::BringingUpTypeDb { version, address } => {
                println!("Bringing up orchestrated TypeDB {version} (endpoint {address})...");
            }
            RuntimeEvent::DownloadingTypeDb {
                version,
                archive,
                url,
            } => {
                println!(
                    "Downloading pinned TypeDB {version} → {}",
                    archive.display()
                );
                println!("  Source: {url}");
            }
            RuntimeEvent::ParsingBundle { kind, path } => {
                let what = match kind {
                    BundleKind::Okf => "bundle",
                    BundleKind::Stix => "STIX bundle",
                    BundleKind::Sensors => "sensor file",
                };
                println!("Parsing {what} at {}...", path.display());
            }
            RuntimeEvent::BundleConceptsFound {
                kind,
                count,
                bundle_name,
                database,
            } => {
                let what = match kind {
                    BundleKind::Okf => "concepts",
                    BundleKind::Stix => "STIX concepts",
                    BundleKind::Sensors => "sensors",
                };
                println!(
                    "Found {count} {what}. Syncing bundle '{bundle_name}' to database '{database}'..."
                );
            }
            RuntimeEvent::StixLinking {
                typed,
                requirements,
            } => {
                println!(
                    "Linking {typed} typed relations and {requirements} analytic requirements..."
                );
            }
            RuntimeEvent::BundleWarning { message } => println!("  warning: {message}"),
            RuntimeEvent::SyncCompleted { result } => print_sync_result(&result),
            RuntimeEvent::SensorNotice { message } => println!("  notice: {message}"),
            RuntimeEvent::FetchingModel {
                model_id,
                dest,
                mirror,
                source,
            } => {
                println!("Fetching model '{model_id}' → {}", dest.display());
                match mirror {
                    Some(src) => println!("Source (mirror): {src}"),
                    None => println!("Source: HuggingFace Hub ({source})"),
                }
            }
            RuntimeEvent::FetchingModelFile { filename, url } => {
                println!("Fetching {filename} ← {url}");
            }
            RuntimeEvent::ModelFileProgress {
                received, total, ..
            } => model_progress(received, total),
            RuntimeEvent::ModelFileVerified { filename } => {
                clear_model_progress();
                println!("  verified {filename} (sha256 ok)");
            }
            RuntimeEvent::ModelFileHashed { filename, sha256 } => {
                clear_model_progress();
                println!("  {filename} sha256: {sha256}");
            }
            RuntimeEvent::ModelFetchEnded => clear_model_progress(),
            RuntimeEvent::DatabaseDropped { database } => {
                println!("✓ Dropped database '{database}'");
            }
            RuntimeEvent::IndexRemoved { path } => {
                println!("✓ Removed index file {}", path.display());
            }
            RuntimeEvent::IndexWarning { message } => eprintln!("warning: {message}"),
            RuntimeEvent::ExecutingPlaybook { concept_id } => {
                println!("Executing playbook: {concept_id}");
            }
            RuntimeEvent::PlaybookResolved {
                concept_id,
                extensions,
                engine,
            } => {
                println!("Resolved to: {concept_id}");
                println!("Extensions loaded: {extensions:?}");
                println!("Running script using engine: {engine}...");
            }
            RuntimeEvent::PlaybookLog { line } => eprintln!("{}", terminal_safe(&line)),
            RuntimeEvent::PlaybookLogsTruncated { limit_bytes } => {
                eprintln!("… (logs truncated at {} MiB)", limit_bytes / (1024 * 1024));
            }
            _ => {}
        }
    }
}

fn print_sync_result(result: &SyncResult) {
    println!("✓ Sync complete!");
    println!("  Concepts inserted: {}", result.concepts_inserted);
    println!("  Concepts updated:  {}", result.concepts_updated);
    println!("  Concepts skipped:  {}", result.concepts_skipped);
    println!("  Concepts deleted:  {}", result.concepts_deleted);
    println!("  Concepts released: {}", result.concepts_released);
    println!("  Concepts retired:  {}", result.concepts_retired);
    println!("  Links attempted:    {}", result.links_attempted);
    println!("  Citations attempted: {}", result.citations_attempted);
    println!(
        "  Supersessions attempted: {}",
        result.supersessions_attempted
    );
}

/// Prints `value` as the one JSON document `--json` promises on stdout. A value
/// that cannot be serialized prints nothing and is an `INTERNAL` error for the
/// caller to report with [`json_error`].
pub fn json<T: serde::Serialize>(value: &T) -> Result<(), RuntimeError> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| RuntimeError::internal("failed to serialize the result as JSON", e))?;
    println!("{text}");
    Ok(())
}

/// The `{ "error": <envelope> }` document of a failure. The envelope is plain
/// strings, so it always serializes; a fixed document stands in if it ever did not.
fn error_document(err: &RuntimeError) -> String {
    serde_json::to_string_pretty(&serde_json::json!({ "error": err.to_envelope() })).unwrap_or_else(
        |_| {
            r#"{"error":{"code":"INTERNAL","message":"failed to serialize the error"}}"#.to_string()
        },
    )
}

/// Prints a failure as `{ "error": <envelope> }` on stdout.
pub fn json_error(err: &RuntimeError) {
    println!("{}", error_document(err));
}

pub fn init(outcome: &InitOutcome) {
    if outcome.created {
        println!("✓ Wrote default config to {}", outcome.path.display());
    } else {
        println!(
            "✓ {} already exists — leaving it untouched",
            outcome.path.display()
        );
    }
}

/// The process id of a report that started or stopped a server: `pid N`.
fn pid_label(pid: Option<u32>) -> String {
    pid.map_or_else(|| "pid unknown".to_string(), |pid| format!("pid {pid}"))
}

pub fn up(report: &UpReport) {
    let address = &report.address;
    match report.outcome {
        UpStatus::AlreadyRunning => {
            println!("✓ TypeDB already running at {address} — nothing to do.");
        }
        UpStatus::Started => println!(
            "✓ Started managed TypeDB ({}) at {address}, ready.",
            pid_label(report.pid)
        ),
        UpStatus::ExternalManaged => println!("{}", report.guidance.as_deref().unwrap_or("")),
    }
}

pub fn down(report: &DownReport) {
    match report.outcome {
        DownStatus::NotRunning => println!("No managed TypeDB is running — nothing to stop."),
        DownStatus::Stopped if report.graceful == Some(false) => println!(
            "✓ Stopped managed TypeDB ({}) — needed SIGKILL.",
            pid_label(report.pid)
        ),
        DownStatus::Stopped => println!("✓ Stopped managed TypeDB ({}).", pid_label(report.pid)),
        DownStatus::ExternalManaged => println!("{}", report.guidance.as_deref().unwrap_or("")),
    }
}

pub fn databases(outcome: &DatabasesOutcome) {
    if outcome.databases.is_empty() {
        println!("No databases.");
    }
    for name in &outcome.databases {
        println!("{name}");
    }
}

pub fn schema_init(outcome: &SchemaInitOutcome) {
    println!(
        "✓ Schema initialized in '{}' (core + {} extensions)",
        outcome.database,
        outcome.extensions.len()
    );
}

pub fn model_fetch(outcome: &ModelFetchOutcome) {
    match outcome.outcome {
        ModelFetchStatus::CacheHit => println!("✓ Already staged (cache hit) — nothing to do."),
        ModelFetchStatus::Downloaded => println!(
            "✓ Staged {} files to {}",
            outcome.files.len(),
            outcome.dest.display()
        ),
    }
}

pub fn status(outcome: &StatusOutcome) {
    if outcome.bundles.is_empty() {
        println!("No bundles synced yet.");
    }
    for bundle in &outcome.bundles {
        let path = bundle.path.as_deref().map_or(Json::Null, Json::from);
        let doc = serde_json::json!({ "name": bundle.name, "path": path });
        println!("{}", typedb_json(&doc));
    }
}

/// Prints one streamed query item: a row as `$col: concept` lines closed by `---`,
/// a document as one line of JSON, or the answer of a query with neither.
pub fn query_item(item: &QueryStreamItem) {
    match item {
        QueryStreamItem::Row(columns) => {
            for (col, concept) in columns {
                println!("${col}: {concept}");
            }
            println!("---");
        }
        QueryStreamItem::Document(doc) => println!("{}", typedb_json(doc)),
        QueryStreamItem::Ok(answer) => println!("{answer}"),
    }
}

pub fn run(outcome: &RunOutcome) {
    let execution = &outcome.execution;
    match execution.failure() {
        None => {
            println!("Execution successful!");
            println!("Output: {}", execution.output);
            println!("Duration: {} ms", execution.duration_ms);
        }
        Some(failure) => {
            println!("Execution failed!");
            println!("Error: {}", terminal_safe(&failure.message));
        }
    }
}

/// Writes JSON the way the TypeDB driver displays a fetched document: `", "`
/// between items, `": "` after a key, and a double always with a fractional part or
/// an exponent.
fn typedb_json(value: &Json) -> String {
    let mut out = String::new();
    write_typedb_json(value, &mut out);
    out
}

fn write_typedb_json(value: &Json, out: &mut String) {
    match value {
        Json::Object(map) => {
            out.push('{');
            for (i, (key, v)) in map.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                out.push_str(&Json::from(key.as_str()).to_string());
                out.push_str(": ");
                write_typedb_json(v, out);
            }
            out.push('}');
        }
        Json::Array(items) => {
            out.push('[');
            for (i, v) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_typedb_json(v, out);
            }
            out.push(']');
        }
        Json::Number(n) => match n.as_f64() {
            Some(f) if n.is_f64() => out.push_str(&format!("{f:?}")),
            _ => out.push_str(&n.to_string()),
        },
        other => out.push_str(&other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn guest_text_reaches_the_terminal_with_its_controls_escaped() {
        assert_eq!(
            terminal_safe("a\u{1b}[31mb\tc\u{9b}d\re\u{7f}"),
            "a\\u{1b}[31mb\tc\\u{9b}d\\re\\u{7f}"
        );
        assert_eq!(terminal_safe("one\ntwo"), "one\ntwo");
        assert_eq!(terminal_safe("plain ✓ text"), "plain ✓ text");
    }

    #[test]
    fn documents_print_in_the_typedb_driver_display_format() {
        let doc = json!({
            "name": "a \"q\" \\ \n",
            "n": 3,
            "x": 2.0,
            "big": 1e300,
            "list": [true, null, "s"],
            "nested": { "k": -1 },
            "empty": {},
        });
        assert_eq!(
            typedb_json(&doc),
            r#"{"big": 1e300, "empty": {}, "list": [true, null, "s"], "n": 3, "name": "a \"q\" \\ \n", "nested": {"k": -1}, "x": 2.0}"#
        );
    }

    #[test]
    fn an_unserializable_value_becomes_an_internal_error_document() {
        // A map keyed by a tuple has no JSON representation.
        let value = std::collections::HashMap::from([((1, 2), 3)]);
        let err = json(&value).expect_err("not serializable");
        assert!(matches!(err, RuntimeError::Internal { .. }), "{err:?}");
        let document = error_document(&err);
        let parsed: Json = serde_json::from_str(&document).expect("one JSON document");
        assert_eq!(parsed["error"]["code"], "INTERNAL", "{document}");
        assert!(json(&serde_json::json!({ "a": 1 })).is_ok());
    }
}
