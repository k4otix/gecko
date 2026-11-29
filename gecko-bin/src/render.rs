//! Renders the runtime's progress events and outcomes as the text the CLI prints.

use gecko_engine::syncer::bundle::SyncResult;
use gecko_runtime::{
    BundleKind, DatabasesOutcome, DownReport, DownStatus, InitOutcome, ModelFetchOutcome,
    ModelFetchStatus, Observer, QueryStreamItem, RunOutcome, RuntimeError, RuntimeEvent,
    SchemaInitOutcome, StatusOutcome, UpReport, UpStatus,
};
use serde_json::Value as Json;

/// An [`Observer`] that prints each event as the CLI shows it: progress and
/// notices on stdout, index-cleanup warnings on stderr.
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
            } => {
                println!("Fetching model '{model_id}' → {}", dest.display());
                match mirror {
                    Some(src) => println!("Source (mirror): {src}"),
                    None => println!(
                        "Source: HuggingFace Hub ({})",
                        gecko_semantic_index::fetch::DEFAULT_HF_BASE
                    ),
                }
            }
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

/// The pretty-printed JSON of `value`; when it cannot be serialized, the
/// `{ "error": … }` document of an `INTERNAL` failure.
fn encode_json<T: serde::Serialize>(value: &T) -> Result<String, String> {
    serde_json::to_string_pretty(value).map_err(|e| {
        let err = RuntimeError::internal("failed to serialize the result as JSON", e);
        serde_json::to_string_pretty(&serde_json::json!({ "error": err.to_envelope() }))
            .expect("an error envelope serializes")
    })
}

/// Prints `value` as the one JSON document `--json` promises on stdout. A value
/// that cannot be serialized is a failure: stdout carries an `INTERNAL` error
/// document and the process exits with status 1.
pub fn json<T: serde::Serialize>(value: &T) {
    match encode_json(value) {
        Ok(text) => println!("{text}"),
        Err(document) => {
            println!("{document}");
            std::process::exit(1);
        }
    }
}

/// Prints a failure as `{ "error": <envelope> }` on stdout.
pub fn json_error(err: &RuntimeError) {
    json(&serde_json::json!({ "error": err.to_envelope() }));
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
    match &execution.failure {
        None => {
            println!("Execution successful!");
            println!("Output: {}", execution.output);
            println!("Duration: {} ms", execution.duration_ms);
        }
        Some(failure) => {
            println!("Execution failed!");
            println!("Error: {}", failure.message);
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
        let document = encode_json(&value).expect_err("not serializable");
        let parsed: Json = serde_json::from_str(&document).expect("one JSON document");
        assert_eq!(parsed["error"]["code"], "INTERNAL", "{document}");
        assert_eq!(
            encode_json(&serde_json::json!({ "a": 1 })).unwrap(),
            "{\n  \"a\": 1\n}"
        );
    }
}
