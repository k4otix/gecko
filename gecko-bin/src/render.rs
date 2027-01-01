//! Renders the runtime's progress events and outcomes as the text the CLI prints.

use gecko_runtime::{
    BundleKind, CheckedConcept, DatabasesOutcome, DownReport, DownStatus, InitOutcome,
    ModelFetchOutcome, ModelFetchStatus, Observer, QueryStreamItem, RebuildOutcome, RunOutcome,
    RuntimeError, RuntimeEvent, SchemaInitOutcome, StatusOutcome, SyncCheckOutcome, SyncResult,
    UpReport, UpStatus,
};
#[cfg(feature = "cyber")]
use gecko_runtime::{
    IntelSourceRow, IntelSourcesOutcome, Listed, Marking, OnlyHere, RemoveIntelOutcome,
    SyncIntelOutcome,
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

/// Text from an untrusted playbook or file, made safe to print on one line: every control
/// character but tab is shown escaped (`\u{1b}`, `\r`, `\n`), so the text cannot move
/// the cursor, restyle or retitle the terminal, or forge or overwrite another line. So is
/// every character that changes the direction of the text, which could show it out of order.
fn terminal_safe(text: &str) -> Cow<'_, str> {
    let turns = |c: char| matches!(c, '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    let unsafe_char = |c: char| (c.is_control() && c != '\t') || turns(c);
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

/// Writes one line of a playbook's logs, made terminal-safe. A failed write (a closed
/// stderr) drops the line; the run goes on, and its outcome still prints.
fn write_log_line(out: &mut impl std::io::Write, line: &str) {
    let _ = writeln!(out, "{}", terminal_safe(line));
}

/// The line that ends a run's logs when some were dropped at either limit.
fn logs_truncated_notice(limit_bytes: usize, limit_lines: usize) -> String {
    const MIB: usize = 1024 * 1024;
    let bytes = if limit_bytes > 0 && limit_bytes.is_multiple_of(MIB) {
        format!("{} MiB", limit_bytes / MIB)
    } else {
        format!("{limit_bytes} bytes")
    };
    format!("… (logs truncated: a run keeps at most {bytes} and {limit_lines} lines)")
}

/// An [`Observer`] that prints each event as the CLI shows it: progress and
/// notices on stdout; a playbook's logs on stderr.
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
                    BundleKind::Intel => "intelligence source",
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
                    BundleKind::Intel => "records",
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
            RuntimeEvent::BundleWarning { message } => println!("{}", bundle_warning(&message)),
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
            RuntimeEvent::PlaybookLog { line } => {
                write_log_line(&mut std::io::stderr().lock(), &line);
            }
            RuntimeEvent::PlaybookLogsTruncated {
                limit_bytes,
                limit_lines,
            } => write_log_line(
                &mut std::io::stderr().lock(),
                &logs_truncated_notice(limit_bytes, limit_lines),
            ),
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

/// Prints what a sync would do. Its warnings were printed as they were found.
pub fn sync_check(outcome: &SyncCheckOutcome) {
    for line in sync_check_lines(outcome) {
        println!("{line}");
    }
}

fn sync_check_lines(outcome: &SyncCheckOutcome) -> Vec<String> {
    let mut lines = vec![format!(
        "A sync of bundle '{}' ({} concepts) to database '{}' would leave {} as they are",
        terminal_safe(&outcome.bundle_name),
        outcome.concepts_found,
        terminal_safe(&outcome.database),
        outcome.unchanged
    )];
    let ids = |concepts: &[CheckedConcept]| concepts.iter().map(|c| c.id.clone()).collect();
    for (what, ids) in [
        ("add", ids(&outcome.added)),
        ("change", ids(&outcome.updated)),
        ("delete", outcome.deleted.clone()),
        ("retire", outcome.retired.clone()),
        ("leave to another bundle", outcome.released.clone()),
    ] {
        if !ids.is_empty() {
            lines.push(format!("  and {what} {}:", ids.len()));
        }
        lines.extend(ids.iter().map(|id| format!("    {}", terminal_safe(id))));
    }
    lines.push("Nothing was written.".to_string());
    lines
}

fn bundle_warning(message: &str) -> String {
    format!("  warning: {}", terminal_safe(message))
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

pub fn index_rebuild(outcome: &RebuildOutcome) {
    let s = &outcome.status;
    println!(
        "Embeddings in '{}': {} missing, {} from another model, {} stale",
        terminal_safe(&outcome.database),
        s.missing,
        s.mismatched,
        s.stale
    );
    match &outcome.rebuilt {
        Some(r) => println!(
            "{} Rebuilt: {} re-embedded, {} pruned, {} failed",
            if r.failures == 0 { "✓" } else { "⚠" },
            r.reembedded,
            r.pruned,
            r.failures
        ),
        None => println!("Dry run: nothing written."),
    }
}

#[cfg(feature = "cyber")]
pub fn sync_intel(outcome: &SyncIntelOutcome) {
    for line in intel_summary(outcome) {
        println!("{line}");
    }
}

#[cfg(feature = "cyber")]
pub fn intel_sources(outcome: &IntelSourcesOutcome) {
    for line in intel_source_lines(outcome) {
        println!("{line}");
    }
}

#[cfg(feature = "cyber")]
pub fn remove_intel(outcome: &RemoveIntelOutcome) {
    println!(
        "✓ Removed '{}' from '{}'",
        outcome.source,
        terminal_safe(&outcome.database)
    );
    if outcome.retired {
        println!("A belief refers to it, so its name stays, retired.");
    }
}

/// What `sync-intel` prints: the counts, then what was left out or not recognised, then the
/// marking. The file's own text is made terminal-safe.
#[cfg(feature = "cyber")]
fn intel_summary(outcome: &SyncIntelOutcome) -> Vec<String> {
    let found = &outcome.recognised;
    let mut lines = vec![format!(
        "✓ Loaded '{}': {} records, {} statements and {} mentions from {} objects",
        outcome.source,
        outcome.records,
        outcome.statements,
        outcome.mentions,
        outcome.objects_found
    )];
    if !outcome.left_out.is_empty() {
        lines.push("Left out:".to_string());
        let counts = outcome.left_out.iter();
        lines.extend(counts.map(|(what, n)| format!("  {}: {n}", terminal_safe(what))));
    }
    let retired = Listed {
        count: found.retired_attack_ids,
        first: found
            .retired_first
            .iter()
            .map(|id| match &id.replaced_by {
                Some(live) => format!("{} (now {live})", id.attack_id),
                None => id.attack_id.clone(),
            })
            .collect(),
    };
    for (what, ids) in [
        (
            "ATT&CK ids that this ATT&CK does not have",
            &found.unknown_attack_ids,
        ),
        ("Retired ATT&CK ids", &retired),
        ("ATT&CK ids of an object of another kind", &found.other_kind),
        (
            "Named, but neither in the file nor in ATT&CK",
            &found.unmatched_stubs,
        ),
        ("Markings that could not be read", &outcome.unread_markings),
    ] {
        lines.extend(listed(what, ids));
    }
    let here = &found.only_here;
    if *here != OnlyHere::default() {
        lines.push(format!(
            "In no other source and not in ATT&CK: {} actors, {} campaigns, {} software, {} \
             techniques",
            here.actors, here.campaigns, here.software, here.techniques
        ));
    }
    lines.push(format!("Marking: {}", marking(outcome.marking)));
    lines
}

/// `what` with the first of `ids` and how many more there are, or `None` when there are none.
#[cfg(feature = "cyber")]
fn listed(what: &str, ids: &Listed) -> Option<String> {
    if ids.count == 0 {
        return None;
    }
    let first: Vec<Cow<'_, str>> = ids.first.iter().map(|id| terminal_safe(id)).collect();
    let more = match ids.count.saturating_sub(first.len()) {
        0 => String::new(),
        n => format!(" and {n} more"),
    };
    Some(format!(
        "{what} ({}): {}{more}",
        ids.count,
        first.join(", ")
    ))
}

/// A marking, and whether it restricts who may see the source.
#[cfg(feature = "cyber")]
fn marking(marking: Option<Marking>) -> String {
    match marking {
        None => "none".to_string(),
        Some(level @ (Marking::Unknown | Marking::AmberStrict | Marking::Red)) => {
            format!("{} (restricted)", level.as_str())
        }
        Some(level) => level.as_str().to_string(),
    }
}

/// One line for each source.
#[cfg(feature = "cyber")]
fn intel_source_lines(outcome: &IntelSourcesOutcome) -> Vec<String> {
    if outcome.sources.is_empty() {
        return vec!["No intelligence sources.".to_string()];
    }
    let line = |row: &IntelSourceRow| {
        if row.retired {
            return format!(
                "{}: removed; its name stays because a belief refers to it",
                row.name
            );
        }
        let at = row
            .imported_at
            .map_or("at an unknown time".to_string(), |at| {
                at.format("%Y-%m-%d %H:%M UTC").to_string()
            });
        format!(
            "{}: marking {}, loaded {at}, {} records, {} statements, {} mentions",
            row.name,
            marking(row.marking),
            row.records,
            row.statements,
            row.mentions
        )
    };
    outcome.sources.iter().map(line).collect()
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
    write_run_warning(&mut std::io::stderr().lock(), outcome);
    for line in run_summary(outcome) {
        println!("{line}");
    }
}

/// Writes the run's warnings, of its lifecycle and of the scopes that were off, when it
/// has them. A failed write (a closed stderr) drops one; the run's outcome still prints.
fn write_run_warning(out: &mut impl std::io::Write, outcome: &RunOutcome) {
    for warning in [run_warning(outcome), revoked_warning(outcome)]
        .into_iter()
        .flatten()
    {
        let _ = writeln!(out, "{warning}");
    }
}

/// The `warning:` line naming the declared scopes that were off, when there are any.
/// They come from a bundle, so each is made terminal-safe.
fn revoked_warning(outcome: &RunOutcome) -> Option<String> {
    let off: Vec<_> = outcome
        .revoked_scopes
        .iter()
        .map(|scope| terminal_safe(scope))
        .collect();
    (!off.is_empty()).then(|| {
        format!(
            "warning: {} ran with {} off",
            terminal_safe(&outcome.concept_id),
            off.join(", ")
        )
    })
}

/// The `warning:` line naming what the playbook's lifecycle reports: a status that
/// is not stable, the concepts that replace it, and when it went stale, each only
/// when it applies. Every value comes from a bundle, so each is made terminal-safe.
fn run_warning(outcome: &RunOutcome) -> Option<String> {
    let lifecycle = outcome.lifecycle.as_ref()?;
    let mut clauses = Vec::new();
    if let Some(status) = lifecycle.okf_status.as_deref().filter(|s| *s != "stable") {
        clauses.push(format!("is {}", terminal_safe(status)));
    }
    if !lifecycle.superseded_by.is_empty() {
        let by: Vec<String> = lifecycle
            .superseded_by
            .iter()
            .map(|id| terminal_safe(id).into_owned())
            .collect();
        clauses.push(format!("replaced by {}", by.join(", ")));
    }
    if lifecycle.is_stale {
        // A sync stores an unreadable `stale_after` as the Unix epoch, so that instant
        // names the unreadable value rather than a date the bundle wrote.
        clauses.push(match lifecycle.stale_after {
            Some(at) if at.timestamp() == 0 && at.timestamp_subsec_nanos() == 0 => {
                "is stale (its stale_after could not be read)".to_string()
            }
            Some(at) => format!("is stale since {}", at.format("%Y-%m-%dT%H:%M:%SZ")),
            None => "is stale".to_string(),
        });
    }
    if clauses.is_empty() {
        return None;
    }
    Some(format!(
        "warning: {} {}",
        terminal_safe(&outcome.concept_id),
        clauses.join("; ")
    ))
}

/// The lines that report a run. The playbook's output and error are untrusted, so
/// both are made terminal-safe.
fn run_summary(outcome: &RunOutcome) -> Vec<String> {
    let execution = &outcome.execution;
    match execution.failure() {
        None => vec![
            "Execution successful!".to_string(),
            format!("Output: {}", terminal_safe(&execution.output.to_string())),
            format!("Duration: {} ms", execution.duration_ms),
        ],
        Some(failure) => vec![
            "Execution failed!".to_string(),
            format!("Error: {}", terminal_safe(&failure.message)),
        ],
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
    use gecko_runtime::PlaybookLifecycle;
    use serde_json::json;

    /// catches: a list that is not shown, or a file's text that restyles the terminal.
    #[cfg(feature = "cyber")]
    #[test]
    fn a_loaded_source_says_what_was_not_kept() {
        let ids = |ids: &[&str], count: usize| Listed {
            count,
            first: ids.iter().map(|id| id.to_string()).collect(),
        };
        let retired = |id: &str, by: Option<&str>| gecko_runtime::RetiredId {
            attack_id: id.into(),
            replaced_by: by.map(String::from),
        };
        let mut outcome = SyncIntelOutcome {
            database: "db".into(),
            source: "a".into(),
            objects_found: 9,
            records: 6,
            statements: 1,
            mentions: 2,
            left_out: [
                ("misp-object".to_string(), 1),
                ("reference: x_ref".to_string(), 3),
            ]
            .into(),
            recognised: gecko_runtime::Recognised {
                unknown_attack_ids: ids(&["T9998", "T9999"], 22),
                retired_attack_ids: 2,
                retired_first: vec![retired("T1086", Some("T1059.001")), retired("T1212", None)],
                other_kind: ids(&["T1105"], 1),
                stubs_in_attack: 4,
                unmatched_stubs: ids(&["malware--1"], 1),
                only_here: OnlyHere {
                    actors: 1,
                    campaigns: 2,
                    software: 3,
                    techniques: 4,
                },
            },
            marking: Some(Marking::Unknown),
            unread_markings: ids(&["tlp:\u{1b}[31m"], 1),
            result: SyncResult::default(),
        };
        let first = "✓ Loaded 'a': 6 records, 1 statements and 2 mentions from 9 objects";
        assert_eq!(
            intel_summary(&outcome),
            [
                first,
                "Left out:",
                "  misp-object: 1",
                "  reference: x_ref: 3",
                "ATT&CK ids that this ATT&CK does not have (22): T9998, T9999 and 20 more",
                "Retired ATT&CK ids (2): T1086 (now T1059.001), T1212",
                "ATT&CK ids of an object of another kind (1): T1105",
                "Named, but neither in the file nor in ATT&CK (1): malware--1",
                "Markings that could not be read (1): tlp:\\u{1b}[31m",
                "In no other source and not in ATT&CK: 1 actors, 2 campaigns, 3 software, 4 \
                 techniques",
                "Marking: unknown (restricted)",
            ]
        );
        outcome.left_out.clear();
        outcome.recognised = gecko_runtime::Recognised::default();
        outcome.unread_markings = Listed::default();
        for (marking, shown) in [
            (None, "Marking: none"),
            (Some(Marking::Amber), "Marking: amber"),
            (
                Some(Marking::AmberStrict),
                "Marking: amber+strict (restricted)",
            ),
            (Some(Marking::Red), "Marking: red (restricted)"),
        ] {
            outcome.marking = marking;
            assert_eq!(intel_summary(&outcome), [first, shown]);
        }
    }

    /// catches: a removed source listed as one that says nothing.
    #[cfg(feature = "cyber")]
    #[test]
    fn a_source_is_one_line() {
        let row = IntelSourceRow {
            name: "a".into(),
            marking: Some(Marking::Red),
            imported_at: Some("2026-12-30T10:20:30Z".parse().unwrap()),
            records: 3,
            statements: 2,
            mentions: 1,
            retired: false,
        };
        let removed = IntelSourceRow {
            name: "b".into(),
            retired: true,
            ..row.clone()
        };
        let mut outcome = IntelSourcesOutcome {
            database: "db".into(),
            sources: vec![row, removed],
        };
        assert_eq!(
            intel_source_lines(&outcome),
            [
                "a: marking red (restricted), loaded 2026-12-30 10:20 UTC, 3 records, 2 statements, \
                 1 mentions",
                "b: removed; its name stays because a belief refers to it",
            ]
        );
        outcome.sources.clear();
        assert_eq!(intel_source_lines(&outcome), ["No intelligence sources."]);
    }

    #[test]
    fn the_truncation_notice_names_both_limits() {
        assert_eq!(
            logs_truncated_notice(1024 * 1024, 10_000),
            "… (logs truncated: a run keeps at most 1 MiB and 10000 lines)"
        );
        assert_eq!(
            logs_truncated_notice(1000, 5),
            "… (logs truncated: a run keeps at most 1000 bytes and 5 lines)"
        );
        assert_eq!(
            logs_truncated_notice(0, 5),
            "… (logs truncated: a run keeps at most 0 bytes and 5 lines)"
        );
    }

    fn outcome(execution: gecko_runtime::ExecutionOutcome) -> RunOutcome {
        RunOutcome {
            database: "d".into(),
            run_id: "r".into(),
            actor: "system".into(),
            concept_id: "playbooks/p".into(),
            extensions: vec![],
            execution,
            lifecycle: None,
            revoked_scopes: vec![],
        }
    }

    fn with_lifecycle(concept_id: &str, lifecycle: PlaybookLifecycle) -> RunOutcome {
        RunOutcome {
            concept_id: concept_id.into(),
            lifecycle: Some(lifecycle),
            ..outcome(gecko_runtime::ExecutionOutcome::succeeded(json!(null), 1))
        }
    }

    fn at(s: &str) -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::parse_from_rfc3339(s).unwrap().to_utc()
    }

    #[test]
    fn run_warning_names_only_what_triggered() {
        let deprecated = with_lifecycle(
            "playbooks/old",
            PlaybookLifecycle {
                okf_status: Some("deprecated".into()),
                superseded_by: vec!["playbooks/new".into()],
                stale_after: Some(at("2999-01-01T00:00:00Z")),
                is_stale: false,
            },
        );
        assert_eq!(
            run_warning(&deprecated).as_deref(),
            Some("warning: playbooks/old is deprecated; replaced by playbooks/new")
        );
        let stale = with_lifecycle(
            "playbooks/x",
            PlaybookLifecycle {
                okf_status: Some("stable".into()),
                superseded_by: vec![],
                stale_after: Some(at("2000-01-01T00:00:00Z")),
                is_stale: true,
            },
        );
        assert_eq!(
            run_warning(&stale).as_deref(),
            Some("warning: playbooks/x is stale since 2000-01-01T00:00:00Z")
        );
        assert_eq!(
            run_warning(&outcome(gecko_runtime::ExecutionOutcome::succeeded(
                json!(null),
                1
            ))),
            None
        );
    }

    #[test]
    fn run_warning_names_an_unreadable_stale_after_as_such() {
        let unreadable = with_lifecycle(
            "playbooks/x",
            PlaybookLifecycle {
                okf_status: None,
                superseded_by: vec![],
                stale_after: Some(at("1970-01-01T00:00:00Z")),
                is_stale: true,
            },
        );
        assert_eq!(
            run_warning(&unreadable).as_deref(),
            Some("warning: playbooks/x is stale (its stale_after could not be read)")
        );
    }

    #[test]
    fn run_warning_tells_the_sentinel_from_an_instant_in_its_second() {
        let half = with_lifecycle(
            "playbooks/x",
            PlaybookLifecycle {
                okf_status: None,
                superseded_by: vec![],
                stale_after: Some(at("1970-01-01T00:00:00.500Z")),
                is_stale: true,
            },
        );
        assert_eq!(
            run_warning(&half).as_deref(),
            Some("warning: playbooks/x is stale since 1970-01-01T00:00:00Z")
        );
        let undated = with_lifecycle(
            "playbooks/x",
            PlaybookLifecycle {
                okf_status: None,
                superseded_by: vec![],
                stale_after: None,
                is_stale: true,
            },
        );
        assert_eq!(
            run_warning(&undated).as_deref(),
            Some("warning: playbooks/x is stale")
        );
    }

    /// catches: a run that did less than it says, in silence.
    #[test]
    fn a_run_warns_of_the_scopes_that_were_off() {
        let run = |scopes: &[&str]| RunOutcome {
            revoked_scopes: scopes.iter().map(|s| s.to_string()).collect(),
            ..outcome(gecko_runtime::ExecutionOutcome::succeeded(json!(null), 1))
        };
        for (scopes, warning) in [
            (&["mem:end"][..], "ran with mem:end off"),
            (
                &["mem:assert", "mem:end"],
                "ran with mem:assert, mem:end off",
            ),
            (&["mem:a\u{1b}[31m"], "ran with mem:a\\u{1b}[31m off"),
        ] {
            assert_eq!(
                revoked_warning(&run(scopes)),
                Some(format!("warning: playbooks/p {warning}"))
            );
        }
        assert_eq!(revoked_warning(&run(&[])), None);
    }

    #[test]
    fn a_run_warning_to_a_closed_stderr_is_dropped_without_a_panic() {
        let stale = with_lifecycle(
            "playbooks/x",
            PlaybookLifecycle {
                okf_status: Some("deprecated".into()),
                superseded_by: vec![],
                stale_after: None,
                is_stale: false,
            },
        );
        write_run_warning(&mut Closed, &stale);
        let mut open = Vec::new();
        write_run_warning(&mut open, &stale);
        assert_eq!(open, b"warning: playbooks/x is deprecated\n");
    }

    /// catches: a file's name that forges a line of the check or of a sync's warnings.
    #[test]
    fn a_bundles_names_cannot_forge_a_line() {
        let odd = || "a\nNothing was written.\u{1b}[8m".to_string();
        let outcome = SyncCheckOutcome {
            database: odd(),
            bundle_name: odd(),
            concepts_found: 1,
            warnings: vec![],
            added: vec![CheckedConcept {
                id: odd(),
                concept_type: "concept".to_string(),
                program: None,
            }],
            updated: vec![],
            deleted: vec![odd()],
            retired: vec![],
            released: vec![],
            unchanged: 0,
        };
        let mut lines = sync_check_lines(&outcome);
        assert_eq!(lines.len(), 6, "{lines:?}");
        lines.push(bundle_warning(&odd()));
        for line in lines {
            assert!(!line.contains(['\n', '\u{1b}']), "{line:?}");
        }
    }

    #[test]
    fn run_warning_is_terminal_safe() {
        let forged = with_lifecycle(
            "p\u{1b}]0;x",
            PlaybookLifecycle {
                okf_status: Some("dep\u{1b}[31m".into()),
                superseded_by: vec!["a\nb".into()],
                stale_after: None,
                is_stale: false,
            },
        );
        let line = run_warning(&forged).expect("a warning");
        assert!(!line.contains('\u{1b}') && !line.contains('\n'), "{line:?}");
    }

    #[test]
    fn a_run_summary_escapes_the_guests_output_and_error() {
        let ok = outcome(gecko_runtime::ExecutionOutcome::succeeded(
            json!({"s": "a\u{9b}31m\u{7f}"}),
            3,
        ));
        assert_eq!(
            run_summary(&ok),
            [
                "Execution successful!",
                r#"Output: {"s":"a\u{9b}31m\u{7f}"}"#,
                "Duration: 3 ms",
            ]
        );
        let forged = outcome(gecko_runtime::ExecutionOutcome::failed(
            gecko_runtime::ExecutionFailure {
                kind: gecko_runtime::FailureKind::Script,
                message: "x\nExecution successful!".into(),
            },
            Json::Null,
            1,
        ));
        assert_eq!(
            run_summary(&forged),
            ["Execution failed!", "Error: x\\nExecution successful!"]
        );
    }

    /// A writer whose every write fails, as a closed stderr does.
    struct Closed;

    impl std::io::Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    #[test]
    fn a_log_line_to_a_closed_stderr_is_dropped_without_a_panic() {
        write_log_line(&mut Closed, "line");
        let mut open = Vec::new();
        write_log_line(&mut open, "a\u{1b}b");
        assert_eq!(open, b"a\\u{1b}b\n");
    }

    #[test]
    fn guest_text_reaches_the_terminal_with_its_controls_escaped() {
        // A character that turns the text around would hide what a line says.
        assert_eq!(
            terminal_safe("a\u{202e}b\u{2066}c\u{200f}d\u{61c}e\u{200d}f"),
            "a\\u{202e}b\\u{2066}c\\u{200f}d\\u{61c}e\u{200d}f"
        );
        assert_eq!(
            terminal_safe("a\u{1b}[31mb\tc\u{9b}d\re\u{7f}"),
            "a\\u{1b}[31mb\tc\\u{9b}d\\re\\u{7f}"
        );
        assert_eq!(terminal_safe("one\ntwo"), "one\\ntwo");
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
