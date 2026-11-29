//! Renders the runtime's progress events and outcomes as the text the CLI prints.

use gecko_engine::syncer::bundle::SyncResult;
use gecko_runtime::{
    BundleKind, DatabasesOutcome, DownReport, DownStatus, InitOutcome, ModelFetchOutcome,
    ModelFetchStatus, Observer, RuntimeEvent, SchemaInitOutcome, UpReport, UpStatus,
};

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
