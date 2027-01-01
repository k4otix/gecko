//! # gecko-bin
//!
//! The `gecko` command line over `gecko-runtime`.
//!
//! Parses CLI arguments, runs each command through a [`GeckoRuntime`] (which
//! assembles the core engine with the activated extensions), and renders its
//! outcome as human text or, with `--json`, as JSON.

mod render;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tracing::error;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

use gecko_runtime::config::{GeckoConfig, PathEnv};
use gecko_runtime::doctor::{self, DoctorCheck, DoctorOpts, DoctorReport, Status};
use gecko_runtime::logging::carries_no_payload;
use gecko_runtime::{
    ConnectionOpts, GeckoRuntime, NoopObserver, Observer, OwnerFiles, QueryOpts, RebuildOpts,
    RunOpts, RuntimeError, TlsMode,
};

use render::CliObserver;

#[derive(Parser)]
#[command(
    name = "gecko",
    about = "GECKO — Graph Execution of Contextual Knowledge Objects",
    version
)]
struct Cli {
    /// TypeDB server address. When unset, `[typedb] endpoint` in gecko.toml is
    /// used (default `localhost:1729`); passing `--address` overrides the config.
    #[arg(long, global = true)]
    address: Option<String>,

    /// TypeDB database name. Defaults to the bundle's declared name for
    /// `schema-init`/`sync`/`sync-stix`, otherwise "gecko"; `sync-sensors` and the
    /// commands for intelligence sources require it. One database per bundle by default; pass the same `--database` to sync
    /// several bundles into one.
    #[arg(long, global = true)]
    database: Option<String>,

    /// TypeDB username
    #[arg(long, default_value = "admin", global = true)]
    username: String,

    /// TypeDB password
    #[arg(
        long,
        env = "GECKO_TYPEDB_PASSWORD",
        hide_env_values = true,
        default_value = "password",
        global = true
    )]
    password: String,

    /// Enable TLS for TypeDB Cloud connections
    #[arg(long, global = true)]
    tls: bool,

    /// Path to CA certificate for TLS
    #[arg(long, global = true)]
    ca_cert: Option<PathBuf>,

    /// Path to the runtime extension-selection config
    #[arg(long, default_value = "gecko.toml", global = true)]
    config: PathBuf,

    /// Print the result as one JSON document on stdout instead of text. A failure
    /// prints `{"error": {...}}` on stdout and exits 1; `run` and `doctor` instead
    /// print their own document (the run outcome, the doctor report) when the
    /// playbook fails or a check fails, and exit 1 too.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Write a default gecko.toml if absent (idempotent; never clobbers an
    /// existing config).
    Init,

    /// Bring up TypeDB for the configured run mode. In `orchestrated` mode this
    /// ensures the pinned TypeDB is present, spawns it as a managed child, and
    /// waits for readiness (idempotent — a no-op if already running). In
    /// `compose`/`external` mode it prints the path to take (gecko manages
    /// nothing).
    Up,

    /// Tear down the managed TypeDB child started by `gecko up` (orchestrated
    /// mode only). A no-op if nothing is running; other modes print guidance.
    Down,

    /// Initialize the TypeDB schema (core + extensions)
    SchemaInit {
        /// Optional bundle directory; its bundle.json name selects the database
        bundle: Option<PathBuf>,

        /// Path to custom core schema file (default: embedded)
        #[arg(long)]
        schema: Option<PathBuf>,
    },

    /// Parse and sync an OKF bundle to TypeDB
    Sync {
        /// Path to the OKF bundle directory
        bundle_path: PathBuf,

        /// Say what the sync would add, change, remove or refuse, and write nothing. The
        /// database must exist and have the schema. A few refusals show only in a real sync
        #[arg(long)]
        check: bool,
    },

    #[cfg(feature = "cyber")]
    /// Parse and sync a STIX 2.1 bundle to TypeDB
    SyncStix {
        /// Path to the STIX bundle JSON file
        bundle_path: PathBuf,
        /// The bundle name to import under, default `stix-sync`. Several imports
        /// share a database when each has its own name and they pass the same
        /// `--database`; without `--database`, the database is named after the bundle.
        /// A re-import under the same name replaces the previous one; a record a
        /// belief edge references is retired rather than deleted. Imports that ship
        /// the same STIX objects, such as two ATT&CK domains, need separate databases.
        #[arg(long)]
        bundle_name: Option<String>,
    },

    #[cfg(feature = "cyber")]
    /// Sync a sensor file (the platforms you run and their sensors) into the ATT&CK
    /// database named by `--database`, which must already exist
    SyncSensors {
        /// Path to the sensor YAML file
        file: PathBuf,
        /// The bundle name to sync under, default `sensors`; its concepts are
        /// `<name>/environment` and `<name>/sensor/<sensor>`. Two sensor files in one
        /// database need two names. A re-sync under the same name replaces the
        /// previous one.
        #[arg(long)]
        bundle_name: Option<String>,
    },

    #[cfg(feature = "cyber")]
    /// Load one intelligence source, a STIX file such as a report or a MISP event, into the
    /// ATT&CK database named by `--database`, which must already exist
    SyncIntel {
        /// Path to the STIX JSON file
        file: PathBuf,
        /// The source's name: letters, digits, `.`, `_` and `-`. Loading under a name again
        /// replaces what that source said.
        #[arg(long)]
        source: String,
    },

    #[cfg(feature = "cyber")]
    /// List the intelligence sources of the database named by `--database`
    IntelSources,

    #[cfg(feature = "cyber")]
    /// Remove one intelligence source, with all it says, from the database named by
    /// `--database`
    RemoveIntel {
        /// The source's name
        source: String,
    },

    /// Run an ad-hoc TypeQL read query
    Query {
        /// The TypeQL query string
        query_str: String,

        /// The most rows or documents to return, at least 1. Without it the text
        /// output prints every item and `--json` returns at most 1,000.
        #[arg(long)]
        limit: Option<std::num::NonZeroUsize>,
    },

    /// Show synced bundles and concept counts
    Status,

    /// Execute a playbook concept in the sandbox
    Run {
        /// Concept ID of the playbook to execute
        concept_id: String,
        /// A JSON object the playbook reads as the frozen `gecko.args`
        #[arg(long)]
        args: Option<String>,
        /// Run it with your own authority: what it asserts is yours, and it may end what a
        /// person stated. It then uses no connection of the network and no folder. Without this
        /// a playbook runs as an agent, whoever starts it.
        #[arg(long)]
        as_human: bool,
    },

    /// Delete a TypeDB database by name
    Drop {
        /// Name of the database to delete
        database: String,
    },

    /// List all databases on the server
    Databases,

    /// Manage the embedding model runtime asset (fetch/stage).
    Model {
        #[command(subcommand)]
        command: ModelCommands,
    },

    /// Manage the belief embeddings semantic recall searches.
    Index {
        #[command(subcommand)]
        command: IndexCommands,
    },

    /// Report every precondition (config, cache, TypeDB, model, index, embedder)
    /// as ✓/⚠/✗ with a remediation for anything not-OK. Exits non-zero iff a hard
    /// precondition (a `✗`) fails — warnings do not fail it. Runs even with a
    /// broken/absent gecko.toml (that is reported as the `config` failure).
    Doctor {
        /// Suppress all output; only the exit code is meaningful (used by setup.sh).
        #[arg(long)]
        quiet: bool,

        /// Run only a single named check (clap validates against the known set).
        #[arg(long)]
        check: Option<DoctorCheckArg>,
    },
}

/// The `--check` values of `gecko doctor`, one per [`DoctorCheck`]; clap renders
/// each kebab-cased (`CacheDir` is `cache-dir`) and rejects any other name.
#[derive(Clone, Copy, clap::ValueEnum)]
enum DoctorCheckArg {
    Config,
    CacheDir,
    Typedb,
    Model,
    Index,
    Embedder,
    Connections,
    Folders,
}

impl From<DoctorCheckArg> for DoctorCheck {
    fn from(arg: DoctorCheckArg) -> Self {
        match arg {
            DoctorCheckArg::Config => DoctorCheck::Config,
            DoctorCheckArg::CacheDir => DoctorCheck::CacheDir,
            DoctorCheckArg::Typedb => DoctorCheck::Typedb,
            DoctorCheckArg::Model => DoctorCheck::Model,
            DoctorCheckArg::Index => DoctorCheck::Index,
            DoctorCheckArg::Embedder => DoctorCheck::Embedder,
            DoctorCheckArg::Connections => DoctorCheck::Connections,
            DoctorCheckArg::Folders => DoctorCheck::Folders,
        }
    }
}

#[derive(Subcommand)]
enum ModelCommands {
    /// Download (stage) the embedding model into the runtime cache. Compiled in
    /// every build (it needs no candle). Idempotent: a second run is a cache-hit
    /// no-op. Never a silent pull elsewhere — this is the explicit opt-in.
    Fetch {
        /// Model id `"<model>@<revision>"` to fetch (overrides `[semantic_index]
        /// model_id`).
        #[arg(long)]
        model: Option<String>,

        /// Destination directory (overrides the derived
        /// `cache_dir/models/<model_id>/` and `[semantic_index] model_path`).
        #[arg(long)]
        path: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum IndexCommands {
    /// Restore the embeddings of one database (`--database`, default "gecko"): embed
    /// each belief that holds, may hold later or was retracted by a person and whose
    /// embedding is missing or from another model than the configured one, and delete
    /// the embeddings of all other beliefs. Exits non-zero when any
    /// belief could not be embedded.
    Rebuild {
        /// Re-embed every belief that should have an embedding, whatever model produced its embedding.
        #[arg(long)]
        force: bool,

        /// Print the counts a rebuild would act on and write nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    // Initialize tracing on stderr, keeping stdout for command output. Parse the CLI
    // first so `gecko doctor --quiet` can pin the default log floor to `error`: the
    // TypeDB driver/router emit INFO on the doctor typedb check, and `--quiet`
    // promises only the exit code is meaningful (setup.sh depends on it), so their
    // INFO must not leak. An explicit RUST_LOG still wins for anyone who wants the
    // chatter back.
    let default_filter = match &cli.command {
        Commands::Doctor { quiet: true, .. } => "error",
        _ if cli.json => "warn",
        _ => "info",
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter)),
        )
        .finish()
        .with(filter_fn(carries_no_payload))
        .init();

    // `gecko doctor` owns its own exit code (FAILURE iff a hard precondition fails)
    // and must run even with a broken/absent gecko.toml — so it short-circuits
    // BEFORE run()'s strict config load + extension assembly.
    if let Commands::Doctor { quiet, check } = &cli.command {
        let report = doctor::run(&DoctorOpts {
            config_path: cli.config.clone(),
            conn: connection_opts(&cli),
            only: check.map(DoctorCheck::from),
        })
        .await;
        if let Err(err) = render_doctor(&report, cli.json, *quiet) {
            render::json_error(&err);
            return ExitCode::FAILURE;
        }
        return if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let json = cli.json;
    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            if json {
                render::json_error(&err);
            } else {
                error!("{err}");
            }
            ExitCode::FAILURE
        }
    }
}

/// Renders a doctor report: `--json` prints the report as `{ "ok", "checks" }`;
/// `--quiet` prints nothing (only the exit code is meaningful); otherwise aligned
/// `✓/⚠/✗ <name>  <detail>` lines with a remediation line for non-Ok checks.
fn render_doctor(report: &DoctorReport, json: bool, quiet: bool) -> Result<(), RuntimeError> {
    if quiet {
        return Ok(());
    }
    if json {
        return render::json(report);
    }
    let width = report
        .checks
        .iter()
        .map(|c| c.name.len())
        .max()
        .unwrap_or(0);
    for c in &report.checks {
        let sym = match c.status {
            Status::Ok => "✓",
            Status::Warn => "⚠",
            Status::Fail => "✗",
        };
        println!("{sym} {:<width$}  {}", c.name, c.detail, width = width);
        if c.status != Status::Ok
            && let Some(fix) = &c.fix
        {
            println!("  {:<width$}  → fix: {fix}", "", width = width);
        }
    }
    Ok(())
}

/// The `--database` of `command`, which has no bundle to name one.
#[cfg(feature = "cyber")]
fn required_db(database: &Option<String>, command: &str) -> Result<String, RuntimeError> {
    database.clone().ok_or_else(|| RuntimeError::InvalidInput {
        field: "database".to_string(),
        message: format!("{command} needs --database: the database holding the ATT&CK bundle"),
    })
}

/// Resolves the target database: an explicit `--database` wins; otherwise the
/// bundle's declared name (when there is a bundle context); otherwise "gecko".
fn resolve_db(explicit: &Option<String>, derived: Option<&str>) -> String {
    explicit
        .clone()
        .or_else(|| derived.map(str::to_string))
        .unwrap_or_else(|| "gecko".to_string())
}

/// Maps the `--tls` flag (and optional `--ca-cert`) to a [`TlsMode`].
fn tls_mode(tls: bool, ca_cert: Option<&Path>) -> TlsMode {
    if tls {
        TlsMode::Enabled {
            ca_cert: ca_cert.map(Path::to_path_buf),
        }
    } else {
        TlsMode::Disabled
    }
}

/// The connection settings the shared `--address`/`--username`/`--password`/`--tls`
/// flags select.
fn connection_opts(cli: &Cli) -> ConnectionOpts {
    ConnectionOpts {
        address: cli.address.clone(),
        username: cli.username.clone(),
        password: cli.password.clone(),
        tls: tls_mode(cli.tls, cli.ca_cert.as_deref()),
    }
}

/// Runs every command but `doctor`. A playbook that ran and failed exits non-zero
/// with its result already printed.
async fn run(cli: Cli) -> Result<ExitCode, RuntimeError> {
    // `gecko init` brings a gecko.toml into being, so it runs before the config is
    // loaded (no warning about the file it is about to write) and touches no server.
    if let Commands::Init = &cli.command {
        let outcome = gecko_runtime::init_config(&cli.config).await?;
        if cli.json {
            render::json(&outcome)?;
        } else {
            render::init(&outcome);
        }
        return Ok(ExitCode::SUCCESS);
    }

    // The config selects which registered extensions are activated (design §2: the
    // Assembler Pattern). The runtime assembles them only for the commands that use
    // them, so a typo in `[extensions] enabled` never fails server management or
    // read-only commands.
    let cfg = GeckoConfig::load(&cli.config)?;
    runtime_command(&cli, cfg).await
}

/// Runs a command through the runtime. Text mode reports progress to a
/// [`CliObserver`] as it happens and renders the final summary here; `--json` runs
/// silently and prints the outcome as one JSON document.
async fn runtime_command(cli: &Cli, cfg: GeckoConfig) -> Result<ExitCode, RuntimeError> {
    let observer: Arc<dyn Observer> = if cli.json {
        Arc::new(NoopObserver)
    } else {
        Arc::new(CliObserver)
    };
    let source = OwnerFiles::files(&cli.config, &PathEnv::from_process())
        .map_err(|e| RuntimeError::internal("finding gecko.toml", e))?;
    let rt = GeckoRuntime::builder(cfg, connection_opts(cli))
        .with_owner_files(source)
        .build()
        .with_observer(observer);
    let json = cli.json;
    match &cli.command {
        Commands::Up => {
            let report = rt.up().await?;
            if json {
                render::json(&report)?;
            } else {
                render::up(&report);
            }
        }
        Commands::Down => {
            let report = rt.down().await?;
            if json {
                render::json(&report)?;
            } else {
                render::down(&report);
            }
        }
        Commands::SchemaInit { bundle, schema } => {
            let derived = match bundle {
                Some(path) => Some(gecko_runtime::bundle_name(path).await?),
                None => None,
            };
            let db = rt.database(resolve_db(&cli.database, derived.as_deref()));
            let outcome = db.schema_init(schema.as_deref()).await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::schema_init(&outcome);
            }
        }
        Commands::Sync { bundle_path, check } => {
            let prepared = rt.prepare_okf_sync(bundle_path).await?;
            let database = resolve_db(&cli.database, Some(prepared.bundle_name()));
            let db = rt.database(database);
            if *check {
                let outcome = db.check_sync(prepared).await?;
                if json {
                    render::json(&outcome)?;
                } else {
                    render::sync_check(&outcome);
                }
            } else {
                let outcome = db.sync_prepared(prepared).await?;
                if json {
                    render::json(&outcome)?;
                }
            }
        }
        #[cfg(feature = "cyber")]
        Commands::SyncStix {
            bundle_path,
            bundle_name,
        } => {
            let derived = bundle_name
                .as_deref()
                .unwrap_or(gecko_runtime::STIX_DEFAULT_BUNDLE_NAME);
            let outcome = rt
                .database(resolve_db(&cli.database, Some(derived)))
                .sync_stix(bundle_path, bundle_name.as_deref())
                .await?;
            if json {
                render::json(&outcome)?;
            }
        }
        #[cfg(feature = "cyber")]
        Commands::SyncSensors { file, bundle_name } => {
            let database = required_db(&cli.database, "sync-sensors")?;
            let outcome = rt
                .database(database)
                .sync_sensors(file, bundle_name.as_deref())
                .await?;
            if json {
                render::json(&outcome)?;
            }
        }
        #[cfg(feature = "cyber")]
        Commands::SyncIntel { file, source } => {
            let db = rt.database(required_db(&cli.database, "sync-intel")?);
            let outcome = db.sync_intel(file, source).await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::sync_intel(&outcome);
            }
        }
        #[cfg(feature = "cyber")]
        Commands::IntelSources => {
            let db = rt.database(required_db(&cli.database, "intel-sources")?);
            let outcome = db.intel_sources().await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::intel_sources(&outcome);
            }
        }
        #[cfg(feature = "cyber")]
        Commands::RemoveIntel { source } => {
            let db = rt.database(required_db(&cli.database, "remove-intel")?);
            let outcome = db.remove_intel(source).await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::remove_intel(&outcome);
            }
        }
        Commands::Query { query_str, limit } => {
            let limit = limit.map(std::num::NonZeroUsize::get);
            let db = rt.database(resolve_db(&cli.database, None));
            if json {
                let opts = QueryOpts { limit };
                render::json(&db.query(query_str, opts).await?)?;
            } else {
                let summary = db
                    .query_stream(query_str, limit, |item| {
                        render::query_item(&item);
                        Ok(())
                    })
                    .await?;
                if summary.truncated {
                    eprintln!(
                        "warning: the query has more results; printed the first {}",
                        summary.count
                    );
                }
            }
        }
        Commands::Status => {
            let outcome = rt
                .database(resolve_db(&cli.database, None))
                .status()
                .await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::status(&outcome);
            }
        }
        Commands::Run {
            concept_id,
            args,
            as_human,
        } => {
            let args = args
                .as_deref()
                .map(gecko_runtime::parse_run_args)
                .transpose()?;
            let outcome = rt
                .database(resolve_db(&cli.database, None))
                .run_playbook(concept_id, RunOpts::cli(*as_human).with_args(args))
                .await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::run(&outcome);
            }
            if !outcome.execution.success() {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Drop { database } => {
            let outcome = rt.drop_database(database).await?;
            if json {
                render::json(&outcome)?;
            }
        }
        Commands::Databases => {
            let outcome = rt.databases().await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::databases(&outcome);
            }
        }
        Commands::Model {
            command: ModelCommands::Fetch { model, path },
        } => {
            let outcome = rt.model_fetch(model.as_deref(), path.as_deref()).await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::model_fetch(&outcome);
            }
        }
        Commands::Index {
            command: IndexCommands::Rebuild { force, dry_run },
        } => {
            let outcome = rt
                .database(resolve_db(&cli.database, None))
                .rebuild_embeddings(RebuildOpts {
                    force: *force,
                    dry_run: *dry_run,
                })
                .await?;
            if json {
                render::json(&outcome)?;
            } else {
                render::index_rebuild(&outcome);
            }
            if outcome.rebuilt.is_some_and(|r| r.failures > 0) {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Init | Commands::Doctor { .. } => {
            unreachable!("dispatched before the runtime commands")
        }
    }
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;
    use std::ffi::OsStr;

    #[test]
    fn password_arg_declares_env_and_hides_values() {
        let command = Cli::command();
        let password = command
            .get_arguments()
            .find(|a| a.get_id() == "password")
            .expect("a password argument");
        assert_eq!(
            password.get_env(),
            Some(OsStr::new("GECKO_TYPEDB_PASSWORD"))
        );
        assert!(password.is_hide_env_values_set());

        let cli = Cli::try_parse_from(["gecko", "--password", "flag", "status"]).unwrap();
        assert_eq!(cli.password, "flag");
    }
}
