//! # gecko-bin
//!
//! The Assembler executable for the GECKO framework.
//!
//! Parses CLI arguments, instantiates the core engine, wires extension structs
//! (cyber-gecko, mem-gecko), and dispatches to the appropriate handler.
//! This is the only crate that depends on both gecko-engine AND extensions (design §2).

mod render;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, Subcommand};
use tracing::error;
use tracing_subscriber::EnvFilter;

use gecko_engine::db::router::TlsMode;

use gecko_runtime::config::GeckoConfig;
use gecko_runtime::doctor::{self, DoctorCheck, DoctorOpts, DoctorReport, Status};
use gecko_runtime::{ConnectionOpts, GeckoRuntime, RuntimeError};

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
    /// `schema-init`/`sync`/`sync-stix`, otherwise "gecko"; `sync-sensors` requires
    /// it. One database per bundle by default; pass the same `--database` to sync
    /// several bundles into one.
    #[arg(long, global = true)]
    database: Option<String>,

    /// TypeDB username
    #[arg(long, default_value = "admin", global = true)]
    username: String,

    /// TypeDB password
    #[arg(long, default_value = "password", global = true)]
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

    /// Run an ad-hoc TypeQL read query
    Query {
        /// The TypeQL query string
        query_str: String,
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

    /// Report every precondition (config, cache, TypeDB, model, index, embedder)
    /// as ✓/⚠/✗ with a remediation for anything not-OK. Exits non-zero iff a hard
    /// precondition (a `✗`) fails — warnings do not fail it. Runs even with a
    /// broken/absent gecko.toml (that is reported as the `config` failure).
    Doctor {
        /// Emit the results as JSON (for machine consumption).
        #[arg(long)]
        json: bool,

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
        _ => "info",
    };
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter)),
        )
        .init();

    // `gecko doctor` owns its own exit code (FAILURE iff a hard precondition fails)
    // and must run even with a broken/absent gecko.toml — so it short-circuits
    // BEFORE run()'s strict config load + extension assembly.
    if let Commands::Doctor { json, quiet, check } = &cli.command {
        let report = doctor::run(&DoctorOpts {
            config_path: cli.config.clone(),
            address_override: cli.address.clone(),
            username: cli.username.clone(),
            password: cli.password.clone(),
            tls: tls_mode(cli.tls, cli.ca_cert.as_deref()),
            only: check.map(DoctorCheck::from),
        })
        .await;
        render_doctor(&report, *json, *quiet);
        return if report.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    match run(cli).await {
        Ok(code) => code,
        Err(err) => {
            error!("{err}");
            ExitCode::FAILURE
        }
    }
}

/// Renders a doctor report: `--json` prints the report as `{ "ok", "checks" }`;
/// `--quiet` prints nothing (only the exit code is meaningful); otherwise aligned
/// `✓/⚠/✗ <name>  <detail>` lines with a remediation line for non-Ok checks.
fn render_doctor(report: &DoctorReport, json: bool, quiet: bool) {
    if quiet {
        return;
    }
    if json {
        match serde_json::to_string_pretty(report) {
            Ok(s) => println!("{s}"),
            Err(e) => eprintln!("failed to serialize doctor results: {e}"),
        }
        return;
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
}

/// Resolves the target database: an explicit `--database` wins; otherwise the
/// bundle's declared name (when there is a bundle context); otherwise "gecko".
fn resolve_db(explicit: &Option<String>, derived: Option<&str>) -> String {
    explicit
        .clone()
        .or_else(|| derived.map(str::to_string))
        .unwrap_or_else(|| "gecko".to_string())
}

/// Maps the `--tls` flag (and optional `--ca-cert`) to a [`TlsMode`]. Shared by the
/// runtime's connection settings and `gecko doctor`'s typedb check so both connect
/// with the same TLS posture.
pub(crate) fn tls_mode(tls: bool, ca_cert: Option<&Path>) -> TlsMode {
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
        render::init(&outcome);
        return Ok(ExitCode::SUCCESS);
    }

    // The config selects which registered extensions are activated (design §2: the
    // Assembler Pattern). The runtime assembles them only for the commands that use
    // them, so a typo in `[extensions] enabled` never fails server management or
    // read-only commands.
    let cfg = GeckoConfig::load(&cli.config)?;
    runtime_command(&cli, cfg).await
}

/// Runs a command through the runtime, which reports progress to a [`CliObserver`]
/// as it happens; the final summary is rendered here.
async fn runtime_command(cli: &Cli, cfg: GeckoConfig) -> Result<ExitCode, RuntimeError> {
    let rt = GeckoRuntime::new(cfg, connection_opts(cli)).with_observer(Arc::new(CliObserver));
    match &cli.command {
        Commands::Up => render::up(&rt.up().await?),
        Commands::Down => render::down(&rt.down().await?),
        Commands::SchemaInit { bundle, schema } => {
            let derived = match bundle {
                Some(path) => Some(gecko_runtime::bundle_name(path).await?),
                None => None,
            };
            let db = rt.database(resolve_db(&cli.database, derived.as_deref()));
            render::schema_init(&db.schema_init(schema.as_deref()).await?);
        }
        Commands::Sync { bundle_path } => {
            let prepared = rt.prepare_okf_sync(bundle_path).await?;
            let database = resolve_db(&cli.database, Some(prepared.bundle_name()));
            rt.database(database).sync_prepared(prepared).await?;
        }
        #[cfg(feature = "cyber")]
        Commands::SyncStix {
            bundle_path,
            bundle_name,
        } => {
            let derived = bundle_name
                .as_deref()
                .unwrap_or(gecko_runtime::STIX_DEFAULT_BUNDLE_NAME);
            rt.database(resolve_db(&cli.database, Some(derived)))
                .sync_stix(bundle_path, bundle_name.as_deref())
                .await?;
        }
        #[cfg(feature = "cyber")]
        Commands::SyncSensors { file, bundle_name } => {
            let database = cli
                .database
                .clone()
                .ok_or_else(|| RuntimeError::InvalidInput {
                    field: "database".to_string(),
                    message: "sync-sensors needs --database: the database holding the ATT&CK \
                              bundle"
                        .to_string(),
                })?;
            rt.database(database)
                .sync_sensors(file, bundle_name.as_deref())
                .await?;
        }
        Commands::Query { query_str } => {
            rt.database(resolve_db(&cli.database, None))
                .query_stream(query_str, None, |item| {
                    render::query_item(&item);
                    Ok(())
                })
                .await?;
        }
        Commands::Status => render::status(
            &rt.database(resolve_db(&cli.database, None))
                .status()
                .await?,
        ),
        Commands::Run { concept_id, args } => {
            let args = args
                .as_deref()
                .map(gecko_runtime::parse_run_args)
                .transpose()?;
            let outcome = rt
                .database(resolve_db(&cli.database, None))
                .run_playbook(concept_id, args.as_ref())
                .await?;
            render::run(&outcome);
            if !outcome.execution.success {
                return Ok(ExitCode::FAILURE);
            }
        }
        Commands::Drop { database } => {
            rt.drop_database(database).await?;
        }
        Commands::Databases => render::databases(&rt.databases().await?),
        Commands::Model {
            command: ModelCommands::Fetch { model, path },
        } => render::model_fetch(&rt.model_fetch(model.as_deref(), path.as_deref()).await?),
        Commands::Init | Commands::Doctor { .. } => {
            unreachable!("dispatched before the runtime commands")
        }
    }
    Ok(ExitCode::SUCCESS)
}
