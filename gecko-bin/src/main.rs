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

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::required::defines_attribute;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_engine::sandbox::engine::HostImports;
use gecko_engine::sandbox::mem_host::epistemic_extension_callback;

use gecko_extension_api::{
    ActorId, ConceptId, Embedder, EpistemicWriter, GeckoExtension, GraphStore, ProvenanceSource,
    RunContext, SemanticIndex,
};
#[cfg(feature = "real-embedder")]
use gecko_semantic_index::CandleEmbedder;
use gecko_semantic_index::{HnswIndex, StubEmbedder};
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

use gecko_runtime::config::{
    self, GeckoConfig, TypedbMode, build_extensions, check_extension_schemas,
};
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
        Ok(()) => ExitCode::SUCCESS,
        Err(e) if e.downcast_ref::<PlaybookFailed>().is_some() => ExitCode::FAILURE,
        Err(e) => {
            match e.downcast_ref::<RuntimeError>() {
                Some(err) => error!("{err}"),
                None => error!("{}", render_error(&e)),
            }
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

/// Renders an error chain as `outer: inner: ...`, the text `{:#}` prints, except
/// that the chain stops at a [`RuntimeError`]: its `Display` is already the full
/// message, so descending into its `source` would print the cause twice.
fn render_error(err: &anyhow::Error) -> String {
    let mut parts = Vec::new();
    for link in err.chain() {
        parts.push(link.to_string());
        if link.is::<RuntimeError>() {
            break;
        }
    }
    parts.join(": ")
}

/// Resolves the target database: an explicit `--database` wins; otherwise the
/// bundle's declared name (when there is a bundle context); otherwise "gecko".
fn resolve_db(explicit: &Option<String>, derived: Option<&str>) -> String {
    explicit
        .clone()
        .or_else(|| derived.map(str::to_string))
        .unwrap_or_else(|| "gecko".to_string())
}

/// Maps the `--tls` flag (and optional `--ca-cert`) to a [`TlsMode`]. Shared by
/// `make_config`, `gecko doctor`'s typedb check, and the orchestrator's readiness
/// probe so all three connect with the same TLS posture.
pub(crate) fn tls_mode(tls: bool, ca_cert: Option<&Path>) -> TlsMode {
    if tls {
        TlsMode::Enabled {
            ca_cert: ca_cert.map(Path::to_path_buf),
        }
    } else {
        TlsMode::Disabled
    }
}

/// Builds a `DbConfig` for the resolved database using the shared connection args.
/// The address is resolved by `resolve_address` (CLI `--address` overrides the
/// `[typedb] endpoint` config).
fn make_config(cli: &Cli, address: &str, database: String) -> DbConfig {
    DbConfig {
        address: address.to_string(),
        database,
        username: cli.username.clone(),
        password: cli.password.clone(),
        tls: tls_mode(cli.tls, cli.ca_cert.as_deref()),
    }
}

/// Resolves the effective TypeDB address: the CLI `--address` flag wins;
/// otherwise the `[typedb] endpoint` from config (default `localhost:1729`).
fn resolve_address(cli: &Cli, cfg: &GeckoConfig) -> String {
    cli.address
        .clone()
        .unwrap_or_else(|| cfg.typedb.endpoint.clone())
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

async fn run(cli: Cli) -> Result<()> {
    // `gecko init` brings a gecko.toml into being, so it runs before the config is
    // loaded (no warning about the file it is about to write) and touches no server.
    if let Commands::Init = &cli.command {
        let outcome = gecko_runtime::init_config(&cli.config).await?;
        render::init(&outcome);
        return Ok(());
    }

    // The config selects which registered extensions are activated (design §2: the
    // Assembler Pattern). The runtime assembles them only for the commands that use
    // them, so a typo in `[extensions] enabled` never fails server management or
    // read-only commands.
    let cfg = GeckoConfig::load(&cli.config)?;
    match &cli.command {
        Commands::Query { .. } | Commands::Status | Commands::Run { .. } => {
            direct_command(&cli, cfg).await
        }
        _ => runtime_command(&cli, cfg).await.map_err(anyhow::Error::new),
    }
}

/// Runs a command through the runtime, which reports progress to a [`CliObserver`]
/// as it happens; the final summary is rendered here.
async fn runtime_command(cli: &Cli, cfg: GeckoConfig) -> Result<(), RuntimeError> {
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
            let name = match &cli.database {
                Some(name) => name.clone(),
                None => gecko_runtime::bundle_name(bundle_path).await?,
            };
            rt.database(name).sync_okf(bundle_path).await?;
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
        Commands::Drop { database } => {
            rt.drop_database(database).await?;
        }
        Commands::Databases => render::databases(&rt.databases().await?),
        Commands::Model {
            command: ModelCommands::Fetch { model, path },
        } => render::model_fetch(&rt.model_fetch(model.as_deref(), path.as_deref()).await?),
        Commands::Init
        | Commands::Doctor { .. }
        | Commands::Query { .. }
        | Commands::Status
        | Commands::Run { .. } => unreachable!("dispatched before the runtime commands"),
    }
    Ok(())
}

/// Runs `query`, `status` and `run` directly against the engine.
async fn direct_command(cli: &Cli, cfg: GeckoConfig) -> Result<()> {
    let address = resolve_address(cli, &cfg);
    let result = match &cli.command {
        Commands::Query { query_str } => {
            cmd_query(
                make_config(cli, &address, resolve_db(&cli.database, None)),
                query_str,
            )
            .await
        }
        Commands::Status => {
            cmd_status(make_config(cli, &address, resolve_db(&cli.database, None))).await
        }
        Commands::Run { concept_id, args } => {
            let args = args.as_deref().map(parse_run_args).transpose()?;
            let extensions = build_extensions(&cfg)?;
            cmd_run(
                make_config(cli, &address, resolve_db(&cli.database, None)),
                &cfg,
                concept_id,
                args.as_ref(),
                extensions,
            )
            .await
        }
        _ => unreachable!("only query, status and run run directly"),
    };

    // In orchestrated mode, a connection failure almost always means the managed
    // server was never started — `gecko *` does NOT auto-spawn TypeDB (that is
    // `gecko up`'s job). Turn the raw driver error into an actionable hint. A
    // `RuntimeError` is classified by type and already carries the hint when due.
    result.map_err(|e| {
        if cfg.typedb.mode == TypedbMode::Orchestrated
            && !e.is::<RuntimeError>()
            && looks_like_connection_failure(&e)
        {
            e.context(format!(
                "could not reach the orchestrated TypeDB at '{address}' — run `gecko up` first \
                 to start it (or set `[typedb] mode` to external/compose)"
            ))
        } else {
            e
        }
    })
}

/// Heuristic: does this error chain look like a failure to reach the server (as
/// opposed to a query/schema error)? Used only to append the `gecko up` hint.
fn looks_like_connection_failure(e: &anyhow::Error) -> bool {
    let msg = format!("{e:#}").to_lowercase();
    msg.contains("connection")
        || msg.contains("connect")
        || msg.contains("unable to connect")
        || msg.contains("transport")
        || msg.contains("refused")
}

/// Run an ad-hoc TypeQL query.
async fn cmd_query(config: DbConfig, query_str: &str) -> Result<()> {
    let mut db = TypeDbRouter::new(config);
    let tx = db
        .begin_read()
        .await
        .context("Failed to begin read transaction")?;

    let answer = tx
        .query(query_str)
        .await
        .map_err(|e| gecko_engine::db::router::DbError::Query(e.to_string()))?;

    if answer.is_row_stream() {
        let mut stream = answer.into_rows();
        // Propagate a stream error instead of silently ending the loop on the
        // first `Err` (which would truncate results and hide a real DB fault).
        while let Some(item) = stream.next().await {
            let row = item.context("error reading query row stream")?;
            for col in row.get_column_names() {
                if let Ok(Some(concept)) = row.get(col) {
                    println!("${col}: {concept}");
                }
            }
            println!("---");
        }
    } else if answer.is_document_stream() {
        let mut stream = answer.into_documents();
        while let Some(item) = stream.next().await {
            let doc = item.context("error reading query document stream")?;
            println!("{}", doc.into_json());
        }
    } else {
        println!("{answer:?}");
    }

    Ok(())
}

/// Show synced bundles and concept counts.
async fn cmd_status(config: DbConfig) -> Result<()> {
    let mut db = TypeDbRouter::new(config);
    let tx = db
        .begin_read()
        .await
        .context("Failed to begin read transaction")?;

    let answer = tx
        .query(
            r#"match $b isa bundle, has bundle-name $name; fetch {"name": $name, "path": $b.bundle-path};"#,
        )
        .await
        .map_err(|e| gecko_engine::db::router::DbError::Query(e.to_string()))?;

    let mut found = false;
    if answer.is_document_stream() {
        let mut stream = answer.into_documents();
        while let Some(item) = stream.next().await {
            let doc = item.context("error reading bundle document stream")?;
            found = true;
            println!("{}", doc.into_json());
        }
    }

    if !found {
        println!("No bundles synced yet.");
    }
    Ok(())
}

/// Builds mem's epistemic writer over the belief-edge registry `edges`, wiring the
/// semantic-index accelerator when the `[semantic_index]` config enables it.
///
/// - **Disabled** ⇒ `MemWriter::without_index` (recall falls back to the non-vector
///   path; no drag).
/// - **Enabled** ⇒ `database`'s own `HnswIndex` file + configured `Embedder`,
///   reconciled with the graph before serving recalls, with retrieval-provenance recording per config.
///   The `SemanticIndex` trait is the swap seam: a future `typedb-native` backend
///   drops in here.
async fn build_epistemic_writer(
    store: std::sync::Arc<dyn GraphStore>,
    cfg: &GeckoConfig,
    edges: mem_gecko::BeliefEdgeRegistry,
    database: &str,
) -> Result<std::sync::Arc<mem_gecko::MemWriter>> {
    let sic = &cfg.semantic_index;
    if !sic.enabled {
        return Ok(std::sync::Arc::new(
            mem_gecko::MemWriter::without_index(store).with_belief_edges(edges),
        ));
    }
    if sic.backend != "hnsw" {
        anyhow::bail!(
            "unsupported semantic_index.backend '{}': only 'hnsw' is compiled \
             (future drop-in: 'typedb-native')",
            sic.backend
        );
    }

    // Embedder selection: `"stub"` → the deterministic hash embedder (always
    // compiled); `"candle"` → the real `CandleEmbedder`, which exists ONLY in a
    // `--features real-embedder` build. Any other value is a hard, actionable error
    // rather than a silent fallback to candle.
    let (embedder, embedder_kind): (std::sync::Arc<dyn Embedder>, &str) = if sic.embedder == "stub"
    {
        (std::sync::Arc::new(StubEmbedder::new(384)), "stub")
    } else if sic.embedder == "candle" {
        #[cfg(feature = "real-embedder")]
        {
            // The model is a runtime asset — resolved to a PATH; loaded lazily on
            // the first embed (never here, never on a doc-only run).
            let model_dir = config::model_path(cfg)?;
            let candle = CandleEmbedder::new(
                sic.model_id.clone(),
                model_dir,
                sic.auto_fetch,
                sic.model_source.clone(),
            );
            (std::sync::Arc::new(candle), "candle")
        }
        #[cfg(not(feature = "real-embedder"))]
        {
            anyhow::bail!(
                "semantic_index.embedder 'candle' selects the real embedder, which is not \
                 compiled into this binary (build with `--features real-embedder`); only \
                 'stub' is available in this build"
            );
        }
    } else {
        anyhow::bail!(
            "unknown semantic_index.embedder '{}': expected 'stub' or 'candle'",
            sic.embedder
        );
    };
    let dim = embedder.dim();

    // This database's own index file, under the cache root or `[semantic_index] dir`.
    let resolved_index_path = config::index_file(cfg, database)?;
    // Reading and replaying the snapshot is file I/O plus an ANN build: off the
    // async thread.
    let index = {
        let (path, model_id) = (resolved_index_path.clone(), embedder.model_id().to_string());
        std::sync::Arc::new(
            tokio::task::spawn_blocking(move || HnswIndex::open(&path, &model_id, dim))
                .await
                .context("the index-open task failed")??,
        )
    };
    let index: std::sync::Arc<dyn SemanticIndex> = index;

    let writer = mem_gecko::MemWriter::new(store, Some(embedder), Some(index))
        .with_retrieval_provenance(sic.record_provenance())
        .with_belief_edges(edges);
    // Bring the accelerator in step with the graph (the source of truth) before
    // serving recalls. For the real embedder this stays lazy: when the id sets
    // match, nothing is embedded, so the 1.3GB model is never loaded here.
    let reconciled = writer.reconcile_index().await?;
    info!(
        path = %resolved_index_path.display(),
        embedder = embedder_kind,
        dim,
        record_provenance = sic.record_provenance(),
        added = reconciled.added,
        removed = reconciled.removed,
        "Semantic index enabled (hnsw); reconciled with the graph"
    );
    Ok(std::sync::Arc::new(writer))
}

/// A concept's executable program plus the metadata `gecko run` needs to execute
/// it: the (informational) engine token, the capability scopes it grants, and its
/// stored timeout.
struct FetchedPlaybook {
    code_block: String,
    engine_type: String,
    scopes: Vec<String>,
    timeout_ms: Option<u64>,
}

/// Fetches a concept's single code-block, engine, granted scopes and timeout from the
/// graph. A stored `timeout-ms` outside `1..=MAX_TIMEOUT_MS` is an error, not a
/// fallback to the default.
///
/// Concept IDs are exact bundle-relative paths (unique across the bundles of one
/// database), and each concept has exactly one executable program (its
/// engine-matched code fences were concatenated at parse time), so there is no
/// ambiguity to resolve. `code` and `scopes` are list projections to tolerate the
/// 0-or-1 / 0-or-N cardinalities.
async fn fetch_playbook(db: &mut TypeDbRouter, concept_id: &str) -> Result<FetchedPlaybook> {
    // A database whose schema lacks `retired-at` has no retired concept, so the
    // projection is omitted there rather than failing the fetch.
    let schema = db
        .database_schema()
        .await
        .context("Failed to read schema")?;
    let retired_projection = if defines_attribute(&schema, "retired-at") {
        r#","retired": [ $c.retired-at ]"#
    } else {
        ""
    };
    // A database whose schema lacks `timeout-ms` stores no timeout, so the
    // projection is omitted there too.
    let timeout_projection = if defines_attribute(&schema, "timeout-ms") {
        r#","timeout": [ $c.timeout-ms ]"#
    } else {
        ""
    };
    let tx = db
        .begin_read()
        .await
        .context("Failed to begin read transaction")?;

    let query = format!(
        r#"
        given $id: string;
        match $c isa concept, has concept-id $cid; $cid == $id;
        fetch {{
            "engine": $c.engine,
            "code": [ $c.code-block ],
            "scopes": [ $c.scope ]{retired_projection}{timeout_projection}
        }};
    "#
    );
    let mut given = GivenRows::new(vec!["id".to_string()], 1);
    given
        .push_row(vec![GivenRowEntry::Value(Value::String(
            concept_id.to_string(),
        ))])
        .map_err(|e| anyhow::anyhow!("Failed to bind the concept id: {e}"))?;

    let answer = tx
        .query_with_rows(&query, given)
        .await
        .map_err(|e| anyhow::anyhow!("Query failed: {e}"))?;

    let mut doc_json: Option<serde_json::Value> = None;
    if answer.is_document_stream() {
        let mut stream = answer.into_documents();
        // Surface a stream error rather than masking it as "playbook not found".
        if let Some(item) = stream.next().await {
            let doc = item.context("error reading playbook document stream")?;
            doc_json = Some(
                serde_json::to_value(doc.into_json())
                    .context("failed to serialize the playbook document")?,
            );
        }
    }

    let Some(json) = doc_json else {
        anyhow::bail!("Playbook '{concept_id}' not found.");
    };

    // `retired` is a list projection: non-empty once a sync has retired the concept.
    if let Some(since) = json
        .get("retired")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
    {
        let Some(since) = since.as_str() else {
            anyhow::bail!("concept `{concept_id}` has a non-string `retired-at`: {since}");
        };
        anyhow::bail!("concept `{concept_id}` is retired (since {since})");
    }

    // `code` is a list projection: zero elements if the concept has no program.
    let code_block = json
        .get("code")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();

    if code_block.trim().is_empty() {
        anyhow::bail!(
            "Playbook '{concept_id}' has no executable program \
             (no code fence matching its engine)."
        );
    }

    // The engine token is informational — all concepts run in the one WASM
    // (QuickJS) boundary.
    let engine_type = json
        .get("engine")
        .and_then(|v| v.as_str())
        .unwrap_or("quickjs")
        .to_string();

    // Granted capability scopes gate host-extension calls in the sandbox (S3).
    let scopes: Vec<String> = json
        .get("scopes")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    let timeout_ms = stored_timeout(concept_id, json.get("timeout"))?;

    Ok(FetchedPlaybook {
        code_block,
        engine_type,
        scopes,
        timeout_ms,
    })
}

/// Reads a playbook's stored `timeout-ms` from its list projection: none is `None`,
/// and one integer in `1..=MAX_TIMEOUT_MS` is the timeout. Anything else is an error.
fn stored_timeout(concept_id: &str, projected: Option<&serde_json::Value>) -> Result<Option<u64>> {
    use gecko_engine::sandbox::wasm_executor::MAX_TIMEOUT_MS;
    let values: &[serde_json::Value] = match projected {
        None => &[],
        Some(v) => v
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| anyhow::anyhow!("concept '{concept_id}' has a malformed timeout-ms"))?,
    };
    match values {
        [] => Ok(None),
        [v] => match v.as_u64() {
            Some(t) if (1..=MAX_TIMEOUT_MS).contains(&t) => Ok(Some(t)),
            _ => anyhow::bail!(
                "concept '{concept_id}' has an invalid stored timeout-ms ({v}); \
                 it must be from 1 to {MAX_TIMEOUT_MS}; edit the playbook (a re-sync \
                 skips an unchanged file) and re-sync its bundle"
            ),
        },
        _ => anyhow::bail!(
            "concept '{concept_id}' has more than one stored timeout-ms; edit the playbook \
             (a re-sync skips an unchanged file) and re-sync its bundle"
        ),
    }
}

/// Builds the sandbox host-call bridge for a run. Constructs mem's epistemic writer
/// over its own graph connection and hands it only to mem's bridge, which stamps
/// every `mem.*` host fn with one host-minted `RunContext` (invariant 2: the sandbox
/// cannot forge or omit `run_id`/`actor`/`source`). When cyber is activated, its
/// bridge folds on top. No extension receives the writer. Registration is the gate:
/// only the activated extensions' imports are reachable from the sandbox.
async fn build_host_bridge(
    concept_id: &str,
    cfg: &GeckoConfig,
    writer_config: DbConfig,
    extensions: Vec<Box<dyn GeckoExtension>>,
) -> Result<gecko_engine::sandbox::engine::ExtensionCallback> {
    let database = writer_config.database.clone();
    let store = std::sync::Arc::new(RouterGraphStore::new(std::sync::Arc::new(
        tokio::sync::Mutex::new(TypeDbRouter::new(writer_config)),
    )));
    // Built from the host's own extension list before it moves into the base bridge,
    // so a bad declaration fails the run before anything executes.
    let edges = check_extension_schemas(gecko_engine::db::CORE_SCHEMA, &extensions)?;
    let mem_writer = build_epistemic_writer(store.clone(), cfg, edges, &database).await?;
    let writer: std::sync::Arc<dyn EpistemicWriter> = mem_writer.clone();
    // mem's writer is also a reader, so the `mem.recall` reader bridge is wired from
    // the same object (shared per-run scratch). See docs/refactor/KNOWN-LIMITATIONS.md.
    let reader = writer.clone().as_epistemic_reader();

    // Whether the cyber extension is activated for this run (its detect host
    // imports get a dedicated graph-reader/belief-edge bridge below).
    #[cfg(feature = "cyber")]
    let cyber_active = extensions.iter().any(|e| e.name() == "cyber-gecko");

    // The base bridge dispatches plain host imports over the activated extensions.
    let base_cb: gecko_engine::sandbox::engine::ExtensionCallback =
        std::sync::Arc::new(move |ext_name, func_name, args| {
            for ext in &extensions {
                if ext.name() == ext_name {
                    return ext.call_import(func_name, &args);
                }
            }
            Err(format!("Extension '{ext_name}' not found"))
        });

    // Exactly one host-minted RunContext per run, bound to the executing concept
    // (`ExecutableDoc`).
    let run_ctx = RunContext::new(
        ActorId::new("system"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new(concept_id),
        },
        chrono::Utc::now(),
    );
    // Wraps the base bridge so mem host fns
    // (`remember`/`derive`/`supersede`/`contest`/`retract`/`rests_on`/`recall`) reach mem's writer.
    let mem_cb = epistemic_extension_callback(run_ctx.clone(), writer, reader, base_cb);

    // cyber's detect host imports read the graph and write beliefs with cyber's
    // declared edges through their own bridge, wrapping mem's so a non-detect call
    // falls through to it (and then to the base dispatcher).
    #[cfg(feature = "cyber")]
    let mem_cb = if cyber_active {
        let cyber_edges = cyber_bridge_handles(&mem_writer)?;
        cyber_gecko::detect::cyber_extension_callback(
            store.clone() as std::sync::Arc<dyn gecko_extension_api::GraphReader>,
            cyber_edges,
            run_ctx,
            mem_cb,
        )
    } else {
        mem_cb
    };

    Ok(mem_cb)
}

/// The belief-edge writer bound to cyber-gecko's declared edges, for the detect
/// bridge. Fails when the writer's registry records no cyber-gecko edges.
#[cfg(feature = "cyber")]
fn cyber_bridge_handles(
    mem: &std::sync::Arc<mem_gecko::MemWriter>,
) -> Result<std::sync::Arc<dyn gecko_extension_api::BeliefEdgeWriter>> {
    mem.edge_writer_for("cyber-gecko")
        .context("wiring the cyber-gecko detect bridge")
}

/// A playbook run that failed. Its result is already printed, so `main` exits
/// non-zero without logging it again.
#[derive(Debug)]
struct PlaybookFailed;

impl std::fmt::Display for PlaybookFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the playbook failed")
    }
}

impl std::error::Error for PlaybookFailed {}

/// Prints the outcome of a pipeline execution.
fn render_execution_result(result: &gecko_engine::sandbox::engine::ExecutionResult) {
    if result.success {
        println!("Execution successful!");
        println!("Output: {}", result.output);
        println!("Duration: {} ms", result.duration_ms);
    } else {
        println!("Execution failed!");
        if let Some(err) = &result.error {
            println!("Error: {err}");
        }
    }
}

/// Parses `gecko run --args`: a JSON object of at most
/// [`MAX_RUN_ARGS_LEN`](gecko_engine::sandbox::wasm_executor::MAX_RUN_ARGS_LEN) bytes,
/// both as given and as re-serialized for the guest.
fn parse_run_args(raw: &str) -> Result<serde_json::Map<String, serde_json::Value>> {
    use gecko_engine::sandbox::wasm_executor::MAX_RUN_ARGS_LEN;
    let too_long =
        |len: usize| anyhow::anyhow!("--args is {len} bytes; the limit is {MAX_RUN_ARGS_LEN}");
    if raw.len() > MAX_RUN_ARGS_LEN {
        return Err(too_long(raw.len()));
    }
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|e| anyhow::anyhow!("--args is not valid JSON: {e}"))?;
    let serde_json::Value::Object(map) = value else {
        anyhow::bail!("--args must be a JSON object, such as '{{\"logic_id\": \"detections/x\"}}'");
    };
    let serialized = serde_json::to_string(&map)?.len();
    if serialized > MAX_RUN_ARGS_LEN {
        return Err(too_long(serialized));
    }
    Ok(map)
}

/// Execute a playbook concept in the sandbox, with `args` as its `gecko.args`.
async fn cmd_run(
    config: DbConfig,
    cfg: &GeckoConfig,
    concept_id: &str,
    args: Option<&serde_json::Map<String, serde_json::Value>>,
    extensions: Vec<Box<dyn GeckoExtension>>,
) -> Result<()> {
    println!("Executing playbook: {concept_id}");

    // The epistemic writer needs its own connection to the same database: the
    // pipeline borrows `db` mutably for the run, while belief-tier writes commit
    // through a second router (belief writes are sparse — invariant 4 — so a
    // dedicated serialised connection is not a bottleneck).
    let writer_config = config.clone();
    let mut db = TypeDbRouter::new(config);

    let playbook = fetch_playbook(&mut db, concept_id).await?;
    println!("Resolved to: {concept_id}");
    println!(
        "Extensions loaded: {:?}",
        extensions.iter().map(|e| e.name()).collect::<Vec<_>>()
    );
    println!("Running script using engine: {}...", playbook.engine_type);

    let ext_cb = build_host_bridge(concept_id, cfg, writer_config, extensions).await?;

    // Execute through the pipeline: it owns the state-handle lifecycle (RAII), the
    // shared sandbox pool, and the execution record — no execution logic is
    // duplicated here. The playbook's stored timeout bounds the run.
    let state_registry = gecko_engine::state::registry::StateRegistry::new();
    let sandbox_pool = gecko_engine::sandbox::wasm_pool::SandboxPool::new();
    let host_imports = HostImports::default();

    let run = gecko_engine::pipeline::PlaybookRun {
        concept_id,
        program: &playbook.code_block,
        scopes: &playbook.scopes,
        timeout_ms: playbook.timeout_ms,
        args,
    };

    let pipeline_result = gecko_engine::pipeline::execute_playbook(
        &run,
        &mut db,
        &state_registry,
        &sandbox_pool,
        &host_imports,
        Some(ext_cb),
    )
    .await
    .context("Pipeline execution failed")?;

    render_execution_result(&pipeline_result.execution);
    if !pipeline_result.execution.success {
        return Err(PlaybookFailed.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_engine::sandbox::wasm_executor::{MAX_RUN_ARGS_LEN, MAX_TIMEOUT_MS};
    use serde_json::json;

    #[test]
    fn render_error_prints_a_runtime_error_cause_once() {
        use gecko_engine::db::router::DbError;
        let runtime = RuntimeError::schema(
            "Failed to apply core schema",
            DbError::Schema("bad define".into()),
        );
        let err = anyhow::Error::new(runtime).context("Failed to ensure database schema");
        assert_eq!(
            render_error(&err),
            "Failed to ensure database schema: Failed to apply core schema: \
             TypeDB schema error: bad define"
        );
        // Anything else renders exactly as `{:#}` does.
        let plain = anyhow::Error::new(DbError::Query("boom".into())).context("Failed to sync");
        assert_eq!(render_error(&plain), format!("{plain:#}"));
    }

    #[test]
    fn stored_timeout_reads_none_or_one_value_in_range() {
        assert_eq!(stored_timeout("p", None).unwrap(), None);
        assert_eq!(stored_timeout("p", Some(&json!([]))).unwrap(), None);
        assert_eq!(stored_timeout("p", Some(&json!([500]))).unwrap(), Some(500));
        assert_eq!(
            stored_timeout("p", Some(&json!([MAX_TIMEOUT_MS]))).unwrap(),
            Some(MAX_TIMEOUT_MS)
        );
    }

    #[test]
    fn stored_timeout_refuses_anything_else() {
        for bad in [
            json!([0]),
            json!([MAX_TIMEOUT_MS + 1]),
            json!([-5]),
            json!([5.5]),
            json!(["500"]),
            json!([500, 600]),
            json!(500),
        ] {
            let err = stored_timeout("playbooks/p", Some(&bad))
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("playbooks/p") && err.contains("timeout-ms"),
                "{bad}: {err}"
            );
        }
    }

    #[test]
    fn run_args_parse_an_object() {
        let args = parse_run_args(r#"{"a":1}"#).unwrap();
        assert_eq!(args.len(), 1);
        assert_eq!(args["a"], serde_json::json!(1));
    }

    #[test]
    fn run_args_refuse_a_non_object() {
        for raw in ["[]", "\"x\"", "null", "3"] {
            let err = parse_run_args(raw).unwrap_err().to_string();
            assert!(err.contains("must be a JSON object"), "{raw}: {err}");
        }
    }

    #[test]
    fn run_args_refuse_invalid_json() {
        let err = parse_run_args(r#"{"a":"#).unwrap_err().to_string();
        assert!(err.contains("not valid JSON"), "{err}");
    }

    #[test]
    fn run_args_refuse_an_oversized_value_before_parsing() {
        let raw = "x".repeat(MAX_RUN_ARGS_LEN + 1);
        let err = parse_run_args(&raw).unwrap_err().to_string();
        assert!(err.contains("1048576"), "{err}");
    }

    #[test]
    fn run_args_refuse_a_value_that_reserializes_over_the_cap() {
        // `1e15` re-serializes as `1000000000000000.0`, so the object grows.
        let items = vec!["1e15"; MAX_RUN_ARGS_LEN / 6];
        let raw = format!(r#"{{"n":[{}]}}"#, items.join(","));
        assert!(
            raw.len() <= MAX_RUN_ARGS_LEN,
            "the raw text is under the cap"
        );
        let err = parse_run_args(&raw).unwrap_err().to_string();
        assert!(err.contains("1048576"), "{err}");
    }

    #[cfg(feature = "cyber")]
    #[test]
    fn cyber_bridge_requires_cyber_belief_edges() {
        // A store that is never used: building the writer does not connect.
        let store = std::sync::Arc::new(RouterGraphStore::new(std::sync::Arc::new(
            tokio::sync::Mutex::new(TypeDbRouter::new(DbConfig {
                address: "127.0.0.1:1".to_string(),
                ..DbConfig::default()
            })),
        )));
        let mem = std::sync::Arc::new(
            mem_gecko::MemWriter::without_index(store)
                .with_belief_edges(mem_gecko::BeliefEdgeRegistry::default()),
        );
        let err = cyber_bridge_handles(&mem)
            .err()
            .expect("a writer with no cyber belief edges must refuse the cyber bridge");
        assert!(
            format!("{err:#}").contains("declares no belief edges"),
            "unexpected error: {err:#}"
        );
    }
}
