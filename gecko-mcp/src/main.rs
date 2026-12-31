//! `gecko-mcp`: serves one GECKO database to an MCP client over stdio. Stdout carries
//! only JSON-RPC; logs and startup errors go to stderr.
#![deny(clippy::print_stdout)]

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use gecko_mcp::{GeckoMcp, startup, validate_database_name, validate_startup};
use gecko_runtime::config::PathEnv;
use gecko_runtime::logging::init_subscriber;
use gecko_runtime::{ConnectionOpts, GeckoRuntime, OwnerFiles, RuntimeError, TlsMode};
use rmcp::ServiceExt;

#[derive(Parser)]
#[command(
    name = "gecko-mcp",
    about = "A stdio MCP server over one GECKO database",
    version
)]
struct Cli {
    /// Path to gecko.toml. Required: there is no default-path fallback.
    #[arg(long)]
    config: PathBuf,

    /// The TypeDB database to serve.
    #[arg(long)]
    database: String,

    /// TypeDB server address. When unset, `[typedb] endpoint` in gecko.toml is used.
    #[arg(long)]
    address: Option<String>,

    /// TypeDB username
    #[arg(long, default_value = "admin")]
    username: String,

    /// TypeDB password
    #[arg(
        long,
        env = "GECKO_TYPEDB_PASSWORD",
        hide_env_values = true,
        default_value = "password"
    )]
    password: String,

    /// Enable TLS for TypeDB Cloud connections
    #[arg(long)]
    tls: bool,

    /// Absolute path to a CA certificate for TLS; needs `--tls`
    #[arg(long, requires = "tls")]
    ca_cert: Option<PathBuf>,

    /// Absolute path to an append-only JSONL log file
    #[arg(long, env = "GECKO_LOG_FILE")]
    log_file: Option<PathBuf>,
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(e) = init_subscriber(cli.log_file.as_deref()) {
        eprintln!("gecko-mcp: {e}");
        return ExitCode::FAILURE;
    }
    match serve(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gecko-mcp: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn serve(cli: Cli) -> Result<(), Box<dyn Error + Send + Sync>> {
    if let Some(ca_cert) = &cli.ca_cert
        && !ca_cert.is_absolute()
    {
        return Err(RuntimeError::config_message(
            Some("--ca-cert"),
            format!(
                "--ca-cert must be an absolute path, got `{}` (`~` is not expanded)",
                ca_cert.display()
            ),
        )
        .into());
    }
    let text = tokio::fs::read_to_string(&cli.config)
        .await
        .map_err(|e| format!("cannot read config {}: {e}", cli.config.display()))?;
    let env = PathEnv::from_process();
    let (cfg, mcp) = startup::read(&text, &cli.config, &env)?;
    let overridden = startup::overridden(cli.address.is_some(), &env);
    let started = startup::started_with(&cli.config, &text, overridden, env.clone())?;
    let db_name = validate_database_name(&cli.database)?;
    // The startup checks canonicalize paths and read the filesystem, so they run off
    // the async workers.
    let checked_env = env.clone();
    let (cfg, policy) = tokio::task::spawn_blocking(move || {
        let policy = validate_startup(&cfg, &mcp, &checked_env);
        (cfg, policy)
    })
    .await
    .map_err(|e| RuntimeError::internal("checking the startup configuration", e))?;
    let policy = policy?;

    let actor = cfg.identity.actor.as_str().to_string();
    let rt = GeckoRuntime::builder(
        cfg,
        ConnectionOpts {
            address: cli.address.clone(),
            username: cli.username.clone(),
            password: cli.password.clone(),
            tls: tls_mode(cli.tls, cli.ca_cert.as_deref()),
        },
    )
    .with_owner_files(OwnerFiles::files(&cli.config, &env)?)
    .build();
    let server = GeckoMcp::new(rt.database(db_name.clone()), policy).with_started(started);
    let tools = server.offered().join(", ");
    tracing::info!(
        "gecko-mcp serving config {}, database `{db_name}`, actor `{actor}`, tools: {tools}",
        cli.config.display()
    );

    let running = server.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;
    Ok(())
}
