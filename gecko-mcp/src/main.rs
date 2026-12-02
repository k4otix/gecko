//! `gecko-mcp`: serves one GECKO database to an MCP client over stdio. Stdout carries
//! only JSON-RPC; logs and startup errors go to stderr.
#![deny(clippy::print_stdout)]

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use gecko_mcp::{
    GeckoMcp, McpConfig, READ_TOOLS, ToolPolicy, WRITE_TOOLS, validate_database_name,
    validate_startup,
};
use gecko_runtime::config::PathEnv;
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, RuntimeError, TlsMode};
use rmcp::ServiceExt;
use tracing_subscriber::EnvFilter;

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

/// The names of the tools `policy` exposes.
fn tool_names(policy: &ToolPolicy) -> Vec<&'static str> {
    let mut names = vec!["status", "run", "recall"];
    names.extend(READ_TOOLS);
    if policy.allow_query() {
        names.push("query");
    }
    if !policy.sync_roots().is_empty() {
        names.push("sync");
    }
    if policy.allow_writes() {
        names.extend(WRITE_TOOLS);
    }
    names
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();
    let cli = Cli::parse();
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
    let cfg = GeckoConfig::parse(&text, &cli.config)?;
    let mcp = McpConfig::parse(&text, &cli.config)?;
    let db_name = validate_database_name(&cli.database)?;
    // The startup checks canonicalize paths and read the filesystem, so they run off
    // the async workers.
    let (cfg, policy) = tokio::task::spawn_blocking(move || {
        let policy = validate_startup(&cfg, &mcp, &PathEnv::from_process());
        (cfg, policy)
    })
    .await
    .map_err(|e| RuntimeError::internal("checking the startup configuration", e))?;
    let policy = policy?;

    let actor = cfg.identity.actor.as_str().to_string();
    let tools = tool_names(&policy).join(", ");
    let rt = GeckoRuntime::new(
        cfg,
        ConnectionOpts {
            address: cli.address.clone(),
            username: cli.username.clone(),
            password: cli.password.clone(),
            tls: tls_mode(cli.tls, cli.ca_cert.as_deref()),
        },
    );
    let server = GeckoMcp::new(rt.database(db_name.clone()), policy);
    tracing::info!(
        "gecko-mcp serving config {}, database `{db_name}`, actor `{actor}`, tools: {tools}",
        cli.config.display()
    );

    let running = server.serve(rmcp::transport::stdio()).await?;
    running.waiting().await?;

    // Eviction may wait on an index save under way, so it runs off the async workers.
    tokio::task::spawn_blocking(move || rt.evict_index(&db_name)).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_startup_tool_list_names_every_listed_tool() {
        let policy = ToolPolicy::new(
            false,
            false,
            Vec::new(),
            std::num::NonZeroUsize::new(1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            tool_names(&policy),
            vec![
                "status",
                "run",
                "recall",
                "beliefs",
                "belief",
                "provenance",
                "blast_radius"
            ]
        );
    }

    #[test]
    fn tool_names_lists_the_writes_when_allowed() {
        let policy = ToolPolicy::new(
            false,
            true,
            Vec::new(),
            std::num::NonZeroUsize::new(1).unwrap(),
        )
        .unwrap();
        assert_eq!(
            tool_names(&policy),
            vec![
                "status",
                "run",
                "recall",
                "beliefs",
                "belief",
                "provenance",
                "blast_radius",
                "remember",
                "derive",
                "supersede",
                "contest",
                "retract",
                "rests_on"
            ]
        );
    }
}
