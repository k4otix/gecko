//! `gecko-server`: serves the GECKO HTTP API on 127.0.0.1. Logs and startup errors go
//! to stderr; stdout carries only the token `--print-token` asks for.
#![deny(clippy::print_stdout)]

use std::error::Error;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;
use gecko_runtime::config::{PathEnv, cache_root};
use gecko_runtime::doctor::DoctorOpts;
use gecko_runtime::logging::init_subscriber;
use gecko_runtime::policy::{
    AllowedRoots, EditableRoots, absolute_required, validate_absolute_paths,
};
use gecko_runtime::{ConnectionOpts, GeckoConfig, GeckoRuntime, OwnerFiles, RuntimeError, TlsMode};
use gecko_server::config::ServerConfig;
use gecko_server::jobs::{JobStore, SWEEP_INTERVAL};
use gecko_server::state::AppState;
use gecko_server::token::{BearerToken, TokenSource, check_cache_root, resolve_token};

/// The environment variable that carries the bearer token.
const TOKEN_VAR: &str = "GECKO_SERVER_TOKEN";

type BoxError = Box<dyn Error + Send + Sync>;

/// How long in-flight requests may run on once the remaining event streams are closed.
const DRAIN_LIMIT: Duration = Duration::from_secs(10);

/// How long queued and running jobs may run on once a shutdown signal arrives.
const JOB_GRACE: Duration = Duration::from_secs(10);

/// How long blocking-pool work left behind may delay the exit.
const RUNTIME_SHUTDOWN_LIMIT: Duration = Duration::from_secs(5);

#[derive(Parser)]
#[command(
    name = "gecko-server",
    about = "A localhost HTTP API over GECKO",
    version,
    after_help = "Environment:\n  GECKO_SERVER_TOKEN  The bearer token clients present; overrides \
                  `[server] token_file` and the cached token file. It is read only from the \
                  environment, never from the command line."
)]
struct Cli {
    /// Path to gecko.toml. Required: there is no default-path fallback.
    #[arg(long)]
    config: PathBuf,

    /// The port bound on 127.0.0.1; 0 picks a free one. When unset, `[server] port`
    /// in gecko.toml is used.
    #[arg(long)]
    port: Option<u16>,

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

    /// Print the bearer token for the configured port, creating its file when
    /// missing, and exit.
    #[arg(long)]
    print_token: bool,

    /// A directory sync routes may read bundles from; repeatable, added to
    /// `[server] allowed_roots`. Must be absolute.
    #[arg(long = "allow-root", value_name = "DIR")]
    allow_root: Vec<PathBuf>,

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

fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Err(e) = init_subscriber(cli.log_file.as_deref()) {
        eprintln!("gecko-server: {e}");
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("gecko-server: cannot start the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let outcome = runtime.block_on(run(cli));
    runtime.shutdown_timeout(RUNTIME_SHUTDOWN_LIMIT);
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("gecko-server: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The configuration both modes start from.
struct Loaded {
    gecko: GeckoConfig,
    server: ServerConfig,
    cache_root: Option<PathBuf>,
    port: u16,
}

/// Reads gecko.toml and runs the startup path checks: every configured path must be
/// absolute, and so must the cache root, whether or not the semantic index is on.
async fn load(cli: &Cli) -> Result<Loaded, BoxError> {
    if let Some(ca_cert) = &cli.ca_cert {
        absolute_required("--ca-cert", ca_cert)?;
    }
    let text = tokio::fs::read_to_string(&cli.config)
        .await
        .map_err(|e| format!("cannot read config {}: {e}", cli.config.display()))?;
    let gecko = GeckoConfig::parse(&text, &cli.config)?;
    let server = ServerConfig::parse(&text, &cli.config)?;
    // The checks read the environment and may touch the filesystem, so they run off
    // the async workers.
    let (gecko, root) = tokio::task::spawn_blocking(move || {
        let checked =
            validate_absolute_paths(&gecko, &PathEnv::from_process()).and_then(
                |()| match cache_root(&gecko) {
                    Ok(root) => check_cache_root(&root).map(|()| Some(root)),
                    Err(_) => Ok(None),
                },
            );
        (gecko, checked)
    })
    .await
    .map_err(|e| RuntimeError::internal("checking the startup configuration", e))?;
    let cache_root = root?;
    let port = cli.port.unwrap_or(server.port);
    Ok(Loaded {
        gecko,
        server,
        cache_root,
        port,
    })
}

/// The directories sync routes may read from: `[server] allowed_roots`, then the
/// `--allow-root` flags, each checked under its own name; and those of `[server]
/// editable_roots`, each inside one of them. Checked off the async workers, since it reads the
/// filesystem.
async fn roots(
    cfg: &ServerConfig,
    flags: &[PathBuf],
) -> Result<(AllowedRoots, EditableRoots), BoxError> {
    let (cfg, flags) = (cfg.clone(), flags.to_vec());
    let roots = tokio::task::spawn_blocking(move || {
        let flags = AllowedRoots::new("--allow-root", &flags)?;
        let allowed = AllowedRoots::new("server.allowed_roots", &cfg.allowed_roots)?.merge(flags);
        let editable = EditableRoots::new("server.editable_roots", &cfg.editable_roots, &allowed)?;
        Ok::<_, RuntimeError>((allowed, editable))
    })
    .await
    .map_err(|e| RuntimeError::internal("checking the allowed roots", e))??;
    Ok(roots)
}

/// `GECKO_SERVER_TOKEN`, read only from the environment so the token never appears
/// in the process's arguments; a value that is not UTF-8 is refused.
fn env_token() -> Result<Option<String>, RuntimeError> {
    match std::env::var_os(TOKEN_VAR) {
        None => Ok(None),
        Some(value) => value.into_string().map(Some).map_err(|_| {
            RuntimeError::config_message(
                Some(TOKEN_VAR),
                format!("{TOKEN_VAR} is refused: it is not valid UTF-8"),
            )
        }),
    }
}

/// Resolves the token off the async workers, since it may read or create a file.
async fn token(loaded: &Loaded) -> Result<(BearerToken, TokenSource), BoxError> {
    let env = env_token()?;
    let server = loaded.server.clone();
    let root = loaded.cache_root.clone();
    let port = loaded.port;
    let resolved = tokio::task::spawn_blocking(move || {
        resolve_token(env.as_deref(), &server, root.as_deref(), port)
    })
    .await
    .map_err(|e| RuntimeError::internal("resolving the server token", e))??;
    Ok(resolved)
}

async fn run(cli: Cli) -> Result<(), BoxError> {
    let loaded = load(&cli).await?;
    if cli.print_token {
        if loaded.port == 0 {
            return Err(RuntimeError::config_message(
                Some("--port"),
                "--print-token needs a fixed port; port 0 has no lasting token",
            )
            .into());
        }
        let (token, _) = token(&loaded).await?;
        print_token(&token);
        return Ok(());
    }
    let (roots, editable) = roots(&loaded.server, &cli.allow_root).await?;

    let listener =
        tokio::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, loaded.port)))
            .await
            .map_err(|e| format!("cannot bind 127.0.0.1:{}: {e}", loaded.port))?;
    let bound_port = listener.local_addr()?.port();
    let (token, source) = token(&loaded).await?;

    let conn = ConnectionOpts {
        address: cli.address.clone(),
        username: cli.username.clone(),
        password: cli.password.clone(),
        tls: tls_mode(cli.tls, cli.ca_cert.as_deref()),
    };
    let doctor = DoctorOpts {
        config_path: cli.config.clone(),
        conn: conn.clone(),
        only: None,
    };
    let rt = GeckoRuntime::builder(loaded.gecko, conn)
        .with_owner_files(OwnerFiles::files(&cli.config, &PathEnv::from_process())?)
        .with_own_port(bound_port)
        .build();
    let state = AppState::new(rt, loaded.server, token, bound_port, doctor)
        .with_roots(roots)
        .with_editable(editable);

    tracing::info!("gecko-server listening on 127.0.0.1:{bound_port}");
    match &source {
        TokenSource::Env => tracing::info!("bearer token from the environment"),
        TokenSource::File(path) => {
            tracing::info!("bearer token from {}", path.display());
        }
        TokenSource::Cached(path) => {
            tracing::info!("bearer token from {}", path.display());
        }
        TokenSource::Ephemeral => {
            tracing::info!("bearer token generated in memory for this ephemeral port");
        }
    }

    let jobs = state.jobs.clone();
    let streams = state.shutdown.clone();
    // Stopped with the event streams at shutdown, and by the guard on any other exit.
    let sweeper_stop = streams.child_token();
    let _sweeper_guard = sweeper_stop.clone().drop_guard();
    jobs.spawn_sweeper(SWEEP_INTERVAL, sweeper_stop);
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let serve = axum::serve(listener, gecko_server::app(state))
        .with_graceful_shutdown(async move {
            let _ = stop_rx.await;
        })
        .into_future();
    tokio::pin!(serve);
    tokio::select! {
        served = &mut serve => served?,
        () = shutdown_signal() => {
            tracing::info!("gecko-server shutting down");
            jobs.begin_draining();
            let _ = stop_tx.send(());
            // `serve` is polled while the jobs finish, so it sees the shutdown and
            // stops accepting connections; open event streams keep it running.
            let mut served = None;
            {
                let drained = drain_jobs(&jobs);
                tokio::pin!(drained);
                loop {
                    tokio::select! {
                        result = &mut serve, if served.is_none() => served = Some(result),
                        () = &mut drained => break,
                    }
                }
            }
            streams.cancel();
            match served {
                Some(served) => served?,
                None => match tokio::time::timeout(DRAIN_LIMIT, &mut serve).await {
                    Ok(served) => served?,
                    // Matched, as absent, by
                    // `sigterm_with_an_open_stream_exits_within_the_deadline`.
                    Err(_) => tracing::warn!(
                        "in-flight requests did not finish within {} s; abandoning them",
                        DRAIN_LIMIT.as_secs()
                    ),
                },
            }
        }
    }

    Ok(())
}

/// Waits up to [`JOB_GRACE`] for every running job to finish (the drain has already
/// cancelled the queued ones); a job still running then is abandoned when the runtime
/// shuts down.
async fn drain_jobs(jobs: &JobStore) {
    let running = jobs.active_count();
    if running == 0 {
        return;
    }
    tracing::info!(
        "waiting up to {} s for {}",
        JOB_GRACE.as_secs(),
        jobs_phrase(running)
    );
    let finished = tokio::time::timeout(JOB_GRACE, jobs.wait_idle()).await;
    let left = match finished {
        Ok(()) => 0,
        Err(_) => jobs.active_count(),
    };
    match left {
        // Matched by `sigterm_waits_for_a_short_running_job` in tests/server_test.rs.
        0 => tracing::info!("every running job finished"),
        left => {
            // Matched by `sigterm_with_an_open_stream_exits_within_the_deadline` in
            // tests/server_test.rs.
            tracing::warn!(
                "{} still running after {} s; abandoning {}",
                jobs_phrase(left),
                JOB_GRACE.as_secs(),
                if left == 1 { "it" } else { "them" }
            );
        }
    }
}

/// `n` jobs, in words.
fn jobs_phrase(n: usize) -> String {
    if n == 1 {
        "1 job".to_string()
    } else {
        format!("{n} jobs")
    }
}

/// Resolves on ctrl-c or SIGTERM.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!("cannot listen for ctrl-c: {e}");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(e) => {
                tracing::warn!("cannot listen for SIGTERM: {e}");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

/// Writes the token to stdout for `--print-token`.
#[allow(clippy::print_stdout)]
fn print_token(token: &BearerToken) {
    println!("{}", token.reveal());
}
