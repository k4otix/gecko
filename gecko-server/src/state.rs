//! The state every handler and security layer shares.

use std::sync::Arc;

use gecko_runtime::GeckoRuntime;
use gecko_runtime::doctor::DoctorOpts;
use gecko_runtime::policy::AllowedRoots;
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;

use crate::config::ServerConfig;
use crate::jobs::JobStore;
use crate::locks::DbLocks;
use crate::security::HostAllow;
use crate::token::BearerToken;

/// The server's shared state. Cloning it is cheap.
#[derive(Clone)]
pub struct AppState {
    pub rt: GeckoRuntime,
    pub cfg: Arc<ServerConfig>,
    pub token: Arc<BearerToken>,
    pub host: HostAllow,
    pub locks: DbLocks,
    pub doctor: Arc<DoctorOpts>,
    /// The directories sync routes may read from; empty disables those routes.
    pub roots: Arc<AllowedRoots>,
    /// Permits for concurrent playbook runs.
    pub runs: Arc<Semaphore>,
    /// Every job the server holds, active and recently finished.
    pub jobs: JobStore,
    /// Cancelled when the server stops waiting for running jobs; open event streams
    /// end then.
    pub shutdown: CancellationToken,
}

impl AppState {
    /// State over `rt` whose Host check accepts `bound_port`, the port the listener
    /// actually bound.
    pub fn new(
        rt: GeckoRuntime,
        cfg: ServerConfig,
        token: BearerToken,
        bound_port: u16,
        doctor: DoctorOpts,
    ) -> AppState {
        let runs = Arc::new(Semaphore::new(cfg.max_concurrent_runs.get()));
        AppState {
            rt,
            cfg: Arc::new(cfg),
            token: Arc::new(token),
            host: HostAllow::new(bound_port),
            locks: DbLocks::default(),
            doctor: Arc::new(doctor),
            roots: Arc::new(AllowedRoots::default()),
            runs,
            jobs: JobStore::default(),
            shutdown: CancellationToken::new(),
        }
    }

    /// This state with `roots` as the directories sync routes may read from.
    pub fn with_roots(mut self, roots: AllowedRoots) -> AppState {
        self.roots = Arc::new(roots);
        self
    }
}
