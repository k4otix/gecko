//! The state every handler and security layer shares.

use std::sync::Arc;

use gecko_runtime::doctor::DoctorOpts;
use gecko_runtime::policy::{AllowedRoots, EditableRoots};
use gecko_runtime::{GeckoRuntime, StartedWith};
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
    /// The directories in which a playbook's file may be written; empty disables those routes.
    pub editable: Arc<EditableRoots>,
    /// The settings the server started with; `None` when it was not told.
    pub started: Option<StartedWith>,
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
            editable: Arc::new(EditableRoots::default()),
            started: None,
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

    /// This state with `editable` as the directories in which a playbook's file may be written.
    pub fn with_editable(mut self, editable: EditableRoots) -> AppState {
        self.editable = Arc::new(editable);
        self
    }

    /// This state with `started` as what the server read from its `gecko.toml`.
    pub fn with_started(mut self, started: StartedWith) -> AppState {
        self.started = Some(started);
        self
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;
    use std::path::PathBuf;

    use gecko_runtime::{ConnectionOpts, GeckoConfig, TlsMode};

    use super::*;
    use crate::token::resolve_token;

    #[test]
    fn new_state_has_no_roots_and_one_permit_per_concurrent_run() {
        let conn = ConnectionOpts {
            address: Some("127.0.0.1:1".into()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        };
        let cfg = ServerConfig {
            max_concurrent_runs: NonZeroUsize::new(3).unwrap(),
            ..ServerConfig::default()
        };
        let (token, _) =
            resolve_token(Some("0123456789abcdef0123456789abcdef"), &cfg, None, 0).unwrap();
        let doctor = DoctorOpts {
            config_path: PathBuf::from("/nonexistent/gecko.toml"),
            conn: conn.clone(),
            only: None,
        };
        let rt = GeckoRuntime::new(GeckoConfig::default(), conn);
        let state = AppState::new(rt, cfg, token, 7437, doctor);
        assert!(state.roots.is_empty());
        assert_eq!(state.runs.available_permits(), 3);
        assert_eq!(
            state.runs.available_permits(),
            state.cfg.max_concurrent_runs.get()
        );
        assert_eq!(state.jobs.active_count(), 0);
        assert!(!state.shutdown.is_cancelled());
    }
}
