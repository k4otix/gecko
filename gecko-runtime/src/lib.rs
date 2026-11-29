//! # gecko-runtime
//!
//! The library behind the `gecko` command line: configuration, the typed
//! [`RuntimeError`], progress reporting through an [`Observer`], and the operations
//! the commands run. It prints nothing itself.

#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::fmt;

use gecko_engine::db::router::TlsMode;

pub mod config;
pub mod doctor;
pub mod error;
pub mod observer;
pub mod ops;
pub mod orchestrator;

pub use error::{ErrorCode, ErrorEnvelope, RuntimeError};
pub use observer::{BundleKind, NoopObserver, Observer, RuntimeEvent};

/// How to reach a TypeDB server.
#[derive(Clone)]
pub struct ConnectionOpts {
    /// The server address; `None` defers to the `[typedb] endpoint` in `gecko.toml`.
    pub address: Option<String>,
    pub username: String,
    pub password: String,
    pub tls: TlsMode,
}

impl fmt::Debug for ConnectionOpts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectionOpts")
            .field("address", &self.address)
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .field("tls", &self.tls)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_opts_debug_redacts_password() {
        let opts = ConnectionOpts {
            address: Some("localhost:1729".into()),
            username: "admin".into(),
            password: "hunter2-secret".into(),
            tls: TlsMode::Disabled,
        };
        let shown = format!("{opts:?}");
        assert!(!shown.contains("hunter2-secret"), "{shown}");
        assert!(shown.contains("[REDACTED]"), "{shown}");
        assert!(shown.contains("admin") && shown.contains("localhost:1729"));
    }
}
