//! Incremental progress reporting.
//!
//! The runtime performs no printing of its own. Each operation reports the
//! progress lines and warnings a user would want to see as [`RuntimeEvent`]s to an
//! [`Observer`], and the caller decides how to render them.

use std::path::PathBuf;

use gecko_engine::syncer::bundle::SyncResult;

/// What kind of source a bundle is parsed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BundleKind {
    /// An OKF documentation bundle.
    Okf,
    /// A STIX 2.1 bundle.
    Stix,
    /// A sensors file.
    Sensors,
}

/// One unit of progress or one non-fatal warning.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum RuntimeEvent {
    /// The orchestrated TypeDB `version` is being brought up for `address`.
    BringingUpTypeDb { version: String, address: String },
    /// The pinned TypeDB `version` is downloading from `url` into `archive`.
    DownloadingTypeDb {
        version: String,
        archive: PathBuf,
        url: String,
    },
    /// A bundle of `kind` is being parsed from `path`.
    ParsingBundle { kind: BundleKind, path: PathBuf },
    /// A parsed bundle holds `count` items (concepts, or sensors for
    /// [`BundleKind::Sensors`]) and is about to sync into `database`.
    BundleConceptsFound {
        kind: BundleKind,
        count: usize,
        bundle_name: String,
        database: String,
    },
    /// STIX `typed` relations and `requirements` analytic requirements are being linked.
    StixLinking { typed: usize, requirements: usize },
    /// A warning the bundle parser raised.
    BundleWarning { message: String },
    /// A sync committed.
    SyncCompleted { result: SyncResult },
    /// A notice the sensors sync raised after committing.
    SensorNotice { message: String },
    /// The embedding model `model_id` is being fetched into `dest`; `mirror` is the
    /// mirror it comes from, or `None` for the default HuggingFace Hub.
    FetchingModel {
        model_id: String,
        dest: PathBuf,
        mirror: Option<String>,
    },
    /// The server deleted `database` (or it did not exist); its index file is
    /// cleaned up next.
    DatabaseDropped { database: String },
    /// A dropped database's index file was removed.
    IndexRemoved { path: PathBuf },
    /// Removing or locating a dropped database's index file failed. The index is a
    /// rebuildable bolt-on, so the drop itself succeeded.
    IndexWarning { message: String },
    /// A run of the playbook `concept_id` is starting; the playbook is fetched next.
    ExecutingPlaybook { concept_id: String },
    /// The playbook `concept_id` was fetched and is about to run in the sandbox
    /// with the activated `extensions`. `engine` is its informational engine token.
    PlaybookResolved {
        concept_id: String,
        extensions: Vec<String>,
        engine: String,
    },
}

/// A sink for [`RuntimeEvent`]s.
pub trait Observer: Send + Sync {
    /// Receives one event.
    fn event(&self, event: RuntimeEvent);
}

/// An [`Observer`] that discards every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopObserver;

impl Observer for NoopObserver {
    fn event(&self, _event: RuntimeEvent) {}
}

/// An [`Observer`] that keeps every event it receives, in order.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct RecordingObserver(std::sync::Mutex<Vec<RuntimeEvent>>);

#[cfg(test)]
impl RecordingObserver {
    /// The events received so far.
    pub(crate) fn events(&self) -> Vec<RuntimeEvent> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[cfg(test)]
impl Observer for RecordingObserver {
    fn event(&self, event: RuntimeEvent) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).push(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct Recording(Mutex<Vec<String>>);

    impl Observer for Recording {
        fn event(&self, event: RuntimeEvent) {
            self.0
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(format!("{event:?}"));
        }
    }

    #[test]
    fn an_observer_receives_events_and_the_noop_observer_discards_them() {
        let recording = Recording(Mutex::new(Vec::new()));
        recording.event(RuntimeEvent::BundleWarning {
            message: "w".into(),
        });
        NoopObserver.event(RuntimeEvent::BundleWarning {
            message: "w".into(),
        });
        let seen = recording.0.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].contains("BundleWarning"));
    }
}
