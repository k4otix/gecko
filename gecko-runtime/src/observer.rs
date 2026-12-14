//! Incremental progress reporting.
//!
//! The runtime performs no printing of its own. Each operation reports the
//! progress lines and warnings a user would want to see as [`RuntimeEvent`]s to an
//! [`Observer`], and the caller decides how to render them.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use gecko_engine::syncer::bundle::SyncResult;

/// What kind of source a bundle is parsed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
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
    /// The embedding model `model_id` is being fetched into `dest` from `source`,
    /// the base URL it downloads from; `mirror` is that mirror, or `None` for the
    /// default HuggingFace Hub.
    FetchingModel {
        model_id: String,
        dest: PathBuf,
        mirror: Option<String>,
        source: String,
    },
    /// The model file `filename` is about to download from `url`.
    FetchingModelFile { filename: String, url: String },
    /// `received` bytes of the model file `filename` have arrived, of `total` when
    /// the server announced a size.
    ModelFileProgress {
        filename: String,
        received: u64,
        total: Option<u64>,
    },
    /// The model file `filename` matched its pinned SHA-256.
    ModelFileVerified { filename: String },
    /// The model file `filename` has no pinned digest; `sha256` is the one computed.
    ModelFileHashed { filename: String, sha256: String },
    /// The model fetch finished, whether it succeeded or failed; no further model
    /// events follow.
    ModelFetchEnded,
    /// The server deleted `database` (or it did not exist); its index file is
    /// cleaned up next.
    DatabaseDropped { database: String },
    /// A dropped database's index file was removed.
    IndexRemoved { path: PathBuf },
    /// Removing or locating a dropped database's index file failed. The index is a
    /// rebuildable bolt-on, so the drop itself succeeded.
    IndexWarning { message: String },
    /// A run changed `database`'s semantic index but its handle does not save the
    /// index file, so the changes stay in this process's memory; `reason` says why
    /// (another process holds the file's lock, the index was evicted, or the lock
    /// file failed). Sent at the end of the run, after its playbook logs.
    IndexNotSaved { database: String, reason: String },
    /// A run of the playbook `concept_id` is starting; the playbook is fetched next.
    ExecutingPlaybook { concept_id: String },
    /// The playbook `concept_id` was fetched and is about to run in the sandbox
    /// with the activated `extensions`. `engine` is its informational engine token.
    PlaybookResolved {
        concept_id: String,
        extensions: Vec<String>,
        engine: String,
    },
    /// The running playbook wrote `line` to stderr. A run's lines arrive in order
    /// while it runs, each as its `\n` is written, and an unterminated last line once
    /// the guest exits; all arrive before its outcome returns, including a run that
    /// then ends in an error.
    PlaybookLog { line: String },
    /// The playbook logged more than `limit_bytes` bytes or `limit_lines` lines; the
    /// rest were dropped. Sent once, as soon as the cut is final, and after the run's
    /// last [`RuntimeEvent::PlaybookLog`].
    PlaybookLogsTruncated {
        limit_bytes: usize,
        limit_lines: usize,
    },
}

/// A serializable view of a [`RuntimeEvent`], tagged by `name`, for clients that
/// receive progress over the wire. Each variant mirrors the event variant of the
/// same name; paths are rendered as strings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "name", rename_all = "snake_case")]
pub enum RuntimeEventView {
    /// See [`RuntimeEvent::BringingUpTypeDb`].
    BringingUpTypeDb { version: String, address: String },
    /// See [`RuntimeEvent::DownloadingTypeDb`].
    DownloadingTypeDb {
        version: String,
        archive: String,
        url: String,
    },
    /// See [`RuntimeEvent::ParsingBundle`].
    ParsingBundle { kind: BundleKind, path: String },
    /// See [`RuntimeEvent::BundleConceptsFound`].
    BundleConceptsFound {
        kind: BundleKind,
        count: usize,
        bundle_name: String,
        database: String,
    },
    /// See [`RuntimeEvent::StixLinking`].
    StixLinking { typed: usize, requirements: usize },
    /// See [`RuntimeEvent::BundleWarning`].
    BundleWarning { message: String },
    /// See [`RuntimeEvent::SyncCompleted`].
    SyncCompleted { result: SyncResult },
    /// See [`RuntimeEvent::SensorNotice`].
    SensorNotice { message: String },
    /// See [`RuntimeEvent::FetchingModel`].
    FetchingModel {
        model_id: String,
        dest: String,
        mirror: Option<String>,
        source: String,
    },
    /// See [`RuntimeEvent::FetchingModelFile`].
    FetchingModelFile { filename: String, url: String },
    /// See [`RuntimeEvent::ModelFileProgress`]; `total` is null when the server
    /// announced no size.
    ModelFileProgress {
        filename: String,
        received: u64,
        total: Option<u64>,
    },
    /// See [`RuntimeEvent::ModelFileVerified`].
    ModelFileVerified { filename: String },
    /// See [`RuntimeEvent::ModelFileHashed`].
    ModelFileHashed { filename: String, sha256: String },
    /// See [`RuntimeEvent::ModelFetchEnded`].
    ModelFetchEnded,
    /// See [`RuntimeEvent::DatabaseDropped`].
    DatabaseDropped { database: String },
    /// See [`RuntimeEvent::IndexRemoved`].
    IndexRemoved { path: String },
    /// See [`RuntimeEvent::IndexWarning`].
    IndexWarning { message: String },
    /// See [`RuntimeEvent::IndexNotSaved`].
    IndexNotSaved { database: String, reason: String },
    /// See [`RuntimeEvent::ExecutingPlaybook`].
    ExecutingPlaybook { concept_id: String },
    /// See [`RuntimeEvent::PlaybookResolved`].
    PlaybookResolved {
        concept_id: String,
        extensions: Vec<String>,
        engine: String,
    },
    /// See [`RuntimeEvent::PlaybookLog`].
    PlaybookLog { line: String },
    /// See [`RuntimeEvent::PlaybookLogsTruncated`].
    PlaybookLogsTruncated {
        limit_bytes: usize,
        limit_lines: usize,
    },
}

impl From<&RuntimeEvent> for RuntimeEventView {
    fn from(event: &RuntimeEvent) -> Self {
        use RuntimeEvent as E;
        match event {
            E::BringingUpTypeDb { version, address } => Self::BringingUpTypeDb {
                version: version.clone(),
                address: address.clone(),
            },
            E::DownloadingTypeDb {
                version,
                archive,
                url,
            } => Self::DownloadingTypeDb {
                version: version.clone(),
                archive: archive.display().to_string(),
                url: url.clone(),
            },
            E::ParsingBundle { kind, path } => Self::ParsingBundle {
                kind: *kind,
                path: path.display().to_string(),
            },
            E::BundleConceptsFound {
                kind,
                count,
                bundle_name,
                database,
            } => Self::BundleConceptsFound {
                kind: *kind,
                count: *count,
                bundle_name: bundle_name.clone(),
                database: database.clone(),
            },
            E::StixLinking {
                typed,
                requirements,
            } => Self::StixLinking {
                typed: *typed,
                requirements: *requirements,
            },
            E::BundleWarning { message } => Self::BundleWarning {
                message: message.clone(),
            },
            E::SyncCompleted { result } => Self::SyncCompleted {
                result: result.clone(),
            },
            E::SensorNotice { message } => Self::SensorNotice {
                message: message.clone(),
            },
            E::FetchingModel {
                model_id,
                dest,
                mirror,
                source,
            } => Self::FetchingModel {
                model_id: model_id.clone(),
                dest: dest.display().to_string(),
                mirror: mirror.clone(),
                source: source.clone(),
            },
            E::FetchingModelFile { filename, url } => Self::FetchingModelFile {
                filename: filename.clone(),
                url: url.clone(),
            },
            E::ModelFileProgress {
                filename,
                received,
                total,
            } => Self::ModelFileProgress {
                filename: filename.clone(),
                received: *received,
                total: *total,
            },
            E::ModelFileVerified { filename } => Self::ModelFileVerified {
                filename: filename.clone(),
            },
            E::ModelFileHashed { filename, sha256 } => Self::ModelFileHashed {
                filename: filename.clone(),
                sha256: sha256.clone(),
            },
            E::ModelFetchEnded => Self::ModelFetchEnded,
            E::DatabaseDropped { database } => Self::DatabaseDropped {
                database: database.clone(),
            },
            E::IndexRemoved { path } => Self::IndexRemoved {
                path: path.display().to_string(),
            },
            E::IndexWarning { message } => Self::IndexWarning {
                message: message.clone(),
            },
            E::IndexNotSaved { database, reason } => Self::IndexNotSaved {
                database: database.clone(),
                reason: reason.clone(),
            },
            E::ExecutingPlaybook { concept_id } => Self::ExecutingPlaybook {
                concept_id: concept_id.clone(),
            },
            E::PlaybookResolved {
                concept_id,
                extensions,
                engine,
            } => Self::PlaybookResolved {
                concept_id: concept_id.clone(),
                extensions: extensions.clone(),
                engine: engine.clone(),
            },
            E::PlaybookLog { line } => Self::PlaybookLog { line: line.clone() },
            E::PlaybookLogsTruncated {
                limit_bytes,
                limit_lines,
            } => Self::PlaybookLogsTruncated {
                limit_bytes: *limit_bytes,
                limit_lines: *limit_lines,
            },
        }
    }
}

/// A sink for [`RuntimeEvent`]s.
pub trait Observer: Send + Sync {
    /// Receives one event. On a long-lived host it must not block: a playbook's log
    /// events arrive on the worker that runs its guest, which cannot be timed out or
    /// cancelled until this returns.
    fn event(&self, event: RuntimeEvent);

    /// Whether this observer uses events at all. An operation may skip building
    /// events, such as one per playbook log line, for an observer that returns
    /// `false`.
    fn wants_events(&self) -> bool {
        true
    }
}

/// An [`Observer`] that discards every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopObserver;

impl Observer for NoopObserver {
    fn event(&self, _event: RuntimeEvent) {}

    fn wants_events(&self) -> bool {
        false
    }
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

    #[test]
    fn runtime_event_views_serialize_tagged() {
        let json = |e: RuntimeEvent| serde_json::to_value(RuntimeEventView::from(&e)).unwrap();
        assert_eq!(
            json(RuntimeEvent::ParsingBundle {
                kind: BundleKind::Okf,
                path: "/a/b".into(),
            }),
            serde_json::json!({"name": "parsing_bundle", "kind": "okf", "path": "/a/b"})
        );
        assert_eq!(
            json(RuntimeEvent::ModelFileProgress {
                filename: "f".into(),
                received: 3,
                total: None,
            }),
            serde_json::json!({
                "name": "model_file_progress", "filename": "f", "received": 3, "total": null
            })
        );
        assert_eq!(
            json(RuntimeEvent::PlaybookLog { line: "hi".into() }),
            serde_json::json!({"name": "playbook_log", "line": "hi"})
        );
        assert_eq!(
            json(RuntimeEvent::ModelFetchEnded),
            serde_json::json!({"name": "model_fetch_ended"})
        );
    }

    #[test]
    fn sync_and_path_event_views_round_trip() {
        let result = SyncResult {
            concepts_inserted: 2,
            links_attempted: 5,
            ..SyncResult::default()
        };
        let cases = [
            (
                RuntimeEvent::SyncCompleted {
                    result: result.clone(),
                },
                serde_json::json!({
                    "name": "sync_completed",
                    "result": serde_json::to_value(&result).unwrap(),
                }),
            ),
            (
                RuntimeEvent::IndexRemoved {
                    path: PathBuf::from("/data/db.hnsw"),
                },
                serde_json::json!({"name": "index_removed", "path": "/data/db.hnsw"}),
            ),
        ];
        for (event, wire) in cases {
            let view = RuntimeEventView::from(&event);
            assert_eq!(serde_json::to_value(&view).unwrap(), wire);
            let back: RuntimeEventView = serde_json::from_value(wire).unwrap();
            assert_eq!(back, view);
        }
        assert_eq!(
            serde_json::to_value(&result).unwrap()["concepts_inserted"],
            2
        );
    }
}
