//! Syncing bundles into a database: OKF bundles and, with the cyber extension,
//! STIX bundles and sensor files.

use std::path::Path;
use std::sync::Arc;

use gecko_engine::db::RouterGraphStore;
use gecko_engine::okf::parser::parse_bundle;
use gecko_engine::okf::types::OkfBundle;
use gecko_engine::syncer::bundle::SyncResult;
use serde::{Deserialize, Serialize};

#[cfg(feature = "cyber")]
use crate::bounded::{InputFile, MAX_SENSOR_BYTES, MAX_STIX_BYTES};
use crate::error::RuntimeError;
use crate::observer::{BundleKind, Observer, RuntimeEvent};
use crate::ops::lifecycle::parse_error;
#[cfg(feature = "cyber")]
use crate::ops::sync_manifest;
use crate::ops::{apply_all_schemas, blocking, documents, sync_bundle_applied};
use crate::policy::CheckedDir;
use crate::{Database, Extensions, GeckoRuntime, RuntimeInner};

/// The bundle name a STIX import gets when none is given.
pub const STIX_DEFAULT_BUNDLE_NAME: &str = "stix-sync";

/// The result of syncing an OKF bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SyncOkfOutcome {
    pub database: String,
    pub bundle_name: String,
    pub concepts_found: usize,
    /// What the parser skipped or could not read.
    pub warnings: Vec<String>,
    pub result: SyncResult,
}

/// The result of syncing a STIX bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SyncStixOutcome {
    pub database: String,
    pub bundle_name: String,
    pub concepts_found: usize,
    pub typed_relations: usize,
    pub analytic_requirements: usize,
    pub result: SyncResult,
}

/// The result of syncing a sensor file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SyncSensorsOutcome {
    pub database: String,
    pub bundle_name: String,
    pub sensors_found: usize,
    pub result: SyncResult,
    /// What the file declares that ATT&CK does not use.
    pub notices: Vec<String>,
}

/// Replaces a concept-ID collision from a STIX import with STIX guidance: imports
/// that ship the same STIX objects, such as two ATT&CK domains, each need their own
/// database. Any other error passes through unchanged.
#[cfg(feature = "cyber")]
pub(crate) fn stix_collision_guidance(err: RuntimeError) -> RuntimeError {
    match err {
        RuntimeError::ConceptIdCollision {
            bundle,
            ids,
            source,
            ..
        } => {
            let message = format!(
                "STIX bundle `{bundle}` ships {} object(s) this database already holds in another \
                 import: {}. STIX imports that ship the same objects, such as two ATT&CK domains \
                 (Enterprise, Mobile, ICS), cannot share a database: import this bundle into its \
                 own database with `--database <name>`. Importing it under the bundle name that \
                 holds them would replace that import, not add to it. Nothing was committed.",
                ids.len(),
                gecko_engine::db::router::collision_list(&ids)
            );
            RuntimeError::ConceptIdCollision {
                bundle,
                ids,
                message,
                source,
            }
        }
        other => other,
    }
}

/// Adds to the refusal of a sync that would retype documents cyber typed, when cyber is not
/// among `extensions`, how to enable it. Any other error passes through unchanged.
#[cfg(feature = "cyber")]
pub(crate) fn name_disabled_cyber(err: RuntimeError, extensions: &Extensions) -> RuntimeError {
    match err {
        RuntimeError::TypeChangeReferenced {
            ids,
            context,
            source,
        } if require_cyber(extensions).is_err()
            && ids
                .iter()
                .any(|(_, stored, _)| cyber_gecko::DOCUMENT_TYPES.contains(&stored.as_str())) =>
        {
            let hint = "these documents were typed by the cyber extension, which is not enabled: \
                        add \"cyber\" to [extensions] enabled";
            let context = match context {
                Some(context) => format!("{context}; {hint}"),
                None => hint.to_string(),
            };
            RuntimeError::TypeChangeReferenced {
                ids,
                context: Some(context),
                source,
            }
        }
        other => other,
    }
}

/// A parsed OKF bundle ready to sync, so a caller can name the target database
/// after the bundle without reading it twice. It syncs only into a database of the
/// runtime that prepared it, whose extensions it carries.
pub struct PreparedOkfSync {
    manifest: OkfBundle,
    extensions: Extensions,
    origin: Arc<RuntimeInner>,
}

impl PreparedOkfSync {
    /// The name the bundle declares.
    pub fn bundle_name(&self) -> &str {
        &self.manifest.bundle_name
    }
}

/// Assembles the extensions, reports the parse to `observer`, and parses the bundle
/// at `bundle_path` off the async runtime.
async fn prepare_okf(
    inner: &Arc<RuntimeInner>,
    observer: &dyn Observer,
    bundle_path: &Path,
) -> Result<PreparedOkfSync, RuntimeError> {
    let extensions = inner.extensions()?;
    observer.event(RuntimeEvent::ParsingBundle {
        kind: BundleKind::Okf,
        path: bundle_path.to_path_buf(),
    });
    let manifest = {
        let root = bundle_path.to_path_buf();
        blocking("bundle parse", move || parse_bundle(&root)).await?
    }
    .map_err(|e| parse_error("Failed to parse OKF bundle", bundle_path, e))?;
    Ok(PreparedOkfSync {
        manifest,
        extensions,
        origin: Arc::clone(inner),
    })
}

impl GeckoRuntime {
    /// Parses the OKF bundle at `bundle_path` for a later
    /// [`Database::sync_prepared`], reporting the parse first.
    pub async fn prepare_okf_sync(
        &self,
        bundle_path: &Path,
    ) -> Result<PreparedOkfSync, RuntimeError> {
        prepare_okf(&self.inner, self.observer.as_ref(), bundle_path).await
    }
}

impl Database {
    /// Parses the OKF bundle at `bundle_path` and syncs it, ensuring the schema
    /// first. The parser's warnings are reported before anything touches the
    /// database, so they reach the observer even when the sync then fails.
    pub async fn sync_okf(&self, bundle_path: &Path) -> Result<SyncOkfOutcome, RuntimeError> {
        let prepared = prepare_okf(&self.inner, self.observer.as_ref(), bundle_path).await?;
        self.sync_prepared(prepared).await
    }

    /// Parses and syncs the OKF bundle directory `checked`, confirming it is still the
    /// directory checked before the parse and again before anything is written; a
    /// directory swapped meanwhile is refused with [`PATH_REFUSED`](crate::policy::PATH_REFUSED)
    /// and nothing is written.
    pub async fn sync_okf_checked(
        &self,
        checked: &CheckedDir,
    ) -> Result<SyncOkfOutcome, RuntimeError> {
        self.sync_okf_checked_with(checked, || {}).await
    }

    /// [`Database::sync_okf_checked`], running `after_parse` between the parse and the
    /// second check. For tests that swap the directory during the parse.
    #[doc(hidden)]
    pub async fn sync_okf_checked_with(
        &self,
        checked: &CheckedDir,
        after_parse: impl FnOnce(),
    ) -> Result<SyncOkfOutcome, RuntimeError> {
        checked.recheck().await?;
        let prepared = prepare_okf(&self.inner, self.observer.as_ref(), checked.path()).await?;
        after_parse();
        checked.recheck().await?;
        self.sync_prepared(prepared).await
    }

    /// Syncs a bundle [`GeckoRuntime::prepare_okf_sync`] parsed, ensuring the
    /// schema first. The loaded extensions type the documents they define before anything
    /// touches the database, check them against the graph once the schema is applied, and
    /// link them in the sync's transaction. The parser's warnings and the typing's are
    /// reported before anything touches the database. A bundle another runtime prepared is
    /// refused.
    pub async fn sync_prepared(
        &self,
        prepared: PreparedOkfSync,
    ) -> Result<SyncOkfOutcome, RuntimeError> {
        self.own(&prepared)?;
        self.observer.event(RuntimeEvent::BundleConceptsFound {
            kind: BundleKind::Okf,
            count: prepared.manifest.concepts.len(),
            bundle_name: prepared.manifest.bundle_name.clone(),
            database: self.name.clone(),
        });
        let (mut manifest, extensions) = self.typed(prepared).await?;

        let mut db = self.inner.router(&self.name);
        apply_all_schemas(&mut db, &extensions, None)
            .await
            .map_err(|e| {
                self.inner
                    .with_mode(e.context("Failed to ensure database schema"))
            })?;

        let graph = RouterGraphStore::from_handle(
            db.graph_handle()
                .await
                .map_err(|e| self.inner.db_error(e, None))?,
        );
        let check = documents::check_documents(&manifest, &extensions, &graph)
            .await
            .map_err(|e| {
                self.inner
                    .graph_error(e, &self.name, "checking the bundle's documents")
            })?;
        self.report_warnings(&check.warnings);
        documents::refuse(check.refusals)?;
        manifest.warnings.extend(check.warnings);

        let hooks = documents::DocumentHooks::of(&manifest, &extensions);
        let result = sync_bundle_applied(&mut db, &manifest, &[], Some(&hooks))
            .await
            .map_err(|e| self.inner.with_mode(e));
        #[cfg(feature = "cyber")]
        let result = result.map_err(|e| name_disabled_cyber(e, &extensions));
        let result = result?;
        self.inner.invalidate_database_caches(&self.name);
        self.observer.event(RuntimeEvent::SyncCompleted {
            result: result.clone(),
        });
        Ok(SyncOkfOutcome {
            database: self.name.clone(),
            bundle_name: manifest.bundle_name,
            concepts_found: manifest.concepts.len(),
            warnings: manifest.warnings,
            result,
        })
    }

    /// Refuses a bundle that another runtime prepared.
    pub(crate) fn own(&self, prepared: &PreparedOkfSync) -> Result<(), RuntimeError> {
        if Arc::ptr_eq(&prepared.origin, &self.inner) {
            return Ok(());
        }
        Err(RuntimeError::InvalidInput {
            field: "prepared".to_string(),
            message: format!(
                "bundle '{}' was prepared by another runtime; prepare it with the runtime \
                 that owns database '{}'",
                prepared.manifest.bundle_name, self.name
            ),
        })
    }

    /// The bundle with its documents typed by the extensions, and those. Its warnings are the
    /// parser's and the typing's, which the observer is told of. Touches no database.
    pub(crate) async fn typed(
        &self,
        prepared: PreparedOkfSync,
    ) -> Result<(OkfBundle, Extensions), RuntimeError> {
        let PreparedOkfSync {
            mut manifest,
            extensions,
            ..
        } = prepared;
        self.report_warnings(&manifest.warnings);
        let typing = {
            let extensions = Arc::clone(&extensions);
            blocking("document typing", move || {
                documents::type_documents(&mut manifest, &extensions).map(|w| (manifest, w))
            })
            .await?
        };
        let (mut manifest, typed) = typing?;
        self.report_warnings(&typed);
        manifest.warnings.extend(typed);
        Ok((manifest, extensions))
    }

    /// Tells the observer of each of a bundle's `warnings`.
    pub(crate) fn report_warnings(&self, warnings: &[String]) {
        for message in warnings {
            self.observer.event(RuntimeEvent::BundleWarning {
                message: message.clone(),
            });
        }
    }

    /// Converts the STIX 2.1 bundle at `bundle_path` and syncs it with its typed
    /// relations and analytic requirements. `bundle_name` replaces
    /// [`STIX_DEFAULT_BUNDLE_NAME`]; the file's canonical path is the recorded
    /// bundle path.
    #[cfg(feature = "cyber")]
    pub async fn sync_stix(
        &self,
        source: impl Into<InputFile>,
        bundle_name: Option<&str>,
    ) -> Result<SyncStixOutcome, RuntimeError> {
        let source = source.into();
        let extensions = self.inner.extensions()?;
        require_cyber(&extensions)?;
        if let Some(name) = bundle_name {
            crate::policy::validate_stix_bundle_name(name)?;
        }
        self.observer.event(RuntimeEvent::ParsingBundle {
            kind: BundleKind::Stix,
            path: source.path().to_path_buf(),
        });
        let (bundle_json, canonical) = source
            .read(MAX_STIX_BYTES, "bundle_path", "Failed to read STIX JSON")
            .await?;
        let (mut manifest, rels, writes) = blocking("STIX conversion", move || {
            cyber_gecko::stix::to_okf(&bundle_json).map(|(manifest, rels)| {
                let writes = cyber_gecko::stix::cyber_post_sync(&rels);
                (manifest, rels, writes)
            })
        })
        .await?
        .map_err(|e| RuntimeError::InvalidInput {
            field: "bundle_path".to_string(),
            message: format!("STIX parse error: {e}"),
        })?;
        if let Some(name) = bundle_name {
            manifest.bundle_name = name.to_string();
        }
        manifest.bundle_path = canonical.to_string_lossy().into_owned();

        self.observer.event(RuntimeEvent::BundleConceptsFound {
            kind: BundleKind::Stix,
            count: manifest.concepts.len(),
            bundle_name: manifest.bundle_name.clone(),
            database: self.name.clone(),
        });
        self.observer.event(RuntimeEvent::StixLinking {
            typed: rels.typed.len(),
            requirements: rels.requirements.len(),
        });

        let mut db = self.inner.router(&self.name);
        let result = sync_manifest(
            &mut db,
            &extensions,
            &manifest,
            &writes,
            Some(&cyber_gecko::stix::StixLinkResync(&rels)),
        )
        .await
        .map_err(|e| stix_collision_guidance(self.inner.with_mode(e)))?;
        self.inner.invalidate_database_caches(&self.name);
        self.observer.event(RuntimeEvent::SyncCompleted {
            result: result.clone(),
        });
        Ok(SyncStixOutcome {
            database: self.name.clone(),
            bundle_name: manifest.bundle_name,
            concepts_found: manifest.concepts.len(),
            typed_relations: rels.typed.len(),
            analytic_requirements: rels.requirements.len(),
            result,
        })
    }

    /// Syncs a sensor file into this database, which must already hold the ATT&CK
    /// bundle. Refuses a missing database, a database without ATT&CK detection
    /// data, a bundle name that holds other records, and a file the graph does not
    /// resolve; after the sync, reports what the file declares that ATT&CK does
    /// not use. `bundle_name` defaults to `sensors`. One connection serves every
    /// step.
    #[cfg(feature = "cyber")]
    pub async fn sync_sensors(
        &self,
        source: impl Into<InputFile>,
        bundle_name: Option<&str>,
    ) -> Result<SyncSensorsOutcome, RuntimeError> {
        let source = source.into();
        use cyber_gecko::sensors;
        use gecko_extension_api::GraphReader;

        let extensions = self.inner.extensions()?;
        require_cyber(&extensions)?;
        let bundle_name = bundle_name.unwrap_or(sensors::DEFAULT_BUNDLE_NAME);
        crate::policy::validate_sensor_bundle_name(bundle_name)?;

        let (inner, database) = (&self.inner, &self.name);
        let db_err = |e, context: Option<&str>| inner.db_error(e, context);
        let mut db = inner.router(database);
        self.require_database("; sync the ATT&CK bundle into it first")
            .await?;

        self.observer.event(RuntimeEvent::ParsingBundle {
            kind: BundleKind::Sensors,
            path: source.path().to_path_buf(),
        });
        let (yaml, canonical) = source
            .read(MAX_SENSOR_BYTES, "file", "Failed to read sensor file")
            .await?;
        let parsed = sensors::parse(&yaml).map_err(|e| RuntimeError::InvalidInput {
            field: "file".to_string(),
            message: format!("sensor file error: {e}"),
        })?;

        let graph: Arc<dyn GraphReader> = Arc::new(RouterGraphStore::from_handle(
            db.graph_handle().await.map_err(|e| db_err(e, None))?,
        ));
        sensors::check_attack(&graph).await.map_err(|e| {
            sensor_check_error(
                inner,
                database,
                e,
                "database",
                &format!("database {database} rejected"),
                &format!("reading database {database} to check that it holds ATT&CK"),
            )
        })?;
        sensors::check_bundle_name(&graph, bundle_name)
            .await
            .map_err(|e| {
                sensor_check_error(
                    inner,
                    database,
                    e,
                    "bundle_name",
                    "the bundle name was rejected",
                    &format!("reading database {database} to check the bundle name"),
                )
            })?;

        crate::ops::apply_all_schemas(&mut db, &extensions, None)
            .await
            .map_err(|e| inner.with_mode(e.context("Failed to ensure database schema")))?;

        sensors::check_against_graph(&graph, &parsed)
            .await
            .map_err(|e| {
                sensor_check_error(
                    inner,
                    database,
                    e,
                    "file",
                    "sensor file rejected",
                    &format!("reading database {database} to check the sensor file contents"),
                )
            })?;

        let mut manifest = sensors::to_okf(&parsed, bundle_name);
        manifest.bundle_path = canonical.to_string_lossy().into_owned();
        self.observer.event(RuntimeEvent::BundleConceptsFound {
            kind: BundleKind::Sensors,
            count: parsed.sensors.len(),
            bundle_name: manifest.bundle_name.clone(),
            database: database.clone(),
        });
        let result = sync_bundle_applied(&mut db, &manifest, &[], None)
            .await
            .map_err(|e| inner.with_mode(e))?;
        self.inner.invalidate_database_caches(&self.name);
        self.observer.event(RuntimeEvent::SyncCompleted {
            result: result.clone(),
        });

        let notices = sensors::notices(&graph, &parsed)
            .await
            .map_err(|e| notices_error(inner, database, e))?;
        for notice in &notices {
            self.observer.event(RuntimeEvent::SensorNotice {
                message: notice.clone(),
            });
        }
        Ok(SyncSensorsOutcome {
            database: database.clone(),
            bundle_name: manifest.bundle_name,
            sensors_found: parsed.sensors.len(),
            result,
            notices,
        })
    }

    /// Refuses a database that the server does not have, with `advice` after the message.
    pub(crate) async fn require_database(&self, advice: &str) -> Result<(), RuntimeError> {
        // Never from the cache: what follows would create a database dropped a moment ago.
        let failed = |e| self.inner.db_error(e, Some("Failed to list databases"));
        let databases = self.inner.router(&self.name).list_databases().await;
        if databases.map_err(failed)?.contains(&self.name) {
            return Ok(());
        }
        let name = &self.name;
        Err(RuntimeError::database_not_found(
            name,
            format!("database {name} does not exist{advice}"),
        ))
    }
}

/// Refuses an operation that needs the cyber extension when the config has not
/// enabled it.
#[cfg(feature = "cyber")]
pub(crate) fn require_cyber(extensions: &Extensions) -> Result<(), RuntimeError> {
    if extensions.iter().any(|ext| ext.name() == "cyber-gecko") {
        return Ok(());
    }
    Err(RuntimeError::config_message(
        Some("extensions.enabled"),
        "this command needs the cyber extension; add \"cyber\" to [extensions] enabled in gecko.toml",
    ))
}

/// Classifies a failed read of `database`'s post-sync notices: a graph read that
/// lost the server is unreachable, one whose schema does not match is a missing
/// schema, and any other failure is a storage failure.
#[cfg(feature = "cyber")]
fn notices_error(
    inner: &crate::RuntimeInner,
    database: &str,
    err: cyber_gecko::sensors::SensorError,
) -> RuntimeError {
    use cyber_gecko::sensors::SensorError;
    use gecko_extension_api::EpistemicError;
    const READING: &str = "reading the post-sync notices";
    match err {
        SensorError::GraphRead(
            e @ (EpistemicError::Unreachable(_) | EpistemicError::SchemaMismatch { .. }),
        ) => inner.epistemic_error(e, database, Some(READING)),
        other => RuntimeError::storage(READING, other),
    }
}

/// Classifies a failed sensor check of `database`: a rejection is the user's input
/// to change, `field` naming it and `rejected` leading the message; a graph read
/// that lost the server is unreachable; one whose schema does not match is a
/// missing schema; and any other failed or unreadable graph read is a storage
/// failure. `reading` names the database and the check, and the check's error is
/// kept as the source.
#[cfg(feature = "cyber")]
fn sensor_check_error(
    inner: &crate::RuntimeInner,
    database: &str,
    err: cyber_gecko::sensors::SensorError,
    field: &str,
    rejected: &str,
    reading: &str,
) -> RuntimeError {
    use cyber_gecko::sensors::SensorError;
    use gecko_extension_api::EpistemicError;
    match err {
        SensorError::Rejected(reason) => RuntimeError::InvalidInput {
            field: field.to_string(),
            message: format!("{rejected}: {reason}"),
        },
        SensorError::GraphRead(
            e @ (EpistemicError::Unreachable(_) | EpistemicError::SchemaMismatch { .. }),
        ) => inner.epistemic_error(e, database, Some(reading)),
        other => RuntimeError::storage(reading, other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GeckoConfig;
    use crate::observer::RecordingObserver;
    use crate::ops::lifecycle::tests::assert_shape;
    use serde_json::json;
    use std::path::PathBuf;

    /// A bundle whose root index has frontmatter that is not a mapping: the parser
    /// warns about it and still parses the one concept.
    fn bundle_with_a_warning() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("bundle.json"), r#"{"name":"warned"}"#).unwrap();
        std::fs::write(dir.path().join("index.md"), "---\n- a\n---\n# Root\n").unwrap();
        std::fs::write(
            dir.path().join("page.md"),
            "---\ntype: note\ntitle: Page\n---\n# Page\n",
        )
        .unwrap();
        dir
    }

    #[tokio::test]
    async fn observer_receives_pre_sync_warnings_before_error() {
        let bundle = bundle_with_a_warning();
        let recording = Arc::new(RecordingObserver::default());
        let rt = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default())
            .with_observer(recording.clone());

        let err = rt
            .database("warned")
            .sync_okf(bundle.path())
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::TypeDbUnreachable { .. }),
            "{err}"
        );

        let events = recording.events();
        assert!(
            matches!(
                &events[0],
                RuntimeEvent::ParsingBundle { kind: BundleKind::Okf, path } if path == bundle.path()
            ),
            "{events:?}"
        );
        assert!(
            matches!(
                &events[1],
                RuntimeEvent::BundleConceptsFound {
                    kind: BundleKind::Okf,
                    bundle_name,
                    database,
                    ..
                } if bundle_name == "warned" && database == "warned"
            ),
            "{events:?}"
        );
        assert!(
            matches!(&events[2], RuntimeEvent::BundleWarning { message } if message.contains("not a mapping")),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, RuntimeEvent::SyncCompleted { .. })),
            "{events:?}"
        );
    }

    #[tokio::test]
    async fn sync_okf_reports_a_missing_bundle_after_announcing_the_parse() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("absent");
        let recording = Arc::new(RecordingObserver::default());
        let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .with_observer(recording.clone());
        let err = db.sync_okf(&missing).await.unwrap_err();
        assert!(matches!(err, RuntimeError::NotFound { .. }), "{err}");
        assert!(
            err.to_string().starts_with("Failed to parse OKF bundle: "),
            "{err}"
        );
        assert_eq!(recording.events().len(), 1);
    }

    /// A bundle directory under a fresh allowed root, and the roots.
    fn rooted_bundle() -> (tempfile::TempDir, crate::policy::AllowedRoots, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let bundle = root.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        std::fs::write(
            bundle.join("page.md"),
            "---\ntype: note\ntitle: P\n---\n# P\n",
        )
        .unwrap();
        let roots =
            crate::policy::AllowedRoots::new("roots", &[root.path().to_path_buf()]).unwrap();
        (root, roots, bundle)
    }

    #[tokio::test]
    async fn a_checked_sync_parses_then_reaches_the_database() {
        let (_root, roots, bundle) = rooted_bundle();
        let checked = roots.check_dir(bundle.to_str().unwrap()).await.unwrap();
        let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        let err = db.sync_okf_checked(&checked).await.unwrap_err();
        assert!(
            matches!(err, RuntimeError::TypeDbUnreachable { .. }),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_dir_swapped_during_the_parse_is_refused_before_connecting() {
        let (_root, roots, bundle) = rooted_bundle();
        let checked = roots.check_dir(bundle.to_str().unwrap()).await.unwrap();
        let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        let moved = bundle.with_file_name("moved");
        let err = db
            .sync_okf_checked_with(&checked, || {
                std::fs::rename(&bundle, &moved).unwrap();
                std::fs::create_dir(&bundle).unwrap();
            })
            .await
            .unwrap_err();
        assert!(crate::policy::is_path_refused(&err), "{err}");
    }

    /// A prepared sync names its bundle after one parse, and syncing it reports the
    /// rest of the sync to the database's observer.
    #[tokio::test]
    async fn a_prepared_sync_names_the_bundle_then_syncs_it() {
        let bundle = bundle_with_a_warning();
        let parse_events = Arc::new(RecordingObserver::default());
        let rt = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default());
        let prepared = rt
            .with_observer(parse_events.clone())
            .prepare_okf_sync(bundle.path())
            .await
            .unwrap();
        assert_eq!(prepared.bundle_name(), "warned");
        assert!(matches!(
            parse_events.events().as_slice(),
            [RuntimeEvent::ParsingBundle { .. }]
        ));

        let sync_events = Arc::new(RecordingObserver::default());
        let err = rt
            .database(prepared.bundle_name().to_string())
            .with_observer(sync_events.clone())
            .sync_prepared(prepared)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::TypeDbUnreachable { .. }),
            "{err}"
        );
        assert!(matches!(
            sync_events.events().as_slice(),
            [
                RuntimeEvent::BundleConceptsFound { .. },
                RuntimeEvent::BundleWarning { .. }
            ]
        ));
    }

    /// A prepared sync carries its runtime's extensions, so a database of another
    /// runtime refuses it before reporting or touching anything.
    #[tokio::test]
    async fn a_prepared_sync_is_refused_by_a_database_of_another_runtime() {
        let bundle = bundle_with_a_warning();
        let preparer = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default());
        let prepared = preparer.prepare_okf_sync(bundle.path()).await.unwrap();

        let events = Arc::new(RecordingObserver::default());
        let other = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default());
        let err = other
            .database("warned")
            .with_observer(events.clone())
            .sync_prepared(prepared)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::InvalidInput { ref field, .. } if field == "prepared"),
            "{err}"
        );
        assert!(err.to_string().contains("another runtime"), "{err}");
        assert!(events.events().is_empty(), "{:?}", events.events());
    }

    #[test]
    fn sync_dtos_serde_roundtrip_and_shape_snapshots() {
        let result = SyncResult {
            concepts_inserted: 1,
            ..SyncResult::default()
        };
        let result_json = serde_json::to_value(&result).unwrap();
        assert_eq!(result_json["concepts_inserted"], json!(1));
        assert_shape(
            &SyncOkfOutcome {
                database: "d".into(),
                bundle_name: "b".into(),
                concepts_found: 3,
                warnings: vec!["w".into()],
                result: result.clone(),
            },
            json!({
                "database": "d",
                "bundle_name": "b",
                "concepts_found": 3,
                "warnings": ["w"],
                "result": result_json,
            }),
        );
        assert_shape(
            &SyncStixOutcome {
                database: "d".into(),
                bundle_name: "stix-sync".into(),
                concepts_found: 3,
                typed_relations: 4,
                analytic_requirements: 5,
                result: result.clone(),
            },
            json!({
                "database": "d",
                "bundle_name": "stix-sync",
                "concepts_found": 3,
                "typed_relations": 4,
                "analytic_requirements": 5,
                "result": result_json,
            }),
        );
        assert_shape(
            &SyncSensorsOutcome {
                database: "d".into(),
                bundle_name: "sensors".into(),
                sensors_found: 2,
                result,
                notices: vec!["n".into()],
            },
            json!({
                "database": "d",
                "bundle_name": "sensors",
                "sensors_found": 2,
                "result": result_json,
                "notices": ["n"],
            }),
        );
    }

    #[cfg(feature = "cyber")]
    mod cyber {
        use super::*;
        use gecko_engine::db::router::DbError;

        /// Regression test: an error that is not a collision passes through unchanged.
        #[test]
        fn stix_collision_guidance_passes_other_errors_through() {
            let err = RuntimeError::from_db(
                DbError::Query("boom".into()),
                "localhost:1729",
                Some("Failed to sync bundle"),
            );
            let out = stix_collision_guidance(err);
            assert!(matches!(out, RuntimeError::Query { .. }));
            assert_eq!(
                out.to_string(),
                "Failed to sync bundle: TypeDB query error: boom"
            );
        }

        /// Regression test: a collision reads as the STIX guidance alone, keeping
        /// its structured ids.
        #[test]
        fn stix_collision_guidance_replaces_a_collision_message() {
            let err = RuntimeError::from_db(
                DbError::ConceptIdCollision {
                    bundle: "attack-mobile".into(),
                    ids: vec![("attack-pattern--1".into(), Some("stix-sync".into()))],
                },
                "localhost:1729",
                Some("Failed to sync bundle"),
            );
            let out = stix_collision_guidance(err);
            let text = out.to_string();
            assert!(
                text.starts_with("STIX bundle `attack-mobile` ships 1 object(s)"),
                "{text}"
            );
            assert!(text.contains("`attack-pattern--1` (bundle `stix-sync`)"));
            assert!(text.ends_with("Nothing was committed."), "{text}");
            match out {
                RuntimeError::ConceptIdCollision { bundle, ids, .. } => {
                    assert_eq!(bundle, "attack-mobile");
                    assert_eq!(ids.len(), 1);
                }
                other => panic!("expected a collision, got {other}"),
            }
        }

        /// The default STIX bundle name is the name the converter gives a bundle.
        #[test]
        fn the_default_stix_bundle_name_matches_the_converter() {
            let (manifest, _) = cyber_gecko::stix::to_okf(r#"{"type":"bundle","objects":[]}"#)
                .expect("an empty STIX bundle converts");
            assert_eq!(manifest.bundle_name, STIX_DEFAULT_BUNDLE_NAME);
        }

        /// A config with the cyber extension enabled.
        fn cyber_config() -> GeckoConfig {
            GeckoConfig {
                extensions: crate::config::ExtSel {
                    enabled: vec!["cyber".into()],
                },
                ..GeckoConfig::default()
            }
        }

        fn assert_needs_cyber(err: RuntimeError) {
            match err {
                RuntimeError::Config { field, message, .. } => {
                    assert_eq!(field.as_deref(), Some("extensions.enabled"));
                    assert!(message.contains("cyber"), "{message}");
                }
                other => panic!("expected a Config error, got {other:?}"),
            }
        }

        #[tokio::test]
        async fn sync_stix_requires_the_cyber_extension_before_reading_the_file() {
            let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
            let err = db
                .sync_stix(Path::new("/nonexistent/attack.json"), None)
                .await
                .unwrap_err();
            assert_needs_cyber(err);
        }

        #[tokio::test]
        async fn sync_sensors_requires_the_cyber_extension_before_connecting() {
            let db = crate::tests::runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
            let err = db
                .sync_sensors(Path::new("/nonexistent/sensors.yaml"), None)
                .await
                .unwrap_err();
            assert_needs_cyber(err);
        }

        #[tokio::test]
        async fn sync_stix_validates_the_bundle_name_before_reading_the_file() {
            let db = crate::tests::runtime_at("127.0.0.1:1", cyber_config()).database("d");
            let err = db
                .sync_stix(Path::new("/nonexistent/attack.json"), Some("  "))
                .await
                .unwrap_err();
            assert_eq!(err.to_string(), "the bundle name must not be empty");
        }

        #[tokio::test]
        async fn sync_stix_refuses_an_empty_bundle_name() {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("attack.json");
            std::fs::write(&file, r#"{"type":"bundle","objects":[]}"#).unwrap();
            let db = crate::tests::runtime_at("127.0.0.1:1", cyber_config()).database("d");
            let err = db.sync_stix(&file, Some("  ")).await.unwrap_err();
            assert!(
                matches!(err, RuntimeError::InvalidInput { ref field, .. } if field == "bundle_name"),
                "{err}"
            );
            assert_eq!(err.to_string(), "the bundle name must not be empty");
        }

        #[tokio::test]
        async fn sync_sensors_refuses_a_malformed_bundle_name_before_connecting() {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("sensors.yaml");
            let db = crate::tests::runtime_at("127.0.0.1:1", cyber_config()).database("d");
            let err = db.sync_sensors(&file, Some("a b")).await.unwrap_err();
            assert_eq!(
                err.to_string(),
                "the bundle name 'a b' is not of the form [A-Za-z0-9._-]+"
            );
        }

        #[test]
        fn a_lost_server_during_a_sensor_check_is_typedb_unreachable() {
            use cyber_gecko::sensors::SensorError;
            use gecko_extension_api::EpistemicError;
            let inner = crate::tests::runtime_at("127.0.0.1:1", cyber_config()).inner;
            let err = sensor_check_error(
                &inner,
                "d",
                SensorError::GraphRead(EpistemicError::Unreachable("refused".into())),
                "file",
                "sensor file rejected",
                "reading database d to check the sensor file contents",
            );
            match &err {
                RuntimeError::TypeDbUnreachable {
                    context,
                    orchestrated_hint,
                    ..
                } => {
                    assert_eq!(
                        context.as_deref(),
                        Some("reading database d to check the sensor file contents")
                    );
                    assert!(orchestrated_hint, "the default mode is orchestrated");
                }
                other => panic!("expected TypeDbUnreachable, got {other:?}"),
            }
        }

        #[test]
        fn a_lost_server_reading_the_notices_is_typedb_unreachable() {
            use cyber_gecko::sensors::SensorError;
            use gecko_extension_api::EpistemicError;
            let inner = crate::tests::runtime_at("127.0.0.1:1", cyber_config()).inner;
            let lost = notices_error(
                &inner,
                "d",
                SensorError::GraphRead(EpistemicError::Unreachable("refused".into())),
            );
            match &lost {
                RuntimeError::TypeDbUnreachable {
                    context,
                    orchestrated_hint,
                    ..
                } => {
                    assert_eq!(context.as_deref(), Some("reading the post-sync notices"));
                    assert!(orchestrated_hint, "the default mode is orchestrated");
                }
                other => panic!("expected TypeDbUnreachable, got {other:?}"),
            }
            let failed = notices_error(
                &inner,
                "d",
                SensorError::GraphRead(EpistemicError::Storage("x".into())),
            );
            assert!(matches!(failed, RuntimeError::Storage { .. }), "{failed:?}");
        }

        #[test]
        fn a_schema_mismatch_in_a_sensor_read_is_schema_missing() {
            use cyber_gecko::sensors::SensorError;
            use gecko_extension_api::EpistemicError;
            let inner = crate::tests::runtime_at("127.0.0.1:1", cyber_config()).inner;
            let mismatch = || {
                SensorError::GraphRead(EpistemicError::SchemaMismatch {
                    label: Some("monitored-environment".into()),
                    message: "[INF2] Type label 'monitored-environment' not found.".into(),
                })
            };
            let checked = sensor_check_error(
                &inner,
                "d",
                mismatch(),
                "file",
                "sensor file rejected",
                "reading database d to check the sensor file contents",
            );
            let notices = notices_error(&inner, "d", mismatch());
            for err in [checked, notices] {
                let env = err.to_envelope();
                assert_eq!(env.code, crate::ErrorCode::SchemaMissing, "{err:?}");
                assert!(
                    env.message.contains("schema-init --database d"),
                    "{}",
                    env.message
                );
            }
        }

        #[test]
        fn a_sensor_rejection_is_invalid_input_with_its_message() {
            use cyber_gecko::sensors::SensorError;
            let inner = crate::tests::runtime_at("127.0.0.1:1", cyber_config()).inner;
            let err = sensor_check_error(
                &inner,
                "d",
                SensorError::Rejected("no ATT&CK".into()),
                "database",
                "database d rejected",
                "reading database d to check that it holds ATT&CK",
            );
            match &err {
                RuntimeError::InvalidInput { field, message } => {
                    assert_eq!(field, "database");
                    assert_eq!(message, "database d rejected: no ATT&CK");
                }
                other => panic!("expected InvalidInput, got {other:?}"),
            }
        }

        #[test]
        fn a_failed_sensor_read_is_a_storage_error_with_its_cause() {
            use cyber_gecko::sensors::SensorError;
            use gecko_extension_api::EpistemicError;
            let inner = crate::tests::runtime_at("127.0.0.1:1", cyber_config()).inner;
            let err = sensor_check_error(
                &inner,
                "d",
                SensorError::GraphRead(EpistemicError::Storage("connection refused".into())),
                "file",
                "sensor file rejected",
                "reading database d to check the sensor file contents",
            );
            match &err {
                RuntimeError::Storage { message, source } => {
                    assert!(
                        message
                            .starts_with("reading database d to check the sensor file contents: "),
                        "{message}"
                    );
                    assert!(message.contains("connection refused"), "{message}");
                    assert!(source.is_some());
                }
                other => panic!("expected Storage, got {other:?}"),
            }
        }
    }
}
