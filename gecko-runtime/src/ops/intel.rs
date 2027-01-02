//! Loading, listing and removing the intelligence sources of a database.

use std::collections::BTreeMap;

use chrono::Utc;
use cyber_gecko::intel::convert::convert;
use cyber_gecko::intel::resolve::{self, IntelSourceRow, Listed, Recognised};
use cyber_gecko::intel::write::{import_writes, removal_writes};
use cyber_gecko::intel::{Marking, empty_okf, to_okf};
use gecko_engine::db::TransactionReader;
use gecko_engine::syncer::bundle::SyncResult;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::Database;
use crate::bounded::{InputFile, MAX_STIX_BYTES};
use crate::error::RuntimeError;
use crate::observer::{BundleKind, RuntimeEvent};
use crate::ops::sync::require_cyber;
use crate::ops::{apply_all_schemas, blocking, sync_bundle_applied};
use crate::policy::validate_intel_source_name;

/// The result of loading one intelligence source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SyncIntelOutcome {
    pub database: String,
    pub source: String,
    pub objects_found: usize,
    /// How many objects are stored: those the file holds, and those it only names.
    pub records: usize,
    pub statements: usize,
    pub mentions: usize,
    /// How many things in the file were not stored, by what they are.
    pub left_out: BTreeMap<String, usize>,
    #[serde(flatten)]
    pub recognised: Recognised,
    /// The most restrictive marking anywhere in the file; none when it has none.
    pub marking: Option<Marking>,
    /// The ids and labels that could not be read as a marking.
    pub unread_markings: Listed,
    pub result: SyncResult,
}

/// The result of removing one intelligence source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RemoveIntelOutcome {
    pub database: String,
    pub source: String,
    /// Whether a belief refers to the source, so that its name was kept without its content.
    pub retired: bool,
}

/// The intelligence sources of one database, by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IntelSourcesOutcome {
    pub database: String,
    pub sources: Vec<IntelSourceRow>,
}

impl Database {
    /// Loads the STIX file at `file` as the source `source`, in place of an earlier one of
    /// that name. The database must hold ATT&CK already, so that the reply can say what was
    /// recognised.
    pub async fn sync_intel(
        &self,
        file: impl Into<InputFile>,
        source: &str,
    ) -> Result<SyncIntelOutcome, RuntimeError> {
        let file = file.into();
        let doing = "loading an intelligence source";
        let extensions = self.inner.extensions()?;
        require_cyber(&extensions)?;
        validate_intel_source_name(source)?;
        let mut db = self.inner.router(&self.name);
        let refused = |e| self.detect_read_error(e, doing);
        self.require_database("; sync the ATT&CK bundle into it first")
            .await?;

        // Before the file is read: the wrong database is what to put right first.
        let graph = self.unchecked_reader(doing).await?;
        resolve::check_attack(&graph).await.map_err(refused)?;
        resolve::check_bundle(&graph, source)
            .await
            .map_err(refused)?;
        drop(graph);

        self.observer.event(RuntimeEvent::ParsingBundle {
            kind: BundleKind::Intel,
            path: file.path().to_path_buf(),
        });
        let (json, canonical) = file
            .read(MAX_STIX_BYTES, "file", "Failed to read STIX JSON")
            .await?;
        let (content, hash) = blocking("STIX conversion", move || {
            let hash: String = Sha256::digest(json.as_bytes())
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            convert(&json).map(|content| (content, hash))
        })
        .await?
        .map_err(|message| RuntimeError::InvalidInput {
            field: "file".to_string(),
            message,
        })?;

        apply_all_schemas(&mut db, &extensions, None)
            .await
            .map_err(|e| {
                self.inner
                    .with_mode(e.context("Failed to ensure database schema"))
            })?;
        let graph = self.unchecked_reader(doing).await?;
        let recognised = resolve::recognised(&graph, source, &content)
            .await
            .map_err(refused)?;
        drop(graph);

        let mut manifest = to_okf(source, &content, &hash, Utc::now());
        manifest.bundle_path = canonical.to_string_lossy().into_owned();
        self.observer.event(RuntimeEvent::BundleConceptsFound {
            kind: BundleKind::Intel,
            count: content.records.len(),
            bundle_name: manifest.bundle_name.clone(),
            database: self.name.clone(),
        });
        let writes = import_writes(source, &content);
        let result = sync_bundle_applied(&mut db, &manifest, &writes, None)
            .await
            .map_err(|e| self.inner.with_mode(e))?;
        self.inner.invalidate_database_caches(&self.name);
        self.observer.event(RuntimeEvent::SyncCompleted {
            result: result.clone(),
        });
        Ok(SyncIntelOutcome {
            database: self.name.clone(),
            source: source.to_string(),
            objects_found: content.objects,
            records: content.records.len(),
            statements: content.statements.len(),
            mentions: content.mentions.len(),
            left_out: content.left_out,
            recognised,
            marking: content.marking,
            unread_markings: Listed::of(&content.unread_markings),
            result,
        })
    }

    /// Removes the source `source` with all it says. When a belief refers to it, its name
    /// stays, retired.
    pub async fn remove_intel(&self, source: &str) -> Result<RemoveIntelOutcome, RuntimeError> {
        let doing = "removing an intelligence source";
        let extensions = self.inner.extensions()?;
        require_cyber(&extensions)?;
        validate_intel_source_name(source)?;
        let mut db = self.inner.router(&self.name);
        self.require_database("").await?;
        let refused = |e| self.detect_read_error(e, doing);
        let graph = self.snapshot(doing).await?;
        let retired = resolve::is_retired(&graph, source).await.map_err(refused)?;
        resolve::check_bundle(&graph, source)
            .await
            .map_err(refused)?;
        drop(graph);
        let Some(already) = retired else {
            return Err(RuntimeError::NotFound {
                resource: "intel source".to_string(),
                id: source.to_string(),
                message: format!("the database has no source `{source}`"),
            });
        };
        // The writes name every type that hangs from a record, and the source may be of a
        // version that had fewer. Comes after what refuses, which changes nothing.
        apply_all_schemas(&mut db, &extensions, None)
            .await
            .map_err(|e| {
                self.inner
                    .with_mode(e.context("Failed to ensure database schema"))
            })?;
        let writes = removal_writes(source);
        let result = sync_bundle_applied(&mut db, &empty_okf(source), &writes, None)
            .await
            .map_err(|e| self.inner.with_mode(e))?;
        self.inner.invalidate_database_caches(&self.name);
        Ok(RemoveIntelOutcome {
            database: self.name.clone(),
            source: source.to_string(),
            // The sync counts only what it retires now.
            retired: already || result.concepts_retired > 0,
        })
    }

    /// The database's intelligence sources, by name.
    pub async fn intel_sources(&self) -> Result<IntelSourcesOutcome, RuntimeError> {
        let doing = "reading the intelligence sources";
        require_cyber(&self.inner.extensions()?)?;
        self.require_database("").await?;
        let graph = self.snapshot(doing).await?;
        let sources = resolve::sources(&graph)
            .await
            .map_err(|e| self.detect_read_error(e, doing))?;
        Ok(IntelSourcesOutcome {
            database: self.name.clone(),
            sources,
        })
    }

    /// A reader over one read transaction, whether or not the database holds a ledger yet.
    async fn unchecked_reader(&self, doing: &str) -> Result<TransactionReader, RuntimeError> {
        let failed = |e| self.inner.db_error(e, Some(doing));
        let handle = self.inner.router(&self.name).graph_handle().await;
        TransactionReader::open(handle.map_err(failed)?)
            .await
            .map_err(failed)
    }
}
