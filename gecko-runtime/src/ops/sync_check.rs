//! What a sync of a bundle would do, decided with the sync's own code and written nowhere.

use std::collections::BTreeSet;

use gecko_engine::db::required::defines_type;
use gecko_engine::db::router::DbError;
use gecko_engine::okf::types::OkfBundle;
use gecko_engine::syncer::bundle::{PlannedSync, plan_sync_of};
use gecko_extension_api::{EpistemicError, GraphReader};

use serde::{Deserialize, Serialize};

use crate::error::RuntimeError;
use crate::ops::sync::PreparedOkfSync;
use crate::ops::{SYNCING, documents, holds_earlier_memory};
use crate::{Database, Extensions};

/// A concept that a sync would write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckedConcept {
    pub id: String,
    /// The type it would have in the database: an extension's, or `concept`.
    pub concept_type: String,
    /// The program that a run of it would execute.
    pub program: Option<String>,
}

/// What a sync of an OKF bundle would do. Each list is sorted by id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncCheckOutcome {
    pub database: String,
    pub bundle_name: String,
    pub concepts_found: usize,
    /// What the parser skipped or could not read, and what the extensions doubt.
    pub warnings: Vec<String>,
    pub added: Vec<CheckedConcept>,
    /// Concepts whose content or type would change.
    pub updated: Vec<CheckedConcept>,
    pub deleted: Vec<String>,
    /// Dropped concepts that stay, marked as retired, since a belief refers to them.
    pub retired: Vec<String>,
    /// Dropped concepts that stay, since another bundle holds them.
    pub released: Vec<String>,
    pub unchanged: usize,
}

/// Why a sync would not go through, or why that cannot be told.
pub(crate) enum Stop {
    /// The database holds the memory of an earlier version.
    EarlierMemory,
    /// The schema lacks this, which a sync adds before it decides what to write.
    Lacks(String),
    /// What the extensions refuse, sorted.
    Documents(Vec<String>),
    /// The sync's own refusal, or a read that failed.
    Plan(DbError),
}

impl Database {
    /// What [`Database::sync_prepared`] of `prepared` would do now to the concepts, as far as
    /// reads can tell: what this refuses, the sync refuses with the same error (for a database of
    /// an earlier version's memory, with more words). Two things a sync makes are errors here, a
    /// database and a type that its schema lacks. What only the write finds, such as a document
    /// with the id of a memory item, is not found here. Nor does this tell that a sync from a
    /// copy moves the path that the database has for the bundle.
    pub async fn check_sync(
        &self,
        prepared: PreparedOkfSync,
    ) -> Result<SyncCheckOutcome, RuntimeError> {
        self.own(&prepared)?;
        let (bundle, extensions) = self.typed(prepared).await?;
        let mut warnings = bundle.warnings.clone();
        let advice = "; `gecko schema-init` or a sync makes it";
        self.require_database(advice).await?;
        let doing = "checking the bundle";
        let schema = self.inner.router(&self.name).database_schema().await;
        let schema = schema.map_err(|e| self.inner.db_error(e, Some(doing)))?;
        let reader = self.graph_store(doing).await?;

        let known = warnings.len();
        let foreseen = self
            .foresee(&bundle, &schema, &reader, &extensions, &mut warnings)
            .await?;
        self.report_warnings(&warnings[known..]);
        let plan = match foreseen {
            Ok(plan) => plan,
            Err(stop) => return Err(self.stopped(stop, &extensions)),
        };

        let written = |indices: &[&[usize]]| {
            let concepts = indices.iter().copied().flatten();
            let mut concepts: Vec<CheckedConcept> = concepts
                .map(|&i| &bundle.concepts[i])
                .map(|c| CheckedConcept {
                    id: c.concept_id.clone(),
                    concept_type: c.type_hint.as_deref().unwrap_or("concept").to_string(),
                    program: c.program.clone(),
                })
                .collect();
            concepts.sort_by(|a, b| a.id.cmp(&b.id));
            concepts
        };
        Ok(SyncCheckOutcome {
            database: self.name.clone(),
            added: written(&[&plan.insert]),
            updated: written(&[&plan.update, &plan.retyped]),
            deleted: plan.delete,
            retired: plan.retire,
            released: plan.release,
            unchanged: plan.skipped,
            concepts_found: bundle.concepts.len(),
            bundle_name: bundle.bundle_name,
            warnings,
        })
    }

    /// The error of a check that stopped at `stop`.
    fn stopped(&self, stop: Stop, extensions: &Extensions) -> RuntimeError {
        match stop {
            Stop::EarlierMemory => crate::earlier_memory_kept(&self.name),
            Stop::Lacks(lacks) => {
                let mismatch = format!("it lacks `{lacks}`, which a sync adds");
                crate::schema_missing(&self.name, Some(lacks), &mismatch, None)
            }
            Stop::Documents(refusals) => documents::refusal(refusals),
            Stop::Plan(e) => {
                let refusal = self.inner.db_error(e, Some(SYNCING));
                #[cfg(feature = "cyber")]
                let refusal = crate::ops::sync::name_disabled_cyber(refusal, extensions);
                #[cfg(not(feature = "cyber"))]
                let _ = extensions;
                refusal
            }
        }
    }

    /// What a sync of `bundle`, whose documents are typed, would do in this database of
    /// `schema`. What the extensions' checks warn about is added to `warnings`.
    pub(crate) async fn foresee(
        &self,
        bundle: &OkfBundle,
        schema: &str,
        reader: &dyn GraphReader,
        extensions: &Extensions,
        warnings: &mut Vec<String>,
    ) -> Result<Result<PlannedSync, Stop>, RuntimeError> {
        if holds_earlier_memory(schema) {
            return Ok(Err(Stop::EarlierMemory));
        }
        let hints = bundle
            .concepts
            .iter()
            .filter_map(|c| c.type_hint.as_deref());
        let mut needed = gecko_ledger::TIER_ROOTS
            .iter()
            .copied()
            .chain(["retired-at"])
            .chain(hints.collect::<BTreeSet<_>>());
        if let Some(lacks) = needed.find(|label| !defines_type(schema, label)) {
            return Ok(Err(Stop::Lacks(lacks.to_string())));
        }

        let check = match documents::check_documents(bundle, extensions, reader).await {
            Err(EpistemicError::SchemaMismatch { label, .. }) => {
                let lacks = label.unwrap_or_else(|| "a type of an extension".to_string());
                return Ok(Err(Stop::Lacks(lacks)));
            }
            check => check.map_err(|e| self.read_error(e, "checking the bundle's documents"))?,
        };
        warnings.extend(check.warnings);
        if !check.refusals.is_empty() {
            let mut refusals = check.refusals;
            refusals.sort();
            return Ok(Err(Stop::Documents(refusals)));
        }

        let mut router = self.inner.router(&self.name);
        let plan = plan_sync_of(&mut router, bundle, gecko_ledger::TIER_ROOTS).await;
        Ok(plan.map_err(Stop::Plan))
    }
}
