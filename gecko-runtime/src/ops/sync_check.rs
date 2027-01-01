//! What a sync of a bundle would do, decided with the sync's own code and written nowhere.

use std::collections::BTreeSet;

use gecko_engine::db::required::defines_type;
use gecko_engine::db::router::DbError;
use gecko_engine::okf::types::OkfBundle;
use gecko_engine::syncer::bundle::{PlannedSync, plan_sync_of};
use gecko_extension_api::{EpistemicError, GraphReader};

use crate::error::RuntimeError;
use crate::ops::{documents, holds_earlier_memory};
use crate::{Database, Extensions};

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
