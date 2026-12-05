//! The run reads: the run list (the Activity Log) and one run's page, each answered
//! as the handle's actor from one read transaction.

use std::num::NonZeroUsize;

use chrono::Utc;
use gecko_extension_api::ActorId;
use mem_gecko::reads::{self, ReadScope, RunPage, RunQuery, RunSchema, RunView};
use serde::{Deserialize, Serialize};

use crate::Database;
use crate::config::ActorName;
use crate::error::RuntimeError;
use crate::ops::cursor::{CursorDomain, CursorScope, invalid_cursor};
use crate::ops::knowledge::{ConceptAttrs, PRE_BITEMPORAL_NOTE};
use crate::ops::{at_most, non_blank};

/// The most runs one list page may ask for.
pub const MAX_RUN_PAGE: usize = 100;
/// The page size when a list does not ask for one.
pub const DEFAULT_RUN_PAGE: usize = reads::DEFAULT_RUN_PAGE.get();
/// The longest run id a read accepts.
pub const MAX_RUN_ID_LEN: usize = 256;

/// The note on a database whose memory schema records no run facts.
const RUN_FACTS_NOTE: &str = "this database's memory schema predates run facts; \
     run `gecko schema-init` or a sync to record and filter them";

/// What to list. Each filter matches a run's recorded facts, and they combine with
/// AND.
#[derive(Debug, Clone, Default)]
pub struct RunListOpts {
    pub actor: Option<ActorName>,
    /// The kind of run, as `origin-kind` names it.
    pub kind: Option<String>,
    /// The concept a playbook run executed.
    pub concept_id: Option<String>,
    /// The page size; [`DEFAULT_RUN_PAGE`] when absent, at most [`MAX_RUN_PAGE`].
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page: opaque, and valid only in this runtime
    /// for the same database, actor and filters.
    pub cursor: Option<String>,
}

/// One page of the run list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunListOutcome {
    pub database: String,
    /// The actor the list is read as.
    pub actor: String,
    #[serde(flatten)]
    pub page: RunPage,
    /// Set when the database's schema limits what the list can show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One run's page.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RunDetail {
    pub database: String,
    /// The actor the page is read as; the run's own actor is `run.actor`.
    pub actor: String,
    pub run: RunView,
    /// Set when the database's schema limits what the page can show.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// How a run read answers on a schema with `attrs`.
enum RunMode {
    /// No memory schema: nothing to read.
    NoBeliefTier,
    /// A memory schema the reads cannot run on: nothing to read, and the note.
    PreBitemporal,
    /// Read, with what the schema lets the reads show.
    Read(RunSchema),
}

fn run_mode(attrs: &ConceptAttrs) -> RunMode {
    match (attrs.belief_tier, attrs.belief_validity) {
        (false, _) => RunMode::NoBeliefTier,
        (true, false) => RunMode::PreBitemporal,
        (true, true) => RunMode::Read(RunSchema {
            facts: attrs.run_facts,
            retired_at: attrs.retired_at,
        }),
    }
}

/// The one answer for a run the actor cannot open, whatever the reason.
fn not_found(id: &str) -> RuntimeError {
    RuntimeError::NotFound {
        resource: "run".to_string(),
        id: id.to_string(),
        message: format!("run `{id}` not found"),
    }
}

/// Refuses a run id that is blank, holds `/`, or is longer than [`MAX_RUN_ID_LEN`].
pub fn valid_run_id(id: &str) -> Result<(), RuntimeError> {
    let refuse = |message: &str| {
        Err(RuntimeError::InvalidInput {
            field: "run_id".to_string(),
            message: message.to_string(),
        })
    };
    if id.trim().is_empty() {
        return refuse("run_id must not be blank");
    }
    if id.contains('/') {
        return refuse("run_id must not contain `/`");
    }
    if id.len() > MAX_RUN_ID_LEN {
        return refuse(&format!(
            "run_id is {} bytes, over the limit of {MAX_RUN_ID_LEN}",
            id.len()
        ));
    }
    Ok(())
}

impl Database {
    /// The runs visible to this handle's actor that match `opts`, newest first.
    pub async fn run_list(&self, opts: RunListOpts) -> Result<RunListOutcome, RuntimeError> {
        for (field, value) in [
            ("kind", &opts.kind),
            ("concept_id", &opts.concept_id),
            ("cursor", &opts.cursor),
        ] {
            if let Some(v) = value {
                non_blank(field, v)?;
            }
        }
        let limit = opts.limit.unwrap_or(reads::DEFAULT_RUN_PAGE);
        at_most("limit", limit.get(), MAX_RUN_PAGE)?;
        let seal = self.inner.cursor_seal()?;
        let filters = [
            opts.actor.as_ref().map(ActorName::as_str),
            opts.kind.as_deref(),
            opts.concept_id.as_deref(),
        ];
        let bound = CursorScope {
            domain: CursorDomain::Runs,
            database: &self.name,
            reader: self.actor.as_str(),
            filters: &filters,
        };
        let cursor = opts
            .cursor
            .as_deref()
            .map(|c| {
                let bytes = seal.open(&bound, c)?;
                String::from_utf8(bytes).map_err(|_| invalid_cursor())
            })
            .transpose()?;
        let doing = "listing runs";
        let mut router = self.inner.router(&self.name);
        let attrs = ConceptAttrs::read(&self.inner, &mut router).await?;
        let outcome = |page: RunPage, note: Option<&str>| RunListOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            page,
            note: note.map(str::to_string),
        };
        let empty = RunPage {
            runs: Vec::new(),
            has_more: false,
            next_cursor: None,
        };
        let schema = match run_mode(&attrs) {
            RunMode::NoBeliefTier => return Ok(outcome(empty, None)),
            RunMode::PreBitemporal => return Ok(outcome(empty, Some(PRE_BITEMPORAL_NOTE))),
            RunMode::Read(schema) => schema,
        };
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let query = RunQuery {
            actor: opts.actor.as_ref().map(|a| ActorId::new(a.as_str())),
            kind: opts.kind.clone(),
            concept_id: opts.concept_id.clone(),
            limit,
            cursor,
        };
        let mut page = reads::run_list(&scope, &query, schema)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        // Every cursor leaves sealed, so none names a run, hidden or not.
        page.next_cursor = page
            .next_cursor
            .map(|c| seal.seal(&bound, c.as_bytes()))
            .transpose()?;
        Ok(outcome(page, (!schema.facts).then_some(RUN_FACTS_NOTE)))
    }

    /// The page of run `run_id`, as this handle's actor sees it.
    pub async fn run_detail(&self, run_id: &str) -> Result<RunDetail, RuntimeError> {
        valid_run_id(run_id)?;
        let doing = "reading a run";
        let mut router = self.inner.router(&self.name);
        let attrs = ConceptAttrs::read(&self.inner, &mut router).await?;
        let schema = match run_mode(&attrs) {
            RunMode::NoBeliefTier => return Err(not_found(run_id)),
            RunMode::PreBitemporal => {
                return Err(RuntimeError::NotFound {
                    resource: "run".to_string(),
                    id: run_id.to_string(),
                    message: format!("run `{run_id}` not found: {PRE_BITEMPORAL_NOTE}"),
                });
            }
            RunMode::Read(schema) => schema,
        };
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope =
            ReadScope::new(&reader, &actor, Utc::now()).with_key_hints(self.inner.key_hints());
        let run = reads::run_page(&scope, run_id, schema)
            .await
            .map_err(|e| self.read_error(e, doing))?
            .ok_or_else(|| not_found(run_id))?;
        Ok(RunDetail {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            run,
            note: (!schema.facts).then(|| RUN_FACTS_NOTE.to_string()),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_ids_are_checked_before_any_read() {
        for bad in ["", "  ", "a/b"] {
            assert!(valid_run_id(bad).is_err(), "{bad:?}");
        }
        assert!(valid_run_id(&"x".repeat(MAX_RUN_ID_LEN + 1)).is_err());
        assert!(valid_run_id(&"x".repeat(MAX_RUN_ID_LEN)).is_ok());
        assert!(valid_run_id("legacy-run").is_ok());
    }
}
