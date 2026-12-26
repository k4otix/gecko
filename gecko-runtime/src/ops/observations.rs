//! The reads of observations, the receipts of calls the host executed, each answered as
//! the handle's actor from one read transaction.

use std::num::NonZeroUsize;

use chrono::Utc;
use gecko_extension_api::{ActorId, MemId};
use gecko_ledger::reads::{self, ObservationPage, ObservationQuery, ObservationView, ReadScope};
use serde::{Deserialize, Serialize};

use crate::Database;
use crate::error::RuntimeError;
use crate::ops::runs::valid_run_id;
use crate::ops::{at_most, non_blank};

/// The most observations one list page may ask for.
pub const MAX_OBSERVATION_PAGE: usize = 100;
/// The page size when a list does not ask for one.
pub const DEFAULT_OBSERVATION_PAGE: usize = reads::DEFAULT_PAGE.get();

/// Which of the actor's own observations to list.
#[derive(Debug, Clone, Default)]
pub struct ObservationListOpts {
    /// Only those recorded in this run.
    pub run_id: Option<String>,
    /// The page size; [`DEFAULT_OBSERVATION_PAGE`] when absent, at most
    /// [`MAX_OBSERVATION_PAGE`].
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// One page of the actor's own observations.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ObservationListOutcome {
    pub database: String,
    pub actor: String,
    #[serde(flatten)]
    pub page: ObservationPage,
}

/// One observation and what cites it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ObservationDetail {
    pub database: String,
    pub actor: String,
    #[serde(flatten)]
    pub view: ObservationView,
}

impl Database {
    /// The observations this handle's actor owns that match `opts`, newest first.
    pub async fn observation_list(
        &self,
        opts: ObservationListOpts,
    ) -> Result<ObservationListOutcome, RuntimeError> {
        if let Some(run_id) = &opts.run_id {
            valid_run_id(run_id)?;
        }
        if let Some(cursor) = &opts.cursor {
            non_blank("cursor", cursor)?;
        }
        let limit = opts.limit.unwrap_or(reads::DEFAULT_PAGE);
        at_most("limit", limit.get(), MAX_OBSERVATION_PAGE)?;
        let doing = "listing observations";
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let query = ObservationQuery {
            run_id: opts.run_id,
            limit,
            cursor: opts.cursor,
        };
        let page = reads::observation_list(&scope, &query)
            .await
            .map_err(|e| self.view_error(e, doing))?;
        Ok(ObservationListOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            page,
        })
    }

    /// The observation `id`, which this handle's actor owns or sees cited by a belief. Only
    /// the owner gets the output of a check.
    pub async fn observation(&self, id: &str) -> Result<ObservationDetail, RuntimeError> {
        non_blank("id", id)?;
        let doing = "reading an observation";
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let view = reads::observation(&scope, &MemId::new(id))
            .await
            .map_err(|e| self.view_error(e, doing))?;
        Ok(ObservationDetail {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            view,
        })
    }
}
