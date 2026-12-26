//! [`MemSession::check`]: runs a check the owner configured and records its receipt.

use std::future::Future;

use gecko_extension_api::ledger::CallOutcome;
use gecko_extension_api::{MemId, MissingIds, ObservedCall, ProvenanceSource, RunContext, kebab};
use gecko_ledger::Ledger;
use serde::{Deserialize, Serialize};

use crate::check::{CheckRun, run_check};
use crate::config::CheckConfig;
use crate::error::RuntimeError;
use crate::ops::non_blank;
use crate::ops::session::MemSession;

/// The operation, as errors word it.
const DOING: &str = "checking";

/// The receipt of a check, which holds none of its output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CheckOutcome {
    /// The database written.
    pub database: String,
    /// The actor who asked for the check, and who alone sees its receipt.
    pub actor: String,
    /// The host's run the receipt was recorded in, which is not the session's.
    pub run_id: String,
    /// The receipt, an observation a belief can cite.
    pub observation: String,
    /// The check.
    pub name: String,
    /// `ok` when the command exited by itself with code 0.
    #[serde(with = "kebab")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "gecko_extension_api::kebab::KebabCallOutcome")
    )]
    pub outcome: CallOutcome,
    /// The command's exit code; `null` when a signal ended it.
    pub exit_code: Option<i32>,
    /// Whether it was stopped because its time was up.
    pub timed_out: bool,
}

/// A check that ended.
#[derive(Debug, Clone, PartialEq)]
pub struct CheckReport {
    pub outcome: CheckOutcome,
    /// The end of what the command printed, secrets included: for the actor who asked only,
    /// and so for no job record, event or log.
    pub output_tail: String,
}

/// How a call of [`MemSession::check`] ended.
#[derive(Debug, Clone, PartialEq)]
pub enum CheckExit {
    /// The command ended or ran out of time, and its receipt is stored.
    Completed(Box<CheckReport>),
    /// It was cancelled, and nothing was written.
    Cancelled,
}

impl MemSession {
    /// Refuses, as [`check`](Self::check) would, a check that the config does not have and
    /// one that could not be recorded. It runs nothing, so a caller that starts checks in
    /// the background can answer these at once.
    pub async fn check_ready(&self, name: &str) -> Result<(), RuntimeError> {
        self.configured(name)?;
        self.store(DOING).await.map(drop)
    }

    /// The check `name` of the config.
    fn configured(&self, name: &str) -> Result<&CheckConfig, RuntimeError> {
        non_blank("name", name)?;
        let checks = &self.database().inner.cfg.checks;
        checks.get(name).ok_or_else(|| RuntimeError::InputNotFound {
            field: "name",
            resource: "check",
            ids: MissingIds::one(MemId::new(name)),
            message: format!("no check `{name}` is configured in gecko.toml"),
        })
    }

    /// Runs the check `name` of the config until it ends or `cancel` completes, and records
    /// its receipt as the host, for the session's actor. A failed command is a completed
    /// check whose outcome is `error`; one that cannot be started is
    /// [`RuntimeError::Orchestrator`].
    pub async fn check(
        &self,
        name: &str,
        source: ProvenanceSource,
        cancel: impl Future<Output = ()>,
    ) -> Result<CheckExit, RuntimeError> {
        let ctx = self.host_context(source);
        self.logged("check", ctx.run_id, self.checked(name, &ctx, cancel))
            .await
    }

    async fn checked(
        &self,
        name: &str,
        ctx: &RunContext,
        cancel: impl Future<Output = ()>,
    ) -> Result<CheckExit, RuntimeError> {
        let check = self.configured(name)?;
        let db = self.database();
        // A check that could not be recorded is not run.
        let store = self.store(DOING).await?;
        let CheckRun {
            observation,
            exit_code,
            timed_out,
            cancelled,
            output_tail,
            output: _,
        } = run_check(name, check, cancel).await?;
        if cancelled {
            return Ok(CheckExit::Cancelled);
        }
        let outcome = observation.outcome;
        let (extension, function) = (observation.extension.clone(), observation.function.clone());
        let ledger = Ledger::new(store, None);
        let id = ledger
            .host_observe(ctx, vec![observation])
            .await
            .map_err(|e| self.epistemic(e, DOING))?
            .pop()
            .ok_or_else(|| RuntimeError::Internal {
                message: format!("the receipt of check `{name}` got no id"),
                source: None,
            })?;
        self.keep_receipt(ObservedCall {
            id: id.clone(),
            extension,
            function,
            outcome,
        });
        Ok(CheckExit::Completed(Box::new(CheckReport {
            outcome: CheckOutcome {
                database: db.name.clone(),
                actor: db.actor.as_str().to_string(),
                run_id: ctx.run_id.to_string(),
                observation: id.0,
                name: name.to_string(),
                outcome,
                exit_code,
                timed_out,
            },
            output_tail,
        })))
    }
}
