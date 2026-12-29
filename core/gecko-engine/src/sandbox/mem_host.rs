//! The host's side of the guest's `mem.*` functions.
//!
//! [`ledger_extension_callback`] services every call to the extension `mem` with the run's
//! ledger. The guest supplies a payload and nothing else: the [`RunContext`] is the one the
//! host minted for the run, so its id, actor, class and source are never read from a
//! payload, and a payload that names one of them is refused as holding an unknown field.
//!
//! A call goes through one typed request ([`request`]), which a host that calls the ledger
//! itself builds from typed values. An error stays typed, as a [`MemCallError`], up to the
//! callback; the guest reads its text.
//!
//! Every call of a run shares the context's scratch. A belief is linked to the recalls that
//! surfaced its evidence by it, and may cite the calls of other extensions, which
//! [`observing_callback`](super::observe::observing_callback) records in it.

use std::sync::Arc;
use std::time::Instant;

use gecko_extension_api::ledger::{
    Asserted, CandidateOutcome, Ingested, LedgerReader, LedgerWriter, NearDuplicates,
    UnderminedBeliefs, Withdrawn,
};
use gecko_extension_api::{EpistemicError, RunContext, shown};
use serde_json::{Value, json};
use tracing::info;

use super::engine::ExtensionCallback;

pub mod request;

use request::{Assert, Contest, End, Ingest, MemInputError, Observe, Recall, RestsOn, Withdraw};

/// The extension name of the memory functions.
pub const MEM: &str = "mem";

/// A memory function a guest can call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemHostFn {
    Observe,
    Assert,
    End,
    Withdraw,
    Contest,
    RestsOn,
    Recall,
    Observations,
    Ingest,
}

impl MemHostFn {
    /// Every function.
    pub const ALL: [Self; 9] = [
        Self::Observe,
        Self::Assert,
        Self::End,
        Self::Withdraw,
        Self::Contest,
        Self::RestsOn,
        Self::Recall,
        Self::Observations,
        Self::Ingest,
    ];

    /// The name it is called and granted by, as in the scope `mem:rests_on`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Ingest => "ingest",
            Self::Assert => "assert",
            Self::End => "end",
            Self::Withdraw => "withdraw",
            Self::Contest => "contest",
            Self::RestsOn => "rests_on",
            Self::Recall => "recall",
            Self::Observations => "observations",
        }
    }

    /// What it does, in a few words for a person.
    pub fn description(self) -> &'static str {
        match self {
            Self::Observe => "Record something that happened as an episode",
            Self::Ingest => "Write beliefs drawn from messages, with those messages",
            Self::Assert => "Write a new belief",
            Self::End => "Retract a belief, or replace it with another",
            Self::Withdraw => "Undo an ending, a dependency or a contradiction",
            Self::Contest => "Record that beliefs contradict each other",
            Self::RestsOn => "Record that one belief depends on another",
            Self::Recall => "Search the beliefs in memory",
            Self::Observations => "List the calls this run has made",
        }
    }

    /// The function called `name`.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|func| func.as_str() == name)
    }
}

/// Why a memory call failed. Its text is what the guest reads.
#[derive(Debug, thiserror::Error)]
pub enum MemCallError {
    /// The payload alone shows the mistake; nothing was read.
    #[error("invalid input: {0}")]
    Input(#[from] MemInputError),
    /// The ledger refused the call or failed.
    #[error(transparent)]
    Ledger(#[from] EpistemicError),
}

impl MemCallError {
    /// The code of the error, as every surface names it.
    fn code(&self) -> &'static str {
        match self {
            Self::Input(_)
            | Self::Ledger(EpistemicError::InvalidInput(_) | EpistemicError::Refused { .. }) => {
                "INVALID_INPUT"
            }
            Self::Ledger(EpistemicError::NotFound { .. }) => "NOT_FOUND",
            Self::Ledger(EpistemicError::EntrenchmentViolation(_)) => "ENTRENCHMENT_VIOLATION",
            Self::Ledger(EpistemicError::Contended(_)) => "LEDGER_CONTENDED",
            Self::Ledger(EpistemicError::SchemaMismatch { .. }) => "SCHEMA_MISSING",
            Self::Ledger(EpistemicError::Unreachable(_)) => "TYPEDB_UNREACHABLE",
            Self::Ledger(
                EpistemicError::Storage(_)
                | EpistemicError::Embedding(_)
                | EpistemicError::Index(_),
            ) => "STORAGE_ERROR",
        }
    }
}

/// Runs `func` with a guest's `payload` for the run `ctx`, and returns the reply as the
/// guest reads it.
pub async fn dispatch(
    writer: &dyn LedgerWriter,
    reader: &dyn LedgerReader,
    ctx: &RunContext,
    func: MemHostFn,
    payload: &Value,
) -> Result<Value, MemCallError> {
    Ok(match func {
        MemHostFn::Observe => {
            let id = Observe::parse(payload)?.run(writer, ctx).await?;
            json!({ "id": id })
        }
        MemHostFn::Ingest => ingested(Ingest::parse(payload)?.run(writer, ctx).await?),
        MemHostFn::Assert => {
            let assert = Assert::parse(ctx.class, payload)?;
            asserted(assert.run(writer, ctx).await?)
        }
        MemHostFn::End => {
            let end = End::parse(ctx.class, payload)?;
            let ended = end.run(writer, ctx).await?;
            let mut reply = json!({
                "id": ended.id,
                "edge_id": ended.edge,
                "successor": ended.successor,
                "effective_at": ended.effective_at,
            });
            add_undermined(&mut reply, ended.undermined);
            reply
        }
        MemHostFn::Withdraw => withdrawn(Withdraw::parse(payload)?.run(writer, ctx).await?),
        MemHostFn::Contest => {
            let contested = Contest::parse(payload)?.run(writer, ctx).await?;
            json!({ "anomaly": contested.anomaly, "edge_id": contested.edge })
        }
        MemHostFn::RestsOn => {
            let rests_on = RestsOn::parse(payload)?;
            let resting = rests_on.resting().clone();
            let edges: Vec<Value> = rests_on
                .run(writer, ctx)
                .await?
                .into_iter()
                .map(|(assumption, edge)| json!({ "edge_id": edge, "assumption": assumption }))
                .collect();
            json!({ "resting": resting, "edges": edges })
        }
        MemHostFn::Recall => {
            let chunks: Vec<Value> = Recall::parse(payload)?
                .run(reader, ctx)
                .await?
                .into_iter()
                .map(|chunk| {
                    json!({
                        "id": chunk.id,
                        "text": chunk.text,
                        "score": chunk.score,
                        "matched_identifiers": chunk.matched_identifiers,
                    })
                })
                .collect();
            json!({ "chunks": chunks })
        }
        MemHostFn::Observations => {
            request::parse_observations(payload)?;
            json!(ctx.observed_calls())
        }
    })
}

/// The reply to an `assert`: the new belief, or the near duplicates it was not written for.
fn asserted(asserted: Asserted) -> Value {
    match asserted {
        Asserted::Written(id) => json!({ "id": id }),
        Asserted::Replaced(ended) => {
            let mut replaced = json!({ "id": ended.id, "edge_id": ended.edge });
            add_undermined(&mut replaced, ended.undermined);
            json!({ "id": ended.successor, "replaced": replaced })
        }
        Asserted::NearDuplicates(near) => near_duplicates(near),
    }
}

/// The beliefs that a new one is nearly the same as.
fn near_duplicates(near: NearDuplicates) -> Value {
    let beliefs: Vec<Value> = near
        .beliefs
        .into_iter()
        .map(|b| {
            let retracted = b.retracted.map(|r| {
                json!({
                    "edge_id": r.edge, "ender": r.ender, "at": r.at,
                    "reason": r.reason, "successor": r.successor,
                })
            });
            json!({
                "id": b.id, "text": b.text, "similarity": b.similarity,
                "retracted": retracted,
            })
        })
        .collect();
    json!({ "near_duplicates": beliefs, "near_duplicates_more": near.more })
}

/// The reply to an `ingest`: what became of each candidate, in order.
fn ingested(ingested: Ingested) -> Value {
    let results: Vec<Value> = ingested.results.into_iter().map(candidate).collect();
    json!({ "uncited_messages": ingested.uncited_messages, "results": results })
}

fn candidate(outcome: CandidateOutcome) -> Value {
    match outcome {
        CandidateOutcome::Written {
            id,
            sources,
            related,
        } => {
            let related: Option<Vec<Value>> = related.map(|related| {
                related
                    .into_iter()
                    .map(|r| json!({ "id": r.id, "text": r.text, "similarity": r.similarity }))
                    .collect()
            });
            json!({ "outcome": "written", "id": id, "sources": sources, "related": related })
        }
        CandidateOutcome::Similar(near) => {
            let mut reply = near_duplicates(near);
            reply["outcome"] = json!("similar");
            reply
        }
        CandidateOutcome::Failed(error) => {
            json!({ "outcome": "failed", "error": error.to_string() })
        }
        CandidateOutcome::NotTried => json!({ "outcome": "not-tried" }),
    }
}

fn withdrawn(withdrawn: Withdrawn) -> Value {
    let ended_successor = withdrawn
        .ended_successor
        .map(|(id, edge)| json!({ "id": id, "edge_id": edge }));
    let mut reply = json!({
        "edge_id": withdrawn.edge,
        "kind": withdrawn.kind.as_str(),
        "restored": withdrawn.restored,
        "ended_successor": ended_successor,
    });
    add_undermined(&mut reply, withdrawn.undermined);
    reply
}

/// Adds to `reply` what a committed write undermined. That is `null`, beside the reason, when
/// it could not be read.
fn add_undermined(reply: &mut Value, undermined: Result<UnderminedBeliefs, String>) {
    match undermined {
        Ok(UnderminedBeliefs { beliefs, more }) => {
            let beliefs: Vec<Value> = beliefs
                .into_iter()
                .map(|(id, how)| json!({ "id": id, "undermined": how.as_str() }))
                .collect();
            reply["undermined"] = json!(beliefs);
            reply["undermined_more"] = json!(more);
        }
        Err(error) => {
            reply["undermined"] = Value::Null;
            reply["undermined_more"] = json!(false);
            reply["undermined_error"] = json!(error);
        }
    }
}

/// The callback that services every call to [`MEM`] with `writer` and `reader` for the run
/// `ctx` on `database`, and hands every other call to `base`.
///
/// The sandbox calls the host synchronously and the ledger is async, so a call is driven to
/// its end on the runtime this is called on, which must be a multi-thread one:
/// `block_in_place` hands the worker back to it meanwhile.
pub fn ledger_extension_callback(
    ctx: RunContext,
    database: String,
    writer: Arc<dyn LedgerWriter>,
    reader: Arc<dyn LedgerReader>,
    base: ExtensionCallback,
) -> ExtensionCallback {
    let handle = tokio::runtime::Handle::current();
    debug_assert_eq!(
        handle.runtime_flavor(),
        tokio::runtime::RuntimeFlavor::MultiThread,
        "the mem bridge needs a multi-thread runtime: block_in_place panics on another"
    );
    Arc::new(move |extension, function, args| {
        if extension != MEM {
            return base(extension, function, args);
        }
        let Some(func) = MemHostFn::from_name(function) else {
            return Err(format!(
                "mem has no function {}; it has {}",
                shown(&json!(function)),
                MemHostFn::ALL.map(MemHostFn::as_str).join(", ")
            ));
        };
        let started = Instant::now();
        let reply = tokio::task::block_in_place(|| {
            handle.block_on(dispatch(&*writer, &*reader, &ctx, func, &args))
        });
        info!(
            op = func.as_str(),
            database,
            actor = %ctx.actor,
            run_id = %ctx.run_id,
            outcome = reply.as_ref().map_or_else(MemCallError::code, |_| "ok"),
            duration_ms = started.elapsed().as_millis() as u64,
            "mem.call"
        );
        reply.map_err(|e| e.to_string())
    })
}

#[cfg(test)]
mod tests;
