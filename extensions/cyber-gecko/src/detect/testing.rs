//! A scripted [`GraphReader`] and a recording [`BeliefEdgeWriter`] for detect's
//! unit tests.

use std::collections::VecDeque;
use std::sync::Mutex;

use gecko_extension_api::{
    BeliefDraft, BeliefEdge, BeliefEdgeWriter, Carry, DerivationMethod, EpistemicError,
    GraphReader, GraphValue, MemId, RunContext, SupersedeMode, Superseded,
};
use serde_json::Value;

/// Answers each read with the next scripted rows, and panics on a read past the
/// script, so a test fails when the code reads more than it should, and on drop
/// with replies left, so a test fails when it reads less.
pub(crate) struct ScriptedReader {
    replies: Mutex<VecDeque<Vec<Value>>>,
    calls: Mutex<Vec<(String, Vec<GraphValue>)>>,
}

impl ScriptedReader {
    /// A reader answering its reads, in order, with `replies`.
    pub(crate) fn new(replies: Vec<Vec<Value>>) -> ScriptedReader {
        ScriptedReader {
            replies: Mutex::new(replies.into()),
            calls: Mutex::new(Vec::new()),
        }
    }

    /// Drops the replies not yet read, for a test whose code stops early on purpose.
    pub(crate) fn discard_rest(&self) {
        self.replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Every read so far, in order, as (query, bound values).
    pub(crate) fn calls(&self) -> Vec<(String, Vec<GraphValue>)> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl Drop for ScriptedReader {
    fn drop(&mut self) {
        let left = self.replies.lock().unwrap_or_else(|e| e.into_inner()).len();
        if left > 0 && !std::thread::panicking() {
            panic!("{left} scripted replies were never read");
        }
    }
}

#[async_trait::async_trait]
impl GraphReader for ScriptedReader {
    async fn read(
        &self,
        query: &str,
        _vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.calls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push((query.to_string(), row.to_vec()));
        Ok(self
            .replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .unwrap_or_else(|| panic!("an unscripted read: {query}")))
    }
}

/// One `supersede_belief_with_edges` call, as [`RecordingEdges`] saw it.
#[derive(Debug, Clone)]
pub(crate) struct SupersedeCall {
    pub(crate) old: MemId,
    pub(crate) draft: BeliefDraft,
    pub(crate) reason: String,
    pub(crate) mode: SupersedeMode,
    pub(crate) method: DerivationMethod,
    pub(crate) evidence: Vec<MemId>,
    pub(crate) edges: Vec<BeliefEdge>,
    pub(crate) dropped: Vec<String>,
    pub(crate) carry: Carry,
}

/// A belief-edge writer that records each supersede and answers it with the
/// successor id [`RecordingEdges::SUCCESSOR`] in the mode asked for. An assert
/// panics: no test using it expects one.
#[derive(Default)]
pub(crate) struct RecordingEdges {
    supersedes: Mutex<Vec<SupersedeCall>>,
}

impl RecordingEdges {
    /// The id every recorded supersede returns for its new belief.
    pub(crate) const SUCCESSOR: &'static str = "mem/belief/successor";

    /// Every supersede so far, in order.
    pub(crate) fn supersedes(&self) -> Vec<SupersedeCall> {
        self.supersedes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[async_trait::async_trait]
impl BeliefEdgeWriter for RecordingEdges {
    async fn assert_belief_with_edges(
        &self,
        _ctx: &RunContext,
        _draft: BeliefDraft,
        _evidence: &[MemId],
        _method: DerivationMethod,
        _edges: &[BeliefEdge],
    ) -> Result<MemId, EpistemicError> {
        panic!("no assert expected")
    }

    async fn supersede_belief_with_edges(
        &self,
        _ctx: &RunContext,
        old: MemId,
        draft: BeliefDraft,
        reason: &str,
        mode: SupersedeMode,
        method: DerivationMethod,
        evidence: &[MemId],
        edges: &[BeliefEdge],
        dropped: &[&str],
        carry: Carry,
    ) -> Result<Superseded, EpistemicError> {
        self.supersedes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(SupersedeCall {
                old,
                draft,
                reason: reason.to_string(),
                mode,
                method,
                evidence: evidence.to_vec(),
                edges: edges.to_vec(),
                dropped: dropped.iter().map(|d| d.to_string()).collect(),
                carry,
            });
        Ok(Superseded {
            id: MemId::new(Self::SUCCESSOR),
            mode,
        })
    }
}
