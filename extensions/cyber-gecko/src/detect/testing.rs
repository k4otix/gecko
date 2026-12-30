//! A scripted [`GraphReader`] and a recording [`LedgerEdgeWriter`] for detect's
//! unit tests.

use std::collections::VecDeque;
use std::sync::Mutex;

use gecko_extension_api::ledger::{Draft, EdgedEnd, Ended, LedgerEdgeWriter};
use gecko_extension_api::{BeliefEdge, EpistemicError, GraphReader, GraphValue, MemId, RunContext};
use serde_json::Value;

/// Answers each read with the next scripted rows, and panics on a read past the
/// script, so a test fails when the code reads more than it should, and on drop
/// with replies left, so a test fails when it reads less.
pub(crate) struct ScriptedReader {
    replies: Mutex<VecDeque<Vec<Value>>>,
    calls: Mutex<Vec<(String, Vec<GraphValue>)>>,
    /// Whether a read over many rows is one read, as in the store, or one for each row.
    batched: bool,
}

impl ScriptedReader {
    /// A reader answering its reads, in order, with `replies`.
    pub(crate) fn new(replies: Vec<Vec<Value>>) -> ScriptedReader {
        ScriptedReader {
            replies: Mutex::new(replies.into()),
            calls: Mutex::new(Vec::new()),
            batched: false,
        }
    }

    /// As [`new`](Self::new), but a read over many rows takes one reply and is one call, which
    /// holds the values of every row.
    pub(crate) fn batched(replies: Vec<Vec<Value>>) -> ScriptedReader {
        let mut reader = ScriptedReader::new(replies);
        reader.batched = true;
        reader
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

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<Value>, EpistemicError> {
        if self.batched {
            return match rows {
                [] => Ok(Vec::new()),
                _ => self.read(query, vars, &rows.concat()).await,
            };
        }
        let mut out = Vec::new();
        for row in rows {
            out.extend(self.read(query, vars, row).await?);
        }
        Ok(out)
    }
}

/// An edge writer that records each ending and answers it with the successor id
/// [`RecordingEdges::SUCCESSOR`] and the edge id [`RecordingEdges::EDGE`]. An assert
/// panics: no test using it expects one.
#[derive(Default)]
pub(crate) struct RecordingEdges {
    ended: Mutex<Vec<EdgedEnd>>,
}

impl RecordingEdges {
    /// The id every recorded ending returns for its new belief.
    pub(crate) const SUCCESSOR: &'static str = "mem/belief/successor";
    /// The id every recorded ending returns for its edge.
    pub(crate) const EDGE: &'static str = "mem/edge/ending";

    /// Every ending so far, in order.
    pub(crate) fn ended(&self) -> Vec<EdgedEnd> {
        self.ended.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

#[async_trait::async_trait]
impl LedgerEdgeWriter for RecordingEdges {
    async fn assert_with_edges(
        &self,
        _ctx: &RunContext,
        _draft: Draft,
        _edges: &[BeliefEdge],
    ) -> Result<MemId, EpistemicError> {
        panic!("no assert expected")
    }

    async fn end_with_edges(
        &self,
        _ctx: &RunContext,
        req: EdgedEnd,
    ) -> Result<Ended, EpistemicError> {
        let id = req.end.id.clone();
        self.ended
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(req);
        Ok(Ended {
            id,
            edge: Self::EDGE.into(),
            successor: Some(MemId::new(Self::SUCCESSOR)),
            effective_at: None,
            undermined: Ok(Default::default()),
        })
    }
}
