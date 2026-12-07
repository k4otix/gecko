//! A scripted [`GraphReader`] for detect's unit tests.

use std::collections::VecDeque;
use std::sync::Mutex;

use gecko_extension_api::{EpistemicError, GraphReader, GraphValue};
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
