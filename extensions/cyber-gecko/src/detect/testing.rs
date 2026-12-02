//! A scripted [`GraphReader`] for detect's unit tests.

use std::collections::VecDeque;
use std::sync::Mutex;

use gecko_extension_api::{EpistemicError, GraphReader, GraphValue};
use serde_json::Value;

/// Answers each read with the next scripted rows, and panics on a read past the
/// script, so a test fails when the code reads more than it should.
pub(crate) struct ScriptedReader {
    replies: Mutex<VecDeque<Vec<Value>>>,
}

impl ScriptedReader {
    /// A reader answering its reads, in order, with `replies`.
    pub(crate) fn new(replies: Vec<Vec<Value>>) -> ScriptedReader {
        ScriptedReader {
            replies: Mutex::new(replies.into()),
        }
    }
}

#[async_trait::async_trait]
impl GraphReader for ScriptedReader {
    async fn read(
        &self,
        query: &str,
        _vars: &[String],
        _row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        Ok(self
            .replies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .unwrap_or_else(|| panic!("an unscripted read: {query}")))
    }
}
