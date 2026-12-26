//! Fields of the documents a read returns. A field its query always binds is required: a
//! document without it is a storage error, never an empty value.

use gecko_extension_api::{DateTime, EpistemicError};
use serde_json::Value;

use crate::Result;

/// The string `key` of `doc`.
pub(crate) fn string<'a>(doc: &'a Value, key: &str) -> Result<&'a str> {
    doc.get(key).and_then(Value::as_str).ok_or_else(|| {
        EpistemicError::Storage(format!("a graph document lacks a string `{key}`: {doc}"))
    })
}

/// The datetime `key` of `doc`, at the full precision stored.
pub(crate) fn datetime(doc: &Value, key: &str) -> Result<DateTime> {
    let text = string(doc, key)?;
    text.parse::<chrono::NaiveDateTime>()
        .map(|naive| naive.and_utc())
        .map_err(|e| {
            EpistemicError::Storage(format!("a graph document's `{key}` is no datetime: {e}"))
        })
}
