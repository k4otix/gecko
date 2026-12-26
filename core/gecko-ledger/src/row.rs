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

/// The number `key` of `doc`.
pub(crate) fn double(doc: &Value, key: &str) -> Result<f64> {
    doc.get(key).and_then(Value::as_f64).ok_or_else(|| {
        EpistemicError::Storage(format!("a graph document lacks a number `{key}`: {doc}"))
    })
}

/// The boolean `key` of `doc`.
pub(crate) fn boolean(doc: &Value, key: &str) -> Result<bool> {
    doc.get(key).and_then(Value::as_bool).ok_or_else(|| {
        EpistemicError::Storage(format!("a graph document lacks a boolean `{key}`: {doc}"))
    })
}

/// The string `key` of `doc` as `parse` reads it.
pub(crate) fn parsed<T>(
    doc: &Value,
    key: &str,
    parse: impl FnOnce(&str) -> Option<T>,
) -> Result<T> {
    let text = string(doc, key)?;
    parse(text).ok_or_else(|| {
        EpistemicError::Storage(format!("a graph document's `{key}` is unknown: `{text}`"))
    })
}

/// What `read` makes of the field `key` of `doc`; `None` when the graph holds no value.
pub(crate) fn optional<'a, T>(
    doc: &'a Value,
    key: &str,
    read: impl FnOnce(&'a Value, &str) -> Result<T>,
) -> Result<Option<T>> {
    match doc.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(_) => read(doc, key).map(Some),
    }
}

/// The documents of the subquery `key` of `doc`.
pub(crate) fn list<'a>(doc: &'a Value, key: &str) -> Result<&'a [Value]> {
    doc.get(key)
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .ok_or_else(|| {
            EpistemicError::Storage(format!("a graph document lacks a list `{key}`: {doc}"))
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

/// The boolean `key` of `doc`.
pub(crate) fn boolean(doc: &Value, key: &str) -> Result<bool> {
    doc.get(key).and_then(Value::as_bool).ok_or_else(|| {
        EpistemicError::Storage(format!("a graph document lacks a boolean `{key}`: {doc}"))
    })
}
