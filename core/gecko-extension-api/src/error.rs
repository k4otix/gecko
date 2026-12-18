//! The crate error type for the async epistemic traits and the (sync) embedder
//! trait.
//!
//! A concrete crate error (`EpistemicError`) is used over `Box<dyn Error>` so
//! callers can match on the failure mode.

use thiserror::Error;

/// Errors surfaced by the epistemic write/read path and the embedder.
#[derive(Debug, Error)]
pub enum EpistemicError {
    /// The authoritative graph write failed.
    #[error("storage error: {0}")]
    Storage(String),

    /// The graph server could not be reached.
    #[error("graph server unreachable: {0}")]
    Unreachable(String),

    /// The embedder failed to produce a vector.
    #[error("embedding error: {0}")]
    Embedding(String),

    /// A vector was refused as an embedding to store or search with, or the
    /// query-embedding task failed.
    #[error("index error: {0}")]
    Index(String),

    /// The caller supplied an invalid draft/query.
    #[error("invalid input: {0}")]
    InvalidInput(String),

    /// Invariant 7: a lower-entrenchment belief attempted to supersede a
    /// higher-entrenchment one. The write is rejected and nothing is committed —
    /// an `llm`/`inferred` synthesis is structurally forbidden from overwriting an
    /// `axiom`/`user-stated` belief.
    #[error("entrenchment violation: {0}")]
    EntrenchmentViolation(String),

    /// An id or enum string could not be parsed against the schema contract.
    #[error("parse error: {0}")]
    Parse(String),

    /// The graph's schema lacks a type the operation needs, or defines it other than
    /// declared. `label` names the type when known; `message` says what failed.
    #[error("the database schema does not match {}: {message}", the_type(label.as_deref()))]
    SchemaMismatch {
        label: Option<String>,
        message: String,
    },
}

/// "the type `<label>`", or "a type the operation needs" when no label is known.
fn the_type(label: Option<&str>) -> String {
    match label {
        Some(label) => format!("the type `{label}`"),
        None => "a type the operation needs".to_string(),
    }
}
