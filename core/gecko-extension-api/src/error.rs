//! The crate error type for the async epistemic traits and the (sync) embedder
//! trait.
//!
//! A concrete crate error (`EpistemicError`) is used over `Box<dyn Error>` so
//! callers can match on the failure mode.

use thiserror::Error;

use crate::ids::{EdgeId, MemId};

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

    /// The write named ids that match nothing its caller can see. A hidden id and a
    /// missing one read alike. `field` is the writer's name for the input, `resource`
    /// the type the ids must have.
    #[error("not found: {message}")]
    NotFound {
        field: &'static str,
        resource: &'static str,
        ids: MissingIds,
        message: String,
    },

    /// The write cannot act on what the caller named in `field`, though the caller can
    /// see it. `ended` says how the belief ended, when that is why.
    #[error("invalid input: {message}")]
    Refused {
        field: &'static str,
        message: String,
        ended: Option<EndedBelief>,
    },

    /// Invariant 7: a lower-entrenchment belief attempted to supersede a
    /// higher-entrenchment one. The write is rejected and nothing is committed —
    /// an `llm`/`inferred` synthesis is structurally forbidden from overwriting an
    /// `axiom`/`user-stated` belief.
    #[error("entrenchment violation: {0}")]
    EntrenchmentViolation(String),

    /// Another write reached the graph first and nothing of this one was written, so the
    /// same request may be made again. From a store it reports one lost attempt; from a
    /// ledger, that every attempt was lost.
    #[error("contended: {0}")]
    Contended(String),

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

/// The ids a write named that its caller cannot use: at least one, in the caller's
/// order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingIds {
    first: MemId,
    rest: Vec<MemId>,
}

impl MissingIds {
    /// The one id `id`.
    pub fn one(id: MemId) -> Self {
        Self {
            first: id,
            rest: Vec::new(),
        }
    }

    /// `ids` in order, or `None` when there are none.
    pub fn from_ids(ids: Vec<MemId>) -> Option<Self> {
        let mut ids = ids.into_iter();
        Some(Self {
            first: ids.next()?,
            rest: ids.collect(),
        })
    }

    /// The first id.
    pub fn first(&self) -> &MemId {
        &self.first
    }

    /// Every id, in order.
    pub fn iter(&self) -> impl Iterator<Item = &MemId> {
        std::iter::once(&self.first).chain(&self.rest)
    }
}

/// A belief that is not current, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndedBelief {
    pub id: MemId,
    pub state: EndedState,
    /// The ending by which it stopped, from a store whose endings can be withdrawn.
    pub edge: Option<EdgeId>,
}

/// How a belief ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EndedState {
    Retracted,
    /// Replaced. `successor` is a belief the caller can see: in the run ledger the one its
    /// ending names, in mem-gecko the latest visible one of the chain. It is `None` when
    /// there is none to show.
    Superseded {
        successor: Option<MemId>,
    },
}

/// "the type `<label>`", or "a type the operation needs" when no label is known.
fn the_type(label: Option<&str>) -> String {
    match label {
        Some(label) => format!("the type `{label}`"),
        None => "a type the operation needs".to_string(),
    }
}
