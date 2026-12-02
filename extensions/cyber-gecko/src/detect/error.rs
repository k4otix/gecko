//! Why a detect operation failed, typed so a host can classify it without reading
//! its words.

use gecko_extension_api::EpistemicError;

/// A detect operation's failure. Its `Display` is the message a playbook sees.
#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    /// An argument is unusable; `field` names it.
    #[error("{message}")]
    InvalidInput { field: String, message: String },
    /// A record the call names is absent from the graph.
    #[error("{message}")]
    NotFound {
        resource: String,
        id: String,
        message: String,
    },
    /// A claim names a retired technique; the message names its live replacements.
    #[error("{message}")]
    RetiredTechnique {
        technique_id: String,
        message: String,
    },
    /// The graph lacks the data a blindness check needs (`resource` names it).
    #[error("{message}")]
    NotJudgeable { resource: String, message: String },
    /// The graph changed between the reads of one check.
    #[error("{0}")]
    GraphChanged(String),
    /// A row lacks data its query fetches.
    #[error("{0}")]
    Malformed(String),
    /// The detect code broke one of its own invariants.
    #[error("{0}")]
    Internal(String),
    /// A graph read or belief write failed.
    #[error(transparent)]
    Epistemic(#[from] EpistemicError),
}

impl DetectError {
    /// An unusable argument `field`, refused with `message`.
    pub(crate) fn invalid(field: &str, message: impl Into<String>) -> DetectError {
        DetectError::InvalidInput {
            field: field.to_string(),
            message: message.into(),
        }
    }
}
