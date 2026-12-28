//! What a refused call has to answer.

use gecko_extension_api::{EndedBelief, EpistemicError, MemId};

/// The refusal a case expects: its variant, with its field or a word that names the rule.
#[derive(Debug)]
pub enum Refusal {
    Invalid(&'static str),
    /// `NotFound` in the field, naming this one id.
    NotFound(&'static str, &'static str),
    /// `EntrenchmentViolation`.
    Denied(&'static str),
    /// `Refused` in the field, for a reason that holds the word.
    Refused(&'static str, &'static str),
    /// `Refused` in the field `id`, for a belief that ended so.
    Ended(EndedBelief),
}

impl Refusal {
    pub fn assert_is(&self, case: &str, err: &EpistemicError) {
        let is = match (self, err) {
            (Self::Invalid(word), EpistemicError::InvalidInput(m)) => m.contains(word),
            (Self::NotFound(expected, id), EpistemicError::NotFound { field, ids, .. }) => {
                field == expected && ids.iter().eq([&MemId::new(*id)])
            }
            (Self::Denied(word), EpistemicError::EntrenchmentViolation(m)) => {
                m.contains(word) && m.contains("contest")
            }
            (
                Self::Refused(expected, word),
                EpistemicError::Refused {
                    field,
                    message,
                    ended: None,
                },
            ) => field == expected && message.contains(word),
            (
                Self::Ended(expected),
                EpistemicError::Refused {
                    field: "id",
                    ended: Some(ended),
                    ..
                },
            ) => **ended == *expected,
            _ => false,
        };
        assert!(is, "{case}: expected {self:?}, got {err:?}");
    }
}
