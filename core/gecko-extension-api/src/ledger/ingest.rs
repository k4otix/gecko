//! Beliefs a caller drew from messages, and what became of each (SPEC 4.11).

use std::collections::HashSet;

use crate::epistemic::DerivationMethod;
use crate::error::EpistemicError;
use crate::ids::{DateTime, MemId};
use crate::validation::confidence_refusal;

use super::{Audience, NearDuplicates};

/// The most messages one ingest takes.
pub const MAX_INGEST_MESSAGES: usize = 100;
/// The most candidates one ingest takes.
pub const MAX_INGEST_CANDIDATES: usize = 20;
/// The most messages one candidate can be drawn from.
pub const MAX_INGEST_SOURCES: usize = 20;

/// Something that was said.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Message {
    pub text: String,
    /// Who said it, on one line.
    pub author: Option<String>,
    /// When it was said; `None` is the run's time.
    pub at: Option<DateTime>,
}

impl Message {
    /// The text it is stored with, which says who said it.
    pub fn episode_text(&self) -> String {
        match &self.author {
            Some(author) => format!("{author}: {}", self.text),
            None => self.text.clone(),
        }
    }
}

/// A belief drawn from messages, not written yet.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Candidate {
    pub text: String,
    /// The places, from 0, of the messages it is drawn from.
    pub from: Vec<usize>,
    /// In `[0, 1)`.
    pub confidence: Option<f64>,
}

/// An input refused before anything is read: where it is, as in `candidates[2].from`, and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct FieldRefusal {
    pub field: String,
    pub message: String,
}

fn refuse<T>(field: impl Into<String>, message: impl Into<String>) -> Result<T, FieldRefusal> {
    Err(FieldRefusal {
        field: field.into(),
        message: message.into(),
    })
}

fn not_blank(field: impl Fn() -> String, text: &str) -> Result<(), FieldRefusal> {
    if text.trim().is_empty() {
        let field = field();
        let message = format!("{field} must not be blank");
        return refuse(field, message);
    }
    Ok(())
}

/// Refuses a list of none, or of more than `max`.
fn count(field: &str, len: usize, max: usize) -> Result<(), FieldRefusal> {
    if (1..=max).contains(&len) {
        return Ok(());
    }
    refuse(
        field,
        format!("{field} must have 1 to {max} entries, got {len}"),
    )
}

/// A request to ingest. One that exists is valid: every place names a message.
#[derive(Debug, Clone, PartialEq)]
pub struct IngestRequest {
    messages: Vec<Message>,
    candidates: Vec<Candidate>,
    visibility: Audience,
}

impl IngestRequest {
    /// `visibility` is that of the beliefs and of the messages they cite; `None` is
    /// [`Audience::Private`].
    pub fn new(
        messages: Vec<Message>,
        candidates: Vec<Candidate>,
        visibility: Option<Audience>,
    ) -> Result<Self, FieldRefusal> {
        count("messages", messages.len(), MAX_INGEST_MESSAGES)?;
        count("candidates", candidates.len(), MAX_INGEST_CANDIDATES)?;
        for (i, message) in messages.iter().enumerate() {
            not_blank(|| format!("messages[{i}].text"), &message.text)?;
            if let Some(author) = &message.author {
                let field = || format!("messages[{i}].author");
                not_blank(field, author)?;
                if author.contains(['\n', '\r']) {
                    return refuse(field(), "an author must be on one line");
                }
            }
        }
        for (i, candidate) in candidates.iter().enumerate() {
            not_blank(|| format!("candidates[{i}].text"), &candidate.text)?;
            let field = format!("candidates[{i}].from");
            count(&field, candidate.from.len(), MAX_INGEST_SOURCES)?;
            let mut seen = HashSet::new();
            for place in &candidate.from {
                if *place >= messages.len() {
                    let last = messages.len() - 1;
                    return refuse(
                        field,
                        format!("there is no message {place}: the last is {last}"),
                    );
                }
                if !seen.insert(place) {
                    return refuse(field, format!("message {place} is named more than once"));
                }
            }
            let method = Some(DerivationMethod::LlmSynthesis);
            if let Some(message) = confidence_refusal(candidate.confidence, method) {
                return refuse(format!("candidates[{i}].confidence"), message);
            }
        }
        Ok(Self {
            messages,
            candidates,
            visibility: visibility.unwrap_or(Audience::Private),
        })
    }

    pub fn messages(&self) -> &[Message] {
        &self.messages
    }

    pub fn candidates(&self) -> &[Candidate] {
        &self.candidates
    }

    pub fn visibility(&self) -> Audience {
        self.visibility
    }

    /// How many messages no candidate names.
    pub fn uncited_messages(&self) -> usize {
        let named: HashSet<usize> = self
            .candidates
            .iter()
            .flat_map(|c| c.from.clone())
            .collect();
        self.messages.len() - named.len()
    }
}

/// What an ingest did.
#[derive(Debug)]
pub struct Ingested {
    /// One for each candidate, in the order of the request.
    pub results: Vec<CandidateOutcome>,
    /// How many messages no candidate names. They are not stored.
    pub uncited_messages: usize,
}

/// What became of one candidate.
#[derive(Debug)]
pub enum CandidateOutcome {
    Written {
        id: MemId,
        /// The episodes of the messages it cites, in the order of [`Candidate::from`].
        sources: Vec<MemId>,
        /// The beliefs most like it, the most similar first; `None` when it was compared with
        /// nothing.
        related: Option<Vec<Related>>,
    },
    /// Nothing was written: these beliefs are nearly the same in text, and may say the same or
    /// the opposite.
    Similar(NearDuplicates),
    /// It ended the call. The candidates before it are as they say.
    Failed(EpistemicError),
    /// The call had ended.
    NotTried,
}

/// A belief that holds, that the caller can see and that is like a new one.
#[derive(Debug, Clone, PartialEq)]
pub struct Related {
    pub id: MemId,
    pub text: String,
    /// The cosine similarity of the two texts' embeddings.
    pub similarity: f64,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn messages(n: usize) -> Vec<Message> {
        let message = Message {
            text: "it rained".into(),
            ..Message::default()
        };
        vec![message; n]
    }

    fn from(places: impl IntoIterator<Item = usize>) -> Candidate {
        Candidate {
            text: "it is wet".into(),
            from: places.into_iter().collect(),
            confidence: None,
        }
    }

    fn by(author: &str) -> Vec<Message> {
        let mut said = messages(2);
        said[1].author = Some(author.into());
        said
    }

    fn sure(confidence: f64) -> Vec<Candidate> {
        let confident = Candidate {
            confidence: Some(confidence),
            ..from([0])
        };
        vec![from([0]), confident]
    }

    /// catches: a bad candidate found only after those before it were written, a refusal that
    /// does not say where, a place past the last message, and a limit one off.
    #[test]
    fn an_ingest_request_names_the_input_at_fault() {
        let blank = |mut said: Vec<Message>| {
            said[1].text = " \n".into();
            said
        };
        let blank_candidate = Candidate {
            text: "\t".into(),
            ..from([0])
        };
        let one = || vec![from([0])];
        let cases = [
            ("no message", vec![], one(), Some("messages")),
            ("the most messages", messages(100), one(), None),
            ("too many messages", messages(101), one(), Some("messages")),
            ("no candidate", messages(1), vec![], Some("candidates")),
            (
                "the most candidates",
                messages(1),
                vec![from([0]); 20],
                None,
            ),
            (
                "too many candidates",
                messages(1),
                vec![from([0]); 21],
                Some("candidates"),
            ),
            (
                "a blank message",
                blank(messages(2)),
                one(),
                Some("messages[1].text"),
            ),
            ("a blank author", by(" "), one(), Some("messages[1].author")),
            (
                "an author of two lines",
                by("a\nb"),
                one(),
                Some("messages[1].author"),
            ),
            (
                "a carriage return",
                by("a\rb"),
                one(),
                Some("messages[1].author"),
            ),
            (
                "a blank candidate",
                messages(1),
                vec![from([0]), blank_candidate],
                Some("candidates[1].text"),
            ),
            (
                "no place",
                messages(1),
                vec![from([0]), from([])],
                Some("candidates[1].from"),
            ),
            ("the most places", messages(20), vec![from(0..20)], None),
            (
                "too many places",
                messages(21),
                vec![from(0..21)],
                Some("candidates[0].from"),
            ),
            ("the last place", messages(3), vec![from([2])], None),
            (
                "a place past it",
                messages(3),
                vec![from([3])],
                Some("candidates[0].from"),
            ),
            (
                "a place named twice",
                messages(3),
                vec![from([1, 0, 1])],
                Some("candidates[0].from"),
            ),
            ("no confidence at all", messages(1), sure(0.0), None),
            (
                "certainty",
                messages(1),
                sure(1.0),
                Some("candidates[1].confidence"),
            ),
            (
                "below 0",
                messages(1),
                sure(-0.1),
                Some("candidates[1].confidence"),
            ),
            (
                "no number",
                messages(1),
                sure(f64::NAN),
                Some("candidates[1].confidence"),
            ),
        ];
        for (name, messages, candidates, at_fault) in cases {
            let refused = IngestRequest::new(messages, candidates, None).err();
            assert_eq!(refused.map(|r| r.field).as_deref(), at_fault, "{name}");
        }
    }
}
