//! A new belief: the checks of its draft, the checks of its evidence, and its ops
//! (SPEC 4.4). [`check`] reads nothing, [`Checked::support`] reads one snapshot, and
//! [`belief_ops`] builds what the two let through.

use gecko_extension_api::ledger::{ActorClass, Audience, CallOutcome, Draft, Method};
use gecko_extension_api::validation::{confidence_refusal, duplicate_refusal, window_refusal};
use gecko_extension_api::{
    DateTime, DerivationMethod, EpistemicError, GraphReader, GraphWrite, MemId, PendingObservation,
    RunContext,
};

use crate::Result;
use crate::embed::Embedding;
use crate::items::{self, Kind};
use crate::tql;

/// A window of world time, `[from, to)`; without a `to` it is unbounded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Window {
    pub(crate) from: DateTime,
    pub(crate) to: Option<DateTime>,
}

impl Window {
    pub(crate) fn contains(&self, at: DateTime) -> bool {
        self.from <= at && self.to.is_none_or(|to| at < to)
    }
}

/// A draft that passed [`check`].
#[derive(Debug)]
pub(crate) struct Checked {
    pub(crate) draft: Draft,
    /// The window the draft asks for, its missing start filled in; `None` when it gives
    /// neither bound, and the operation decides.
    pub(crate) window: Option<Window>,
}

/// Refuses a run whose class writes nothing but observations. Every operation of a caller
/// starts with it.
pub(crate) fn require_writer(ctx: &RunContext) -> Result<()> {
    match ctx.class {
        ActorClass::Human | ActorClass::Agent => Ok(()),
        ActorClass::Host => invalid("a host run writes observations only"),
    }
}

pub(crate) fn invalid<T>(message: impl Into<String>) -> Result<T> {
    Err(EpistemicError::InvalidInput(message.into()))
}

/// Checks D1 to D5, in order. `default_start` is where a window with only an end starts.
pub(crate) fn check(ctx: &RunContext, draft: Draft, default_start: DateTime) -> Result<Checked> {
    match (ctx.class, draft.method) {
        (ActorClass::Human, None) => return invalid("a human's belief must name a method"),
        (ActorClass::Agent | ActorClass::Host, Some(_)) => {
            return invalid(
                "an agent names no method: its evidence decides how its belief came about",
            );
        }
        (ActorClass::Human, Some(_)) | (ActorClass::Agent | ActorClass::Host, None) => {}
    }
    if let Some(refusal) = duplicate_refusal(&draft.evidence, "the draft", "evidence") {
        return invalid(refusal);
    }
    if let Some(refusal) = confidence_refusal(draft.confidence, None) {
        return invalid(refusal);
    }
    let window = (draft.valid_from.is_some() || draft.valid_to.is_some()).then(|| Window {
        from: draft.valid_from.unwrap_or(default_start),
        to: draft.valid_to,
    });
    if let Some(refusal) = window.and_then(|w| window_refusal(w.from, w.to)) {
        return invalid(refusal);
    }
    Ok(Checked { draft, window })
}

impl Checked {
    /// Checks B1 and B2 on `snapshot`, and decides the method.
    ///
    /// `pending` is what [`RunContext::observations`] returned before the snapshot was
    /// opened. Asked later, it could lack an observation that another call of the run has
    /// stored since, and that the snapshot does not show either.
    pub(crate) async fn support(
        &self,
        snapshot: &dyn GraphReader,
        ctx: &RunContext,
        pending: &[PendingObservation],
    ) -> Result<Support> {
        let evidence = &self.draft.evidence;
        let stored = items::visible(snapshot, &ctx.actor, Kind::SUPPORT, evidence).await?;
        // One that is both is stored: another call of the run has just written it.
        let unwritten: Vec<PendingObservation> = pending
            .iter()
            .filter(|o| evidence.contains(&o.id) && !stored.contains(&o.id))
            .cloned()
            .collect();
        items::require("evidence", Kind::SUPPORT, evidence, |id| {
            stored.contains(id) || unwritten.iter().any(|o| o.id == *id)
        })?;

        let method = match self.draft.method {
            Some(named) => named,
            None if unwritten.iter().any(|o| o.draft.outcome == CallOutcome::Ok)
                || items::any_succeeded(snapshot, evidence).await? =>
            {
                Method::ExternalTool
            }
            None => Method::LlmSynthesis,
        };
        if method == Method::LlmSynthesis
            && let Some(refusal) =
                confidence_refusal(self.draft.confidence, Some(DerivationMethod::LlmSynthesis))
        {
            return invalid(refusal);
        }
        Ok(Support { method, unwritten })
    }
}

/// What a belief's evidence comes to.
#[derive(Debug)]
pub(crate) struct Support {
    /// The method the belief is written with.
    pub(crate) method: Method,
    /// The cited observations the graph does not hold yet, to be written with the belief.
    pub(crate) unwritten: Vec<PendingObservation>,
}

impl Support {
    /// Stops the run holding the observations that were written with the belief. Call it
    /// once the batch has committed.
    pub(crate) fn mark_persisted(&self, ctx: &RunContext) {
        let ids: Vec<MemId> = self.unwritten.iter().map(|o| o.id.clone()).collect();
        ctx.mark_persisted(&ids);
    }
}

/// What [`belief_ops`] writes.
pub(crate) struct NewBelief<'a> {
    pub(crate) id: &'a MemId,
    pub(crate) checked: &'a Checked,
    pub(crate) window: Window,
    pub(crate) visibility: Audience,
    pub(crate) support: &'a Support,
    pub(crate) embedding: Option<&'a Embedding>,
}

/// The ops that write `belief` with everything it brings along: its owner, run and
/// embedding, the cited observations not stored yet, its derivation, and its links to the
/// recalls it drew on. They follow [`tql::run::ensure_ops`] in the batch.
pub(crate) fn belief_ops(ctx: &RunContext, belief: &NewBelief<'_>) -> Vec<GraphWrite> {
    let NewBelief {
        id,
        checked,
        support,
        ..
    } = belief;
    let evidence = &checked.draft.evidence;
    let mut ops: Vec<GraphWrite> = support
        .unwritten
        .iter()
        .map(|observation| tql::items::observation_op(ctx, observation))
        .collect();
    ops.push(tql::items::belief_op(ctx, belief));
    if !evidence.is_empty() {
        ops.push(tql::items::derivation_op(id, evidence));
    }
    ops.extend(
        ctx.matched_retrievals(evidence)
            .iter()
            .map(|(retrieval, _)| tql::items::informs_op(id, retrieval)),
    );
    ops
}

#[cfg(test)]
mod tests {
    use gecko_extension_api::{ActorId, ProvenanceSource};

    use super::*;

    fn at(day: u32) -> DateTime {
        format!("2026-03-{day:02}T00:00:00Z").parse().unwrap()
    }

    /// catches: a draft check that is missing, wrong at its boundary, or out of order.
    #[test]
    fn a_draft_is_refused_by_the_first_check_it_fails() {
        use ActorClass::{Agent, Host, Human};

        let ctx = |class| {
            RunContext::new(ActorId::new("a"), ProvenanceSource::Manual, at(1)).with_class(class)
        };
        let human = || Draft {
            text: "t".into(),
            method: Some(Method::HumanAssertion),
            ..Draft::default()
        };
        let agent = || Draft {
            method: None,
            ..human()
        };
        let twice = || vec![MemId::new("e"), MemId::new("e")];
        // Every draft is checked with day 10 as the default start.
        let window = |from: Option<u32>, to: Option<u32>| Draft {
            valid_from: from.map(at),
            valid_to: to.map(at),
            ..human()
        };
        let confident = |confidence| Draft {
            confidence: Some(confidence),
            ..human()
        };

        // (case, class, draft, a word of the refusal or the window)
        type Outcome = std::result::Result<Option<(u32, Option<u32>)>, &'static str>;
        let cases: Vec<(&str, ActorClass, Draft, Outcome)> = vec![
            ("a plain human draft", Human, human(), Ok(None)),
            ("a plain agent draft", Agent, agent(), Ok(None)),
            ("D1", Human, agent(), Err("name a method")),
            ("D2", Agent, human(), Err("names no method")),
            ("D2 for a host", Host, human(), Err("names no method")),
            (
                "D3",
                Human,
                Draft {
                    evidence: twice(),
                    ..human()
                },
                Err("more than once"),
            ),
            ("D4 above", Human, confident(1.1), Err("confidence")),
            ("D4 below", Human, confident(-0.1), Err("confidence")),
            (
                "D4 no number",
                Human,
                confident(f64::NAN),
                Err("confidence"),
            ),
            ("D4 at the ends", Human, confident(1.0), Ok(None)),
            ("D5 empty", Human, window(Some(5), Some(5)), Err("empty")),
            ("D5 inverted", Human, window(Some(6), Some(5)), Err("empty")),
            (
                "D5 ends at the default start",
                Human,
                window(None, Some(10)),
                Err("empty"),
            ),
            (
                "only an end",
                Human,
                window(None, Some(11)),
                Ok(Some((10, Some(11)))),
            ),
            (
                "only a start",
                Human,
                window(Some(20), None),
                Ok(Some((20, None))),
            ),
            (
                "both bounds",
                Human,
                window(Some(2), Some(3)),
                Ok(Some((2, Some(3)))),
            ),
            (
                "D1 before D3",
                Human,
                Draft {
                    evidence: twice(),
                    ..agent()
                },
                Err("name a method"),
            ),
            (
                "D2 before D3",
                Agent,
                Draft {
                    evidence: twice(),
                    ..human()
                },
                Err("names no method"),
            ),
            (
                "D3 before D4",
                Human,
                Draft {
                    evidence: twice(),
                    ..confident(2.0)
                },
                Err("more than once"),
            ),
            (
                "D4 before D5",
                Human,
                Draft {
                    confidence: Some(2.0),
                    ..window(Some(6), Some(5))
                },
                Err("confidence"),
            ),
        ];
        for (case, class, draft, expected) in cases {
            match (check(&ctx(class), draft, at(10)), expected) {
                (Ok(checked), Ok(window)) => {
                    let window = window.map(|(from, to)| Window {
                        from: at(from),
                        to: to.map(at),
                    });
                    assert_eq!(checked.window, window, "{case}");
                }
                (Err(EpistemicError::InvalidInput(message)), Err(word)) => {
                    assert!(message.contains(word), "{case}: {message}");
                }
                (got, expected) => panic!("{case}: expected {expected:?}, got {got:?}"),
            }
        }
    }
}
