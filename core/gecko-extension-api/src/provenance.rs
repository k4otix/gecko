//! Host-minted provenance context threaded through every write-capable op.

use std::collections::{HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::ids::{ActorId, ConceptId, DateTime, MemId, RunId};
use crate::ledger::{ActorClass, CallOutcome, ObservationDraft};

/// The most of its latest calls a run remembers, stored or not. A playbook decides how
/// many calls it makes, so this bounds the memory it can pin; it is far more than one
/// derivation cites.
pub const MAX_RUN_OBSERVATIONS: usize = 1024;

/// An observation a run holds and has not written: the writer stores it in the batch of
/// the first belief that cites it.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingObservation {
    /// The id it is cited by, and stored under.
    pub id: MemId,
    /// The recorded call.
    pub draft: ObservationDraft,
    /// The time of the run context that made the call. The belief citing it may be
    /// written later, by another call of the same run.
    pub event_time: DateTime,
}

/// One of a run's calls as its own playbook may see it: what to cite, and nothing of the
/// arguments or the result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ObservedCall {
    /// The id of its observation.
    pub id: MemId,
    /// The extension called.
    pub extension: String,
    /// The function called.
    pub function: String,
    /// Whether the call succeeded.
    #[serde(with = "crate::kebab")]
    pub outcome: CallOutcome,
}

/// An observation in a run's scratch.
#[derive(Debug)]
struct Observed {
    observation: PendingObservation,
    /// A committed batch wrote it, so it is no longer pending.
    stored: bool,
}

/// What a run remembers between its calls: the retrievals its beliefs are linked back
/// to, and the calls it made.
///
/// `recall` pushes each retrieval-event id together with the set of **gated
/// candidate** concept-ids it surfaced; a later `assert_belief` in the *same run*
/// correlates by evidence overlap to link the synthesized belief back to the
/// retrieval(s) that fed it. The host infers the link — the agent/exec-doc carries
/// no bookkeeping.
#[derive(Debug, Default)]
pub struct RunScratch {
    /// `(retrieval-event mem-id, gated candidate concept-ids)` recorded this run,
    /// oldest first.
    retrievals: VecDeque<(MemId, HashSet<ConceptId>)>,
    /// The most retrievals kept; the oldest is dropped past it. `None` is unbounded.
    cap: Option<NonZeroUsize>,
    /// Oldest first, at most [`MAX_RUN_OBSERVATIONS`].
    observations: VecDeque<Observed>,
}

impl RunScratch {
    /// A scratch that keeps at most the `cap` most recent retrievals.
    pub fn with_cap(cap: NonZeroUsize) -> RunScratch {
        RunScratch {
            cap: Some(cap),
            ..RunScratch::default()
        }
    }

    /// How many retrievals the scratch holds.
    pub fn len(&self) -> usize {
        self.retrievals.len()
    }

    /// Whether the scratch holds no retrieval.
    pub fn is_empty(&self) -> bool {
        self.retrievals.is_empty()
    }
}

/// Interior-mutable, shared-per-run [`RunScratch`]. Cloning a [`RunContext`] shares
/// the same scratch so a recall and a later assert in one run see the same ledger.
pub type SharedScratch = Arc<Mutex<RunScratch>>;

/// Where a write originated. An open-ended discriminator on the run's provenance:
/// an exec-doc run, a corpus sync, an external tool call, or a manual operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProvenanceSource {
    /// A sandboxed executable-document run, bound to its authoring concept.
    ExecutableDoc { concept_id: ConceptId },
    /// A corpus/bundle sync (record path — see invariant 1/2).
    Sync { bundle: String },
    /// An external tool invocation.
    Tool { name: String },
    /// A direct human/manual operation.
    Manual,
}

/// The provenance stamp minted by the host at the entry of any write-capable op
/// and threaded through the epistemic write path.
///
/// # Security invariant (invariant 2)
/// **Sandbox code never constructs its own `RunContext`.** The engine mints it —
/// binding [`run_id`](RunContext::run_id) to the exec-doc concept + run — and
/// injects it into host-function calls. Sandbox code supplies only the payload
/// args; it cannot forge or omit the `run_id`, `actor`, or `source`. This is what
/// makes [`LedgerWriter`](crate::ledger::LedgerWriter) the *exclusive*,
/// attributable belief-write path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunContext {
    /// ULID; one per exec-doc run / sync / tool-call / manual op.
    pub run_id: RunId,
    /// The authoring actor: agent | human | system.
    pub actor: ActorId,
    /// Whose authority the run carries. Both constructors give the least a caller's run
    /// can have, [`ActorClass::Agent`]; only a host path acting for a human raises it,
    /// with [`with_class`](RunContext::with_class).
    #[serde(default)]
    pub class: ActorClass,
    /// The scopes the run's playbook declares that were off when the run started. Empty
    /// but for a playbook run, whose host sets them with
    /// [`with_revoked_scopes`](RunContext::with_revoked_scopes).
    #[serde(default)]
    pub revoked_scopes: Vec<String>,
    /// What kind of op this run is, and what it is bound to.
    pub source: ProvenanceSource,
    /// Ingest-time anchor for this run.
    pub occurred_at: DateTime,
    /// The run's [`RunScratch`]. Interior-mutable and
    /// shared across clones of this context; **never serialized** (it is transient
    /// run bookkeeping, not persisted provenance).
    #[serde(skip)]
    pub scratch: SharedScratch,
}

impl RunContext {
    /// Convenience constructor for host code minting a run.
    pub fn new(actor: ActorId, source: ProvenanceSource, occurred_at: DateTime) -> Self {
        Self {
            run_id: RunId::new(),
            actor,
            class: ActorClass::Agent,
            revoked_scopes: Vec::new(),
            source,
            occurred_at,
            scratch: SharedScratch::default(),
        }
    }

    /// A context on an existing run: `run_id` and `scratch` are shared with the
    /// run's other contexts, and `occurred_at` is this call's own.
    pub fn with_scratch(
        actor: ActorId,
        source: ProvenanceSource,
        occurred_at: DateTime,
        run_id: RunId,
        scratch: SharedScratch,
    ) -> Self {
        Self {
            run_id,
            actor,
            class: ActorClass::Agent,
            revoked_scopes: Vec::new(),
            source,
            occurred_at,
            scratch,
        }
    }

    /// This context with the authority of `class`. Host code only.
    #[must_use]
    pub fn with_class(self, class: ActorClass) -> Self {
        Self { class, ..self }
    }

    /// This context of a run that started with `revoked_scopes` off. Host code only.
    #[must_use]
    pub fn with_revoked_scopes(self, revoked_scopes: Vec<String>) -> Self {
        Self {
            revoked_scopes,
            ..self
        }
    }

    /// Holds an observation of a call this run made, and returns the id minted for it.
    ///
    /// At [`MAX_RUN_OBSERVATIONS`] the run forgets its oldest call. If that one was still
    /// pending it was never written, so a belief that cites it later is refused as citing
    /// nothing; if it was stored it can still be cited.
    pub fn push_observation(&self, draft: ObservationDraft) -> MemId {
        let id = MemId::new(format!("mem/obs/{}", ulid::Ulid::generate()));
        let mut scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        while scratch.observations.len() >= MAX_RUN_OBSERVATIONS {
            scratch.observations.pop_front();
        }
        scratch.observations.push_back(Observed {
            observation: PendingObservation {
                id: id.clone(),
                draft,
                event_time: self.occurred_at,
            },
            stored: false,
        });
        id
    }

    /// The observations this run holds and has not written, oldest first. Reading takes
    /// nothing away, so a write that is retried finds them again.
    ///
    /// Another call of the run may write one between its commit and its
    /// [`mark_persisted`](Self::mark_persisted): an id found both here and in the graph
    /// is stored already.
    pub fn observations(&self) -> Vec<PendingObservation> {
        let scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        scratch
            .observations
            .iter()
            .filter(|o| !o.stored)
            .map(|o| o.observation.clone())
            .collect()
    }

    /// The latest calls this run made, oldest first, whether a batch of the run has written
    /// their observations or not. The scratch is the run's alone, so none is another run's.
    pub fn observed_calls(&self) -> Vec<ObservedCall> {
        let scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        scratch
            .observations
            .iter()
            .map(|Observed { observation, .. }| ObservedCall {
                id: observation.id.clone(),
                extension: observation.draft.extension.clone(),
                function: observation.draft.function.clone(),
                outcome: observation.draft.outcome,
            })
            .collect()
    }

    /// Takes the observations `ids` as stored, which a committed batch wrote. Call it only
    /// after the commit.
    pub fn mark_persisted(&self, ids: &[MemId]) {
        let mut scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        for observed in &mut scratch.observations {
            observed.stored |= ids.contains(&observed.observation.id);
        }
    }

    /// Records that retrieval-event `ev` surfaced the given gated `candidates`,
    /// dropping the oldest retrieval when the scratch is at its cap. Called by
    /// `recall` when retrieval-provenance recording is on.
    pub fn push_retrieval(&self, ev: MemId, candidates: HashSet<ConceptId>) {
        let mut scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(cap) = scratch.cap {
            while scratch.retrievals.len() >= cap.get() {
                scratch.retrievals.pop_front();
            }
        }
        scratch.retrievals.push_back((ev, candidates));
    }

    /// Correlates this run's recorded retrievals against a belief's `evidence`.
    /// Returns, for each retrieval whose gated candidates intersect the
    /// evidence, the retrieval-event id and the overlapping evidence ids.
    pub fn matched_retrievals(&self, evidence: &[MemId]) -> Vec<(MemId, Vec<MemId>)> {
        let scratch = self.scratch.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for (ev, cands) in &scratch.retrievals {
            let overlap: Vec<MemId> = evidence
                .iter()
                .filter(|e| cands.contains(e.as_str()))
                .cloned()
                .collect();
            if !overlap.is_empty() {
                out.push((ev.clone(), overlap));
            }
        }
        out
    }
}

/// Two run contexts are equal on their **stamped** fields; the transient scratch
/// ledger is excluded (it is run-local bookkeeping, not identity).
impl PartialEq for RunContext {
    fn eq(&self, other: &Self) -> bool {
        self.run_id == other.run_id
            && self.actor == other.actor
            && self.class == other.class
            && self.revoked_scopes == other.revoked_scopes
            && self.source == other.source
            && self.occurred_at == other.occurred_at
    }
}
impl Eq for RunContext {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::CallOutcome;

    fn ctx(scratch: RunScratch) -> RunContext {
        let mut ctx = RunContext::new(
            ActorId::new("a"),
            ProvenanceSource::Manual,
            chrono::Utc::now(),
        );
        ctx.scratch = Arc::new(Mutex::new(scratch));
        ctx
    }

    fn cands(id: &str) -> HashSet<ConceptId> {
        HashSet::from([ConceptId::new(id)])
    }

    #[test]
    fn a_capped_scratch_drops_the_oldest() {
        let ctx = ctx(RunScratch::with_cap(NonZeroUsize::new(2).unwrap()));
        for ev in ["ev1", "ev2", "ev3"] {
            ctx.push_retrieval(MemId::new(ev), cands("b"));
        }
        let matched: Vec<String> = ctx
            .matched_retrievals(&[MemId::new("b")])
            .into_iter()
            .map(|(ev, _)| ev.0)
            .collect();
        assert_eq!(matched, ["ev2", "ev3"]);
        assert_eq!(ctx.scratch.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_default_scratch_is_unbounded() {
        let ctx = ctx(RunScratch::default());
        for i in 0..100 {
            ctx.push_retrieval(MemId::new(format!("ev{i}")), cands("b"));
        }
        assert_eq!(ctx.scratch.lock().unwrap().len(), 100);
    }

    #[test]
    fn a_poisoned_scratch_still_serves() {
        let ctx = ctx(RunScratch::default());
        let scratch = Arc::clone(&ctx.scratch);
        let _ = std::thread::spawn(move || {
            let _guard = scratch.lock().unwrap();
            panic!("poison the scratch");
        })
        .join();
        assert!(ctx.scratch.is_poisoned());
        ctx.push_retrieval(MemId::new("ev"), cands("b"));
        assert_eq!(ctx.matched_retrievals(&[MemId::new("b")]).len(), 1);
    }

    #[test]
    fn with_scratch_shares_the_given_run() {
        let scratch: SharedScratch = Arc::new(Mutex::new(RunScratch::with_cap(NonZeroUsize::MIN)));
        let run_id = RunId::new();
        let at = chrono::Utc::now();
        let ctx = RunContext::with_scratch(
            ActorId::new("a"),
            ProvenanceSource::Manual,
            at,
            run_id,
            Arc::clone(&scratch),
        );
        assert_eq!(ctx.run_id, run_id);
        assert_eq!(ctx.occurred_at, at);
        assert!(Arc::ptr_eq(&ctx.scratch, &scratch));
    }

    /// catches: a host path that forgets the class getting a human's authority.
    #[test]
    fn a_new_context_is_an_agent() {
        let new = ctx(RunScratch::default());
        let shared = RunContext::with_scratch(
            new.actor.clone(),
            new.source.clone(),
            new.occurred_at,
            new.run_id,
            Arc::clone(&new.scratch),
        );
        let mut json = serde_json::to_value(&new).unwrap();
        json.as_object_mut().unwrap().remove("class");
        let without_class: RunContext = serde_json::from_value(json).unwrap();
        for ctx in [&new, &shared, &without_class] {
            assert_eq!(ctx.class, ActorClass::Agent);
        }
        assert_eq!(
            new.with_class(ActorClass::Human).class,
            ActorClass::Human,
            "the host can raise it"
        );
    }

    /// catches: a layer that drops the scopes, unseen by the tests that compare contexts.
    #[test]
    fn contexts_that_differ_in_their_scopes_are_not_equal() {
        let ctx = ctx(RunScratch::default());
        let off = ctx.clone().with_revoked_scopes(vec!["mem:observe".into()]);
        assert_ne!(off, ctx);
    }

    fn call(n: usize) -> ObservationDraft {
        ObservationDraft {
            extension: "x".into(),
            function: format!("f{n}"),
            args_digest: "a".into(),
            result_digest: "r".into(),
            result_size: 1,
            outcome: CallOutcome::Ok,
            summary: serde_json::Value::Null,
        }
    }

    fn pending(ctx: &RunContext) -> Vec<MemId> {
        ctx.observations().into_iter().map(|o| o.id).collect()
    }

    /// catches: a retried write losing its observations because the first attempt took
    /// them, or a persisted one being written again.
    #[test]
    fn observations_stay_until_marked_persisted() {
        let ctx = ctx(RunScratch::default());
        let a = ctx.push_observation(call(0));
        let b = ctx.clone().push_observation(call(1));
        assert_eq!(pending(&ctx), [a.clone(), b.clone()], "a clone shares them");
        assert_eq!(pending(&ctx), [a.clone(), b.clone()], "a read takes none");
        ctx.mark_persisted(&[a]);
        assert_eq!(pending(&ctx), [b]);
    }

    /// catches: a stored call missing from the list or moved in it, or a list that says more
    /// about a call than its name and outcome.
    #[test]
    fn a_run_lists_its_pending_and_stored_calls_in_order() {
        let ctx = ctx(RunScratch::default());
        let a = ctx.push_observation(call(0));
        let b = ctx.push_observation(ObservationDraft {
            outcome: CallOutcome::Error,
            ..call(1)
        });
        ctx.mark_persisted(std::slice::from_ref(&a));
        assert_eq!(
            serde_json::to_value(ctx.observed_calls()).unwrap(),
            serde_json::json!([
                { "id": a.0, "extension": "x", "function": "f0", "outcome": "ok" },
                { "id": b.0, "extension": "x", "function": "f1", "outcome": "error" },
            ])
        );
    }

    /// catches: a playbook that calls the host in a loop growing the scratch without
    /// bound, or the newest observation being the one lost.
    #[test]
    fn pending_observations_are_capped_and_drop_the_oldest() {
        let ctx = ctx(RunScratch::default());
        let ids: Vec<MemId> = (0..=MAX_RUN_OBSERVATIONS)
            .map(|n| ctx.push_observation(call(n)))
            .collect();
        assert_eq!(pending(&ctx), ids[1..]);
    }
}
