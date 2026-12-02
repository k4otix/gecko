//! Host-minted provenance context threaded through every write-capable op.

use std::collections::{HashSet, VecDeque};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use crate::ids::{ActorId, ConceptId, DateTime, MemId, RunId};

/// Per-run correlation state for the retrieval-provenance write path.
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
}

impl RunScratch {
    /// A scratch that keeps at most the `cap` most recent retrievals.
    pub fn with_cap(cap: NonZeroUsize) -> RunScratch {
        RunScratch {
            retrievals: VecDeque::new(),
            cap: Some(cap),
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
/// makes [`EpistemicWriter`](crate::EpistemicWriter) the *exclusive*,
/// attributable belief-write path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunContext {
    /// ULID; one per exec-doc run / sync / tool-call / manual op.
    pub run_id: RunId,
    /// The authoring actor: agent | human | system.
    pub actor: ActorId,
    /// What kind of op this run is, and what it is bound to.
    pub source: ProvenanceSource,
    /// Ingest-time anchor for this run.
    pub occurred_at: DateTime,
    /// Per-run retrieval-provenance correlation state. Interior-mutable and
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
            source,
            occurred_at,
            scratch,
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
            && self.source == other.source
            && self.occurred_at == other.occurred_at
    }
}
impl Eq for RunContext {}

#[cfg(test)]
mod tests {
    use super::*;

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
}
