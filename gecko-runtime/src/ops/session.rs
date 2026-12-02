//! `MemSession`: one run that spans many direct memory calls, so a recall and a
//! later derive in the session share the retrieval scratch that links them.

use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use gecko_extension_api::{
    ActorId, ProvenanceSource, RunContext, RunId, RunScratch, SharedScratch,
};

use crate::Database;
use crate::observer::Observer;

/// The most retrievals a session keeps for linking later derivations; the oldest is
/// dropped past it.
pub const MEM_SESSION_SCRATCH_CAP: NonZeroUsize = NonZeroUsize::new(64).expect("64 is not zero");

/// One run across many direct memory calls, acting as one actor.
///
/// Clones share the run. Every call is stamped at its own time with the session's
/// `run_id`, and a recall's retrievals stay in the session's scratch, so a later
/// derive citing a recalled id links to that recall. A session never changes actor:
/// a handle for another actor starts its own session.
#[derive(Clone)]
pub struct MemSession {
    db: Database,
    shared: Arc<SessionRun>,
}

/// The run a session's clones share.
struct SessionRun {
    run_id: RunId,
    scratch: SharedScratch,
}

impl Database {
    /// A new memory session on this handle: a fresh run, acting as this handle's actor.
    pub fn mem_session(&self) -> MemSession {
        MemSession {
            db: self.clone(),
            shared: Arc::new(SessionRun {
                run_id: RunId::new(),
                scratch: Arc::new(Mutex::new(RunScratch::with_cap(MEM_SESSION_SCRATCH_CAP))),
            }),
        }
    }
}

impl MemSession {
    /// The session's run id.
    pub fn run_id(&self) -> RunId {
        self.shared.run_id
    }

    /// The database handle the session acts through.
    pub fn database(&self) -> &Database {
        &self.db
    }

    /// The same session reporting to `observer`; the run and the actor are kept.
    pub fn with_observer(&self, observer: Arc<dyn Observer>) -> MemSession {
        MemSession {
            db: self.db.with_observer(observer),
            shared: Arc::clone(&self.shared),
        }
    }

    /// The context for one call from `source`: the session's run and scratch, its
    /// actor, and this call's own time.
    pub(crate) fn context(&self, source: ProvenanceSource) -> RunContext {
        RunContext::with_scratch(
            ActorId::new(self.db.actor.as_str()),
            source,
            Utc::now(),
            self.shared.run_id,
            Arc::clone(&self.shared.scratch),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use gecko_extension_api::{ConceptId, MemId};

    use super::*;
    use crate::GeckoConfig;
    use crate::observer::NoopObserver;
    use crate::tests::runtime_at;

    fn session() -> MemSession {
        runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .mem_session()
    }

    #[test]
    fn each_call_is_stamped_now() {
        let s = session();
        let first = s.context(ProvenanceSource::Manual);
        let second = s.context(ProvenanceSource::Manual);
        assert_eq!(first.run_id, second.run_id);
        assert_eq!(first.run_id, s.run_id());
        assert!(Arc::ptr_eq(&first.scratch, &second.scratch));
        assert!(second.occurred_at >= first.occurred_at);
        assert_eq!(first.actor.as_str(), s.database().actor().as_str());
    }

    #[test]
    fn a_session_scratch_is_capped() {
        let s = session();
        let ctx = s.context(ProvenanceSource::Manual);
        for i in 0..=MEM_SESSION_SCRATCH_CAP.get() {
            ctx.push_retrieval(
                MemId::new(format!("ev{i}")),
                HashSet::from([ConceptId::new("b")]),
            );
        }
        assert_eq!(
            ctx.scratch.lock().unwrap().len(),
            MEM_SESSION_SCRATCH_CAP.get()
        );

        let run = RunContext::new(ActorId::new("a"), ProvenanceSource::Manual, Utc::now());
        for i in 0..=MEM_SESSION_SCRATCH_CAP.get() {
            run.push_retrieval(
                MemId::new(format!("ev{i}")),
                HashSet::from([ConceptId::new("b")]),
            );
        }
        assert_eq!(
            run.scratch.lock().unwrap().len(),
            MEM_SESSION_SCRATCH_CAP.get() + 1
        );
    }

    #[test]
    fn with_observer_keeps_the_run() {
        let s = session();
        let other = s.with_observer(Arc::new(NoopObserver));
        assert_eq!(other.run_id(), s.run_id());
        assert!(Arc::ptr_eq(
            &other.context(ProvenanceSource::Manual).scratch,
            &s.context(ProvenanceSource::Manual).scratch
        ));
    }

    #[test]
    fn two_sessions_differ() {
        let db = runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        let (a, b) = (db.mem_session(), db.mem_session());
        assert_ne!(a.run_id(), b.run_id());
        assert!(!Arc::ptr_eq(
            &a.context(ProvenanceSource::Manual).scratch,
            &b.context(ProvenanceSource::Manual).scratch
        ));
    }
}
