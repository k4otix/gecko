//! `MemSession`: one run that spans many direct memory calls, so a recall and a
//! later assertion in the session share the retrieval scratch that links them.

use std::collections::VecDeque;
use std::future::Future;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::Utc;
use gecko_engine::db::RouterGraphStore;
use gecko_extension_api::ledger::ActorClass;
use gecko_extension_api::{
    ActorId, EpistemicError, ObservedCall, ProvenanceSource, RunContext, RunId, RunScratch,
    SharedScratch,
};
use tracing::info;

use crate::Database;
use crate::error::RuntimeError;

/// The most retrievals a session keeps for linking later beliefs; the oldest is
/// dropped past it.
pub const MEM_SESSION_SCRATCH_CAP: NonZeroUsize = NonZeroUsize::new(64).expect("64 is not zero");

/// The most receipts of checks a session lists; the oldest is left out past it.
const MAX_SESSION_RECEIPTS: usize = 1024;

/// Where the calls of a session come from, which decides whose authority they have.
///
/// The host that opens the session says it, never the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Surface {
    /// The command line: a person at a terminal.
    Cli,
    /// The HTTP API, whose token a person holds.
    Http,
    /// The MCP server: a model decides what is called.
    Mcp,
}

impl Surface {
    /// The class of the runs this surface makes.
    pub fn class(self) -> ActorClass {
        match self {
            Surface::Cli | Surface::Http => ActorClass::Human,
            Surface::Mcp => ActorClass::Agent,
        }
    }
}

/// One run across many direct memory calls, acting as one actor for one surface.
///
/// Clones share the run. Every call is stamped at its own time with the session's
/// `run_id`, and a recall's retrievals stay in the session's scratch, so a later
/// belief citing a recalled id links to that recall. A session never changes actor:
/// a handle for another actor starts its own session.
#[derive(Clone)]
pub struct MemSession {
    db: Database,
    surface: Surface,
    shared: Arc<SessionRun>,
}

/// The run a session's clones share.
struct SessionRun {
    run_id: RunId,
    scratch: SharedScratch,
    /// The receipts of the session's checks, oldest first.
    receipts: Mutex<VecDeque<ObservedCall>>,
}

impl Database {
    /// A new memory session of `surface` on this handle: a fresh run, acting as this
    /// handle's actor.
    pub fn mem_session(&self, surface: Surface) -> MemSession {
        MemSession {
            db: self.clone(),
            surface,
            shared: Arc::new(SessionRun {
                run_id: RunId::new(),
                scratch: Arc::new(Mutex::new(RunScratch::with_cap(MEM_SESSION_SCRATCH_CAP))),
                receipts: Mutex::default(),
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

    /// The class of the session's run.
    pub fn class(&self) -> ActorClass {
        self.surface.class()
    }

    /// The calls the host executed for this session, oldest first: its checks. A belief can
    /// cite each by its id.
    pub fn observations(&self) -> Vec<ObservedCall> {
        let receipts = self.shared.receipts.lock();
        let receipts = receipts.unwrap_or_else(|e| e.into_inner());
        receipts.iter().cloned().collect()
    }

    /// Lists `receipt` among the session's.
    pub(super) fn keep_receipt(&self, receipt: ObservedCall) {
        let receipts = self.shared.receipts.lock();
        let mut receipts = receipts.unwrap_or_else(|e| e.into_inner());
        while receipts.len() >= MAX_SESSION_RECEIPTS {
            receipts.pop_front();
        }
        receipts.push_back(receipt);
    }

    /// The context for one call from `source`: the session's run and scratch, its actor
    /// and class, and this call's own time.
    pub(crate) fn context(&self, source: ProvenanceSource) -> RunContext {
        RunContext::with_scratch(
            ActorId::new(self.db.actor.as_str()),
            source,
            Utc::now(),
            self.shared.run_id,
            Arc::clone(&self.shared.scratch),
        )
        .with_class(self.class())
    }

    /// The context of one host run for the session's actor. The ledger keeps one class for
    /// a run, so what the host records is a run of its own.
    pub(super) fn host_context(&self, source: ProvenanceSource) -> RunContext {
        RunContext::new(ActorId::new(self.db.actor.as_str()), source, Utc::now())
            .with_class(ActorClass::Host)
    }

    /// The database, actor and run every outcome names.
    pub(super) fn stamp(&self) -> (String, String, String) {
        (
            self.db.name.clone(),
            self.db.actor.as_str().to_string(),
            self.run_id().to_string(),
        )
    }

    /// The database's graph store. A database without a ledger is refused here, because an
    /// episode, a recall and a receipt are written beside its head and would not miss it.
    pub(super) async fn store(&self, doing: &str) -> Result<Arc<RouterGraphStore>, RuntimeError> {
        let handle = self
            .db
            .inner
            .router(&self.db.name)
            .graph_handle()
            .await
            .map_err(|e| self.db.inner.db_error(e, Some(doing)))?;
        let store = RouterGraphStore::from_handle(handle);
        gecko_ledger::require_head(&store)
            .await
            .map_err(|e| self.db.read_error(e, doing))?;
        Ok(Arc::new(store))
    }

    pub(super) fn epistemic(&self, e: EpistemicError, doing: &str) -> RuntimeError {
        self.db.inner.epistemic_error(e, &self.db.name, Some(doing))
    }

    /// Runs `call`, the memory operation `op` of the run `run_id`, and logs one line at its
    /// end, as the sandbox's bridge does for a playbook's. The line holds no text of a
    /// belief.
    pub(super) async fn logged<T>(
        &self,
        op: &'static str,
        run_id: RunId,
        call: impl Future<Output = Result<T, RuntimeError>>,
    ) -> Result<T, RuntimeError> {
        let started = Instant::now();
        let result = call.await;
        let outcome = match &result {
            Ok(_) => "ok".to_string(),
            Err(e) => e.to_envelope().code.to_string(),
        };
        info!(
            op,
            database = %self.db.name,
            actor = %self.db.actor,
            run_id = %run_id,
            outcome,
            duration_ms = started.elapsed().as_millis() as u64,
            "mem.call"
        );
        result
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use gecko_extension_api::{ConceptId, MemId};

    use super::*;
    use crate::GeckoConfig;
    use crate::tests::runtime_at;

    fn session() -> MemSession {
        runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .mem_session(Surface::Http)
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
    fn two_sessions_differ() {
        let db = runtime_at("127.0.0.1:1", GeckoConfig::default()).database("d");
        let (a, b) = (db.mem_session(Surface::Http), db.mem_session(Surface::Http));
        assert_ne!(a.run_id(), b.run_id());
        assert!(!Arc::ptr_eq(
            &a.context(ProvenanceSource::Manual).scratch,
            &b.context(ProvenanceSource::Manual).scratch
        ));
    }
}
