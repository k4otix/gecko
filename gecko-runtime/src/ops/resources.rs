//! What playbook runs on one runtime share: the sandbox pool, the state registry,
//! the embedder, and one semantic-index handle per database. Each is built on
//! first use, so an operation that runs no playbook builds none of them.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use gecko_engine::sandbox::wasm_pool::SandboxPool;
use gecko_engine::state::registry::StateRegistry;
use gecko_extension_api::Embedder;
use gecko_semantic_index::{HnswIndex, IndexLock, LockAttempt, StubEmbedder, index_lock_path};
use mem_gecko::{IndexDrift, IndexWatermark};
use tokio::sync::OnceCell;
use tracing::debug;

use crate::config::{self, GeckoConfig};
use crate::error::RuntimeError;
use crate::ops::{blocking, storage_error};

/// The embedder and the name of its kind (`"stub"` or `"candle"`).
pub(crate) type BuiltEmbedder = (Arc<dyn Embedder>, &'static str);

/// Why a handle does not save its file.
#[derive(Debug, Clone)]
pub(crate) enum DetachReason {
    /// Another runtime, in this process or another, holds the file's lock.
    Contended,
    /// The lock file could not be created or locked.
    Io(String),
}

/// Whether a handle opened as its file's one writer.
#[derive(Debug, Clone)]
pub(crate) enum OpenMode {
    /// It holds the file's lock and saves.
    Locked,
    /// It keeps its changes in memory only.
    Detached(DetachReason),
}

/// A database's open index, the file it persists to, and whether it may be out
/// of step with the graph.
pub(crate) struct OpenIndex {
    pub(crate) path: PathBuf,
    pub(crate) index: Arc<HnswIndex>,
    /// How the handle opened. A `Locked` handle whose index is detached was
    /// evicted.
    pub(crate) mode: OpenMode,
    /// Set when a promoted handle replaced this one in the cache.
    superseded: AtomicBool,
    /// Held by the run that probes a detached handle's lock, so one run at a time
    /// tries to promote it.
    probe: tokio::sync::Mutex<()>,
    /// Raised from the open until a reconciliation leaves the index in step, and
    /// again by any run's writer whose index update fails. Every writer over this
    /// handle shares it.
    pub(crate) drift: Arc<IndexDrift>,
    /// Held by the run that reconciles, so concurrent runs wait on one
    /// reconciliation and none embeds an item twice. It holds the database's
    /// watermark as of the last clean reconciliation: `None` until one completes.
    reconciling: tokio::sync::Mutex<Option<IndexWatermark>>,
    /// How many reconciliations of this handle ran to success.
    reconciles: AtomicU64,
}

impl OpenIndex {
    pub(crate) fn new(
        path: PathBuf,
        index: HnswIndex,
        mode: OpenMode,
        drift: Arc<IndexDrift>,
    ) -> Self {
        OpenIndex {
            path,
            index: Arc::new(index),
            mode,
            superseded: AtomicBool::new(false),
            probe: tokio::sync::Mutex::new(()),
            drift,
            reconciling: tokio::sync::Mutex::new(None),
            reconciles: AtomicU64::new(0),
        }
    }

    /// Whether the handle writes its file: it opened locked and was not evicted
    /// since.
    pub(crate) fn saves(&self) -> bool {
        matches!(self.mode, OpenMode::Locked) && !self.index.is_detached()
    }

    /// Why the handle does not write its file, or `None` when it does.
    pub(crate) fn not_saved_reason(&self) -> Option<String> {
        if self.saves() {
            return None;
        }
        Some(match &self.mode {
            OpenMode::Locked => "the index was evicted".to_string(),
            OpenMode::Detached(DetachReason::Contended) => {
                "another runtime holds its lock".to_string()
            }
            OpenMode::Detached(DetachReason::Io(e)) => format!("its lock file failed: {e}"),
        })
    }

    /// How many reconciliations of this handle ran to success.
    pub(crate) fn reconcile_count(&self) -> u64 {
        self.reconciles.load(Ordering::SeqCst)
    }

    /// Whether a promoted handle replaced this one in the cache.
    pub(crate) fn is_superseded(&self) -> bool {
        self.superseded.load(Ordering::SeqCst)
    }

    /// Records that a promoted handle replaced this one in the cache.
    pub(crate) fn mark_superseded(&self) {
        self.superseded.store(true, Ordering::SeqCst);
    }

    /// Runs `reconcile` when the handle may be out of step with the graph: on its
    /// first use, whenever the database's watermark has moved since the last clean
    /// reconciliation (another process wrote to it, or this one did), after a
    /// reconciliation that failed or could not embed or store every item, and
    /// after a run whose post-commit index update failed. A handle in step reads
    /// only the watermark.
    ///
    /// `watermark` is read before reconciling, never after: a commit that lands
    /// while the graph is enumerated moves the database past the value cached
    /// here, so the next use reconciles it in. A failed watermark read returns its
    /// error and leaves the drift flag and the cache as they were, and a
    /// reconciliation cancelled or panicking midway raises the flag again.
    ///
    /// `reconcile` raises [`drift`](Self::drift) itself when an index update fails
    /// (the writer it drives shares the flag); an error it returns raises it here.
    /// The watermark is cached only when `reconcile` succeeds and leaves the flag
    /// lowered.
    pub(crate) async fn reconcile_if_stale<W, WF, F, Fut>(
        &self,
        watermark: W,
        reconcile: F,
    ) -> Result<(), RuntimeError>
    where
        W: FnOnce() -> WF,
        WF: std::future::Future<Output = Result<IndexWatermark, RuntimeError>>,
        F: FnOnce() -> Fut,
        Fut: std::future::Future<Output = Result<(), RuntimeError>>,
    {
        let mut cached = self.reconciling.lock().await;
        let current = watermark().await?;
        // Lowered before reconciling, so an update that fails meanwhile raises it
        // for the next run. A superseded handle shares its drift with the handle
        // that replaced it: it always reconciles, since its successor may already
        // have lowered the flag, and never lowers the flag itself, which would skip
        // the successor's reconciliation. The supersede is marked before the
        // successor raises the flag, so a take that races it sees the mark
        // afterwards and puts the flag back.
        let drifted = if self.is_superseded() {
            true
        } else {
            let taken = self.drift.take();
            if self.is_superseded() {
                self.drift.raise();
            }
            taken
        };
        if !drifted && *cached == Some(current) {
            return Ok(());
        }
        debug!(
            previous = ?*cached,
            current = ?current,
            drifted,
            "reconciling the semantic index"
        );
        // Raises the flag again unless the reconciliation completes: a caller
        // cancelled (or a panic) after the take must leave the handle due.
        let due = DueUnlessDone(Some(&self.drift));
        let reconciled = reconcile().await;
        due.done();
        reconciled.inspect_err(|_| self.drift.raise())?;
        self.reconciles.fetch_add(1, Ordering::SeqCst);
        if !self.drift.is_raised() {
            *cached = Some(current);
        }
        Ok(())
    }
}

/// Raises its drift flag when dropped before [`done`](Self::done), so a
/// reconciliation that never finished leaves the handle due.
struct DueUnlessDone<'a>(Option<&'a IndexDrift>);

impl DueUnlessDone<'_> {
    /// The reconciliation finished, whatever its outcome.
    fn done(mut self) {
        self.0 = None;
    }
}

impl Drop for DueUnlessDone<'_> {
    fn drop(&mut self) {
        if let Some(drift) = self.0 {
            drift.raise();
        }
    }
}

/// One database's place in the index cache: empty until its first open
/// completes. Concurrent first runs wait on the one open; a failed open leaves it
/// empty, so the next run opens again.
type IndexSlot = Arc<OnceCell<Arc<OpenIndex>>>;

/// The run resources of one runtime.
///
/// One handle per database serves every concurrent run on it: the index guards
/// its state and its snapshot writes with one lock, so sharing a handle keeps
/// every write in the one snapshot it persists. The index stays a rebuildable
/// accelerator (invariant 8): a handle is reconciled with the graph before it
/// serves a recall, and again whenever an update to it has failed.
#[derive(Default)]
pub(crate) struct RunResources {
    /// The sandbox, whose executor compiles the guest once on the first run.
    pub(crate) sandbox: SandboxPool,
    /// Host-side state; each run allocates its own handle, released when it ends.
    pub(crate) state: StateRegistry,
    embedder: OnceCell<BuiltEmbedder>,
    /// The index slot of every database a run has touched, until evicted. Nothing
    /// else bounds it; [`GeckoRuntime::evict_index`](crate::GeckoRuntime::evict_index)
    /// is how a host serving many databases releases one.
    indexes: Mutex<HashMap<String, IndexSlot>>,
    #[cfg(test)]
    pub(crate) index_opens: std::sync::atomic::AtomicUsize,
    #[cfg(test)]
    pub(crate) lock_probes: std::sync::atomic::AtomicUsize,
}

impl RunResources {
    /// The run resources of a runtime configured by `cfg`: its sandbox compiles the
    /// guest through the compile cache under the cache root.
    pub(crate) fn new(cfg: &GeckoConfig) -> Self {
        let sandbox = match crate::config::guest_cache_dir(cfg) {
            Some(dir) => SandboxPool::with_compile_cache(dir),
            None => SandboxPool::new(),
        };
        RunResources {
            sandbox,
            ..Default::default()
        }
    }

    /// The embedder `[semantic_index] embedder` selects, built on the first call. A
    /// failed build is not kept, so the next call tries again.
    pub(crate) async fn embedder(&self, cfg: &GeckoConfig) -> Result<BuiltEmbedder, RuntimeError> {
        self.embedder
            .get_or_try_init(|| build_embedder(cfg))
            .await
            .map(|(embedder, kind)| (Arc::clone(embedder), *kind))
    }

    /// `database`'s index for `embedder`, opened from its file by the first call
    /// for that database; concurrent first calls share that one open. The open
    /// takes the file's lock, or opens detached when another runtime holds it. A
    /// later call on a cached detached handle tries the lock again and, once it is
    /// free, serves a promoted handle in its place. A handle whose database was
    /// evicted while it opened serves its callers but is detached, so it never
    /// writes the file a later handle owns.
    pub(crate) async fn index(
        &self,
        cfg: &GeckoConfig,
        database: &str,
        embedder: &Arc<dyn Embedder>,
    ) -> Result<Arc<OpenIndex>, RuntimeError> {
        let slot = self.slot(database);
        // A call that opened the handle has just tried its lock, so it does not
        // try again. A call that waited on that open does, once.
        let mut opened_here = false;
        let opened = slot
            .get_or_try_init(|| {
                opened_here = true;
                self.open_index(cfg, database, embedder)
            })
            .await;
        match opened {
            Ok(open) => {
                let open = Arc::clone(open);
                self.settle(database, &slot, &open).await;
                if matches!(open.mode, OpenMode::Detached(_)) && !opened_here {
                    return Ok(self.promote_if_free(database, open, embedder).await);
                }
                Ok(open)
            }
            Err(e) => {
                self.forget_unopened(database, &slot);
                Err(e)
            }
        }
    }

    /// Drops `slot` from the cache after a failed open, unless a handle has since
    /// been opened in it or another run still waits on it. A database whose index
    /// never opens therefore leaves nothing behind.
    fn forget_unopened(&self, database: &str, slot: &IndexSlot) {
        let mut cache = self.cache();
        // Runs take a slot only under the cache lock, so the count is exact here:
        // the cache's reference and this call's.
        let unused = slot.get().is_none() && Arc::strong_count(slot) == 2;
        if unused
            && cache
                .get(database)
                .is_some_and(|cached| Arc::ptr_eq(cached, slot))
        {
            cache.remove(database);
        }
    }

    /// Takes `open`'s lock when it has come free and swaps a locked handle, read
    /// afresh from the file, into the cache in its place; otherwise serves `open`.
    /// One run probes at a time; a run that waited finds the slot already
    /// promoted or evicted and serves what the cache holds, never probing against
    /// the new holder's lock. The promoted handle shares `open`'s drift, raised
    /// when it is installed, so its first run reconciles with the graph.
    async fn promote_if_free(
        &self,
        database: &str,
        open: Arc<OpenIndex>,
        embedder: &Arc<dyn Embedder>,
    ) -> Arc<OpenIndex> {
        let prober = Arc::clone(&open);
        let _probing = prober.probe.lock().await;
        let current = self.cached_handle(database);
        if !current.as_ref().is_some_and(|c| Arc::ptr_eq(c, &open)) {
            return current.unwrap_or(open);
        }
        #[cfg(test)]
        self.lock_probes.fetch_add(1, Ordering::SeqCst);
        let path = open.path.clone();
        let (model_id, dim) = (embedder.model_id().to_string(), embedder.dim());
        let name = database.to_string();
        let probed = blocking("index lock probe", move || {
            match IndexLock::try_acquire(&index_lock_path(&path)) {
                Ok(LockAttempt::Acquired(lock)) => {
                    HnswIndex::open_locked(&path, &model_id, dim, lock).map(Some)
                }
                Ok(LockAttempt::Contended) => Ok(None),
                Err(e) => {
                    tracing::debug!(
                        database = name,
                        error = %e,
                        "semantic index: its lock file failed; changes stay in memory"
                    );
                    Ok(None)
                }
            }
        })
        .await;
        match probed {
            Ok(Ok(Some(index))) => {
                #[cfg(test)]
                self.index_opens.fetch_add(1, Ordering::SeqCst);
                let fresh = OpenIndex::new(
                    open.path.clone(),
                    index,
                    OpenMode::Locked,
                    Arc::clone(&open.drift),
                );
                self.swap_in(database, &open, fresh, embedder).await
            }
            Ok(Ok(None)) => open,
            Ok(Err(e)) => {
                tracing::warn!(database, error = %e, "semantic index: reopening to save failed");
                open
            }
            Err(e) => {
                tracing::warn!(database, error = %e, "semantic index: lock probe failed");
                open
            }
        }
    }

    /// Installs `fresh`, a locked handle sharing `old`'s drift, as `database`'s
    /// cached handle in place of `old`, marks `old` superseded and raises the
    /// drift, when the cache still holds `old`. Otherwise (`old` was evicted, or
    /// another run promoted it first) detaches `fresh`, releasing its lock, and
    /// serves what the cache holds, or `old`. A cached handle that opened
    /// detached against `fresh`'s lock is promoted in turn, now that the lock is
    /// free.
    async fn swap_in(
        &self,
        database: &str,
        old: &Arc<OpenIndex>,
        fresh: OpenIndex,
        embedder: &Arc<dyn Embedder>,
    ) -> Arc<OpenIndex> {
        let fresh = Arc::new(fresh);
        {
            let mut cache = self.cache();
            let holds_old = cache
                .get(database)
                .and_then(|slot| slot.get())
                .is_some_and(|cached| Arc::ptr_eq(cached, old));
            if holds_old {
                cache.insert(
                    database.to_string(),
                    Arc::new(OnceCell::new_with(Some(Arc::clone(&fresh)))),
                );
                old.mark_superseded();
                fresh.drift.raise();
                return fresh;
            }
        }
        let unused = Arc::clone(&fresh);
        if let Err(e) = blocking("index detach", move || unused.index.detach()).await {
            tracing::warn!(database, error = %e, "semantic index: detach failed");
        }
        match self.cached_handle(database) {
            Some(cached)
                if !Arc::ptr_eq(&cached, old) && matches!(cached.mode, OpenMode::Detached(_)) =>
            {
                Box::pin(self.promote_if_free(database, cached, embedder)).await
            }
            Some(cached) => cached,
            None => Arc::clone(old),
        }
    }

    /// The handle the cache holds for `database`, if one has opened.
    fn cached_handle(&self, database: &str) -> Option<Arc<OpenIndex>> {
        self.cache()
            .get(database)
            .and_then(|slot| slot.get().cloned())
    }

    /// Resolves `database`'s index file, takes its lock, and replays its snapshot:
    /// file I/O plus an ANN build, so off the async thread. The lock is taken
    /// before the read, so a handle that wins it reads the last snapshot the
    /// previous holder finished. A handle that cannot take it, because another
    /// holds it or the lock file fails, opens detached: the run goes on, keeping
    /// its index changes in memory.
    async fn open_index(
        &self,
        cfg: &GeckoConfig,
        database: &str,
        embedder: &Arc<dyn Embedder>,
    ) -> Result<Arc<OpenIndex>, RuntimeError> {
        let (cfg, name) = (cfg.clone(), database.to_string());
        let (model_id, dim) = (embedder.model_id().to_string(), embedder.dim());
        let open = blocking("index-open", move || {
            let path = config::index_file(&cfg, &name)?;
            if let Ok(root) = config::cache_root(&cfg)
                && path.starts_with(&root)
            {
                config::ensure_cache_root(&root).map_err(|e| {
                    RuntimeError::io(&format!("cache dir not creatable: {}", root.display()), e)
                })?;
            }
            let (index, mode) = match IndexLock::try_acquire(&index_lock_path(&path)) {
                Ok(LockAttempt::Acquired(lock)) => (
                    HnswIndex::open_locked(&path, &model_id, dim, lock),
                    OpenMode::Locked,
                ),
                Ok(LockAttempt::Contended) => {
                    tracing::debug!(
                        database = name,
                        "semantic index: another runtime holds its lock; changes stay in memory"
                    );
                    (
                        HnswIndex::open_detached(&path, &model_id, dim),
                        OpenMode::Detached(DetachReason::Contended),
                    )
                }
                Err(e) => {
                    tracing::warn!(
                        database = name,
                        error = %e,
                        "semantic index: its lock file failed; changes stay in memory"
                    );
                    (
                        HnswIndex::open_detached(&path, &model_id, dim),
                        OpenMode::Detached(DetachReason::Io(e.to_string())),
                    )
                }
            };
            let index = index.map_err(storage_error)?;
            Ok::<_, RuntimeError>(OpenIndex::new(
                path,
                index,
                mode,
                Arc::new(IndexDrift::raised()),
            ))
        })
        .await??;
        #[cfg(test)]
        self.index_opens
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(Arc::new(open))
    }

    /// `database`'s slot, added empty when it has none.
    fn slot(&self, database: &str) -> IndexSlot {
        Arc::clone(self.cache().entry(database.to_string()).or_default())
    }

    /// Detaches `open`, the handle `slot` holds, when `slot` was evicted while it
    /// opened. An eviction after this check finds the handle in the slot and
    /// detaches it itself. The detach waits out a persist under way, so it runs on
    /// the blocking pool; a failure warns.
    async fn settle(&self, database: &str, slot: &IndexSlot, open: &Arc<OpenIndex>) {
        let evicted = !self
            .cache()
            .get(database)
            .is_some_and(|cached| Arc::ptr_eq(cached, slot));
        if evicted {
            let open = Arc::clone(open);
            if let Err(e) = blocking("index detach", move || open.index.detach()).await {
                tracing::warn!(database, error = %e, "semantic index: detach failed");
            }
        }
    }

    /// The cached handle onto `database`'s index, if one is open.
    pub(crate) fn cached_index(&self, database: &str) -> Option<Arc<OpenIndex>> {
        self.cache()
            .get(database)
            .and_then(|slot| slot.get().cloned())
    }

    /// Forgets `database`'s index handle and detaches it, so runs still holding it
    /// stop writing its file and the next run opens the file afresh. An open in
    /// flight completes on the forgotten slot and detaches its own handle. Returns
    /// whether an opened handle was evicted. The detach waits out a persist under
    /// way.
    pub(crate) fn evict_index(&self, database: &str) -> bool {
        match self.take_index(database) {
            Some(open) => {
                open.index.detach();
                true
            }
            None => false,
        }
    }

    /// Forgets `database`'s index handle and detaches it, as
    /// [`evict_index`](Self::evict_index) does, waiting out a persist under way on
    /// the blocking pool. A failed detach warns and is returned.
    pub(crate) async fn evict_index_off_thread(
        &self,
        database: &str,
    ) -> Result<bool, RuntimeError> {
        let Some(open) = self.take_index(database) else {
            return Ok(false);
        };
        match blocking("index detach", move || open.index.detach()).await {
            Ok(()) => Ok(true),
            Err(e) => {
                tracing::warn!(database, error = %e, "semantic index: detach failed");
                Err(e)
            }
        }
    }

    /// Forgets `database`'s index handle and returns it when it had opened, for the
    /// caller to detach. An open in flight completes on the forgotten slot and
    /// detaches its own handle.
    fn take_index(&self, database: &str) -> Option<Arc<OpenIndex>> {
        let slot = self.cache().remove(database);
        slot.and_then(|slot| slot.get().cloned())
    }

    /// The databases this runtime holds an index slot for, open or opening.
    pub(crate) fn open_index_names(&self) -> Vec<String> {
        self.cache().keys().cloned().collect()
    }

    fn cache(&self) -> std::sync::MutexGuard<'_, HashMap<String, IndexSlot>> {
        self.indexes.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether anything a run needs has been built.
    #[cfg(test)]
    pub(crate) fn is_untouched(&self) -> bool {
        self.embedder.get().is_none() && self.cache().is_empty()
    }
}

/// Builds the embedder `[semantic_index] embedder` selects: `"stub"` is the
/// deterministic hash embedder (always compiled) and `"candle"` the real
/// `CandleEmbedder`, which exists only in a `real-embedder` build. Any other value
/// is an error rather than a silent fallback.
async fn build_embedder(cfg: &GeckoConfig) -> Result<BuiltEmbedder, RuntimeError> {
    let sic = &cfg.semantic_index;
    if sic.embedder == "stub" {
        Ok((Arc::new(StubEmbedder::new(1024)), "stub"))
    } else if sic.embedder == "candle" {
        #[cfg(feature = "real-embedder")]
        {
            // The model is a runtime asset resolved to a path; it loads lazily on
            // the first embed, never here.
            let model_dir = {
                let cfg = cfg.clone();
                blocking("model path", move || config::model_path(&cfg)).await??
            };
            let candle = gecko_semantic_index::CandleEmbedder::new(
                sic.model_id.clone(),
                model_dir,
                sic.auto_fetch,
                sic.model_source.clone(),
            );
            Ok((Arc::new(candle), "candle"))
        }
        #[cfg(not(feature = "real-embedder"))]
        {
            Err(RuntimeError::config_message(
                Some("semantic_index.embedder"),
                "semantic_index.embedder 'candle' selects the real embedder, which is not \
                 compiled into this binary (build with `--features real-embedder`); only \
                 'stub' is available in this build",
            ))
        }
    } else {
        Err(RuntimeError::config_message(
            Some("semantic_index.embedder"),
            format!(
                "unknown semantic_index.embedder '{}': expected 'stub' or 'candle'",
                sic.embedder
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::config::SemanticIndexConfig;
    use crate::tests::runtime_at;
    use gecko_engine::db::RouterGraphStore;
    use gecko_engine::db::router::{DbConfig, TypeDbRouter};
    use gecko_extension_api::{
        ActorId, BeliefState, ConceptId, FilterMeta, SemanticIndex, Visibility,
    };

    /// A config with the semantic index on, its files under `dir`.
    fn indexed(dir: &std::path::Path) -> GeckoConfig {
        GeckoConfig {
            semantic_index: SemanticIndexConfig {
                enabled: true,
                dir: Some(dir.display().to_string()),
                ..SemanticIndexConfig::default()
            },
            ..GeckoConfig::default()
        }
    }

    /// A graph store on an unreachable server.
    fn unreachable_store() -> Arc<RouterGraphStore> {
        Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
            TypeDbRouter::new(DbConfig {
                address: "127.0.0.1:1".to_string(),
                ..DbConfig::default()
            }),
        ))))
    }

    /// Spawns a thread that holds `index`'s persist lock for `hold`, returning once
    /// it holds it.
    fn persist_under_way(index: &Arc<HnswIndex>, hold: std::time::Duration) {
        let index = Arc::clone(index);
        let (held, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _persist = index.hold_as_persist();
            held.send(()).unwrap();
            std::thread::sleep(hold);
        });
        wait.recv().unwrap();
    }

    /// Spawns a task that counts the ticks of a 5 ms interval: it can only count
    /// while the runtime gets to run it.
    fn probe() -> Arc<std::sync::atomic::AtomicUsize> {
        let ticks = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = Arc::clone(&ticks);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_millis(5));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                counter.fetch_add(1, Ordering::SeqCst);
            }
        });
        ticks
    }

    #[tokio::test]
    async fn settling_an_evicted_handle_waits_out_a_persist_off_the_async_thread() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let res = &rt.inner.resources;
        let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(4));
        let slot = res.slot("d");
        res.evict_index("d");
        let path = dir.path().join("d.hnsw");
        let stale = Arc::new(handle(
            path.clone(),
            HnswIndex::open(&path, embedder.model_id(), 4).unwrap(),
        ));
        persist_under_way(&stale.index, std::time::Duration::from_millis(300));
        let ticks = probe();
        res.settle("d", &slot, &stale).await;
        let seen = ticks.load(Ordering::SeqCst);
        assert!(
            seen >= 5,
            "the probe ticked {seen} times beside a 300 ms persist"
        );
        upsert(&stale.index, "x");
        assert!(!path.exists(), "the stale handle is detached");
    }

    #[tokio::test]
    async fn evicting_off_the_async_thread_waits_out_a_persist() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let (inner, res) = (&rt.inner, &rt.inner.resources);
        let (embedder, _) = res.embedder(&inner.cfg).await.unwrap();
        let open = res.index(&inner.cfg, "d", &embedder).await.unwrap();
        persist_under_way(&open.index, std::time::Duration::from_millis(300));
        let ticks = probe();
        assert!(res.evict_index_off_thread("d").await.unwrap());
        let seen = ticks.load(Ordering::SeqCst);
        assert!(
            seen >= 5,
            "the probe ticked {seen} times beside a 300 ms persist"
        );
        assert!(res.cached_index("d").is_none());
        let meta = FilterMeta {
            owner: ActorId::new("u"),
            visibility: Visibility::Private,
            belief_state: BeliefState::Asserted,
            valid_from: chrono::Utc::now(),
        };
        let v = embedder.embed_document("x").unwrap();
        open.index.upsert(ConceptId::new("x"), &v, meta).unwrap();
        assert!(!open.path.exists(), "the evicted handle is detached");
    }

    /// A handle onto `index` as a test builds one: locked mode, drift raised.
    fn handle(path: PathBuf, index: HnswIndex) -> OpenIndex {
        OpenIndex::new(
            path,
            index,
            OpenMode::Locked,
            Arc::new(IndexDrift::raised()),
        )
    }

    fn four_d() -> Arc<dyn Embedder> {
        Arc::new(StubEmbedder::new(4))
    }

    /// Whether another handle holds `d`'s index lock under `dir`.
    fn lock_held(dir: &std::path::Path) -> bool {
        matches!(
            gecko_semantic_index::IndexLock::try_acquire(&dir.join("d.hnsw.lock")).unwrap(),
            gecko_semantic_index::LockAttempt::Contended
        )
    }

    #[tokio::test]
    async fn a_second_runtime_opens_detached_and_never_changes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let held = rt1
            .inner
            .resources
            .index(&rt1.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        assert!(matches!(held.mode, OpenMode::Locked));
        upsert(&held.index, "one");
        let saved = std::fs::read(&held.path).unwrap();

        let other = rt2
            .inner
            .resources
            .index(&rt2.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        assert!(matches!(
            other.mode,
            OpenMode::Detached(DetachReason::Contended)
        ));
        assert!(!other.saves());
        assert_eq!(
            other.not_saved_reason().as_deref(),
            Some("another runtime holds its lock")
        );
        upsert(&other.index, "two");
        assert_eq!(std::fs::read(&held.path).unwrap(), saved);
    }

    #[tokio::test]
    async fn a_cached_detached_handle_is_served_without_reopening() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let _held = rt1
            .inner
            .resources
            .index(&rt1.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        let res = &rt2.inner.resources;
        let first = res.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        for _ in 0..3 {
            let again = res.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
            assert!(Arc::ptr_eq(&first, &again));
        }
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_detached_handle_is_promoted_once_the_lock_frees() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let res1 = &rt1.inner.resources;
        upsert(
            &res1
                .index(&rt1.inner.cfg, "d", &four_d())
                .await
                .unwrap()
                .index,
            "saved",
        );
        let res2 = &rt2.inner.resources;
        let old = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        old.drift.take();

        assert!(res1.evict_index("d"));
        let promoted = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        assert!(!Arc::ptr_eq(&old, &promoted));
        assert!(matches!(promoted.mode, OpenMode::Locked));
        assert!(promoted.saves());
        assert!(
            Arc::ptr_eq(&old.drift, &promoted.drift),
            "the drift is shared"
        );
        assert!(promoted.drift.is_raised(), "the promoted handle reconciles");
        assert!(old.is_superseded());
        assert_eq!(promoted.index.len(), 1, "it read the saved snapshot");
        let cached = res2.cached_index("d").unwrap();
        assert!(Arc::ptr_eq(&cached, &promoted));

        std::fs::remove_file(&promoted.path).unwrap();
        upsert(&promoted.index, "after");
        assert!(promoted.path.exists(), "the promoted handle saves");
    }

    #[tokio::test]
    async fn a_promotion_detaches_nothing_but_the_old_handle_never_saves() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let res1 = &rt1.inner.resources;
        let _first = res1.index(&rt1.inner.cfg, "d", &four_d()).await.unwrap();
        let res2 = &rt2.inner.resources;
        let old = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        res1.evict_index("d");
        let promoted = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        upsert(&promoted.index, "new");
        let saved = std::fs::read(&promoted.path).unwrap();
        upsert(&old.index, "late");
        assert_eq!(std::fs::read(&promoted.path).unwrap(), saved);
    }

    #[tokio::test]
    async fn runs_waiting_on_one_probe_all_get_the_promoted_handle() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let res1 = &rt1.inner.resources;
        let _first = res1.index(&rt1.inner.cfg, "d", &four_d()).await.unwrap();
        let res2 = &rt2.inner.resources;
        let _old = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        res1.evict_index("d");

        let embedder = four_d();
        let got = futures_util::future::join_all(
            (0..4).map(|_| res2.index(&rt2.inner.cfg, "d", &embedder)),
        )
        .await;
        let first = Arc::clone(got[0].as_ref().unwrap());
        assert!(matches!(first.mode, OpenMode::Locked));
        assert!(got.iter().all(|g| Arc::ptr_eq(g.as_ref().unwrap(), &first)));
        assert_eq!(res2.index_opens.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_eviction_racing_a_promotion_leaves_no_second_holder() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let res1 = &rt1.inner.resources;
        let _first = res1.index(&rt1.inner.cfg, "d", &four_d()).await.unwrap();
        let res2 = &rt2.inner.resources;
        let old = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        res1.evict_index("d");

        let path = dir.path().join("d.hnsw");
        let lock =
            match gecko_semantic_index::IndexLock::try_acquire(&dir.path().join("d.hnsw.lock"))
                .unwrap()
            {
                gecko_semantic_index::LockAttempt::Acquired(l) => l,
                gecko_semantic_index::LockAttempt::Contended => panic!("contended"),
            };
        let fresh = OpenIndex::new(
            path.clone(),
            HnswIndex::open_locked(&path, "stub", 4, lock).unwrap(),
            OpenMode::Locked,
            Arc::clone(&old.drift),
        );
        assert!(res2.evict_index("d"));
        old.drift.take();
        let served = res2.swap_in("d", &old, fresh, &four_d()).await;
        assert!(Arc::ptr_eq(&served, &old));
        assert!(res2.cached_index("d").is_none());
        assert!(!old.is_superseded());
        assert!(!lock_held(dir.path()), "the fresh handle released its lock");
        assert!(!old.drift.is_raised(), "a lost promotion raises no drift");
    }

    #[tokio::test]
    async fn a_first_detached_open_does_not_probe_again() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let _held = rt1
            .inner
            .resources
            .index(&rt1.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        let res2 = &rt2.inner.resources;
        res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        assert_eq!(
            res2.lock_probes.load(Ordering::SeqCst),
            0,
            "the open tried it"
        );
        res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        assert_eq!(
            res2.lock_probes.load(Ordering::SeqCst),
            1,
            "a later run probes"
        );
    }

    #[tokio::test]
    async fn a_winning_swap_raises_the_shared_drift() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let _first = rt1
            .inner
            .resources
            .index(&rt1.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        let res2 = &rt2.inner.resources;
        let old = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        rt1.inner.resources.evict_index("d");
        let fresh = OpenIndex::new(
            dir.path().join("d.hnsw"),
            HnswIndex::open_detached(dir.path().join("d.hnsw"), "stub", 4).unwrap(),
            OpenMode::Locked,
            Arc::clone(&old.drift),
        );
        old.drift.take();
        let served = res2.swap_in("d", &old, fresh, &four_d()).await;
        assert!(!Arc::ptr_eq(&served, &old));
        assert!(served.drift.is_raised(), "the promoted handle reconciles");
    }

    /// A promotion that loses to an eviction and reopen in this runtime serves
    /// the reopened handle promoted, not detached against the lock it just let go.
    #[tokio::test]
    async fn a_lost_promotion_promotes_the_handle_that_replaced_it() {
        let dir = tempfile::tempdir().unwrap();
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir.path())),
            runtime_at("127.0.0.1:1", indexed(dir.path())),
        );
        let _first = rt1
            .inner
            .resources
            .index(&rt1.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        let res2 = &rt2.inner.resources;
        let old = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        rt1.inner.resources.evict_index("d");

        let path = dir.path().join("d.hnsw");
        let lock =
            match gecko_semantic_index::IndexLock::try_acquire(&dir.path().join("d.hnsw.lock"))
                .unwrap()
            {
                gecko_semantic_index::LockAttempt::Acquired(l) => l,
                gecko_semantic_index::LockAttempt::Contended => panic!("contended"),
            };
        let fresh = OpenIndex::new(
            path.clone(),
            HnswIndex::open_locked(&path, "stub", 4, lock).unwrap(),
            OpenMode::Locked,
            Arc::clone(&old.drift),
        );
        res2.evict_index("d");
        let reopened = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        assert!(
            matches!(reopened.mode, OpenMode::Detached(_)),
            "fresh holds the lock"
        );

        let served = res2.swap_in("d", &old, fresh, &four_d()).await;
        assert!(matches!(served.mode, OpenMode::Locked), "{:?}", served.mode);
        assert!(served.saves());
        let cached = res2.cached_index("d").unwrap();
        assert!(Arc::ptr_eq(&cached, &served));
    }

    /// A superseded handle and its promoted successor, sharing a raised drift.
    async fn promoted_pair(
        dir: &std::path::Path,
    ) -> (crate::GeckoRuntime, Arc<OpenIndex>, Arc<OpenIndex>) {
        let (rt1, rt2) = (
            runtime_at("127.0.0.1:1", indexed(dir)),
            runtime_at("127.0.0.1:1", indexed(dir)),
        );
        let _first = rt1
            .inner
            .resources
            .index(&rt1.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        let res2 = &rt2.inner.resources;
        let old = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        rt1.inner.resources.evict_index("d");
        let promoted = res2.index(&rt2.inner.cfg, "d", &four_d()).await.unwrap();
        assert!(old.is_superseded() && promoted.drift.is_raised());
        (rt2, old, promoted)
    }

    /// A watermark read that always returns one row's watermark.
    async fn watermark_one() -> Result<IndexWatermark, RuntimeError> {
        Ok(IndexWatermark {
            validity_rows: 1,
            closed_validity_rows: 0,
            last_recorded_from: None,
            last_recorded_to: None,
        })
    }

    /// Runs `open`'s reconciliation with a closure that records it ran.
    async fn reconciles(open: &OpenIndex) -> bool {
        let ran = AtomicBool::new(false);
        open.reconcile_if_stale(watermark_one, || async {
            ran.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap();
        ran.load(Ordering::SeqCst)
    }

    /// The handle counts each reconciliation that ran to success, and a use in step
    /// adds none.
    #[tokio::test]
    async fn reconcile_count_counts_each_reconcile() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let open = rt
            .inner
            .resources
            .index(&rt.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        assert_eq!(open.reconcile_count(), 0);
        assert!(reconciles(&open).await);
        assert_eq!(open.reconcile_count(), 1);
        assert!(!reconciles(&open).await);
        assert_eq!(open.reconcile_count(), 1);
        open.drift.raise();
        assert!(reconciles(&open).await);
        assert_eq!(open.reconcile_count(), 2);
    }

    /// A reconciliation cancelled after it took the drift flag puts the flag back,
    /// so a handle whose cached watermark still matches reconciles next time.
    #[tokio::test]
    async fn a_cancelled_reconciliation_leaves_the_handle_due() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let open = rt
            .inner
            .resources
            .index(&rt.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        assert!(reconciles(&open).await, "the first use reconciles");
        assert!(
            !reconciles(&open).await,
            "in step, with the watermark cached"
        );

        open.drift.raise();
        let cancelled = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            open.reconcile_if_stale(watermark_one, std::future::pending),
        )
        .await;
        assert!(cancelled.is_err(), "the reconciliation was cancelled");
        assert!(
            open.drift.is_raised(),
            "the cancelled reconciliation is still due"
        );
        assert!(reconciles(&open).await);
    }

    #[tokio::test]
    async fn a_superseded_handles_reconciliation_leaves_the_promoted_one_due() {
        let dir = tempfile::tempdir().unwrap();
        let (_rt, old, promoted) = promoted_pair(dir.path()).await;
        assert!(reconciles(&old).await, "the old handle reconciles itself");
        assert!(
            reconciles(&promoted).await,
            "the promoted handle still reconciles"
        );
        assert!(!reconciles(&promoted).await, "once in step, it does not");
    }

    #[tokio::test]
    async fn a_superseded_handle_reconciles_even_after_its_successor_did() {
        let dir = tempfile::tempdir().unwrap();
        let (_rt, old, promoted) = promoted_pair(dir.path()).await;
        assert!(reconciles(&promoted).await);
        assert!(
            reconciles(&old).await,
            "a run still on the old handle never serves it unreconciled"
        );
        assert!(!promoted.drift.is_raised(), "and it leaves the flag alone");
    }

    #[tokio::test]
    async fn a_late_change_on_the_superseded_handle_makes_the_promoted_one_reconcile() {
        let dir = tempfile::tempdir().unwrap();
        let (_rt, old, promoted) = promoted_pair(dir.path()).await;
        assert!(reconciles(&promoted).await);
        let changed = Arc::new(mem_gecko::IndexChanged::default());
        changed.mark();
        drop(crate::ops::RunIndex {
            open: Arc::clone(&old),
            changed,
        });
        assert!(
            reconciles(&promoted).await,
            "the late change is reconciled in"
        );
    }

    #[tokio::test]
    async fn a_lock_io_error_opens_detached_and_the_index_still_serves() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("d.hnsw.lock")).unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let open = rt
            .inner
            .resources
            .index(&rt.inner.cfg, "d", &four_d())
            .await
            .unwrap();
        assert!(matches!(open.mode, OpenMode::Detached(DetachReason::Io(_))));
        assert!(!open.saves());
        let reason = open.not_saved_reason().unwrap();
        assert!(reason.starts_with("its lock file failed: "), "{reason}");
        upsert(&open.index, "x");
        assert_eq!(open.index.len(), 1);
        assert!(!open.path.exists());
    }

    /// Upserts one 4-D vector for `id` into `index`.
    fn upsert(index: &HnswIndex, id: &str) {
        let meta = FilterMeta {
            owner: ActorId::new("u"),
            visibility: Visibility::Private,
            belief_state: BeliefState::Asserted,
            valid_from: chrono::Utc::now(),
        };
        index
            .upsert(ConceptId::new(id), &[1.0, 0.0, 0.0, 0.0], meta)
            .unwrap();
    }

    #[test]
    fn run_resources_are_shareable_across_tasks() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<RunResources>();
        assert_send_sync::<SandboxPool>();
    }

    #[tokio::test]
    async fn the_embedder_is_built_once_per_runtime() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let res = &rt.inner.resources;
        assert!(res.is_untouched());
        let (first, kind) = res.embedder(&rt.inner.cfg).await.unwrap();
        let (again, _) = res.embedder(&rt.inner.cfg).await.unwrap();
        assert_eq!(kind, "stub");
        assert!(Arc::ptr_eq(&first, &again));
    }

    #[tokio::test]
    async fn a_failed_embedder_build_is_not_kept() {
        let mut cfg = GeckoConfig::default();
        cfg.semantic_index.embedder = "no-such".into();
        let rt = runtime_at("127.0.0.1:1", cfg);
        for _ in 0..2 {
            let err = rt
                .inner
                .resources
                .embedder(&rt.inner.cfg)
                .await
                .err()
                .expect("an unknown embedder is refused");
            assert!(err.to_string().contains("unknown semantic_index.embedder"));
        }
        assert!(rt.inner.resources.is_untouched());
    }

    #[tokio::test]
    async fn evict_all_indexes_evicts_every_open_handle() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let (inner, res) = (&rt.inner, &rt.inner.resources);
        let (embedder, _) = res.embedder(&inner.cfg).await.unwrap();
        res.index(&inner.cfg, "a", &embedder).await.unwrap();
        res.index(&inner.cfg, "b", &embedder).await.unwrap();
        assert!(rt.index_reconciles("a").is_some());

        let mut evicted = rt.evict_all_indexes().await;
        evicted.sort_by(|x, y| x.0.cmp(&y.0));
        let names: Vec<_> = evicted.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        for (name, outcome) in &evicted {
            assert!(matches!(outcome, Ok(true)), "{name}: {outcome:?}");
        }
        assert_eq!(rt.index_reconciles("a"), None);
        assert_eq!(rt.index_reconciles("b"), None);
    }

    #[tokio::test]
    async fn each_database_index_is_opened_once_until_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let (inner, res) = (&rt.inner, &rt.inner.resources);
        let (embedder, _) = res.embedder(&inner.cfg).await.unwrap();

        let a1 = res.index(&inner.cfg, "a", &embedder).await.unwrap();
        let a2 = res.index(&inner.cfg, "a", &embedder).await.unwrap();
        assert!(Arc::ptr_eq(&a1, &a2));
        assert_eq!(a1.path, config::index_file(&inner.cfg, "a").unwrap());
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 1);

        let b = res.index(&inner.cfg, "b", &embedder).await.unwrap();
        assert!(!Arc::ptr_eq(&a1.index, &b.index));
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 2);

        assert!(res.evict_index("a"));
        assert!(res.cached_index("a").is_none());
        assert!(res.cached_index("b").is_some(), "only `a` is evicted");
        let a3 = res.index(&inner.cfg, "a", &embedder).await.unwrap();
        assert!(
            !Arc::ptr_eq(&a1.index, &a3.index),
            "an evicted database reopens its file"
        );
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn concurrent_first_runs_open_the_index_once() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let (inner, res) = (&rt.inner, &rt.inner.resources);
        let (embedder, _) = res.embedder(&inner.cfg).await.unwrap();
        let opens =
            futures_util::future::join_all((0..8).map(|_| res.index(&inner.cfg, "d", &embedder)))
                .await;
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 1, "one open");
        let first = Arc::clone(opens[0].as_ref().unwrap());
        assert!(
            opens
                .iter()
                .all(|o| Arc::ptr_eq(o.as_ref().unwrap(), &first))
        );
    }

    /// A failed open caches no handle: the next call opens again.
    #[tokio::test]
    async fn a_failed_open_is_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let (inner, res) = (&rt.inner, &rt.inner.resources);
        let (embedder, _) = res.embedder(&inner.cfg).await.unwrap();
        for _ in 0..2 {
            // An empty name has no index file.
            let err = res
                .index(&inner.cfg, "", &embedder)
                .await
                .err()
                .expect("an empty database name is refused");
            assert!(matches!(err, RuntimeError::InvalidInput { .. }), "{err}");
            assert!(res.cached_index("").is_none());
        }
        assert!(res.cache().is_empty(), "a failed open leaves no slot");
        assert_eq!(res.index_opens.load(Ordering::SeqCst), 0);
        assert!(!res.evict_index(""), "no handle was opened");
    }

    /// Evicting a database no run touched records nothing.
    #[test]
    fn evicting_an_untouched_database_records_nothing() {
        let rt = runtime_at("127.0.0.1:1", GeckoConfig::default());
        let res = &rt.inner.resources;
        for name in ["a", "b", "c"] {
            assert!(!res.evict_index(name));
        }
        assert!(res.cache().is_empty());
    }

    /// An eviction detaches the handle runs still hold, so a write through it
    /// never brings back the file a drop removed.
    #[tokio::test]
    async fn an_evicted_handle_no_longer_writes_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let res = &rt.inner.resources;
        let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(4));
        let held = res.index(&rt.inner.cfg, "d", &embedder).await.unwrap();
        upsert(&held.index, "before");
        assert!(held.path.exists());

        assert!(res.evict_index("d"));
        assert!(!lock_held(dir.path()), "an eviction releases the lock");
        std::fs::remove_file(&held.path).unwrap();
        upsert(&held.index, "after");
        assert!(!held.path.exists(), "the evicted handle wrote its file");
    }

    /// An open still in flight when its database is evicted completes on the
    /// forgotten slot: its handle serves the run but is detached and not cached,
    /// and the next run opens the file afresh.
    #[tokio::test]
    async fn an_open_in_flight_across_an_eviction_is_detached_and_not_cached() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let res = &rt.inner.resources;
        let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(4));

        // The run took the slot and began opening; then the database was dropped.
        let slot = res.slot("d");
        assert!(!res.evict_index("d"), "nothing had opened yet");
        let path = dir.path().join("d.hnsw");
        let stale = Arc::new(handle(
            path.clone(),
            HnswIndex::open(&path, embedder.model_id(), 4).unwrap(),
        ));
        slot.set(Arc::clone(&stale))
            .ok()
            .expect("the open completes");
        res.settle("d", &slot, &stale).await;
        assert!(
            res.cached_index("d").is_none(),
            "the stale handle is not cached"
        );
        upsert(&stale.index, "x");
        assert!(!path.exists(), "the stale handle is detached");

        let fresh = res.index(&rt.inner.cfg, "d", &embedder).await.unwrap();
        assert!(!Arc::ptr_eq(&fresh.index, &stale.index));
        let cached = res.cached_index("d").expect("the fresh handle is cached");
        assert!(Arc::ptr_eq(&cached, &fresh));
        upsert(&fresh.index, "y");
        assert!(fresh.path.exists(), "the fresh handle persists");
    }

    /// Evicting off the async thread a slot whose index is still opening reports
    /// that nothing opened, and the open that settles afterwards detaches itself.
    #[tokio::test]
    async fn evicting_an_opening_slot_off_thread_reports_nothing_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let res = &rt.inner.resources;
        let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(4));

        let slot = res.slot("d");
        assert!(
            !res.evict_index_off_thread("d").await.unwrap(),
            "nothing had opened yet"
        );
        let path = dir.path().join("d.hnsw");
        let opened = Arc::new(handle(
            path.clone(),
            HnswIndex::open(&path, embedder.model_id(), 4).unwrap(),
        ));
        slot.set(Arc::clone(&opened))
            .ok()
            .expect("the open completes");
        res.settle("d", &slot, &opened).await;
        upsert(&opened.index, "x");
        assert!(!path.exists(), "the settled handle is detached");
    }

    /// Two runs' writers on one runtime share its embedder and the database's index.
    /// The unreachable store fails each one at the graph reconciliation, after both
    /// are in hand.
    #[tokio::test]
    async fn two_runs_on_one_runtime_share_the_embedder_and_index() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let inner = &rt.inner;
        for _ in 0..2 {
            let err = crate::ops::build_epistemic_writer(
                unreachable_store(),
                inner,
                mem_gecko::BeliefEdgeRegistry::default(),
                "d",
                crate::ops::Reconcile::Before,
                gecko_extension_api::WritePolicy::Unrestricted,
            )
            .await
            .map(|(writer, _)| writer)
            .err()
            .expect("the watermark read reaches the unreachable graph");
            assert!(
                matches!(
                    &err,
                    RuntimeError::TypeDbUnreachable { context, .. }
                        if context.as_deref() == Some("reading the index watermark")
                ),
                "{err:?}"
            );
        }
        assert_eq!(inner.resources.index_opens.load(Ordering::SeqCst), 1);
        let first = inner.resources.cached_index("d").expect("cached");
        let (embedder, _) = inner.resources.embedder(&inner.cfg).await.unwrap();
        let again = inner
            .resources
            .index(&inner.cfg, "d", &embedder)
            .await
            .unwrap();
        assert!(Arc::ptr_eq(&first, &again));
        assert_eq!(inner.resources.index_opens.load(Ordering::SeqCst), 1);

        let (a, b) = (rt.database("d"), rt.database("e"));
        assert!(std::ptr::eq(
            &a.inner.resources.sandbox,
            &b.inner.resources.sandbox
        ));
        assert!(std::ptr::eq(
            &a.inner.resources.state,
            &b.inner.resources.state
        ));
    }

    /// A drop that never reached the server keeps the database's index handle: the
    /// database is still there, and so are the runs on it.
    #[tokio::test]
    async fn a_drop_that_never_reached_the_server_keeps_the_index() {
        let dir = tempfile::tempdir().unwrap();
        let rt = runtime_at("127.0.0.1:1", indexed(dir.path()));
        let (inner, res) = (&rt.inner, &rt.inner.resources);
        let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(4));
        let kept = res.index(&inner.cfg, "kept", &embedder).await.unwrap();
        let reserved = res.index(&inner.cfg, "gecko", &embedder).await.unwrap();

        // Port 1 is unreachable, so the delete fails on connect.
        let err = rt.drop_database("kept").await.unwrap_err();
        assert!(
            matches!(err, RuntimeError::TypeDbUnreachable { .. }),
            "{err}"
        );
        let cached = res.cached_index("kept").expect("still cached");
        assert!(Arc::ptr_eq(&cached, &kept));

        // The reserved database is refused before any request.
        let err = rt.drop_database("gecko").await.unwrap_err();
        assert!(
            matches!(err, RuntimeError::ReservedDatabase { .. }),
            "{err}"
        );
        let cached = res.cached_index("gecko").expect("still cached");
        assert!(Arc::ptr_eq(&cached, &reserved));
        upsert(&reserved.index, "x");
        assert!(reserved.path.exists(), "the kept handle still persists");
    }
}
