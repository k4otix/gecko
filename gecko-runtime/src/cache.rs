//! Bounded, thread-safe in-process caches with single-flight coalescing, epoch validation,
//! and zero-dependency atomic metrics.

#[cfg(feature = "cyber")]
use std::collections::HashMap;
use std::collections::HashSet;
#[cfg(feature = "cyber")]
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tracing::debug;

#[cfg(feature = "cyber")]
use cyber_gecko::detect::DetectError;
#[cfg(feature = "cyber")]
use cyber_gecko::intel::read::{Access, Intel, IntelEpoch, intel_epoch};
#[cfg(feature = "cyber")]
use gecko_extension_api::GraphReader;

/// Snapshot of a cache's cumulative counters.
#[cfg(test)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheMetricsSnapshot {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub coalesced: u64,
    pub load_ns_total: u64,
}

/// Zero-dependency atomic metrics for an in-process cache.
#[derive(Debug, Default)]
pub struct CacheMetrics {
    pub hits: AtomicU64,
    pub misses: AtomicU64,
    pub evictions: AtomicU64,
    pub coalesced: AtomicU64,
    pub load_ns_total: AtomicU64,
}

impl CacheMetrics {
    #[cfg(test)]
    pub fn snapshot(&self) -> CacheMetricsSnapshot {
        CacheMetricsSnapshot {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            coalesced: self.coalesced.load(Ordering::Relaxed),
            load_ns_total: self.load_ns_total.load(Ordering::Relaxed),
        }
    }

    fn record_hit(&self, cache: &'static str) {
        let hits = self.hits.fetch_add(1, Ordering::Relaxed) + 1;
        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!(
                cache,
                event = "hit",
                hits,
                misses = self.misses.load(Ordering::Relaxed),
                coalesced = self.coalesced.load(Ordering::Relaxed),
                "cache.event"
            );
        }
    }

    #[cfg(feature = "cyber")]
    fn record_coalesced(&self, cache: &'static str) {
        let coalesced = self.coalesced.fetch_add(1, Ordering::Relaxed) + 1;
        let hits = self.hits.fetch_add(1, Ordering::Relaxed) + 1;
        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!(
                cache,
                event = "coalesce",
                hits,
                misses = self.misses.load(Ordering::Relaxed),
                coalesced,
                "cache.event"
            );
        }
    }

    fn record_miss(&self, cache: &'static str, load_ns: u64) {
        let misses = self.misses.fetch_add(1, Ordering::Relaxed) + 1;
        self.load_ns_total.fetch_add(load_ns, Ordering::Relaxed);
        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!(
                cache,
                event = "miss",
                hits = self.hits.load(Ordering::Relaxed),
                misses,
                load_ms = load_ns / 1_000_000,
                "cache.event"
            );
        }
    }

    fn record_eviction(&self, cache: &'static str) {
        let evictions = self.evictions.fetch_add(1, Ordering::Relaxed) + 1;
        if tracing::enabled!(tracing::Level::DEBUG) {
            debug!(cache, event = "evict", evictions, "cache.event");
        }
    }
}

/// Short-TTL positive cache of known database names to avoid redundant admin list RPCs on
/// repeated requests within the same process.
///
/// Only positive hits are served from cache; a miss always re-queries the server so a newly
/// created database is never falsely reported missing. Local creates, drops, and disconnects
/// invalidate the cache immediately.
pub(crate) struct DatabaseListCache {
    ttl: Duration,
    state: Mutex<Option<DbListEntry>>,
    metrics: CacheMetrics,
}

struct DbListEntry {
    names: HashSet<String>,
    fetched_at: Instant,
}

impl DatabaseListCache {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            state: Mutex::new(None),
            metrics: CacheMetrics::default(),
        }
    }

    /// Returns `true` when `name` is in a non-expired cached snapshot.
    pub(crate) fn contains_fresh(&self, name: &str) -> bool {
        let guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = guard.as_ref() else {
            return false;
        };
        if entry.fetched_at.elapsed() <= self.ttl && entry.names.contains(name) {
            self.metrics.record_hit("db_list");
            true
        } else {
            false
        }
    }

    /// Stores a fresh snapshot returned by `list_databases()`.
    pub(crate) fn store(&self, names: &[String], load_ns: u64) {
        self.metrics.record_miss("db_list", load_ns);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(DbListEntry {
            names: names.iter().cloned().collect(),
            fetched_at: Instant::now(),
        });
    }

    /// Removes `name` from any cached snapshot.
    pub(crate) fn invalidate_db(&self, name: &str) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = guard.as_mut()
            && entry.names.remove(name)
        {
            self.metrics.record_eviction("db_list");
        }
    }

    /// Clears the cached database list.
    pub(crate) fn clear(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if guard.take().is_some() {
            self.metrics.record_eviction("db_list");
        }
    }

    #[cfg(test)]
    pub(crate) fn metrics(&self) -> CacheMetricsSnapshot {
        self.metrics.snapshot()
    }
}

#[cfg(feature = "cyber")]
type IntelKey = (String, Access);

#[cfg(feature = "cyber")]
type FlightLock = Arc<tokio::sync::Mutex<()>>;

/// Bounded, epoch-validated, single-flight coalesced cache of [`Intel`] snapshots.
///
/// Keyed by `(database, Access)`. Every lookup validates against the live database's
/// [`IntelEpoch`] on the caller's open read transaction so cross-process syncs never return
/// stale data. Concurrent cold reads for the same `(database, Access)` coalesce behind one
/// per-key flight lock so `Intel::read` runs once.
#[cfg(feature = "cyber")]
pub(crate) struct IntelCache {
    max_entries: usize,
    idle_ttl: Duration,
    entries: Mutex<HashMap<IntelKey, IntelEntry>>,
    flights: Mutex<HashMap<IntelKey, FlightLock>>,
    metrics: CacheMetrics,
}

#[cfg(feature = "cyber")]
struct IntelEntry {
    epoch: IntelEpoch,
    intel: Arc<Intel>,
    last_used: Instant,
}

#[cfg(feature = "cyber")]
impl IntelCache {
    /// Maximum cached `(database, Access)` snapshots kept in memory.
    pub(crate) const DEFAULT_MAX_ENTRIES: usize = 8;
    /// Idle retention before an unused snapshot is discarded on next access.
    pub(crate) const DEFAULT_IDLE_TTL: Duration = Duration::from_secs(600);

    pub(crate) fn new(max_entries: usize, idle_ttl: Duration) -> Self {
        Self {
            max_entries: max_entries.max(1),
            idle_ttl,
            entries: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
            metrics: CacheMetrics::default(),
        }
    }

    pub(crate) fn default_bounded() -> Self {
        Self::new(Self::DEFAULT_MAX_ENTRIES, Self::DEFAULT_IDLE_TTL)
    }

    /// Returns a cached [`Intel`] snapshot for `(database, access)` when its epoch matches the
    /// live graph on `reader`, or loads and caches it with single-flight coalescing.
    pub(crate) async fn get_or_load(
        &self,
        database: &str,
        access: Access,
        reader: &dyn GraphReader,
    ) -> Result<Arc<Intel>, DetectError> {
        let epoch = intel_epoch(reader).await?;
        let key = (database.to_string(), access);
        if let Some(hit) = self.lookup(&key, &epoch) {
            self.metrics.record_hit("intel");
            return Ok(hit);
        }

        let flight = self.flight_lock(&key);
        let _flight_guard = flight.lock().await;

        // Re-check after acquiring the per-key flight lock: an earlier concurrent caller may
        // have just populated this exact epoch.
        if let Some(hit) = self.lookup(&key, &epoch) {
            self.metrics.record_coalesced("intel");
            return Ok(hit);
        }

        let started = Instant::now();
        let intel = Arc::new(Intel::read(reader, access).await?);
        let load_ns = started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.metrics.record_miss("intel", load_ns);
        self.insert(key, epoch, Arc::clone(&intel));
        Ok(intel)
    }

    fn lookup(&self, key: &(String, Access), epoch: &IntelEpoch) -> Option<Arc<Intel>> {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if let Some(entry) = guard.get_mut(key) {
            if entry.epoch == *epoch
                && now.saturating_duration_since(entry.last_used) <= self.idle_ttl
            {
                entry.last_used = now;
                return Some(Arc::clone(&entry.intel));
            }
            guard.remove(key);
        }
        None
    }

    fn flight_lock(&self, key: &(String, Access)) -> Arc<tokio::sync::Mutex<()>> {
        let mut guard = self.flights.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() > self.max_entries.saturating_mul(4) {
            guard.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        Arc::clone(
            guard
                .entry(key.clone())
                .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
        )
    }

    fn insert(&self, key: (String, Access), epoch: IntelEpoch, intel: Arc<Intel>) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        // Drop any expired entries first.
        let before = guard.len();
        guard.retain(|_, e| now.saturating_duration_since(e.last_used) <= self.idle_ttl);
        if guard.len() < before {
            self.metrics.record_eviction("intel");
        }
        // Evict least-recently-used entry if inserting a new key would exceed capacity.
        if !guard.contains_key(&key)
            && guard.len() >= self.max_entries
            && let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, e)| e.last_used)
                .map(|(k, _)| k.clone())
        {
            guard.remove(&oldest_key);
            self.metrics.record_eviction("intel");
        }
        guard.insert(
            key,
            IntelEntry {
                epoch,
                intel,
                last_used: now,
            },
        );
    }

    /// Evicts every cached snapshot for `database`.
    pub(crate) fn invalidate_db(&self, database: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let before = guard.len();
        guard.retain(|(db, _), _| db != database);
        if guard.len() < before {
            self.metrics.record_eviction("intel");
        }
    }

    /// Clears every cached snapshot across all databases.
    pub(crate) fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.is_empty() {
            guard.clear();
            self.metrics.record_eviction("intel");
        }
    }

    #[cfg(test)]
    pub(crate) fn metrics(&self) -> CacheMetricsSnapshot {
        self.metrics.snapshot()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn database_list_cache_serves_fresh_hits_and_invalidates() {
        let cache = DatabaseListCache::new(Duration::from_secs(60));
        assert!(!cache.contains_fresh("db1"));
        cache.store(&["db1".into(), "db2".into()], 1_000);
        assert!(cache.contains_fresh("db1"));
        assert!(!cache.contains_fresh("db3"));
        assert_eq!(cache.metrics().hits, 1);
        assert_eq!(cache.metrics().misses, 1);

        cache.invalidate_db("db1");
        assert!(!cache.contains_fresh("db1"));
        assert!(cache.contains_fresh("db2"));

        cache.clear();
        assert!(!cache.contains_fresh("db2"));
    }

    #[test]
    fn database_list_cache_expires_after_ttl() {
        let cache = DatabaseListCache::new(Duration::ZERO);
        cache.store(&["db1".into()], 500);
        std::thread::sleep(Duration::from_millis(1));
        assert!(!cache.contains_fresh("db1"));
    }

    #[cfg(feature = "cyber")]
    mod intel_tests {
        use std::sync::atomic::AtomicUsize;

        use async_trait::async_trait;
        use gecko_extension_api::{EpistemicError, GraphValue};
        use serde_json::{Value, json};

        use super::*;

        struct EpochStub {
            source_reads: AtomicUsize,
            acme_synced_at: AtomicUsize,
            delay: Duration,
        }

        impl EpochStub {
            fn new(synced_at: usize, delay: Duration) -> Self {
                Self {
                    source_reads: AtomicUsize::new(0),
                    acme_synced_at: AtomicUsize::new(synced_at),
                    delay,
                }
            }
        }

        #[async_trait]
        impl GraphReader for EpochStub {
            async fn read(
                &self,
                query: &str,
                _vars: &[String],
                _row: &[GraphValue],
            ) -> Result<Vec<Value>, EpistemicError> {
                if query.contains("isa bundle") {
                    // The bundle `late` has the latest stamp throughout.
                    let second = self.acme_synced_at.load(Ordering::SeqCst);
                    return Ok(vec![
                        json!({ "name": "late", "synced_at": "2027-01-01T00:00:59" }),
                        json!({
                            "name": "intel/acme",
                            "synced_at": format!("2027-01-01T00:00:{second:02}"),
                        }),
                    ]);
                }
                self.source_reads.fetch_add(1, Ordering::SeqCst);
                if !self.delay.is_zero() {
                    tokio::time::sleep(self.delay).await;
                }
                Ok(vec![])
            }

            async fn read_rows(
                &self,
                _query: &str,
                _vars: &[String],
                _rows: &[Vec<GraphValue>],
            ) -> Result<Vec<Value>, EpistemicError> {
                Ok(vec![])
            }
        }

        #[tokio::test]
        async fn intel_cache_hits_same_epoch_and_reloads_on_epoch_change() {
            let cache = IntelCache::new(4, Duration::from_secs(60));
            let stub = EpochStub::new(1, Duration::ZERO);

            let first = cache.get_or_load("db1", Access::All, &stub).await.unwrap();
            let second = cache.get_or_load("db1", Access::All, &stub).await.unwrap();
            assert!(Arc::ptr_eq(&first, &second));
            assert_eq!(stub.source_reads.load(Ordering::SeqCst), 1);
            assert_eq!(cache.metrics().misses, 1);
            assert_eq!(cache.metrics().hits, 1);

            // Different Access is cached separately.
            let third = cache
                .get_or_load("db1", Access::Unrestricted, &stub)
                .await
                .unwrap();
            assert!(!Arc::ptr_eq(&first, &third));
            assert_eq!(stub.source_reads.load(Ordering::SeqCst), 2);

            // Another process's sync that began before `late`'s and committed after it: the
            // latest stamp and the number of bundles stay as they were.
            stub.acme_synced_at.store(2, Ordering::SeqCst);
            let fourth = cache.get_or_load("db1", Access::All, &stub).await.unwrap();
            assert!(!Arc::ptr_eq(&first, &fourth));
            assert_eq!(stub.source_reads.load(Ordering::SeqCst), 3);
        }

        #[tokio::test]
        async fn intel_cache_coalesces_concurrent_cold_loads() {
            let cache = Arc::new(IntelCache::new(4, Duration::from_secs(60)));
            let stub = Arc::new(EpochStub::new(1, Duration::from_millis(40)));

            let mut tasks = Vec::new();
            for _ in 0..6 {
                let c = Arc::clone(&cache);
                let s = Arc::clone(&stub);
                tasks.push(tokio::spawn(async move {
                    c.get_or_load("db1", Access::All, &*s).await.unwrap()
                }));
            }
            let mut results = Vec::new();
            for task in tasks {
                results.push(task.await.unwrap());
            }
            for item in &results[1..] {
                assert!(Arc::ptr_eq(&results[0], item));
            }
            assert_eq!(stub.source_reads.load(Ordering::SeqCst), 1);
            assert_eq!(cache.metrics().misses, 1);
            assert!(cache.metrics().coalesced >= 1);
        }

        #[tokio::test]
        async fn intel_cache_evicts_lru_at_capacity_and_invalidates_db() {
            let cache = IntelCache::new(2, Duration::from_secs(60));
            let stub = EpochStub::new(1, Duration::ZERO);

            let _ = cache.get_or_load("db1", Access::All, &stub).await.unwrap();
            let _ = cache.get_or_load("db2", Access::All, &stub).await.unwrap();
            // Touch db1 so db2 is LRU.
            let _ = cache.get_or_load("db1", Access::All, &stub).await.unwrap();
            let _ = cache.get_or_load("db3", Access::All, &stub).await.unwrap();

            assert_eq!(cache.metrics().evictions, 1);
            // db1 should still hit; db2 was evicted.
            let before = stub.source_reads.load(Ordering::SeqCst);
            let _ = cache.get_or_load("db1", Access::All, &stub).await.unwrap();
            assert_eq!(stub.source_reads.load(Ordering::SeqCst), before);

            cache.invalidate_db("db1");
            let _ = cache.get_or_load("db1", Access::All, &stub).await.unwrap();
            assert_eq!(stub.source_reads.load(Ordering::SeqCst), before + 1);
        }
    }
}
