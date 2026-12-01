# N18 — One process saves a database's index file (`<db>.hnsw.lock`) — Design

**Status:** Approved 2026-12-01
**Ledger:** N18 (`docs/refactor/OWED-WORK-LEDGER.md`)
**Implements:** Decision 3 of `2026-11-29-gecko-runtime-and-cli-json-design.md` (the "runtime
spec"), the persist-lock half. The watermark and lazy reconcile are N20.

## Intent

Every open handle onto a database's semantic index rewrites the whole `<db>.hnsw` snapshot
after each index change, so with two processes on one database the last save wins. Results
stay correct, because an open reconciles with the graph (invariant 8), but each process
throws away the other's vectors and the next open re-embeds them. N19's `gecko-mcp` is a
long-lived process that will run next to CLI runs, and quite possibly next to a second
`gecko-mcp` (two editor sessions), so the file needs one writer.

## Goals, non-goals, anti-goals

- **Goals:**
  - at most one handle, across all processes, saves a given index file at a time;
  - a run that cannot save still commits to TypeDB and keeps its index changes in memory,
    so its own recalls see them;
  - a long-lived runtime that started without the lock takes it once it is free, without a
    restart;
  - the run reports, truthfully, that its index changes will not be saved.
- **Non-goals:**
  - the holder seeing another process's writes before it next reconciles (N20's watermark);
  - the concurrent CLI + MCP test (N19, which owns the server);
  - locking anything other than the `.hnsw` file (TypeDB is the source of truth and has its
    own transactions).
- **Anti-goals:**
  - a run that fails because it could not take, create or use the lock file (invariant 8:
    the index is a bolt-on, never a reason to fail a run);
  - a second holder: two handles that both believe they own the file;
  - a long-lived runtime that, having missed the lock once, never saves again, or that
    re-reads and rebuilds the index on every run while another process holds it.

## Approaches

1. **Every runtime tries the lock when it opens an index (chosen).** Whoever takes it saves;
   whoever cannot opens a handle that never saves. A CLI run holds it for its one run; a
   long-lived runtime holds it until the handle is evicted. No flag, and two concurrent CLI
   runs are covered too.
2. **A builder opt-in (`hold_index_locks()`) for long-lived runtimes.** The CLI would check
   the lock before each save. Rejected: the check and the save race (a server can start in
   between), and it adds a flag every host must remember.

## Design

### The lock file

- `<dir>/<db>.hnsw.lock`, beside the index file. One helper,
  `config::index_lock_file(cfg, database)` (or a `Path`-level `index_lock_path(&index_file)`),
  is the only place the name is built; `with_extension("lock")` would give `<db>.lock`.
- Opened with `OpenOptions::new().read(true).write(true).create(true)`, never `truncate`,
  never read-only (Windows `LockFileEx` needs write access for an exclusive lock). The index
  directory is created first. Both happen on the blocking pool.
- Locked with `std::fs::File::try_lock()` (exclusive, non-blocking; no new crate). It is
  per open file description on Unix, so two handles in one process contend as two processes
  do, and the tests can use two runtimes in one process.
- **Never deleted**, by anything, including `drop_database`. Deleting a lock file another
  process holds lets a third process create a fresh file at the same path and lock it: two
  holders. The file is empty, so leaving it costs one directory entry.

### `gecko-semantic-index`

- `IndexLock(File)`: a newtype that exists only locked.
  - `IndexLock::try_acquire(path) -> io::Result<LockAttempt>`, with
    `LockAttempt::{Acquired(IndexLock), Contended}`; it creates the file (and its directory).
  - `IndexLock::try_acquire_existing(path) -> io::Result<ExistingLockAttempt>`, with
    `{Acquired(IndexLock), Contended, NotFound}`; it creates nothing.
  - `WouldBlock` is `Contended`; any other `TryLockError::Error` is the `io::Error`.
  - Dropping it releases the lock (closing the file does).
- `HnswIndex` holds `state: RwLock<IndexState>`, `IndexState { inner: Inner, persist:
  PersistMode }`, `PersistMode::{Unlocked, Locked(IndexLock), Detached}`. This replaces
  `detached: AtomicBool`, so a handle cannot save while detached or hold a lock while
  detached.
  - `persist` saves for `Unlocked` and `Locked`, and does nothing for `Detached`.
  - `detach()` takes the write lock (waiting out a save under way) and sets `Detached`,
    which drops the `IndexLock` before the write lock is released. Under that same write
    lock it also sets a lock-free `detached: AtomicBool` mirror, which `is_detached(&self)
    -> bool` reads, so an async caller never waits on the `RwLock` behind a save; `persist`
    itself checks `persist`, not the mirror. A new holder can
    therefore never race a rename the old one is finishing. It keeps
    `.unwrap_or_else(|e| e.into_inner())`.
  - `remove_many` and `reset` replace `inner` only, never `persist`, so a compaction never
    drops the lock.
  - Constructors: `open` (unchanged, `Unlocked`: standalone callers and the crate's own
    tests, including `two_handles_on_one_path_persist_valid_json`), `open_locked(path,
    model_id, dim, IndexLock)` and `open_detached(path, model_id, dim)`. The runtime uses
    only the last two, never an open-then-detach.
  - An abandoned post-commit update (`MemWriter::spawn_hook`) holds `Arc<HnswIndex>`, so the
    lock lives until its save finishes and the last `Arc` drops, even after the runtime is
    gone.

### `gecko-runtime`

- **Open** (`RunResources::open_index`, on the blocking pool), in this order:
  1. resolve the index file (a config error stays fatal, as today);
  2. try the lock, **before** reading the snapshot, so a winner reads the last snapshot the
     previous holder finished;
  3. `Acquired` → `open_locked`; `Contended` → `open_detached`; an I/O error (unwritable
     directory, a filesystem without locks) → warn and `open_detached`.
- `OpenIndex` records an immutable `mode: OpenMode`, `OpenMode::{Locked,
  Detached(DetachReason)}`, `DetachReason::{Contended, Io(String)}`, so the cache can tell
  whether a retry is due without taking the index's lock, a locked handle never carries a
  reason and a detached one always does. A handle opened `Locked` whose index
  `is_detached()` was evicted.
- **Retry.** Detached handles are cached like locked ones (a second long-lived server must
  not rebuild its index every run). When `RunResources::index` finds a cached handle that
  does not save, it probes the lock on the blocking pool:
  - `Contended` or an I/O error → serve the cached handle (no reload, no rebuild);
  - `Acquired(lock)` → open a fresh handle from disk with that lock (inheriting the vectors
    the previous holder saved), drift raised as for any open, so the run reconciles it with
    the graph and picks up what other processes wrote. Swap it into the slot under the
    cache lock only if the slot still holds the detached handle (`Arc::ptr_eq`); otherwise
    (evicted, or another run promoted first) detach the new handle at once, releasing the
    lock. Runs still holding the old detached handle finish on it.
  - Never re-attach the old in-memory handle: its drift was already lowered, so its next
    save would overwrite the newer file with a stale graph.
  - Concurrent runs: one probe per slot at a time (a per-slot async mutex, or reuse the
    slot's `reconciling` mutex), so two runs do not both promote. A run that gets the probe
    mutex first re-checks the cache (`Arc::ptr_eq`): if the slot was promoted or evicted
    while it waited, it does not probe (it would only meet the new holder's lock) and
    re-fetches from the cache instead, so it is served the promoted handle.
- **Evict and drop.** `evict_index` detaches, which releases the lock even while other
  `Arc<OpenIndex>` clones live. `drop_database`, after its own evict, removes the index and
  temp files only if it can take the lock of an **existing** lock file
  (`try_acquire_existing`), holding it across the removal; `NotFound` removes as today;
  `Contended` or an I/O error on the existing lock file keeps the files and pushes an
  `IndexCleanup::Warning` ("index cleanup for '<db>' was skipped: another runtime holds its
  lock" / "…: its lock file failed: <error>"), surfaced like `an_unlistable_index_dir_is_a_cleanup_warning`. A drop
  never creates a lock file or the index directory.
- **Promotion keeps the drift flag, and a superseded handle raises it.** The promoted
  `OpenIndex` takes the old handle's `drift: Arc<IndexDrift>` (raised, as for any open). A
  write on a detached handle succeeds in memory and raises nothing, so the old handle also
  gets `superseded: AtomicBool`, set when the promotion swaps the slot, before the promoted
  handle reconciles. At the end of `run_playbook`, on every exit including a run error (a
  drop guard, so a post-commit `TYPEDB_UNREACHABLE` cannot skip it), a run whose writer
  changed the index on a superseded handle raises the shared flag:
  - committed before the swap → the promoted handle's reconciliation reads it from the graph;
  - committed after the swap → `superseded` is set, the flag is raised, and the promoted
    handle's next run reconciles it in.
  A handle that is never promoted (two long-lived servers) never sets `superseded`, so it
  triggers no extra reconciliation.
- **Reporting: on actual index changes, not on scopes.** Scopes are the wrong gate:
  `cyber-gecko:claim` (and any N16 bridge layer using `edge_writer_for`) writes beliefs with
  no `mem:` scope, and a `mem:recall` run writes none. Every post-commit index change from a
  run goes through `MemWriter::spawn_hook`, so:
  - `MemWriter` records a per-run flag, set in `spawn_hook`, that the run changed the index;
  - at the end of `Database::run_playbook`, after `emit_logs`, for succeeded and failed
    scripts alike, and on a run error once the run settled: if the run changed the index and its handle does not save (detached at
    open, or evicted mid-run), send a new
    `RuntimeEvent::IndexNotSaved { database: String, reason: String }`, `reason` being
    "another runtime holds its lock" (in this process or another), "the index was
    evicted", or "its lock file failed: <error>";
  - `CliObserver` prints `note: index changes for '<db>' were kept in memory only: <reason>`
    on stderr; under `--json` the `NoopObserver` drops it;
  - a run on a locked handle that saved its changes and was then evicted before it ended
    still reports, because the check is `index_mutated && is_detached()` at the end. That is
    narrow and accepted rather than tracking which changes were saved;
  - a startup reconciliation's delta on a non-saving handle is not reported this way: the
    existing reconcile `info!` gains `saves = bool`, and contention at open logs at `debug!`;
  - `RunOutcome` and the `--json` DTO are unchanged.

### Docs

`docs/refactor/KNOWN-LIMITATIONS.md`, "Semantic index files":
- one handle saves a database's index file at a time; a run without the lock keeps its
  changes in memory, and a long-lived runtime takes the lock at its next run once free;
- until N20, the holder's recall misses beliefs other processes wrote until it next
  reconciles (eviction, a new runtime, or a promotion);
- `.hnsw.lock` files stay on disk, even after `drop_database`, and why;
- databases that share a file (case-insensitive names, two servers) now share its lock too,
  so the second detaches instead of overwriting.

## Tests

Each watched failing first.

- **`gecko-semantic-index`:** a second `try_acquire` on a held path is `Contended`, and
  `Acquired` after the first drops; `try_acquire_existing` on a missing path is `NotFound`
  and creates nothing; a detached-open handle never writes its file; `detach` on a locked
  handle releases the lock; `remove_many` and `reset` keep the lock.
- **`gecko-runtime` (no TypeDB where possible, as `resources.rs` tests do):** a second
  runtime on the same index dir opens detached and never changes the file; the first
  runtime's eviction lets the second's next `index()` promote, and the promoted handle
  saves; a cached detached handle is served without reopening while the lock is held
  (`index_opens` unchanged); an eviction racing a promotion leaves no second holder; a lock
  I/O error opens detached and the run does not fail.
- **Drop:** a drop while another runtime holds the lock keeps the files and warns; a drop of
  a database that never had an index creates no lock file.
- **Live (TypeDB):** two runtimes run the same belief-writing playbook on one database; both
  commit, only the holder's file changes, and the non-holder's run sends `IndexNotSaved`; a
  non-holder run that writes no belief (a `mem:recall` playbook) sends none; a cyber `claim`
  run (no `mem:` scope) on a non-holder sends it; a belief committed on the old handle after
  a promotion's reconciliation is in the promoted handle's index after its next run; two
  runs waiting on one probe both get the promoted handle.
- **CLI:** a human-mode belief-writing run whose lock is held prints the note on stderr;
  `--json` output is unchanged.

## Left to the builder

- The exact event, enum and helper names.
- Whether the probe serialization reuses `reconciling` or adds its own mutex.
- Whether the lock helper lives in `config::paths` or beside `IndexLock`.
