//! Managed TypeDB child-process orchestration — the `orchestrated` run mode.
//!
//! `gecko up` (orchestrated) downloads a **hard-pinned** TypeDB server once into
//! the runtime cache, verified against a pinned per-platform SHA-256, spawns it as a managed child on the configured port with a
//! data dir under the cache, waits for driver readiness, and records the child
//! PID in a pidfile. `gecko down` reads that pidfile and stops the child
//! (SIGTERM → wait → SIGKILL). The user runs `gecko up` + `gecko sync` and never
//! touches a database directly — without forcing Docker on anyone.
//!
//! Load-bearing rule (mirrors the model asset): the pinned version is a
//! **discriminator, not a moving target** ([`PINNED_TYPEDB`]) — bump it
//! deliberately, never float to `latest`. Every downloaded byte and the server's
//! data dir live under the cache root, OUTSIDE the build tree.
//!
//! The launch invocation (verified against the 3.16.0-rc1 server's CLI and a real
//! spawn):
//! ```text
//! typedb_server_bin \
//!   --server.listen-address 127.0.0.1:<port> \
//!   --storage.data-directory <cache>/typedb/<ver>/data \
//!   --server.http.enabled false \
//!   --diagnostics.monitoring.enabled false \
//!   --diagnostics.reporting.metrics false \
//!   --diagnostics.reporting.errors false
//! ```
//! HTTP/monitoring are disabled so a managed child never collides with another
//! TypeDB's auxiliary ports (8000 / 4104). The readiness probe is "construct a
//! `TypeDBDriver` + `databases().all()` succeeds", retried with backoff until a
//! timeout (the driver has no dedicated health RPC — a successful listing IS the
//! health signal).

/// The hard-pinned TypeDB version GECKO orchestrates. A discriminator (like
/// `model_id`), NOT a moving target: bump deliberately, never float to latest.
pub const PINNED_TYPEDB: &str = "3.16.0-rc1";

#[cfg(feature = "orchestrate")]
pub use host::{DownOutcome, UpOutcome, down, up};

#[cfg(feature = "orchestrate")]
mod host {
    use std::fs;
    use std::future::Future;
    use std::ops::ControlFlow;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use gecko_engine::db::router::{DbConfig, DbError, TlsMode, TypeDbRouter};

    use super::PINNED_TYPEDB;
    use crate::error::{BoxError, RuntimeError};
    use crate::observer::{Observer, RuntimeEvent};

    type Result<T> = std::result::Result<T, RuntimeError>;

    /// An orchestration failure with no underlying cause.
    fn fail(message: impl Into<String>) -> RuntimeError {
        RuntimeError::Orchestrator {
            message: message.into(),
            source: None,
        }
    }

    /// An orchestration failure whose message is `context: cause`.
    fn caused(context: impl std::fmt::Display, cause: impl Into<BoxError>) -> RuntimeError {
        let cause: BoxError = cause.into();
        RuntimeError::Orchestrator {
            message: format!("{context}: {cause}"),
            source: Some(cause),
        }
    }

    /// TypeDB's public package repository — the raw-artifact download host.
    const DIST_HOST: &str = "https://repo.typedb.com/public/public-release/raw/names";

    /// How long `up` waits for the freshly-spawned server to become ready.
    const READY_TIMEOUT: Duration = Duration::from_secs(60);
    /// Delay between readiness probes.
    const PROBE_INTERVAL: Duration = Duration::from_millis(500);
    /// How long `down` waits for a graceful SIGTERM before escalating to SIGKILL.
    const GRACEFUL_STOP_TIMEOUT: Duration = Duration::from_secs(15);
    /// How long a stop waits for the process to vanish after SIGKILL.
    const KILL_WAIT: Duration = Duration::from_secs(5);
    /// How often a wait for `typedb.lock` retries it.
    const LOCK_POLL: Duration = Duration::from_millis(100);
    /// How long `up` and `down` wait for `typedb.lock`: as long as another `up` can
    /// hold it, through its readiness wait and the stop of a server that never
    /// became ready, with a margin.
    const LOCK_DEADLINE: Duration = Duration::from_secs(
        READY_TIMEOUT.as_secs() + GRACEFUL_STOP_TIMEOUT.as_secs() + KILL_WAIT.as_secs() + 10,
    );

    /// What `up` did (the caller renders a message from this).
    #[derive(Debug, PartialEq, Eq)]
    pub enum UpOutcome {
        /// The endpoint was already serving (idempotent no-op — this is what `just up`
        /// / `setup.sh` rely on).
        AlreadyRunning,
        /// A managed child was spawned and reached readiness. Carries its PID.
        Started { pid: u32 },
    }

    /// What `down` did.
    #[derive(Debug, PartialEq, Eq)]
    pub enum DownOutcome {
        /// No managed child was running (no live pidfile) — a no-op.
        NotRunning,
        /// The managed child was stopped. Carries the PID and whether SIGKILL was
        /// needed (graceful == false).
        Stopped { pid: u32, graceful: bool },
    }

    // ── Pure platform / URL / path derivations (unit-tested) ────────────────────

    /// Maps a Rust `target_os` / `target_arch` pair to TypeDB's dist platform token
    /// (e.g. `mac-arm64`, `linux-x86_64`). Errors on a platform orchestration does
    /// not support — including Windows, which TypeDB ships but whose server this
    /// module cannot stop — before anything is downloaded.
    fn artifact_platform(os: &str, arch: &str) -> Result<String> {
        let os_tok = match os {
            "macos" => "mac",
            "linux" => "linux",
            other => {
                return Err(fail(format!(
                    "unsupported OS for orchestrated TypeDB: {other} (use compose/external mode)"
                )));
            }
        };
        let arch_tok = match arch {
            "aarch64" => "arm64",
            "x86_64" => "x86_64",
            other => {
                return Err(fail(format!(
                    "unsupported CPU arch for orchestrated TypeDB: {other} (use compose/external mode)"
                )));
            }
        };
        Ok(format!("{os_tok}-{arch_tok}"))
    }

    /// The archive extension for a platform: mac ships `.zip`, linux `.tar.gz`.
    fn artifact_ext(os: &str) -> &'static str {
        match os {
            "linux" => "tar.gz",
            _ => "zip",
        }
    }

    /// Builds the pinned dist download URL for the given platform:
    /// `<host>/typedb-all-<platform>/versions/<ver>/typedb-all-<platform>-<ver>.<ext>`.
    fn dist_url(version: &str, os: &str, arch: &str) -> Result<String> {
        let platform = artifact_platform(os, arch)?;
        let ext = artifact_ext(os);
        Ok(format!(
            "{DIST_HOST}/typedb-all-{platform}/versions/{version}/typedb-all-{platform}-{version}.{ext}"
        ))
    }

    /// `<cache>/typedb/<version>/` — the root of one pinned install.
    fn version_dir(cache_root: &Path, version: &str) -> PathBuf {
        cache_root.join("typedb").join(version)
    }
    /// Where the extracted server distribution lives.
    fn dist_dir(cache_root: &Path, version: &str) -> PathBuf {
        version_dir(cache_root, version).join("dist")
    }
    /// The server's RocksDB data directory (never collides with an external server's).
    fn data_dir(cache_root: &Path, version: &str) -> PathBuf {
        version_dir(cache_root, version).join("data")
    }
    /// The pidfile recording the managed child's PID.
    fn pidfile_path(cache_root: &Path, version: &str) -> PathBuf {
        version_dir(cache_root, version).join("typedb.pid")
    }
    /// The managed child's stdout/stderr log.
    fn logfile_path(cache_root: &Path, version: &str) -> PathBuf {
        version_dir(cache_root, version).join("typedb.log")
    }
    /// The lock `up` and `down` hold while they start or stop the managed child. The
    /// file is never deleted, so every holder locks the same inode.
    fn lockfile_path(cache_root: &Path, version: &str) -> PathBuf {
        version_dir(cache_root, version).join("typedb.lock")
    }

    /// Extracts the port from a `host:port` endpoint. Orchestrated mode binds the
    /// managed child to `127.0.0.1:<port>` (local-only), so the host must be
    /// `localhost` or `127.0.0.1` and the port non-zero: any other endpoint would
    /// never reach the server it starts.
    fn port_of(endpoint: &str) -> Result<u16> {
        let (host, port) = endpoint
            .rsplit_once(':')
            .ok_or_else(|| fail(format!("endpoint '{endpoint}' is missing a ':<port>'")))?;
        if host != "localhost" && host != "127.0.0.1" {
            return Err(fail(format!(
                "orchestrated mode starts TypeDB on 127.0.0.1, which endpoint '{endpoint}' \
                 does not reach: use localhost or 127.0.0.1, or set [typedb] mode to external"
            )));
        }
        let port = port.parse::<u16>().map_err(|e| {
            caused(
                format!("endpoint '{endpoint}' has a non-numeric port '{port}'"),
                e,
            )
        })?;
        if port == 0 {
            return Err(fail(format!(
                "endpoint '{endpoint}' has port 0, which names no fixed port to serve on"
            )));
        }
        Ok(port)
    }

    // ── Dist acquisition ────────────────────────────────────────────────────────

    /// Locates the `typedb_server_bin` under an extracted dist dir (the archive
    /// nests it under `.../server/`), searching a couple of levels deep.
    fn find_server_bin(dist: &Path) -> Option<PathBuf> {
        fn walk(dir: &Path, depth: usize) -> Option<PathBuf> {
            if depth == 0 {
                return None;
            }
            let entries = fs::read_dir(dir).ok()?;
            let mut subdirs = Vec::new();
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    subdirs.push(path);
                } else if path.file_name().is_some_and(|n| n == "typedb_server_bin") {
                    return Some(path);
                }
            }
            for sub in subdirs {
                if let Some(found) = walk(&sub, depth - 1) {
                    return Some(found);
                }
            }
            None
        }
        walk(dist, 4)
    }

    /// The SHA-256 of the dist archive for `version` on `platform`, as TypeDB's
    /// package repository (Cloudsmith, behind [`DIST_HOST`]) publishes it for each
    /// file. A pin bump adds the new version's digests here; a version without
    /// them is never downloaded.
    fn pinned_sha256(version: &str, platform: &str) -> Option<&'static str> {
        match (version, platform) {
            ("3.16.0-rc1", "mac-arm64") => {
                Some("10cb3ccb0d4b6e5b47ac60f3c28b7d487294ae94dd0057fae61c51b1a195db28")
            }
            ("3.16.0-rc1", "mac-x86_64") => {
                Some("ae664d4533491415e38962145b04bd8abc4113a00618b004cad6f10b7c3158f1")
            }
            ("3.16.0-rc1", "linux-arm64") => {
                Some("d94d38d350c04cc214cfba7ef2c051a55ac95d754f07e1f887c99b1905c7856d")
            }
            ("3.16.0-rc1", "linux-x86_64") => {
                Some("b72a334e9bf4114318038cd8bbb706ace9488fd47600fbe36f212be084f5d87f")
            }
            _ => None,
        }
    }

    /// Ensures the pinned server binary is present under the cache, downloading,
    /// verifying and installing the platform dist on first run. Returns the
    /// server-binary path. Idempotent: a subsequent call with the bin already
    /// installed is a no-op.
    fn ensure_present(
        cache_root: &Path,
        version: &str,
        observer: &dyn Observer,
    ) -> Result<PathBuf> {
        let dist = dist_dir(cache_root, version);
        if let Some(bin) = find_server_bin(&dist) {
            return Ok(bin);
        }

        let (os, arch) = (std::env::consts::OS, std::env::consts::ARCH);
        let url = dist_url(version, os, arch)?;
        let platform = artifact_platform(os, arch)?;
        let expected = pinned_sha256(version, &platform).ok_or_else(|| {
            fail(format!(
                "no pinned SHA-256 for the TypeDB {version} {platform} dist; \
                 it cannot be verified, so it is not downloaded"
            ))
        })?;
        let ext = artifact_ext(os);
        let vdir = version_dir(cache_root, version);
        fs::create_dir_all(&vdir).map_err(|e| {
            caused(
                format!("cannot create TypeDB cache dir {}", vdir.display()),
                e,
            )
        })?;
        let archive = vdir.join(format!("typedb-all.{}.{ext}", scratch_tag()));

        observer.event(RuntimeEvent::DownloadingTypeDb {
            version: version.to_string(),
            archive: archive.clone(),
            url: url.clone(),
        });
        let installed = download(&url, &archive)
            .map_err(|e| e.context(&format!("failed to download TypeDB dist from {url}")))
            .and_then(|()| install_archive(&archive, ext, expected, &dist));
        // The archive is not needed once installed, and is untrusted otherwise.
        let _ = fs::remove_file(&archive);
        installed
    }

    /// A name fragment unique to this call (process id plus a per-process
    /// sequence number), so concurrent installs, in one process or several, never
    /// share a download, staging or set-aside path.
    fn scratch_tag() -> String {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        format!(
            "{}.{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        )
    }

    /// Installs a downloaded dist `archive` as `dist`: verifies its SHA-256
    /// against `expected_sha256`, extracts it into a sibling staging directory,
    /// marks the server binary executable, then renames the staging directory
    /// into place. `dist` therefore either holds a whole verified install or does
    /// not exist; the staging directory is removed on any failure. Returns the
    /// installed server-binary path.
    fn install_archive(
        archive: &Path,
        ext: &str,
        expected_sha256: &str,
        dist: &Path,
    ) -> Result<PathBuf> {
        gecko_semantic_index::fetch::verify_file_sha256(archive, expected_sha256)
            .map_err(|e| caused("refusing to install the downloaded TypeDB dist", e))?;
        let staging = dist.with_file_name(format!("dist.tmp.{}", scratch_tag()));
        let installed = stage(archive, ext, &staging).and_then(|()| publish(&staging, dist));
        if installed.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        installed
    }

    /// Extracts `archive` into a fresh `staging` dir and marks its server binary
    /// executable.
    fn stage(archive: &Path, ext: &str, staging: &Path) -> Result<()> {
        fs::create_dir_all(staging).map_err(|e| {
            caused(
                format!("cannot create staging dir {}", staging.display()),
                e,
            )
        })?;
        extract(archive, staging, ext)
            .map_err(|e| e.context(&format!("failed to extract {}", archive.display())))?;
        let bin = find_server_bin(staging).ok_or_else(|| {
            fail(format!(
                "the TypeDB dist {} holds no `typedb_server_bin`",
                archive.display()
            ))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755))
                .map_err(|e| caused(format!("cannot make {} executable", bin.display()), e))?;
        }
        Ok(())
    }

    /// Renames a complete `staging` dir to `dist`. A `dist` another install put
    /// there meanwhile is kept, and `staging` discarded. A `dist` without the
    /// server binary is the remains of an interrupted install: it is set aside
    /// and the rename tried once more.
    fn publish(staging: &Path, dist: &Path) -> Result<PathBuf> {
        let mut renamed = fs::rename(staging, dist);
        if renamed.is_err() && find_server_bin(dist).is_none() {
            set_aside_incomplete(dist)?;
            renamed = fs::rename(staging, dist);
        }
        if let Err(e) = renamed {
            if find_server_bin(dist).is_none() {
                return Err(caused(
                    format!("cannot move {} to {}", staging.display(), dist.display()),
                    e,
                ));
            }
            let _ = fs::remove_dir_all(staging);
        }
        find_server_bin(dist).ok_or_else(|| {
            fail(format!(
                "installed TypeDB dist but no `typedb_server_bin` found under {}",
                dist.display()
            ))
        })
    }

    /// Moves an incomplete `dist` out of the way and deletes it. The move is one
    /// rename, so a concurrent install never has a half-deleted `dist` under it;
    /// if a peer completed `dist` just before the move, its install is put back.
    fn set_aside_incomplete(dist: &Path) -> Result<()> {
        let aside = dist.with_file_name(format!("dist.stale.{}", scratch_tag()));
        match fs::rename(dist, &aside) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                return Err(caused(
                    format!("cannot set aside the incomplete dist {}", dist.display()),
                    e,
                ));
            }
        }
        if find_server_bin(&aside).is_some() && fs::rename(&aside, dist).is_ok() {
            return Ok(());
        }
        let _ = fs::remove_dir_all(&aside);
        Ok(())
    }

    /// Streams a URL to a file with a blocking HTTP client (matches the model
    /// fetcher's `ureq` dependency).
    fn download(url: &str, dest: &Path) -> Result<()> {
        let resp = ureq::get(url)
            .call()
            .map_err(|e| caused(format!("HTTP GET {url} failed"), e))?;
        let mut reader = resp.into_body().into_reader();
        let mut file = fs::File::create(dest)
            .map_err(|e| caused(format!("cannot create {}", dest.display()), e))?;
        std::io::copy(&mut reader, &mut file)
            .map_err(|e| caused("write of downloaded dist failed", e))?;
        Ok(())
    }

    /// Extracts a `.tar.gz` or `.zip` archive into `dest`.
    fn extract(archive: &Path, dest: &Path, ext: &str) -> Result<()> {
        let file = fs::File::open(archive)
            .map_err(|e| caused(format!("cannot open archive {}", archive.display()), e))?;
        if ext == "tar.gz" {
            let gz = flate2::read::GzDecoder::new(file);
            let mut ar = tar::Archive::new(gz);
            ar.unpack(dest)
                .map_err(|e| caused("tar.gz extraction failed", e))?;
        } else {
            let mut zip =
                zip::ZipArchive::new(file).map_err(|e| caused("opening zip failed", e))?;
            zip.extract(dest)
                .map_err(|e| caused("zip extraction failed", e))?;
        }
        Ok(())
    }

    // ── Process lifecycle ───────────────────────────────────────────────────────

    /// Spawns the server as a child (stdout/stderr → the logfile). The caller holds
    /// the [`Child`] until the server is ready, so an early exit is seen and the
    /// process is reaped; a ready server goes to [`reap_in_background`] and
    /// outlives `gecko up`, and `gecko down` finds it via the pidfile.
    fn spawn_server(server_bin: &Path, port: u16, data: &Path, log: &Path) -> Result<Child> {
        let log_out = fs::File::create(log)
            .map_err(|e| caused(format!("cannot create server log {}", log.display()), e))?;
        let log_err = log_out
            .try_clone()
            .map_err(|e| caused("cannot duplicate server log handle", e))?;

        let child = Command::new(server_bin)
            .arg("--server.listen-address")
            .arg(format!("127.0.0.1:{port}"))
            .arg("--storage.data-directory")
            .arg(data)
            // Disable the auxiliary HTTP + monitoring ports so a managed child never
            // collides with another TypeDB's 8000 / 4104.
            .arg("--server.http.enabled")
            .arg("false")
            .arg("--diagnostics.monitoring.enabled")
            .arg("false")
            .arg("--diagnostics.reporting.metrics")
            .arg("false")
            .arg("--diagnostics.reporting.errors")
            .arg("false")
            .stdin(Stdio::null())
            .stdout(Stdio::from(log_out))
            .stderr(Stdio::from(log_err))
            .spawn()
            .map_err(|e| caused(format!("failed to spawn {}", server_bin.display()), e))?;

        Ok(child)
    }

    /// Spawns the server and records its pid. A pidfile that cannot be written
    /// leaves no record for `down()` to find, so the child is stopped and the
    /// error returned.
    fn start_server(
        server_bin: &Path,
        port: u16,
        data: &Path,
        log: &Path,
        pidfile: &Path,
        lock: UpLock,
    ) -> Result<PendingChild> {
        let mut child = spawn_server(server_bin, port, data, log)?;
        let pid = child.id();
        if let Err(e) = write_pidfile(pidfile, pid) {
            let outer = match stop_child(&mut child, GRACEFUL_STOP_TIMEOUT) {
                Ok(_) => format!("stopped the spawned TypeDB (pid {pid}): its pid is unrecorded"),
                Err(stop) => {
                    reap_in_background(child);
                    format!(
                        "the spawned TypeDB (pid {pid}) is unrecorded and could not be \
                         stopped ({stop}) — stop it manually"
                    )
                }
            };
            return Err(e.context(&outer));
        }
        Ok(PendingChild::new(child, pidfile.to_path_buf(), lock))
    }

    /// Removes the pidfile at `path` only while it still records `pid`, so a pidfile
    /// another `up` wrote since is kept.
    fn remove_pidfile_if(path: &Path, pid: u32) {
        let recorded = fs::read_to_string(path)
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok());
        if recorded == Some(pid) {
            let _ = fs::remove_file(path);
        }
    }

    /// A spawned server that has not yet become ready, with its pidfile and the
    /// `typedb.lock` its `up` holds. Dropped before [`PendingChild::disarm`], as when
    /// `up` is cancelled, it hands the server to a detached thread that stops it,
    /// removes its pidfile and only then releases the lock; the drop itself never
    /// blocks.
    struct PendingChild {
        armed: Option<Armed>,
    }

    /// What an armed [`PendingChild`] holds.
    struct Armed {
        child: Child,
        pidfile: PathBuf,
        lock: UpLock,
    }

    impl PendingChild {
        fn new(child: Child, pidfile: PathBuf, lock: UpLock) -> PendingChild {
            PendingChild {
                armed: Some(Armed {
                    child,
                    pidfile,
                    lock,
                }),
            }
        }

        /// The spawned server.
        fn child_mut(&mut self) -> &mut Child {
            &mut self
                .armed
                .as_mut()
                .expect("a guard is armed until it is consumed")
                .child
        }

        /// The server, its pidfile and the lock, the guard consumed without cleaning
        /// up.
        fn into_armed(mut self) -> Armed {
            self.armed
                .take()
                .expect("a guard is armed until it is consumed")
        }

        /// The ready server and the lock, the guard disarmed.
        fn disarm(self) -> (Child, UpLock) {
            let Armed { child, lock, .. } = self.into_armed();
            (child, lock)
        }
    }

    impl Drop for PendingChild {
        fn drop(&mut self) {
            if let Some(Armed {
                child,
                pidfile,
                lock,
            }) = self.armed.take()
            {
                clean_up_abandoned(child, pidfile, lock, spawn_named);
            }
        }
    }

    /// Starts `work` on a new thread named `name`.
    type Spawner = fn(String, Box<dyn FnOnce() + Send>) -> std::io::Result<()>;

    /// A [`Spawner`] onto a detached OS thread.
    fn spawn_named(name: String, work: Box<dyn FnOnce() + Send>) -> std::io::Result<()> {
        std::thread::Builder::new()
            .name(name)
            .spawn(work)
            .map(|_| ())
    }

    /// Stops `child`, a start that never became ready: SIGTERM at once, then, on a
    /// thread from `spawn`, a wait and SIGKILL, removing `pidfile` once it is gone and
    /// only then releasing `lock`. When no thread can be started it is sent SIGKILL at once,
    /// and its pidfile is removed only if it has already exited. Never blocks the
    /// caller.
    fn clean_up_abandoned(child: Child, pidfile: PathBuf, lock: UpLock, spawn: Spawner) {
        let pid = child.id();
        // SIGTERM now, which does not block, so the server stops even when this
        // process exits before the thread runs. The child is not yet reaped, so its
        // pid cannot name another process.
        #[cfg(unix)]
        signal(pid, libc::SIGTERM);
        // The parts reach the thread only once it exists, so they are still here
        // to kill when it cannot be started.
        let (tx, rx) = std::sync::mpsc::channel::<(Child, PathBuf, UpLock)>();
        let started = spawn(
            format!("typedb-cleanup-{pid}"),
            Box::new(move || {
                let Ok((mut child, pidfile, lock)) = rx.recv() else {
                    return;
                };
                if stop_child(&mut child, GRACEFUL_STOP_TIMEOUT).is_ok() {
                    remove_pidfile_if(&pidfile, pid);
                    drop(lock);
                } else {
                    drop(lock);
                    let _ = child.wait();
                }
            }),
        );
        match started {
            Ok(()) => {
                let _ = tx.send((child, pidfile, lock));
            }
            Err(e) => {
                tracing::warn!(pid, error = %e, "cannot start the TypeDB cleanup thread; killing it");
                let mut child = child;
                let _ = child.kill();
                if matches!(child.try_wait(), Ok(Some(_))) {
                    remove_pidfile_if(&pidfile, pid);
                }
                drop(lock);
            }
        }
    }

    /// Hands `child` to a detached thread that waits on it, so the server is
    /// reaped whenever it exits. Dropping a [`Child`] neither stops nor reaps it: a
    /// host that outlives the server (an embedding process, or one that later runs
    /// `down()`) would otherwise keep it as a zombie, which `kill(pid, 0)` still
    /// reports alive. The thread ends with the process, so the server still
    /// outlives a short-lived `gecko up`.
    fn reap_in_background(mut child: Child) {
        let pid = child.id();
        let spawned = std::thread::Builder::new()
            .name(format!("typedb-reaper-{pid}"))
            .spawn(move || {
                let _ = child.wait();
            });
        if let Err(e) = spawned {
            tracing::warn!(pid, error = %e, "cannot start the TypeDB reaper thread");
        }
    }

    /// The outcome of one readiness probe.
    enum Probe {
        /// The server listed its databases.
        Ready,
        /// No usable answer yet; carries the cause for the timeout message.
        NotReady(DbError),
        /// The server refused the credentials, or the connection settings are
        /// unusable: retrying cannot succeed.
        Fatal(RuntimeError),
    }

    /// Classifies a database listing as a readiness [`Probe`].
    fn classify_probe(listing: std::result::Result<Vec<String>, DbError>, endpoint: &str) -> Probe {
        match listing {
            Ok(_) => Probe::Ready,
            Err(e @ (DbError::Auth(_) | DbError::ConnectionConfig(_))) => Probe::Fatal(
                RuntimeError::from_db(e, endpoint, Some(&format!("probing TypeDB at {endpoint}"))),
            ),
            Err(e) => Probe::NotReady(e),
        }
    }

    /// One readiness probe: connect the driver and list databases. A successful
    /// listing is the health signal (the driver exposes no dedicated health RPC).
    /// Uses the caller's TLS mode so a `--tls` endpoint is probed over TLS.
    async fn probe_once(endpoint: &str, username: &str, password: &str, tls: &TlsMode) -> Probe {
        let config = DbConfig {
            address: endpoint.to_string(),
            database: "gecko".to_string(),
            username: username.to_string(),
            password: password.to_string(),
            tls: tls.clone(),
        };
        let mut router = TypeDbRouter::new(config);
        classify_probe(router.list_databases().await, endpoint)
    }

    /// What one poll of the spawned server settles: `Break` with the outcome of
    /// the wait, or `Continue` with the probe's error to poll again. `exited` is
    /// the spawned server's exit status, if it has exited.
    fn readiness(
        probe: Probe,
        exited: Option<std::process::ExitStatus>,
        endpoint: &str,
    ) -> ControlFlow<Result<()>, DbError> {
        match (probe, exited) {
            (Probe::Fatal(e), _) => ControlFlow::Break(Err(e)),
            (Probe::Ready, None) => ControlFlow::Break(Ok(())),
            (Probe::Ready, Some(status)) => ControlFlow::Break(Err(fail(format!(
                "the spawned TypeDB exited ({status}) although {endpoint} answers: another \
                 server is serving that endpoint"
            )))),
            (Probe::NotReady(_), Some(status)) => ControlFlow::Break(Err(fail(format!(
                "TypeDB exited before becoming ready at {endpoint} ({status})"
            )))),
            (Probe::NotReady(e), None) => ControlFlow::Continue(e),
        }
    }

    /// Retries the readiness probe until it succeeds or `timeout` elapses. Fails
    /// at once on a [`Probe::Fatal`] answer or when `child` exits, including when
    /// the endpoint answers but `child` has exited: the answer is then another
    /// server's, typically one that took the port first.
    async fn wait_ready<P, F>(
        endpoint: &str,
        probe: &P,
        timeout: Duration,
        child: &mut Child,
    ) -> Result<()>
    where
        P: Fn() -> F,
        F: Future<Output = Probe>,
    {
        let deadline = Instant::now() + timeout;
        loop {
            let probe = probe().await;
            // `try_wait` is a non-blocking `waitpid(WNOHANG)`.
            let exited = child
                .try_wait()
                .map_err(|e| caused("cannot poll the spawned TypeDB process", e))?;
            let last = match readiness(probe, exited, endpoint) {
                ControlFlow::Break(settled) => return settled,
                ControlFlow::Continue(last) => last,
            };
            if Instant::now() >= deadline {
                return Err(fail(format!(
                    "TypeDB did not become ready at {endpoint} within {}s (last probe: {last})",
                    timeout.as_secs()
                )));
            }
            tokio::time::sleep(PROBE_INTERVAL).await;
        }
    }

    /// `pid` as a positive `i32` naming exactly one process, or `None` for a value
    /// `kill(2)` reads as a process group: `0` (the caller's own group) and anything
    /// above `i32::MAX`, which wraps to `-1` (every process the user may signal)
    /// or to some `-pgid`.
    fn single_process_pid(pid: u32) -> Option<i32> {
        i32::try_from(pid).ok().filter(|&raw| raw > 0)
    }

    /// Sends `sig` to the single process `pid`; `false` when it was not sent,
    /// including for a pid that would name a process group.
    #[cfg(unix)]
    fn signal(pid: u32, sig: i32) -> bool {
        let Some(raw) = single_process_pid(pid) else {
            return false;
        };
        // SAFETY: `kill(2)` takes no pointers; `raw` is positive, so it names one
        // process. A stale or reused pid at worst returns an error, read as false.
        unsafe { libc::kill(raw, sig) == 0 }
    }

    /// Whether a process with `pid` currently exists (signal 0 is the POSIX
    /// existence check).
    #[cfg(unix)]
    fn process_alive(pid: u32) -> bool {
        signal(pid, 0)
    }
    #[cfg(not(unix))]
    fn process_alive(_pid: u32) -> bool {
        false
    }

    /// The command-name fragment the identity guard looks for in a live PID's
    /// command line before treating it as "the TypeDB server we spawned".
    const TYPEDB_SERVER_BIN_NAME: &str = "typedb_server_bin";

    /// Identity guard for `down()`: a PID existing is NOT enough evidence that it
    /// is the TypeDB child this orchestrator spawned — PIDs get recycled, and a
    /// long-lived pidfile could now point at an unrelated process. Shells out to
    /// `ps -p <pid> -o command=` (portable across macOS + Linux, unlike
    /// `/proc/<pid>/cmdline`) and checks the command string for the known server
    /// binary name. Any ambiguity (ps missing, empty output, pid raced away)
    /// resolves to `false` — the caller must then treat the pidfile as stale
    /// rather than ever signal a process it cannot positively identify.
    #[cfg(unix)]
    fn pid_is_typedb_server(pid: u32) -> bool {
        let output = Command::new("ps")
            .arg("-p")
            .arg(pid.to_string())
            .arg("-o")
            .arg("command=")
            .output();
        match output {
            Ok(o) if o.status.success() => {
                String::from_utf8_lossy(&o.stdout).contains(TYPEDB_SERVER_BIN_NAME)
            }
            _ => false,
        }
    }
    #[cfg(not(unix))]
    fn pid_is_typedb_server(_pid: u32) -> bool {
        false
    }

    fn write_pidfile(path: &Path, pid: u32) -> Result<()> {
        fs::write(path, pid.to_string())
            .map_err(|e| caused(format!("cannot write pidfile {}", path.display()), e))
    }

    /// `typedb.lock`, held until dropped.
    struct UpLock(#[allow(dead_code)] fs::File);

    /// Opens (creating it and its directory) the lock file at `path`.
    fn open_lock_file(path: &Path) -> Result<fs::File> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)
                .map_err(|e| caused(format!("cannot create {}", dir.display()), e))?;
        }
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path)
            .map_err(|e| caused(format!("cannot open {}", path.display()), e))
    }

    /// Takes the lock on `file` if it is free: `Ok(false)` when another holder has it.
    fn try_take(file: &fs::File, path: &Path) -> Result<bool> {
        match file.try_lock() {
            Ok(()) => Ok(true),
            Err(fs::TryLockError::WouldBlock) => Ok(false),
            Err(fs::TryLockError::Error(e)) => {
                Err(caused(format!("cannot lock {}", path.display()), e))
            }
        }
    }

    /// The refusal of a wait for the lock at `path` that outlasted `deadline`.
    fn lock_timeout(path: &Path, deadline: Duration) -> RuntimeError {
        fail(format!(
            "another gecko up or down holds {}; gave up after {}s",
            path.display(),
            deadline.as_secs()
        ))
    }

    /// Takes `typedb.lock` at `path`, polling while another holder has it, for up to
    /// `deadline`. The wait sleeps on the async runtime, so dropping the future
    /// abandons it at once.
    async fn lock_async(path: &Path, deadline: Duration) -> Result<UpLock> {
        let file = {
            let path = path.to_path_buf();
            tokio::task::spawn_blocking(move || open_lock_file(&path))
                .await
                .map_err(|e| caused("the lock-file task panicked", e))??
        };
        let give_up = Instant::now() + deadline;
        loop {
            if try_take(&file, path)? {
                return Ok(UpLock(file));
            }
            if Instant::now() >= give_up {
                return Err(lock_timeout(path, deadline));
            }
            tokio::time::sleep(LOCK_POLL).await;
        }
    }

    /// [`lock_async`] for a caller already on a blocking thread.
    fn lock_blocking(path: &Path, deadline: Duration) -> Result<UpLock> {
        let file = open_lock_file(path)?;
        let give_up = Instant::now() + deadline;
        loop {
            if try_take(&file, path)? {
                return Ok(UpLock(file));
            }
            if Instant::now() >= give_up {
                return Err(lock_timeout(path, deadline));
            }
            std::thread::sleep(LOCK_POLL);
        }
    }

    /// Reads a PID from a pidfile, returning `None` if absent, unparseable, or a
    /// value that names no single process (see [`single_process_pid`]).
    fn read_pidfile(path: &Path) -> Option<u32> {
        let pid = fs::read_to_string(path).ok()?.trim().parse::<u32>().ok()?;
        single_process_pid(pid).map(|_| pid)
    }

    // ── Public entry points ─────────────────────────────────────────────────────

    /// `gecko up` in orchestrated mode. Idempotent: if the endpoint is already
    /// serving, no-op; otherwise ensure the pinned server is present, spawn it, wait
    /// for readiness, and record its PID.
    pub async fn up(
        cache_root: &Path,
        endpoint: &str,
        username: &str,
        password: &str,
        tls: TlsMode,
        observer: Arc<dyn Observer>,
    ) -> Result<UpOutcome> {
        let probe = || probe_once(endpoint, username, password, &tls);
        up_with(
            cache_root,
            endpoint,
            probe,
            READY_TIMEOUT,
            LOCK_DEADLINE,
            observer,
        )
        .await
    }

    /// [`up`] with its readiness `probe`, readiness timeout and lock deadline given.
    async fn up_with<P, F>(
        cache_root: &Path,
        endpoint: &str,
        probe: P,
        ready_timeout: Duration,
        lock_deadline: Duration,
        observer: Arc<dyn Observer>,
    ) -> Result<UpOutcome>
    where
        P: Fn() -> F,
        F: Future<Output = Probe>,
    {
        // Idempotency first: if anything is already serving the endpoint (a prior
        // `gecko up`, or an externally-run server on this port), do nothing. This is
        // what `just up` / `setup.sh` rely on, and it means `gecko up` never disturbs
        // a server it did not start. A server that answers but rejects these
        // credentials or connection settings is reported, not raced with a second
        // spawn on its port.
        match probe().await {
            Probe::Ready => return Ok(UpOutcome::AlreadyRunning),
            Probe::Fatal(e) => return Err(e),
            Probe::NotReady(_) => {}
        }

        let port = port_of(endpoint)?;
        // `ensure_present` may download and extract the ~200MB dist (blocking ureq +
        // archive I/O) — run it off the async runtime so it never stalls other tasks.
        // Concurrent installs are safe without the lock (see `scratch_tag`).
        let server_bin = {
            let cache_root = cache_root.to_path_buf();
            tokio::task::spawn_blocking(move || {
                ensure_present(&cache_root, PINNED_TYPEDB, observer.as_ref())
            })
            .await
            .map_err(|e| caused("TypeDB dist acquisition task panicked", e))??
        };

        // One `up` or `down` at a time starts or stops the managed child. A caller
        // that waited for another `up` finds its server and does nothing.
        let lock = lock_async(&lockfile_path(cache_root, PINNED_TYPEDB), lock_deadline).await?;
        match probe().await {
            Probe::Ready => return Ok(UpOutcome::AlreadyRunning),
            Probe::Fatal(e) => return Err(e),
            Probe::NotReady(_) => {}
        }

        let data = data_dir(cache_root, PINNED_TYPEDB);
        let log = logfile_path(cache_root, PINNED_TYPEDB);
        let pidfile = pidfile_path(cache_root, PINNED_TYPEDB);

        // Creating the data dir and log, spawning the child and writing the pidfile
        // are blocking filesystem and process calls — run them off the async runtime.
        // A cancellation from here on drops the guard, which stops the server.
        let mut pending = {
            let log = log.clone();
            tokio::task::spawn_blocking(move || -> Result<PendingChild> {
                fs::create_dir_all(&data)
                    .map_err(|e| caused(format!("cannot create data dir {}", data.display()), e))?;
                start_server(&server_bin, port, &data, &log, &pidfile, lock)
            })
            .await
            .map_err(|e| caused("TypeDB spawn task panicked", e))??
        };
        let pid = pending.child_mut().id();

        match wait_ready(endpoint, &probe, ready_timeout, pending.child_mut()).await {
            Ok(()) => {
                let (child, _lock) = pending.disarm();
                reap_in_background(child);
                Ok(UpOutcome::Started { pid })
            }
            Err(e) => {
                // Cleanup blocks on SIGTERM → wait → SIGKILL — run it off the runtime.
                let log = log.clone();
                let context = tokio::task::spawn_blocking(move || {
                    cleanup_failed_start(pending, &log)
                })
                .await
                .unwrap_or_else(|_| {
                    format!("spawned TypeDB (pid {pid}) never became ready; cleanup task panicked")
                });
                Err(e.context(&context))
            }
        }
    }

    /// Stops a server this process spawned (see [`stop_with`]). It is gone once
    /// `try_wait` has reaped it, and until then its pid cannot be reused, so no
    /// signal reaches another process. A `try_wait` error counts as gone: the
    /// process is no longer this one's to signal.
    fn stop_child(child: &mut Child, grace: Duration) -> Result<bool> {
        let pid = child.id();
        stop_with(pid, grace, || !matches!(child.try_wait(), Ok(None)))
    }

    /// Called when a just-spawned child did not reach readiness: never leave it
    /// orphaned. Stops and reaps it and, only once it is gone, removes the pidfile
    /// (so a stop failure does not erase the only record of a still-running
    /// process). Returns the context string to attach to the readiness error.
    fn cleanup_failed_start(guard: PendingChild, log: &Path) -> String {
        let Armed {
            mut child,
            pidfile,
            lock: _lock,
        } = guard.into_armed();
        let pid = child.id();
        let exited_on_its_own = matches!(child.try_wait(), Ok(Some(_)));
        match stop_child(&mut child, GRACEFUL_STOP_TIMEOUT) {
            Ok(_) => {
                remove_pidfile_if(&pidfile, pid);
                let what = if exited_on_its_own {
                    "exited"
                } else {
                    "has been stopped so it is not left orphaned"
                };
                format!(
                    "spawned TypeDB (pid {pid}) did not become ready and {what}. See the log at {}",
                    log.display()
                )
            }
            Err(_) => {
                reap_in_background(child);
                format!(
                    "spawned TypeDB (pid {pid}) did not become ready, AND it could not be \
                     stopped automatically — you may need to stop it manually. See the log at {}",
                    log.display()
                )
            }
        }
    }

    /// `gecko down` in orchestrated mode. Stops the managed child (SIGTERM → wait →
    /// SIGKILL) and removes the pidfile. No-op if nothing is running. A process
    /// that outlives SIGKILL is an error, and its pidfile is kept.
    pub fn down(cache_root: &Path) -> Result<DownOutcome> {
        down_with(cache_root, GRACEFUL_STOP_TIMEOUT, LOCK_DEADLINE)
    }

    /// [`down`], escalating to SIGKILL once `grace` has passed after SIGTERM, and
    /// waiting up to `lock_deadline` for an `up` in progress. With neither a lock
    /// file nor a pidfile nothing was ever started here, and nothing is created.
    fn down_with(
        cache_root: &Path,
        grace: Duration,
        lock_deadline: Duration,
    ) -> Result<DownOutcome> {
        let pidfile = pidfile_path(cache_root, PINNED_TYPEDB);
        let lockfile = lockfile_path(cache_root, PINNED_TYPEDB);
        if !pidfile.exists() && !lockfile.exists() {
            return Ok(DownOutcome::NotRunning);
        }
        let _lock = lock_blocking(&lockfile, lock_deadline)?;
        let Some(pid) = read_pidfile(&pidfile) else {
            return Ok(DownOutcome::NotRunning);
        };
        if !process_alive(pid) {
            // Stale pidfile (server already gone) — clean it up.
            let _ = fs::remove_file(&pidfile);
            return Ok(DownOutcome::NotRunning);
        }
        if !pid_is_typedb_server(pid) {
            // The PID exists but does not look like the TypeDB server we spawned
            // — almost certainly a recycled PID now held by an unrelated process.
            // Never signal it: treat the pidfile as stale instead (same cleanup
            // as the dead-PID path above).
            let _ = fs::remove_file(&pidfile);
            return Ok(DownOutcome::NotRunning);
        }

        let graceful = stop_process(pid, grace)?;
        let _ = fs::remove_file(&pidfile);
        Ok(DownOutcome::Stopped { pid, graceful })
    }

    /// Delay between checks while waiting for a signalled process to exit.
    const EXIT_POLL: Duration = Duration::from_millis(50);

    /// Polls `exited` until it reports true or `within` elapses; returns its last
    /// answer.
    fn wait_for_exit(exited: &mut impl FnMut() -> bool, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        loop {
            if exited() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(EXIT_POLL);
        }
    }

    /// Stops `pid`: SIGTERM, then SIGKILL once `grace` has passed. `exited`
    /// reports whether the process is gone and is consulted before each signal.
    /// `Ok(true)` when SIGTERM sufficed, `Ok(false)` when SIGKILL was needed; an
    /// error when the process outlived SIGKILL too.
    #[cfg(unix)]
    fn stop_with(pid: u32, grace: Duration, mut exited: impl FnMut() -> bool) -> Result<bool> {
        if exited() {
            return Ok(true);
        }
        signal(pid, libc::SIGTERM);
        if wait_for_exit(&mut exited, grace) {
            return Ok(true);
        }
        signal(pid, libc::SIGKILL);
        if wait_for_exit(&mut exited, KILL_WAIT) {
            return Ok(false);
        }
        Err(fail(format!(
            "TypeDB (pid {pid}) is still running {}s after SIGKILL",
            KILL_WAIT.as_secs()
        )))
    }
    #[cfg(not(unix))]
    fn stop_with(_pid: u32, _grace: Duration, _exited: impl FnMut() -> bool) -> Result<bool> {
        Err(fail(
            "orchestrated mode is only supported on Unix; use compose or external mode",
        ))
    }

    /// Stops a process this one did not spawn (see [`stop_with`]); it is gone once
    /// `kill(pid, 0)` fails.
    fn stop_process(pid: u32, grace: Duration) -> Result<bool> {
        stop_with(pid, grace, || !process_alive(pid))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// A per-run password for probes of endpoints nothing listens on: no
        /// credential is hard-coded, and none could authenticate anywhere.
        fn throwaway_secret() -> String {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or_default();
            (nanos ^ u128::from(std::process::id())).to_string()
        }

        #[test]
        fn artifact_platform_maps_known_targets() {
            assert_eq!(artifact_platform("macos", "aarch64").unwrap(), "mac-arm64");
            assert_eq!(artifact_platform("macos", "x86_64").unwrap(), "mac-x86_64");
            assert_eq!(
                artifact_platform("linux", "x86_64").unwrap(),
                "linux-x86_64"
            );
            assert_eq!(
                artifact_platform("linux", "aarch64").unwrap(),
                "linux-arm64"
            );
            assert!(artifact_platform("freebsd", "x86_64").is_err());
            assert!(artifact_platform("linux", "riscv64").is_err());
        }

        #[test]
        fn artifact_ext_is_zip_for_mac_targz_for_linux() {
            assert_eq!(artifact_ext("macos"), "zip");
            assert_eq!(artifact_ext("linux"), "tar.gz");
        }

        #[test]
        fn dist_url_matches_the_pinned_scheme() {
            // The exact scheme verified live (HEAD 200) against repo.typedb.com.
            assert_eq!(
                dist_url("3.12.0", "macos", "aarch64").unwrap(),
                "https://repo.typedb.com/public/public-release/raw/names/\
             typedb-all-mac-arm64/versions/3.12.0/typedb-all-mac-arm64-3.12.0.zip"
            );
            assert_eq!(
                dist_url("3.12.0", "linux", "x86_64").unwrap(),
                "https://repo.typedb.com/public/public-release/raw/names/\
             typedb-all-linux-x86_64/versions/3.12.0/typedb-all-linux-x86_64-3.12.0.tar.gz"
            );
        }

        #[test]
        fn every_supported_platform_has_a_pinned_digest() {
            for (os, arch) in [
                ("macos", "aarch64"),
                ("macos", "x86_64"),
                ("linux", "aarch64"),
                ("linux", "x86_64"),
            ] {
                let platform = artifact_platform(os, arch).unwrap();
                let digest = pinned_sha256(PINNED_TYPEDB, &platform)
                    .unwrap_or_else(|| panic!("no digest for {platform}"));
                assert_eq!(digest.len(), 64, "{platform}");
                assert!(
                    digest
                        .chars()
                        .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
                    "{platform}: {digest}"
                );
            }
            assert_eq!(pinned_sha256("0.0.0", "mac-arm64"), None);
        }

        /// Writes a `.tar.gz` holding `entries` (path, mode, bytes) and returns its
        /// SHA-256.
        fn write_tar_gz(path: &Path, entries: &[(&str, u32, &[u8])]) -> String {
            let file = fs::File::create(path).unwrap();
            let gz = flate2::write::GzEncoder::new(file, flate2::Compression::fast());
            let mut builder = tar::Builder::new(gz);
            for (name, mode, bytes) in entries {
                let mut header = tar::Header::new_gnu();
                header.set_size(bytes.len() as u64);
                header.set_mode(*mode);
                header.set_cksum();
                builder.append_data(&mut header, name, *bytes).unwrap();
            }
            builder.into_inner().unwrap().finish().unwrap();
            gecko_semantic_index::fetch::sha256_file(path).unwrap()
        }

        /// The names in `dir` that start with `dist.tmp`.
        fn staging_dirs(dir: &Path) -> Vec<String> {
            fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("dist.tmp"))
                .collect()
        }

        const SERVER_ENTRY: &str = "typedb-all-test/server/typedb_server_bin";

        #[test]
        fn install_archive_installs_a_verified_archive_whole() {
            let tmp = tempfile::tempdir().unwrap();
            let archive = tmp.path().join("typedb-all.tar.gz");
            let digest = write_tar_gz(
                &archive,
                &[
                    (SERVER_ENTRY, 0o644, b"#!/bin/sh\n"),
                    ("typedb-all-test/server/config.yml", 0o644, b"x: 1\n"),
                ],
            );
            let dist = tmp.path().join("dist");
            let bin = install_archive(&archive, "tar.gz", &digest, &dist).unwrap();
            assert_eq!(bin, dist.join(SERVER_ENTRY));
            assert!(dist.join("typedb-all-test/server/config.yml").is_file());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = fs::metadata(&bin).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o755);
            }
            assert!(staging_dirs(tmp.path()).is_empty());
        }

        #[test]
        fn install_archive_refuses_an_archive_whose_digest_differs() {
            let tmp = tempfile::tempdir().unwrap();
            let archive = tmp.path().join("typedb-all.tar.gz");
            write_tar_gz(&archive, &[(SERVER_ENTRY, 0o755, b"#!/bin/sh\n")]);
            let dist = tmp.path().join("dist");
            let err = install_archive(&archive, "tar.gz", &"0".repeat(64), &dist)
                .expect_err("an unverified archive is never extracted");
            assert!(err.to_string().contains("checksum mismatch"), "{err}");
            assert!(!dist.exists());
            assert!(staging_dirs(tmp.path()).is_empty());
        }

        #[test]
        fn install_archive_leaves_no_dist_when_the_server_binary_is_missing() {
            let tmp = tempfile::tempdir().unwrap();
            let archive = tmp.path().join("typedb-all.tar.gz");
            let digest = write_tar_gz(&archive, &[("typedb-all-test/LICENSE", 0o644, b"l")]);
            let dist = tmp.path().join("dist");
            let err = install_archive(&archive, "tar.gz", &digest, &dist)
                .expect_err("a dist without the server is not installed");
            assert!(err.to_string().contains("typedb_server_bin"), "{err}");
            assert!(!dist.exists(), "no half-installed dist is left to reuse");
            assert!(staging_dirs(tmp.path()).is_empty());
        }

        #[test]
        fn install_archive_replaces_the_remains_of_an_interrupted_install() {
            let tmp = tempfile::tempdir().unwrap();
            let dist = tmp.path().join("dist");
            fs::create_dir_all(dist.join("typedb-all-test/console")).unwrap();
            fs::write(dist.join("typedb-all-test/console/partial"), b"p").unwrap();
            let archive = tmp.path().join("typedb-all.tar.gz");
            let digest = write_tar_gz(&archive, &[(SERVER_ENTRY, 0o755, b"#!/bin/sh\n")]);
            let bin = install_archive(&archive, "tar.gz", &digest, &dist).unwrap();
            assert!(bin.is_file());
            assert!(!dist.join("typedb-all-test/console/partial").exists());
        }

        /// A `dist`-shaped dir at `dir` whose server binary holds `body`.
        fn fake_dist(dir: &Path, body: &[u8]) -> PathBuf {
            let bin = dir.join(SERVER_ENTRY);
            fs::create_dir_all(bin.parent().unwrap()).unwrap();
            fs::write(&bin, body).unwrap();
            bin
        }

        /// The names in `dir` other than `dist`.
        fn leftovers(dir: &Path) -> Vec<String> {
            fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n != "dist")
                .collect()
        }

        #[test]
        fn publish_keeps_a_dist_another_install_completed_first() {
            let tmp = tempfile::tempdir().unwrap();
            let dist = tmp.path().join("dist");
            let peer_bin = fake_dist(&dist, b"peer");
            let staging = tmp.path().join("dist.tmp.late");
            fake_dist(&staging, b"late");

            let bin = publish(&staging, &dist).unwrap();
            assert_eq!(bin, peer_bin);
            assert_eq!(fs::read(&bin).unwrap(), b"peer");
            assert!(
                leftovers(tmp.path()).is_empty(),
                "the late staging dir is discarded"
            );
        }

        #[test]
        fn publish_replaces_an_incomplete_dist_and_leaves_nothing_behind() {
            let tmp = tempfile::tempdir().unwrap();
            let dist = tmp.path().join("dist");
            fs::create_dir_all(dist.join("typedb-all-test/console")).unwrap();
            fs::write(dist.join("typedb-all-test/console/partial"), b"p").unwrap();
            let staging = tmp.path().join("dist.tmp.new");
            fake_dist(&staging, b"new");

            let bin = publish(&staging, &dist).unwrap();
            assert_eq!(fs::read(&bin).unwrap(), b"new");
            assert!(!dist.join("typedb-all-test/console/partial").exists());
            assert!(leftovers(tmp.path()).is_empty());
        }

        /// A peer that completes `dist` between the check and the move has its
        /// install put back, not deleted.
        #[test]
        fn setting_aside_a_complete_dist_puts_it_back() {
            let tmp = tempfile::tempdir().unwrap();
            let dist = tmp.path().join("dist");
            let bin = fake_dist(&dist, b"peer");
            set_aside_incomplete(&dist).unwrap();
            assert_eq!(fs::read(&bin).unwrap(), b"peer");
            assert!(leftovers(tmp.path()).is_empty());
            // An absent dist is nothing to set aside.
            set_aside_incomplete(&tmp.path().join("absent")).unwrap();
        }

        #[test]
        fn scratch_tags_differ_between_calls_in_one_process() {
            assert_ne!(scratch_tag(), scratch_tag());
        }

        #[test]
        fn pinned_version_is_3_16_0_rc1() {
            // The pin is a hard discriminator — this test guards against an
            // accidental float.
            assert_eq!(PINNED_TYPEDB, "3.16.0-rc1");
        }

        #[test]
        fn path_derivations_live_under_the_cache_root() {
            let cache = Path::new("/cache/gecko");
            assert_eq!(
                version_dir(cache, "3.12.0"),
                PathBuf::from("/cache/gecko/typedb/3.12.0")
            );
            assert_eq!(
                data_dir(cache, "3.12.0"),
                PathBuf::from("/cache/gecko/typedb/3.12.0/data")
            );
            assert_eq!(
                dist_dir(cache, "3.12.0"),
                PathBuf::from("/cache/gecko/typedb/3.12.0/dist")
            );
            assert_eq!(
                pidfile_path(cache, "3.12.0"),
                PathBuf::from("/cache/gecko/typedb/3.12.0/typedb.pid")
            );
        }

        #[test]
        fn port_of_parses_host_port() {
            assert_eq!(port_of("localhost:1729").unwrap(), 1729);
            assert_eq!(port_of("127.0.0.1:17298").unwrap(), 17298);
            assert!(port_of("localhost").is_err());
            assert!(port_of("localhost:notaport").is_err());
        }

        #[test]
        fn pidfile_roundtrips_and_missing_reads_none() {
            let tmp = tempfile::tempdir().unwrap();
            let pf = tmp.path().join("typedb.pid");
            assert_eq!(read_pidfile(&pf), None);
            write_pidfile(&pf, 424242).unwrap();
            assert_eq!(read_pidfile(&pf), Some(424242));
            // Own PID is alive; an implausible PID is not.
            assert!(process_alive(std::process::id()));
            assert!(!process_alive(2_000_000_000));
        }

        #[test]
        fn read_pidfile_rejects_pids_kill_would_treat_as_groups() {
            let tmp = tempfile::tempdir().unwrap();
            let pf = tmp.path().join("typedb.pid");
            for bad in ["0", "4294967295", "2147483648"] {
                fs::write(&pf, bad).unwrap();
                assert_eq!(read_pidfile(&pf), None, "pidfile holding {bad}");
            }
            fs::write(&pf, "2147483647").unwrap();
            assert_eq!(read_pidfile(&pf), Some(2_147_483_647));
        }

        #[test]
        #[cfg(unix)]
        fn signal_refuses_pids_that_name_a_process_group() {
            // Signal 0 only probes. Unguarded, `kill(0, 0)` probes this process's
            // own group and `kill(-1, 0)` every process of this user — both
            // succeed, so either reporting `true` means the pid reached `kill`.
            assert!(!signal(0, 0));
            assert!(!signal(u32::MAX, 0));
            assert!(!signal(i32::MAX as u32 + 1, 0));
            assert!(signal(std::process::id(), 0));
        }

        #[test]
        fn down_waits_for_the_lock_then_proceeds() {
            let tmp = tempfile::tempdir().unwrap();
            let lock = lock_blocking(
                &lockfile_path(tmp.path(), PINNED_TYPEDB),
                Duration::from_secs(1),
            )
            .unwrap();
            let holder = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                drop(lock);
            });
            let start = Instant::now();
            let outcome =
                down_with(tmp.path(), GRACEFUL_STOP_TIMEOUT, Duration::from_secs(2)).unwrap();
            assert_eq!(outcome, DownOutcome::NotRunning);
            assert!(
                start.elapsed() >= Duration::from_millis(250),
                "{:?}",
                start.elapsed()
            );
            holder.join().unwrap();
        }

        #[test]
        fn down_gives_up_naming_the_lock_file() {
            let tmp = tempfile::tempdir().unwrap();
            let _lock = lock_blocking(
                &lockfile_path(tmp.path(), PINNED_TYPEDB),
                Duration::from_secs(1),
            )
            .unwrap();
            let err = down_with(
                tmp.path(),
                GRACEFUL_STOP_TIMEOUT,
                Duration::from_millis(200),
            )
            .unwrap_err();
            assert!(err.to_string().contains("typedb.lock"), "{err}");
        }

        #[test]
        fn a_no_op_down_creates_no_lock_file() {
            let tmp = tempfile::tempdir().unwrap();
            assert_eq!(down(tmp.path()).unwrap(), DownOutcome::NotRunning);
            assert!(!lockfile_path(tmp.path(), PINNED_TYPEDB).exists());
        }

        // A regression guard: it passes for any implementation that does not block.
        #[tokio::test]
        async fn lock_async_is_cancellable() {
            let tmp = tempfile::tempdir().unwrap();
            let path = lockfile_path(tmp.path(), PINNED_TYPEDB);
            let held = lock_async(&path, Duration::from_secs(1)).await.unwrap();
            let waiting = tokio::time::timeout(
                Duration::from_millis(250),
                lock_async(&path, Duration::from_secs(5)),
            )
            .await;
            assert!(waiting.is_err(), "the second lock waits");
            drop(held);
            lock_async(&path, Duration::from_millis(500)).await.unwrap();
        }

        /// Installs a stand-in server where `ensure_present` finds it. Each start
        /// appends a line to `<cache>/spawns`; it then idles.
        #[cfg(unix)]
        fn install_fake_server(cache: &Path) {
            use std::os::unix::fs::PermissionsExt;
            let bin = dist_dir(cache, PINNED_TYPEDB).join(SERVER_ENTRY);
            fs::create_dir_all(bin.parent().unwrap()).unwrap();
            fs::write(
                &bin,
                format!(
                    "#!/bin/sh\necho $$ >> '{}'\nwhile :; do sleep 1; done\n",
                    cache.join("spawns").display()
                ),
            )
            .unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        /// A probe that answers once a stand-in server has started.
        fn started_probe(cache: &Path) -> impl Fn() -> std::future::Ready<Probe> + Clone {
            let spawns = cache.join("spawns");
            move || {
                std::future::ready(if spawns.exists() {
                    Probe::Ready
                } else {
                    Probe::NotReady(DbError::Unreachable("not yet".into()))
                })
            }
        }

        #[cfg(unix)]
        #[tokio::test(flavor = "multi_thread")]
        async fn concurrent_ups_spawn_once() {
            let tmp = tempfile::tempdir().unwrap();
            let cache = tmp.path().to_path_buf();
            install_fake_server(&cache);
            let up = |cache: PathBuf| async move {
                up_with(
                    &cache,
                    "127.0.0.1:1",
                    started_probe(&cache),
                    Duration::from_secs(10),
                    Duration::from_secs(20),
                    Arc::new(crate::observer::NoopObserver),
                )
                .await
                .unwrap()
            };
            let (a, b) = tokio::join!(up(cache.clone()), up(cache.clone()));
            let spawns = fs::read_to_string(cache.join("spawns")).unwrap();
            for pid in spawns.lines() {
                signal(pid.parse().unwrap(), libc::SIGKILL);
            }
            assert_eq!(spawns.lines().count(), 1, "{spawns}");
            let mut outcomes = [a, b];
            outcomes.sort_by_key(|o| matches!(o, UpOutcome::AlreadyRunning));
            assert!(
                matches!(outcomes[0], UpOutcome::Started { .. }),
                "{outcomes:?}"
            );
            assert_eq!(outcomes[1], UpOutcome::AlreadyRunning);
        }

        /// Polls until `pid` is gone or `within` passes; whether it is gone.
        fn gone_within(pid: u32, within: Duration) -> bool {
            let deadline = Instant::now() + within;
            while process_alive(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(50));
            }
            !process_alive(pid)
        }

        #[cfg(unix)]
        #[test]
        fn dropping_an_armed_guard_stops_the_child_and_its_pidfile() {
            let tmp = tempfile::tempdir().unwrap();
            let pidfile = pidfile_path(tmp.path(), PINNED_TYPEDB);
            let lockfile = lockfile_path(tmp.path(), PINNED_TYPEDB);
            let lock = lock_blocking(&lockfile, Duration::from_secs(1)).unwrap();
            let child = Command::new("sleep").arg("30").spawn().unwrap();
            let pid = child.id();
            write_pidfile(&pidfile, pid).unwrap();
            let guard = PendingChild::new(child, pidfile.clone(), lock);

            let start = Instant::now();
            drop(guard);
            assert!(
                start.elapsed() < Duration::from_millis(100),
                "dropping never blocks: {:?}",
                start.elapsed()
            );
            assert!(
                gone_within(pid, Duration::from_secs(20)),
                "the child is stopped"
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while pidfile.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!pidfile.exists(), "its pidfile is removed");
            lock_blocking(&lockfile, Duration::from_secs(5)).expect("the lock is released");
        }

        /// Whether `pid` is a running process: neither gone nor a zombie.
        #[cfg(unix)]
        fn running(pid: u32) -> bool {
            let out = Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .unwrap();
            let stat = String::from_utf8_lossy(&out.stdout);
            let stat = stat.trim();
            !stat.is_empty() && !stat.starts_with('Z')
        }

        #[cfg(unix)]
        #[test]
        fn an_abandoned_child_is_signalled_before_its_cleanup_thread_runs() {
            let tmp = tempfile::tempdir().unwrap();
            let pidfile = pidfile_path(tmp.path(), PINNED_TYPEDB);
            let lockfile = lockfile_path(tmp.path(), PINNED_TYPEDB);
            let lock = lock_blocking(&lockfile, Duration::from_secs(1)).unwrap();
            let child = Command::new("sleep").arg("30").spawn().unwrap();
            let pid = child.id();
            write_pidfile(&pidfile, pid).unwrap();
            // A thread that never gets to run, as when the process exits first.
            let never_runs: Spawner = |_, _| Ok(());

            clean_up_abandoned(child, pidfile, lock, never_runs);
            let deadline = Instant::now() + Duration::from_secs(5);
            while running(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!running(pid), "SIGTERM was sent before the thread ran");
        }

        #[cfg(unix)]
        #[test]
        fn without_a_cleanup_thread_an_abandoned_child_is_killed_at_once() {
            let tmp = tempfile::tempdir().unwrap();
            let pidfile = pidfile_path(tmp.path(), PINNED_TYPEDB);
            let lockfile = lockfile_path(tmp.path(), PINNED_TYPEDB);
            let lock = lock_blocking(&lockfile, Duration::from_secs(1)).unwrap();
            let child = Command::new("sleep").arg("30").spawn().unwrap();
            let pid = child.id();
            write_pidfile(&pidfile, pid).unwrap();
            let no_threads: Spawner = |_, _| Err(std::io::ErrorKind::OutOfMemory.into());

            let start = Instant::now();
            clean_up_abandoned(child, pidfile.clone(), lock, no_threads);
            assert!(
                start.elapsed() < Duration::from_millis(100),
                "it never blocks"
            );
            let deadline = Instant::now() + Duration::from_secs(5);
            while running(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(!running(pid), "the child was killed");
            lock_blocking(&lockfile, Duration::from_millis(200)).expect("the lock is released");
        }

        #[test]
        fn a_pidfile_naming_another_pid_is_kept() {
            let tmp = tempfile::tempdir().unwrap();
            fs::create_dir_all(version_dir(tmp.path(), PINNED_TYPEDB)).unwrap();
            let pidfile = pidfile_path(tmp.path(), PINNED_TYPEDB);
            write_pidfile(&pidfile, 999).unwrap();
            remove_pidfile_if(&pidfile, 1234);
            assert!(pidfile.exists());
            remove_pidfile_if(&pidfile, 999);
            assert!(!pidfile.exists());
        }

        #[cfg(unix)]
        #[tokio::test(flavor = "multi_thread")]
        async fn cancelling_up_during_readiness_leaves_no_child() {
            let tmp = tempfile::tempdir().unwrap();
            let cache = tmp.path().to_path_buf();
            install_fake_server(&cache);
            let never = || std::future::ready(Probe::NotReady(DbError::Unreachable("no".into())));
            let task = {
                let cache = cache.clone();
                tokio::spawn(async move {
                    up_with(
                        &cache,
                        "127.0.0.1:1",
                        never,
                        Duration::from_secs(60),
                        Duration::from_secs(5),
                        Arc::new(crate::observer::NoopObserver),
                    )
                    .await
                })
            };
            let pidfile = pidfile_path(&cache, PINNED_TYPEDB);
            let deadline = Instant::now() + Duration::from_secs(10);
            let pid = loop {
                if let Some(pid) = read_pidfile(&pidfile) {
                    break pid;
                }
                assert!(Instant::now() < deadline, "the server never started");
                tokio::time::sleep(Duration::from_millis(20)).await;
            };
            task.abort();
            let _ = task.await;
            let stopped =
                tokio::task::spawn_blocking(move || gone_within(pid, Duration::from_secs(20)))
                    .await
                    .unwrap();
            if !stopped {
                signal(pid, libc::SIGKILL);
            }
            assert!(stopped, "a cancelled up leaves no orphan server");
            let deadline = Instant::now() + Duration::from_secs(5);
            while pidfile.exists() && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(!pidfile.exists(), "nor its pidfile");
        }

        #[test]
        fn down_is_noop_without_pidfile() {
            let tmp = tempfile::tempdir().unwrap();
            assert_eq!(down(tmp.path()).unwrap(), DownOutcome::NotRunning);
        }

        #[test]
        fn down_cleans_a_stale_pidfile() {
            let tmp = tempfile::tempdir().unwrap();
            let vdir = version_dir(tmp.path(), PINNED_TYPEDB);
            fs::create_dir_all(&vdir).unwrap();
            let pf = pidfile_path(tmp.path(), PINNED_TYPEDB);
            // A dead PID → down is a no-op AND removes the stale file.
            write_pidfile(&pf, 2_000_000_000).unwrap();
            assert_eq!(down(tmp.path()).unwrap(), DownOutcome::NotRunning);
            assert!(!pf.exists(), "stale pidfile should be cleaned up");
        }

        // ── PID-identity guard: never signal a recycled/foreign PID ──────────────

        #[test]
        #[cfg(unix)]
        fn down_treats_a_live_non_typedb_pid_as_stale_and_never_signals_it() {
            // A pidfile can outlive the process it named if the PID gets recycled.
            // Point it at OUR OWN test process (definitely alive, definitely not
            // `typedb_server_bin`) and confirm `down()` refuses to signal it: it
            // must clean the pidfile up as stale instead of sending SIGTERM/KILL.
            let tmp = tempfile::tempdir().unwrap();
            let vdir = version_dir(tmp.path(), PINNED_TYPEDB);
            fs::create_dir_all(&vdir).unwrap();
            let pf = pidfile_path(tmp.path(), PINNED_TYPEDB);
            let own_pid = std::process::id();
            write_pidfile(&pf, own_pid).unwrap();

            assert!(!pid_is_typedb_server(own_pid));
            assert_eq!(down(tmp.path()).unwrap(), DownOutcome::NotRunning);
            assert!(
                !pf.exists(),
                "pidfile for a recycled/foreign PID should be cleaned up as stale"
            );
            // The real proof: we are still here to make this assertion — `down()`
            // did not signal us.
            assert!(
                process_alive(own_pid),
                "down() must never signal a PID that is not the TypeDB server"
            );
        }

        /// Writes an executable script named `typedb_server_bin` (so `down()`'s
        /// identity guard accepts it) that loops forever, ignoring SIGTERM when
        /// `ignore_term` is set, and starts it with its pid in the pidfile. The
        /// returned thread reaps it, so `kill(pid, 0)` sees it gone once it exits.
        #[cfg(unix)]
        fn start_fake_server(
            cache_root: &Path,
            ignore_term: bool,
        ) -> (u32, std::thread::JoinHandle<()>) {
            use std::os::unix::fs::PermissionsExt;
            let bin = cache_root.join(TYPEDB_SERVER_BIN_NAME);
            let ready = cache_root.join("fake-server-ready");
            let trap = if ignore_term { "trap '' TERM\n" } else { "" };
            fs::write(
                &bin,
                format!(
                    "#!/bin/sh\n{trap}: > '{}'\nwhile :; do sleep 1; done\n",
                    ready.display()
                ),
            )
            .unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            // No inherited stdio: the shell's `sleep` outlives a SIGKILLed shell
            // briefly and must not hold the test harness's output pipes open.
            let mut child = Command::new(&bin)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pid = child.id();
            fs::create_dir_all(version_dir(cache_root, PINNED_TYPEDB)).unwrap();
            write_pidfile(&pidfile_path(cache_root, PINNED_TYPEDB), pid).unwrap();
            // The marker appears once any trap is installed.
            let deadline = Instant::now() + Duration::from_secs(5);
            while !ready.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(pid_is_typedb_server(pid), "the fake server is identifiable");
            let reaper = std::thread::spawn(move || {
                let _ = child.wait();
            });
            (pid, reaper)
        }

        #[test]
        #[cfg(unix)]
        fn down_reports_graceful_only_when_sigterm_sufficed() {
            let tmp = tempfile::tempdir().unwrap();
            let (pid, reaper) = start_fake_server(tmp.path(), false);
            let outcome = down_with(tmp.path(), Duration::from_secs(5), LOCK_DEADLINE).unwrap();
            assert_eq!(
                outcome,
                DownOutcome::Stopped {
                    pid,
                    graceful: true
                }
            );
            reaper.join().unwrap();

            let tmp = tempfile::tempdir().unwrap();
            let (pid, reaper) = start_fake_server(tmp.path(), true);
            let outcome = down_with(tmp.path(), Duration::from_millis(300), LOCK_DEADLINE).unwrap();
            assert_eq!(
                outcome,
                DownOutcome::Stopped {
                    pid,
                    graceful: false
                },
                "a process that ignored SIGTERM was stopped by SIGKILL"
            );
            reaper.join().unwrap();
            assert!(!pidfile_path(tmp.path(), PINNED_TYPEDB).exists());
        }

        // ── readiness-timeout behavior against a dead port ───────────────────────

        #[tokio::test]
        async fn wait_ready_times_out_quickly_against_a_dead_port() {
            // Bind an ephemeral port then drop the listener: the OS hands back a
            // port with nothing listening on it, without ever touching 1729 or any
            // other real endpoint.
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let endpoint = format!("127.0.0.1:{port}");

            let mut child = Command::new("sleep").arg("30").spawn().unwrap();
            let start = Instant::now();
            // Low, test-only timeout (the injectable `timeout` param on
            // `wait_ready`) so this runs in a couple of seconds, not 60s.
            let secret = throwaway_secret();
            let result = wait_ready(
                &endpoint,
                &|| probe_once(&endpoint, "user", &secret, &TlsMode::Disabled),
                Duration::from_secs(2),
                &mut child,
            )
            .await;
            let elapsed = start.elapsed();
            child.kill().unwrap();
            child.wait().unwrap();

            let err = result.expect_err("probing a dead port must fail, never hang or succeed");
            let msg = format!("{err:#}").to_lowercase();
            assert!(
                msg.contains("ready") || msg.contains("timeout"),
                "error should mention readiness/timeout; got: {msg}"
            );
            assert!(
                elapsed < Duration::from_secs(10),
                "the timeout must be short and bounded; took {elapsed:?}"
            );
        }

        #[tokio::test]
        #[cfg(unix)]
        async fn wait_ready_fails_as_soon_as_the_child_exits() {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            let endpoint = format!("127.0.0.1:{port}");

            let mut child = Command::new("sh").args(["-c", "exit 3"]).spawn().unwrap();
            let start = Instant::now();
            let secret = throwaway_secret();
            let err = wait_ready(
                &endpoint,
                &|| probe_once(&endpoint, "user", &secret, &TlsMode::Disabled),
                Duration::from_secs(30),
                &mut child,
            )
            .await
            .expect_err("a server that exited is never ready");
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "an exited server is detected without waiting out the timeout: {:?}",
                start.elapsed()
            );
            let msg = err.to_string();
            assert!(msg.contains("exited before becoming ready"), "{msg}");
            assert!(msg.contains('3'), "the exit status is reported: {msg}");
        }

        /// The endpoint answering proves nothing once the spawned server has
        /// exited: another server holds the port.
        #[test]
        #[cfg(unix)]
        fn an_answering_endpoint_is_not_ready_when_the_spawned_server_exited() {
            let endpoint = "127.0.0.1:1729";
            let exited = Command::new("sh").args(["-c", "exit 3"]).status().unwrap();

            let ControlFlow::Break(Err(err)) = readiness(Probe::Ready, Some(exited), endpoint)
            else {
                panic!("an exited server is never ready");
            };
            let msg = err.to_string();
            assert!(msg.contains("another server"), "{msg}");
            assert!(msg.contains('3'), "the exit status is reported: {msg}");

            assert!(matches!(
                readiness(Probe::Ready, None, endpoint),
                ControlFlow::Break(Ok(()))
            ));
            assert!(matches!(
                readiness(
                    Probe::NotReady(DbError::Unreachable("refused".into())),
                    None,
                    endpoint
                ),
                ControlFlow::Continue(DbError::Unreachable(_))
            ));
        }

        #[test]
        fn probe_classification_stops_on_credentials_and_configuration() {
            let endpoint = "localhost:1729";
            assert!(matches!(classify_probe(Ok(vec![]), endpoint), Probe::Ready));
            assert!(matches!(
                classify_probe(Err(DbError::Unreachable("refused".into())), endpoint),
                Probe::NotReady(DbError::Unreachable(_))
            ));
            assert!(matches!(
                classify_probe(Err(DbError::Admin("starting".into())), endpoint),
                Probe::NotReady(DbError::Admin(_))
            ));
            assert!(matches!(
                classify_probe(Err(DbError::Auth("denied".into())), endpoint),
                Probe::Fatal(RuntimeError::TypeDbAuthFailed { .. })
            ));
            assert!(matches!(
                classify_probe(Err(DbError::ConnectionConfig("tls".into())), endpoint),
                Probe::Fatal(RuntimeError::TypeDbConnectionConfig { .. })
            ));
        }

        // ── orphan-prevention on a failed start ──────────────────────────────────

        #[test]
        #[cfg(unix)]
        fn failed_start_cleanup_stops_and_reaps_the_child_and_clears_the_pidfile() {
            // Exercises the up()-failure path (`cleanup_failed_start`) without
            // needing a real TypeDB binary or network: spawn a long-lived child
            // directly, pretend it never became ready, and confirm the cleanup
            // stops and reaps it and removes the pidfile.
            let tmp = tempfile::tempdir().unwrap();
            let vdir = version_dir(tmp.path(), PINNED_TYPEDB);
            fs::create_dir_all(&vdir).unwrap();
            let pf = pidfile_path(tmp.path(), PINNED_TYPEDB);
            let log = logfile_path(tmp.path(), PINNED_TYPEDB);

            let child = Command::new("sleep")
                .arg("30")
                .spawn()
                .expect("failed to spawn `sleep 30` for the test");
            let pid = child.id();
            write_pidfile(&pf, pid).unwrap();
            assert!(process_alive(pid), "test child should start out alive");

            let lock = lock_blocking(
                &lockfile_path(tmp.path(), PINNED_TYPEDB),
                Duration::from_secs(1),
            )
            .unwrap();
            let context = cleanup_failed_start(PendingChild::new(child, pf.clone(), lock), &log);
            assert!(context.contains("has been stopped"), "got: {context}");
            assert!(
                !process_alive(pid),
                "a never-ready spawn is stopped and reaped, not left a zombie"
            );
            assert!(
                !pf.exists(),
                "the pidfile should be cleared once the child is stopped"
            );
        }

        #[test]
        #[cfg(unix)]
        fn failed_start_cleanup_reports_a_child_that_exited_on_its_own() {
            let tmp = tempfile::tempdir().unwrap();
            fs::create_dir_all(version_dir(tmp.path(), PINNED_TYPEDB)).unwrap();
            let pf = pidfile_path(tmp.path(), PINNED_TYPEDB);
            let mut child = Command::new("sh").args(["-c", "exit 1"]).spawn().unwrap();
            write_pidfile(&pf, child.id()).unwrap();
            while child.try_wait().unwrap().is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
            let log = logfile_path(tmp.path(), PINNED_TYPEDB);
            let lock = lock_blocking(
                &lockfile_path(tmp.path(), PINNED_TYPEDB),
                Duration::from_secs(1),
            )
            .unwrap();
            let context = cleanup_failed_start(PendingChild::new(child, pf.clone(), lock), &log);
            assert!(
                context.contains("did not become ready and exited"),
                "{context}"
            );
            assert!(!pf.exists());
        }

        #[test]
        #[cfg(unix)]
        fn start_server_stops_the_child_when_the_pidfile_cannot_be_written() {
            use std::os::unix::fs::PermissionsExt;
            let tmp = tempfile::tempdir().unwrap();
            // A stand-in server that idles, whatever arguments it is given.
            let bin = tmp.path().join(TYPEDB_SERVER_BIN_NAME);
            fs::write(&bin, "#!/bin/sh\nwhile :; do sleep 1; done\n").unwrap();
            fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
            let unwritable = tmp.path().join("missing-dir").join("typedb.pid");
            let log = tmp.path().join("typedb.log");

            let lock =
                lock_blocking(&tmp.path().join("typedb.lock"), Duration::from_secs(1)).unwrap();
            let err = start_server(&bin, 1, tmp.path(), &log, &unwritable, lock)
                .map(|_| ())
                .expect_err("an unrecorded server is not reported as started");
            let msg = err.to_string();
            assert!(msg.contains("cannot write pidfile"), "{msg}");
            let pid: u32 = msg
                .split_once("stopped the spawned TypeDB (pid ")
                .and_then(|(_, rest)| rest.split_once(')'))
                .and_then(|(pid, _)| pid.parse().ok())
                .unwrap_or_else(|| panic!("the message names the stopped pid: {msg}"));
            assert!(
                !process_alive(pid),
                "the unrecorded server was stopped and reaped"
            );
        }

        #[test]
        #[cfg(unix)]
        fn a_ready_server_is_reaped_when_it_later_exits() {
            let child = Command::new("sleep").arg("30").spawn().unwrap();
            let pid = child.id();
            reap_in_background(child);
            assert!(signal(pid, libc::SIGKILL));
            let deadline = Instant::now() + Duration::from_secs(5);
            while process_alive(pid) && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !process_alive(pid),
                "an exited server must not linger as a zombie of this process"
            );
        }

        #[test]
        fn port_of_requires_a_loopback_host_and_a_nonzero_port() {
            assert!(port_of("localhost:0").is_err());
            assert!(port_of("db.example.com:1729").is_err());
            assert!(port_of("10.0.0.5:1729").is_err());
            assert!(port_of("[::1]:1729").is_err());
        }

        #[test]
        fn artifact_platform_rejects_windows_before_any_download() {
            assert!(artifact_platform("windows", "x86_64").is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pin stays available when orchestration is compiled out; `doctor`
    /// compares the live server version against it.
    #[test]
    fn orchestrator_pinned_version_available_without_orchestrate_feature() {
        assert!(!PINNED_TYPEDB.is_empty());
    }
}
