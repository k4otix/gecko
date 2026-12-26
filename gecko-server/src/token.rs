//! The bearer token every `/api/v1` request presents, and where it comes from.

use std::fmt::Write as _;
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

use gecko_runtime::RuntimeError;
use gecko_runtime::policy::absolute_required;
use subtle::ConstantTimeEq;

use crate::config::ServerConfig;

/// The bearer token. Its `Debug` never shows the secret.
pub struct BearerToken(String);

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}

impl BearerToken {
    /// Whether `presented` is the token, compared in constant time.
    pub fn matches(&self, presented: &[u8]) -> bool {
        let token = self.0.as_bytes();
        token.len() == presented.len() && bool::from(token.ct_eq(presented))
    }

    /// The token's text, for `--print-token` alone; never log it.
    #[doc(hidden)]
    pub fn reveal(&self) -> &str {
        &self.0
    }
}

/// Where the token came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenSource {
    /// The `GECKO_SERVER_TOKEN` environment variable.
    Env,
    /// The configured `[server] token_file`.
    File(PathBuf),
    /// `<cache root>/server/<port>.token`, read or created.
    Cached(PathBuf),
    /// Generated in memory for an ephemeral port; nothing was written.
    Ephemeral,
}

/// Resolves the token: `env`, else `cfg.token_file`, else a fresh in-memory token
/// when `configured_port` is 0, else the cached `<cache_root>/server/<port>.token`,
/// created, with any missing cache root, when missing. Does file I/O, so async
/// callers run it off the async workers.
pub fn resolve_token(
    env: Option<&str>,
    cfg: &ServerConfig,
    cache_root: Option<&Path>,
    configured_port: u16,
) -> Result<(BearerToken, TokenSource), RuntimeError> {
    if let Some(text) = env {
        let token = checked_token(text).map_err(|why| {
            RuntimeError::config_message(Some(ENV_FIELD), format!("{ENV_FIELD} is refused: {why}"))
        })?;
        return Ok((token, TokenSource::Env));
    }
    if let Some(file) = &cfg.token_file {
        let token = read_private_token(file, FILE_FIELD)?.ok_or_else(|| {
            RuntimeError::config_message(
                Some(FILE_FIELD),
                format!("the token file `{}` does not exist", file.display()),
            )
        })?;
        return Ok((token, TokenSource::File(file.clone())));
    }
    if configured_port == 0 {
        return Ok((generate()?, TokenSource::Ephemeral));
    }
    let Some(root) = cache_root else {
        return Err(RuntimeError::config_message(
            Some(CACHE_FIELD),
            "no cache directory resolves to keep the server token in; set \
             GECKO_SERVER_TOKEN or [server] token_file",
        ));
    };
    check_cache_root(root)?;
    gecko_runtime::config::ensure_cache_root(root).map_err(|e| {
        RuntimeError::config(
            Some(CACHE_FIELD),
            &format!("the cache directory `{}` cannot be created", root.display()),
            e,
        )
    })?;
    let dir = root.join("server");
    check_server_dir(&dir).map_err(|why| {
        RuntimeError::config_message(
            Some(CACHE_FIELD),
            format!("the token directory `{}` is refused: {why}", dir.display()),
        )
    })?;
    let file = dir.join(format!("{configured_port}.token"));
    let token = match read_private_token(&file, CACHE_FIELD)? {
        Some(token) => token,
        None => create_token_file(&dir, &file)?,
    };
    Ok((token, TokenSource::Cached(file)))
}

/// Refuses a cache root that is not absolute or that holds a `..` component,
/// before anything is created under it.
pub fn check_cache_root(root: &Path) -> Result<(), RuntimeError> {
    absolute_required(CACHE_FIELD, root)?;
    if root.components().any(|c| c == Component::ParentDir) {
        return Err(RuntimeError::config_message(
            Some(CACHE_FIELD),
            format!(
                "the cache directory `{}` is refused: the path contains `..`",
                root.display()
            ),
        ));
    }
    Ok(())
}

const ENV_FIELD: &str = "GECKO_SERVER_TOKEN";
const FILE_FIELD: &str = "server.token_file";
const CACHE_FIELD: &str = "cache_dir";

/// The longest token file read; a token is far shorter.
const MAX_TOKEN_FILE_LEN: u64 = 4096;

/// `text` trimmed, refused when blank or holding any byte outside visible ASCII
/// (`0x21..=0x7E`), which an `Authorization` header could not carry. The reason
/// names neither the token nor any part of it.
fn checked_token(text: &str) -> Result<BearerToken, &'static str> {
    let text = text.trim();
    if text.is_empty() {
        return Err("it is blank");
    }
    if !text.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
        return Err("it contains a character outside visible ASCII");
    }
    Ok(BearerToken(text.to_string()))
}

/// 32 random bytes as lowercase hex.
fn generate() -> Result<BearerToken, RuntimeError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| RuntimeError::Internal {
        message: format!("could not generate the server token: {e}"),
        source: None,
    })?;
    let mut hex = String::with_capacity(64);
    for b in bytes {
        write!(hex, "{b:02x}").expect("writing to a String cannot fail");
    }
    Ok(BearerToken(hex))
}

/// Checks the token directory by the rules the guest compile cache uses, creating
/// it `0o700` when missing: absolute, no `..`, not a symlink, a directory, owned by
/// the effective user and writable by no one else. Each reason is a fixed phrase.
fn check_server_dir(dir: &Path) -> Result<(), &'static str> {
    if !dir.is_absolute() {
        return Err("the path is not absolute");
    }
    if dir.components().any(|c| c == Component::ParentDir) {
        return Err("the path contains `..`");
    }
    match std::fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder
                .create(dir)
                .or_else(|e| match e.kind() {
                    ErrorKind::AlreadyExists => Ok(()),
                    _ => Err(e),
                })
                .map_err(|_| "it cannot be created")?;
        }
        Err(_) => return Err("it cannot be read"),
    }
    let meta = std::fs::symlink_metadata(dir).map_err(|_| "it cannot be read")?;
    if meta.file_type().is_symlink() {
        return Err("it is a symlink");
    }
    if !meta.is_dir() {
        return Err("it is not a directory");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != effective_uid() {
            return Err("it is not owned by the effective user");
        }
        if meta.mode() & 0o022 != 0 {
            return Err("it is writable by group or others");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn effective_uid() -> u32 {
    // SAFETY: `geteuid` takes no arguments, cannot fail, and touches no memory.
    unsafe { libc::geteuid() }
}

/// Why a token file's metadata is refused: it must be a regular file, not a symlink,
/// owned by the effective user and open to no one else.
fn token_file_refusal(meta: &std::fs::Metadata) -> Option<&'static str> {
    if meta.file_type().is_symlink() {
        return Some("it is a symlink");
    }
    if !meta.is_file() {
        return Some("it is not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != effective_uid() {
            return Some("it is not owned by the effective user");
        }
        if meta.mode() & 0o077 != 0 {
            return Some("it is readable or writable by group or others");
        }
    }
    None
}

/// Reads the token in `path`, or `None` when no file is there. The file is checked
/// before it is opened, opened without following a symlink, and checked again
/// through the open handle.
fn read_private_token(path: &Path, field: &str) -> Result<Option<BearerToken>, RuntimeError> {
    let refused = |why: &str| {
        RuntimeError::config_message(
            Some(field),
            format!("the token file `{}` is refused: {why}", path.display()),
        )
    };
    let meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(RuntimeError::config(
                Some(field),
                &format!("the token file `{}` cannot be read", path.display()),
                e,
            ));
        }
    };
    if let Some(why) = token_file_refusal(&meta) {
        return Err(refused(why));
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let open_failed = |e: std::io::Error| {
        RuntimeError::config(
            Some(field),
            &format!("the token file `{}` cannot be read", path.display()),
            e,
        )
    };
    let file = options.open(path).map_err(open_failed)?;
    let meta = file.metadata().map_err(open_failed)?;
    if let Some(why) = token_file_refusal(&meta) {
        return Err(refused(why));
    }
    let mut bytes = Vec::new();
    file.take(MAX_TOKEN_FILE_LEN + 1)
        .read_to_end(&mut bytes)
        .map_err(open_failed)?;
    if bytes.len() as u64 > MAX_TOKEN_FILE_LEN {
        return Err(refused("it is too long to hold a token"));
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| refused("it is not UTF-8 text"))?;
    checked_token(text).map(Some).map_err(refused)
}

/// Writes a fresh token to a private temp file in `dir` and links it into place at
/// `file`, so a concurrent reader never sees a half-written token. When another
/// process links first, its token is the one returned.
fn create_token_file(dir: &Path, file: &Path) -> Result<BearerToken, RuntimeError> {
    let token = generate()?;
    let temp = dir.join(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let write_failed = |e: std::io::Error| {
        RuntimeError::config(
            Some(CACHE_FIELD),
            &format!("the token file `{}` cannot be written", file.display()),
            e,
        )
    };
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let written = options.open(&temp).and_then(|mut f| {
        f.write_all(token.0.as_bytes())?;
        f.sync_all()
    });
    let linked = written.and_then(|()| std::fs::hard_link(&temp, file));
    if let Err(e) = std::fs::remove_file(&temp)
        && e.kind() != ErrorKind::NotFound
    {
        tracing::warn!(path = %temp.display(), error = %e, "could not remove a temporary token file");
    }
    match linked {
        Ok(()) => Ok(token),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => read_private_token(file, CACHE_FIELD)?
            .ok_or_else(|| {
                RuntimeError::config_message(
                    Some(CACHE_FIELD),
                    format!(
                        "the token file `{}` vanished while it was read",
                        file.display()
                    ),
                )
            }),
        Err(e) => Err(write_failed(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config_field(e: RuntimeError) -> Option<String> {
        match e {
            RuntimeError::Config { field, .. } => field,
            other => panic!("expected Config, got {other:?}"),
        }
    }

    fn with_token_file(path: &Path) -> ServerConfig {
        ServerConfig {
            token_file: Some(path.to_path_buf()),
            ..ServerConfig::default()
        }
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::symlink_metadata(path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    fn private_file(path: &Path, text: &str) {
        std::fs::write(path, text).unwrap();
        set_mode(path, 0o600);
    }

    #[test]
    fn env_token_wins() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("token");
        std::fs::write(&file, "from-file").unwrap();
        let (token, source) = resolve_token(
            Some("  from-env\n"),
            &with_token_file(&file),
            Some(tmp.path()),
            7429,
        )
        .unwrap();
        assert_eq!(source, TokenSource::Env);
        assert!(token.matches(b"from-env"));
        assert!(!tmp.path().join("server").exists());
    }

    #[test]
    fn blank_env_token_is_refused() {
        for blank in ["", "  ", "\n\t"] {
            let e = resolve_token(Some(blank), &ServerConfig::default(), None, 7429).unwrap_err();
            assert_eq!(
                config_field(e).as_deref(),
                Some("GECKO_SERVER_TOKEN"),
                "{blank:?}"
            );
        }
    }

    #[test]
    fn control_char_env_token_is_refused() {
        for bad in ["ab\ncd", "ab\x01cd", "ab\x7fcd"] {
            let e = resolve_token(Some(bad), &ServerConfig::default(), None, 7429).unwrap_err();
            assert!(
                !e.to_string().contains("ab"),
                "the message names the token: {e}"
            );
            assert_eq!(
                config_field(e).as_deref(),
                Some("GECKO_SERVER_TOKEN"),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn non_visible_ascii_token_is_refused() {
        for bad in ["ab cd", "ab\u{e9}cd", "ab\u{a0}cd", "ab\u{2028}cd"] {
            let e = resolve_token(Some(bad), &ServerConfig::default(), None, 7429).unwrap_err();
            assert!(
                !e.to_string().contains("ab"),
                "the message names the token: {e}"
            );
            assert!(e.to_string().contains("visible ASCII"), "{e}");
            assert_eq!(
                config_field(e).as_deref(),
                Some("GECKO_SERVER_TOKEN"),
                "{bad:?}"
            );
        }
        let (token, _) =
            resolve_token(Some("!~AZaz09-._"), &ServerConfig::default(), None, 7429).unwrap();
        assert!(token.matches(b"!~AZaz09-._"));
    }

    #[cfg(unix)]
    #[test]
    fn concurrent_creators_share_one_token() {
        use std::sync::{Arc, Barrier};

        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("server");
        check_server_dir(&dir).unwrap();
        let file = dir.join("7429.token");
        let barrier = Arc::new(Barrier::new(2));
        let racers: Vec<_> = (0..2)
            .map(|_| {
                let (dir, file, barrier) = (dir.clone(), file.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    create_token_file(&dir, &file).unwrap()
                })
            })
            .collect();
        let tokens: Vec<BearerToken> = racers.into_iter().map(|t| t.join().unwrap()).collect();
        let on_disk = std::fs::read_to_string(&file).unwrap();
        for token in &tokens {
            assert!(token.matches(on_disk.as_bytes()));
        }
        let names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["7429.token"], "no temp file is left behind");
    }

    #[cfg(unix)]
    #[test]
    fn a_configured_token_file_is_read() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("token");
        private_file(&file, "secret-from-file\n");
        let (token, source) =
            resolve_token(None, &with_token_file(&file), Some(tmp.path()), 7429).unwrap();
        assert_eq!(source, TokenSource::File(file));
        assert!(token.matches(b"secret-from-file"));
        assert!(!tmp.path().join("server").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_blank_or_missing_token_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let file = tmp.path().join("token");
        let e = resolve_token(None, &with_token_file(&file), None, 7429).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("server.token_file"));
        private_file(&file, " \n");
        let e = resolve_token(None, &with_token_file(&file), None, 7429).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("server.token_file"));
    }

    #[cfg(unix)]
    #[test]
    fn token_file_is_created_private_and_reused() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = ServerConfig::default();
        let (first, source) = resolve_token(None, &cfg, Some(tmp.path()), 7429).unwrap();
        let path = tmp.path().join("server").join("7429.token");
        assert_eq!(source, TokenSource::Cached(path.clone()));
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&tmp.path().join("server")), 0o700);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), 64);
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert!(first.matches(text.as_bytes()));
        let (second, _) = resolve_token(None, &cfg, Some(tmp.path()), 7429).unwrap();
        assert!(second.matches(text.as_bytes()));
        let names: Vec<_> = std::fs::read_dir(tmp.path().join("server"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["7429.token"], "no temp file is left behind");
    }

    #[cfg(unix)]
    #[test]
    fn token_files_are_per_port() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = ServerConfig::default();
        resolve_token(None, &cfg, Some(tmp.path()), 7429).unwrap();
        let (_, source) = resolve_token(None, &cfg, Some(tmp.path()), 7430).unwrap();
        let server = tmp.path().join("server");
        assert_eq!(source, TokenSource::Cached(server.join("7430.token")));
        let a = std::fs::read_to_string(server.join("7429.token")).unwrap();
        let b = std::fs::read_to_string(server.join("7430.token")).unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn port_zero_writes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg = ServerConfig::default();
        let (a, source) = resolve_token(None, &cfg, Some(tmp.path()), 0).unwrap();
        assert_eq!(source, TokenSource::Ephemeral);
        let (b, _) = resolve_token(None, &cfg, None, 0).unwrap();
        assert!(!a.matches(b.0.as_bytes()));
        assert_eq!(a.0.len(), 64);
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }

    #[test]
    fn no_cache_root_without_env_or_file_is_refused() {
        let e = resolve_token(None, &ServerConfig::default(), None, 7429).unwrap_err();
        assert!(e.to_string().contains("GECKO_SERVER_TOKEN"), "{e}");
        assert!(e.to_string().contains("token_file"), "{e}");
        assert!(matches!(e, RuntimeError::Config { .. }));
    }

    #[test]
    fn relative_cache_root_is_refused() {
        let e = resolve_token(
            None,
            &ServerConfig::default(),
            Some(Path::new("rel/cache")),
            7429,
        )
        .unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("cache_dir"));
    }

    #[test]
    fn a_cache_root_with_a_parent_component_is_refused_before_creating_anything() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("a/../b");
        let e = resolve_token(None, &ServerConfig::default(), Some(&root), 7429).unwrap_err();
        assert!(e.to_string().contains("`..`"), "{e}");
        assert_eq!(config_field(e).as_deref(), Some("cache_dir"));
        assert!(!tmp.path().join("a").exists());
        assert!(!tmp.path().join("b").exists());
    }

    #[cfg(unix)]
    #[test]
    fn a_missing_cache_root_is_created() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("a/b");
        let (token, source) =
            resolve_token(None, &ServerConfig::default(), Some(&root), 7429).unwrap();
        let file = root.join("server/7429.token");
        assert_eq!(source, TokenSource::Cached(file.clone()));
        assert_eq!(mode(&root.join("server")), 0o700);
        assert_eq!(mode(&file), 0o600);
        assert!(token.matches(std::fs::read_to_string(&file).unwrap().as_bytes()));
    }

    #[cfg(unix)]
    #[test]
    fn a_group_writable_cache_root_is_fine() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("cache");
        std::fs::create_dir(&root).unwrap();
        set_mode(&root, 0o775);
        let (_, source) = resolve_token(None, &ServerConfig::default(), Some(&root), 7429).unwrap();
        assert_eq!(source, TokenSource::Cached(root.join("server/7429.token")));
        assert_eq!(mode(&root.join("server")), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn group_writable_server_dir_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let server = tmp.path().join("server");
        std::fs::create_dir(&server).unwrap();
        set_mode(&server, 0o770);
        let e = resolve_token(None, &ServerConfig::default(), Some(tmp.path()), 7429).unwrap_err();
        assert!(
            !e.to_string().contains("770"),
            "the message names mode bits: {e}"
        );
        assert_eq!(config_field(e).as_deref(), Some("cache_dir"));
        assert!(!server.join("7429.token").exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_server_dir_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir(&real).unwrap();
        set_mode(&real, 0o700);
        std::os::unix::fs::symlink(&real, tmp.path().join("server")).unwrap();
        let e = resolve_token(None, &ServerConfig::default(), Some(tmp.path()), 7429).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("cache_dir"));
    }

    #[cfg(unix)]
    #[test]
    fn group_readable_token_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let server = tmp.path().join("server");
        std::fs::create_dir(&server).unwrap();
        set_mode(&server, 0o700);
        let cached = server.join("7429.token");
        private_file(&cached, "cached-secret");
        set_mode(&cached, 0o640);
        let e = resolve_token(None, &ServerConfig::default(), Some(tmp.path()), 7429).unwrap_err();
        assert!(
            !e.to_string().contains("640"),
            "the message names mode bits: {e}"
        );
        assert_eq!(config_field(e).as_deref(), Some("cache_dir"));

        let configured = tmp.path().join("configured");
        private_file(&configured, "file-secret");
        set_mode(&configured, 0o604);
        let e = resolve_token(None, &with_token_file(&configured), None, 7429).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("server.token_file"));
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_token_file_is_refused() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        private_file(&target, "linked-secret");
        let server = tmp.path().join("server");
        std::fs::create_dir(&server).unwrap();
        set_mode(&server, 0o700);
        std::os::unix::fs::symlink(&target, server.join("7429.token")).unwrap();
        let e = resolve_token(None, &ServerConfig::default(), Some(tmp.path()), 7429).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("cache_dir"));

        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let e = resolve_token(None, &with_token_file(&link), None, 7429).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("server.token_file"));
    }

    #[test]
    fn bearer_debug_is_redacted() {
        let token = BearerToken("hunter2".to_string());
        assert_eq!(format!("{token:?}"), "BearerToken(<redacted>)");
        assert_eq!(
            format!("{:?}", Some(&token)),
            "Some(BearerToken(<redacted>))"
        );
    }

    #[test]
    fn bearer_compare_rejects_prefix() {
        let token = BearerToken("abcdef".to_string());
        assert!(token.matches(b"abcdef"));
        assert!(!token.matches(b"abcde"));
        assert!(!token.matches(b"abcdefg"));
        assert!(!token.matches(b""));
        assert!(!token.matches(b"abcdeF"));
    }
}
