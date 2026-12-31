//! The `[server]` table of `gecko.toml`.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use gecko_runtime::RuntimeError;
use gecko_runtime::policy::absolute_required;
use serde::{Deserialize, Serialize};

/// The port the server binds on 127.0.0.1 when neither `--port` nor `[server] port`
/// names one.
pub const DEFAULT_PORT: u16 = 7429;

fn default_port() -> u16 {
    DEFAULT_PORT
}

/// How many playbook runs may execute at once when `[server] max_concurrent_runs` is
/// absent.
pub const DEFAULT_MAX_CONCURRENT_RUNS: usize = 4;

fn default_max_concurrent_runs() -> NonZeroUsize {
    NonZeroUsize::new(DEFAULT_MAX_CONCURRENT_RUNS).expect("the default is non-zero")
}

/// The `[server]` table. Absent means port 7429, no browser origins and no query route.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// The port bound on 127.0.0.1.
    #[serde(default = "default_port")]
    pub port: u16,
    /// An absolute file holding the bearer token.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// The browser origins, each `scheme://host[:port]`, that may call the API.
    #[serde(default)]
    pub allowed_origins: Vec<String>,
    /// Whether the admin TypeQL route is served.
    #[serde(default)]
    pub allow_query: bool,
    /// The absolute directories sync routes may read from; empty disables them.
    #[serde(default)]
    pub allowed_roots: Vec<PathBuf>,
    /// The absolute directories, each inside an allowed one, in which a person may write a
    /// playbook's file through the server; empty disables that.
    #[serde(default)]
    pub editable_roots: Vec<PathBuf>,
    /// How many playbook runs may execute at once.
    #[serde(default = "default_max_concurrent_runs")]
    pub max_concurrent_runs: NonZeroUsize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        ServerConfig {
            port: DEFAULT_PORT,
            token_file: None,
            allowed_origins: Vec::new(),
            allow_query: false,
            allowed_roots: Vec::new(),
            editable_roots: Vec::new(),
            max_concurrent_runs: default_max_concurrent_runs(),
        }
    }
}

impl ServerConfig {
    /// Reads and checks the `[server]` table from the text of a `gecko.toml`; other
    /// tables belong to `GeckoConfig` and are ignored here.
    pub fn parse(toml_text: &str, path: &Path) -> Result<ServerConfig, RuntimeError> {
        let cfg = toml::from_str::<Document>(toml_text)
            .map(|d| d.server)
            .map_err(|e| RuntimeError::Config {
                field: Some("server".to_string()),
                message: format!("Failed to parse {}: {e}", path.display()),
                source: Some(Box::new(e)),
            })?;
        if let Some(file) = &cfg.token_file {
            absolute_required("server.token_file", file)?;
        }
        for root in &cfg.allowed_roots {
            absolute_required("server.allowed_roots", root)?;
        }
        for root in &cfg.editable_roots {
            absolute_required("server.editable_roots", root)?;
        }
        for origin in &cfg.allowed_origins {
            if !is_origin(origin) {
                return Err(RuntimeError::config_message(
                    Some("server.allowed_origins"),
                    format!(
                        "server.allowed_origins entry `{origin}` is not an origin \
                         `scheme://host[:port]` with no path"
                    ),
                ));
            }
            if has_uppercase_scheme_or_host(origin) {
                return Err(RuntimeError::config_message(
                    Some("server.allowed_origins"),
                    format!(
                        "server.allowed_origins entry `{origin}` has an uppercase scheme or \
                         host; browsers send origins in lowercase, so it could never match"
                    ),
                ));
            }
        }
        Ok(cfg)
    }
}

#[derive(Deserialize)]
struct Document {
    #[serde(default)]
    server: ServerConfig,
}

/// Whether the scheme or host of an origin [`is_origin`] admits holds an uppercase
/// ASCII letter; its port, the only other part, is digits.
fn has_uppercase_scheme_or_host(origin: &str) -> bool {
    origin.bytes().any(|b| b.is_ascii_uppercase())
}

/// Whether `text` is `scheme://host[:port]`: a scheme of ASCII letters, digits, `+`,
/// `-` or `.` starting with a letter; a host of visible ASCII other than `/`, `?`,
/// `#`, `@`, `[` and `]` (an IPv6 host in brackets), since a browser sends an
/// internationalized host as punycode; and an optional decimal port.
fn is_origin(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let scheme_ok = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !scheme_ok {
        return false;
    }
    let (host, port) = if let Some(bracketed) = rest.strip_prefix('[') {
        let Some((inner, after)) = bracketed.split_once(']') else {
            return false;
        };
        if inner.is_empty()
            || !inner
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
        {
            return false;
        }
        match after {
            "" => (inner, None),
            _ => match after.strip_prefix(':') {
                Some(port) => (inner, Some(port)),
                None => return false,
            },
        }
    } else {
        match rest.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (rest, None),
        }
    };
    let host_ok = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_graphic() && !matches!(c, '/' | '?' | '#' | '@' | '[' | ']'));
    let port_ok = port.is_none_or(|p| {
        !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
    });
    host_ok && port_ok
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p() -> &'static Path {
        Path::new("gecko.toml")
    }

    fn config_field(e: RuntimeError) -> Option<String> {
        match e {
            RuntimeError::Config { field, .. } => field,
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn config_defaults_when_table_absent() {
        let c = ServerConfig::parse("[typedb]\nendpoint = \"localhost:1729\"\n", p()).unwrap();
        assert_eq!(c.port, 7429);
        assert!(c.token_file.is_none());
        assert!(c.allowed_origins.is_empty());
        assert!(!c.allow_query);
        let c = ServerConfig::parse("[server]\n", p()).unwrap();
        assert_eq!(c.port, 7429);
    }

    #[test]
    fn allowed_roots_default_empty() {
        let c = ServerConfig::parse("[server]\n", p()).unwrap();
        assert!(c.allowed_roots.is_empty());
        assert_eq!(c.max_concurrent_runs.get(), 4);
        let c = ServerConfig::parse(
            "[server]\nallowed_roots = [\"/abs/a\"]\nmax_concurrent_runs = 2\n",
            p(),
        )
        .unwrap();
        assert_eq!(c.allowed_roots, [PathBuf::from("/abs/a")]);
        assert_eq!(c.max_concurrent_runs.get(), 2);
        let e = ServerConfig::parse("[server]\nallowed_roots = [\"rel\"]\n", p()).unwrap_err();
        assert_eq!(config_field(e).as_deref(), Some("server.allowed_roots"));
    }

    #[test]
    fn max_concurrent_runs_zero_is_refused() {
        let e = ServerConfig::parse("[server]\nmax_concurrent_runs = 0\n", p()).unwrap_err();
        assert!(e.to_string().contains("max_concurrent_runs"), "{e}");
        assert_eq!(config_field(e).as_deref(), Some("server"));
    }

    #[test]
    fn config_parses_every_key() {
        let c = ServerConfig::parse(
            "[server]\nport = 8000\ntoken_file = \"/abs/token\"\n\
             allowed_origins = [\"http://localhost:5173\", \"https://[::1]\"]\nallow_query = true\n",
            p(),
        )
        .unwrap();
        assert_eq!(c.port, 8000);
        assert_eq!(c.token_file.as_deref(), Some(Path::new("/abs/token")));
        assert_eq!(
            c.allowed_origins,
            ["http://localhost:5173", "https://[::1]"]
        );
        assert!(c.allow_query);
    }

    #[test]
    fn config_refuses_unknown_key() {
        let e = ServerConfig::parse("[server]\nallow_qurey = true\n", p()).unwrap_err();
        assert!(e.to_string().contains("allow_qurey"), "{e}");
        assert_eq!(config_field(e).as_deref(), Some("server"));
    }

    #[test]
    fn config_refuses_relative_token_file() {
        for rel in ["token", "~/token"] {
            let e = ServerConfig::parse(&format!("[server]\ntoken_file = \"{rel}\"\n"), p())
                .unwrap_err();
            assert_eq!(
                config_field(e).as_deref(),
                Some("server.token_file"),
                "{rel}"
            );
        }
    }

    #[test]
    fn config_refuses_uppercase_origin() {
        for bad in [
            "HTTP://localhost",
            "http://LocalHost:5173",
            "Https://studio.example",
            "http://[::FFFF:7f00:1]",
        ] {
            let e = ServerConfig::parse(&format!("[server]\nallowed_origins = [\"{bad}\"]\n"), p())
                .unwrap_err();
            assert!(e.to_string().contains("lowercase"), "{bad}: {e}");
            assert_eq!(
                config_field(e).as_deref(),
                Some("server.allowed_origins"),
                "{bad}"
            );
        }
    }

    #[test]
    fn config_refuses_origin_with_path() {
        for bad in [
            "http://localhost:5173/",
            "http://localhost:5173/app",
            "http://localhost?x=1",
            "http://localhost#f",
            "localhost:5173",
            "://localhost",
            "http://",
            "http://localhost:",
            "http://localhost:99999",
            "http://localhost:51a",
            "http://user@localhost",
            "http://local host",
            "http://[::1",
            "http://[::1]x",
            "http://café:5173",
            "http://host]",
            "http://ho[st",
            "*",
        ] {
            let e = ServerConfig::parse(&format!("[server]\nallowed_origins = [\"{bad}\"]\n"), p())
                .unwrap_err();
            assert_eq!(
                config_field(e).as_deref(),
                Some("server.allowed_origins"),
                "{bad}"
            );
        }
        for good in [
            "http://localhost",
            "http://127.0.0.1:5173",
            "https://studio.example",
            "http://[::1]:5173",
        ] {
            ServerConfig::parse(&format!("[server]\nallowed_origins = [\"{good}\"]\n"), p())
                .unwrap_or_else(|e| panic!("{good}: {e}"));
        }
    }

    /// The grammar `is_origin` states, plus the `u16` port its code also needs:
    /// uppercase and a leading-zero port are accepted, any path or query is not.
    /// Every combination of the parts is tried.
    #[test]
    fn is_origin_matches_its_grammar() {
        let schemes = [
            ("http", true),
            ("https", true),
            ("HTTP", true),
            ("a+b-c.d", true),
            ("1http", false),
            ("", false),
            ("ht tp", false),
        ];
        let hosts = [
            ("localhost", true),
            ("127.0.0.1", true),
            ("[::1]", true),
            ("[0:0::1]", true),
            ("EXAMPLE.com", true),
            ("[g::1]", false),
            ("", false),
            ("a b", false),
            ("a@b", false),
            ("[]", false),
            ("[::1", false),
            ("é.com", false),
        ];
        let ports = [
            (None, true),
            (Some("7429"), true),
            (Some("07429"), true),
            (Some("65535"), true),
            (Some("65536"), false),
            (Some("99999"), false),
            (Some("x"), false),
            (Some(""), false),
        ];
        let suffixes = [("", true), ("/", false), ("/path", false), ("?q", false)];
        for (scheme, scheme_ok) in schemes {
            for (host, host_ok) in hosts {
                for (port, port_ok) in ports {
                    for (suffix, suffix_ok) in suffixes {
                        let text = match port {
                            Some(p) => format!("{scheme}://{host}:{p}{suffix}"),
                            None => format!("{scheme}://{host}{suffix}"),
                        };
                        let want = scheme_ok && host_ok && port_ok && suffix_ok;
                        assert_eq!(is_origin(&text), want, "{text:?}");
                    }
                }
            }
        }
    }
}
