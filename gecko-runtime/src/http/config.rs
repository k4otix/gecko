//! The `[connection.<name>]` tables: the addresses the owner lets playbooks use.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use gecko_extension_api::is_scope_part;
use serde::{Deserialize, Serialize};
use ureq::http::{HeaderName, HeaderValue};
use url::Url;

use crate::config::PathEnv;

use super::approvals::Approvals;
use super::credentials::Credentials;
use super::decision::Network;
use super::origin::Origin;

/// The longest `timeout_secs`, which is also the longest a run lasts.
const MAX_TIMEOUT_SECS: u64 = 600;

/// The headers neither file may give: those the client or the playbook sets, and those that
/// say how the message is sent.
const RESERVED_HEADERS: [&str; 13] = [
    "accept",
    "accept-encoding",
    "connection",
    "content-length",
    "content-type",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// A header from one of the two files. The reason never quotes the value.
pub(crate) fn header(name: &str, value: &str) -> Result<(HeaderName, HeaderValue), &'static str> {
    let name =
        HeaderName::from_bytes(name.as_bytes()).map_err(|_| "is not the name of a header")?;
    if RESERVED_HEADERS.contains(&name.as_str()) {
        return Err("is a header that cannot be set here");
    }
    if value.is_empty() || !value.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return Err("has a value that is empty or holds a character outside visible ASCII");
    }
    let value = HeaderValue::from_str(value).map_err(|_| "has a value no header can carry")?;
    Ok((name, value))
}

/// A method a connection can allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
}

impl HttpMethod {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
        }
    }
}

/// One `[connection.<name>]` table as it is written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionTable {
    #[serde(default)]
    description: Option<String>,
    url: String,
    #[serde(default = "default_methods")]
    methods: BTreeSet<HttpMethod>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    evidence: bool,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
    #[serde(default)]
    allow_http: bool,
}

fn default_methods() -> BTreeSet<HttpMethod> {
    BTreeSet::from([HttpMethod::Get])
}

fn default_timeout_secs() -> u64 {
    30
}

/// A connection that can be used.
#[derive(Debug, Clone)]
pub(crate) struct Connection {
    pub(crate) name: String,
    pub(crate) description: Option<String>,
    /// The address every request stays under. Its path ends in `/`.
    pub(crate) url: Url,
    pub(crate) origin: Origin,
    pub(crate) methods: BTreeSet<HttpMethod>,
    /// The fixed headers and the keys, the latter marked sensitive.
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
    /// The fixed headers, by name in lower case, for a person to see. They hold no secret.
    pub(crate) fixed_headers: BTreeMap<String, String>,
    /// Whether a key is set for the origin.
    pub(crate) has_key: bool,
    /// Whether an answer is a fact from a tool, which a belief can cite.
    pub(crate) evidence: bool,
    pub(crate) timeout: Duration,
}

impl Connection {
    fn new(name: &str, table: ConnectionTable, credentials: &Credentials) -> Result<Self, String> {
        let mut url = Url::parse(&table.url).map_err(|e| format!("`url` is no address: {e}"))?;
        let origin = Origin::of(&url).map_err(|why| format!("`url` {why}"))?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err("`url` holds a query or a fragment".to_string());
        }
        if !url.path().ends_with('/') {
            url.set_path(&format!("{}/", url.path()));
        }
        if !origin.is_https() && !origin.names_loopback() && !table.allow_http {
            return Err(
                "`url` is `http` to another computer, which sends the key and the data \
                 readable; use `https`, or set `allow_http = true`"
                    .to_string(),
            );
        }
        if table.methods.is_empty() {
            return Err("`methods` is empty".to_string());
        }
        if !(1..=MAX_TIMEOUT_SECS).contains(&table.timeout_secs) {
            return Err(format!(
                "`timeout_secs` must be from 1 to {MAX_TIMEOUT_SECS}"
            ));
        }
        let keys = credentials.for_origin(&origin);
        let mut headers: Vec<(HeaderName, HeaderValue)> = Vec::new();
        for (key, value) in &table.headers {
            let (key, value) =
                header(key, value).map_err(|why| format!("`headers`: `{key}` {why}"))?;
            if headers.iter().chain(keys).any(|(known, _)| *known == key) {
                return Err(format!(
                    "`headers`: `{key}` is given twice, here or in the credentials"
                ));
            }
            headers.push((key, value));
        }
        let fixed_headers = headers
            .iter()
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_string())))
            .collect();
        headers.extend_from_slice(keys);
        Ok(Connection {
            name: name.to_string(),
            description: table.description.filter(|d| !d.trim().is_empty()),
            url,
            origin,
            methods: table.methods,
            headers,
            fixed_headers,
            has_key: !keys.is_empty(),
            evidence: table.evidence,
            timeout: Duration::from_secs(table.timeout_secs),
        })
    }
}

/// The connections as the files have them now, by name: each one, or why it cannot be used.
#[derive(Debug, Clone, Default)]
pub(crate) struct Connections {
    by_name: BTreeMap<String, Result<Connection, String>>,
    /// Why nothing at all can be known of them.
    unreadable: Option<String>,
}

/// What is known of one connection.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Found<'a> {
    Ready(&'a Connection),
    /// It cannot be used. [`Connections::problems`] says why.
    NotReady,
    Missing,
}

impl Connections {
    pub(crate) fn parse(config: &str, credentials: &Result<Credentials, String>) -> Connections {
        let unreadable = |why: String| Connections {
            by_name: BTreeMap::new(),
            unreadable: Some(why),
        };
        let table: toml::Table = match toml::from_str(config) {
            Ok(table) => table,
            Err(e) => return unreadable(format!("gecko.toml is not valid TOML: {e}")),
        };
        let tables = match table.get("connection") {
            None => return Connections::default(),
            Some(toml::Value::Table(tables)) => tables,
            Some(_) => return unreadable("`connection` in gecko.toml is not a table".to_string()),
        };
        let none = Credentials::default();
        let by_name = tables.iter().map(|(name, value)| {
            let connection = if !is_scope_part(name) || name.contains('.') {
                Err("its name is empty, or holds a `:`, a `.` or a space".to_string())
            } else {
                let table: Result<ConnectionTable, _> = value.clone().try_into();
                table
                    .map_err(|e| e.message().to_string())
                    .and_then(|table| {
                        Connection::new(name, table, credentials.as_ref().unwrap_or(&none))
                    })
            };
            // Without its key a request would go out as somebody else's, or as nobody's.
            let connection = connection.and_then(|c| match credentials {
                Err(why) if !c.origin.names_loopback() => Err(why.clone()),
                _ => Ok(c),
            });
            (name.clone(), connection)
        });
        Connections {
            by_name: by_name.collect(),
            unreadable: None,
        }
    }

    pub(crate) fn find(&self, name: &str) -> Found<'_> {
        if self.unreadable.is_some() {
            return Found::NotReady;
        }
        match self.by_name.get(name) {
            Some(Ok(connection)) => Found::Ready(connection),
            Some(Err(_)) => Found::NotReady,
            None => Found::Missing,
        }
    }

    /// Each connection that can be used, by name.
    pub(crate) fn ready(&self) -> impl Iterator<Item = &Connection> {
        self.by_name.values().filter_map(|c| c.as_ref().ok())
    }

    /// Each connection that cannot be used, and why, in words for the log.
    pub(crate) fn problems(&self) -> Vec<String> {
        let each = self.by_name.iter().filter_map(|(name, connection)| {
            let why = connection.as_ref().err()?;
            Some(format!("connection `{name}`: {why}"))
        });
        self.unreadable.iter().cloned().chain(each).collect()
    }
}

/// Where the connections, their keys and the approvals are read from, each time they are
/// needed.
#[derive(Debug, Clone, Default)]
pub enum ConnectionSource {
    /// There are none.
    #[default]
    None,
    /// The `[connection.<name>]` tables of a `gecko.toml`, and the private files of a
    /// config directory.
    Files {
        /// The absolute path of `gecko.toml`.
        config: PathBuf,
        /// The config directory, or why none resolves.
        dir: Result<PathBuf, String>,
    },
}

impl ConnectionSource {
    /// The connections of the `gecko.toml` at `config`, with the credentials and approvals
    /// of the config directory that `env` names. A relative path is made absolute now, so
    /// that a later read finds the same file.
    pub fn files(config: &Path, env: &PathEnv) -> std::io::Result<Self> {
        Ok(ConnectionSource::Files {
            config: std::path::absolute(config)?,
            dir: env.config_dir(),
        })
    }

    /// Reads everything as it is now. Does file I/O, so async callers run it off the async
    /// workers.
    pub(crate) fn load(&self) -> Network {
        let ConnectionSource::Files { config, dir } = self else {
            return Network {
                connections: Connections::default(),
                approvals: Ok(Approvals::default()),
            };
        };
        let credentials = dir.clone().and_then(|dir| Credentials::read(&dir));
        let connections = match std::fs::read_to_string(config) {
            Ok(text) => Connections::parse(&text, &credentials),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Connections::default(),
            Err(e) => Connections {
                by_name: BTreeMap::new(),
                unreadable: Some(format!("`{}` cannot be read: {e}", config.display())),
            },
        };
        Network {
            connections,
            approvals: dir.clone().and_then(|dir| Approvals::read(&dir)),
        }
    }

    /// The directory that holds the approvals.
    pub(crate) fn dir(&self) -> Result<&Path, String> {
        match self {
            ConnectionSource::None => Err("this host reads no connections".to_string()),
            ConnectionSource::Files { dir, .. } => dir.as_deref().map_err(Clone::clone),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn parse(config: &str) -> Connections {
        Connections::parse(config, &Ok(Credentials::default()))
    }

    fn ready<'a>(connections: &'a Connections, name: &str) -> &'a Connection {
        match connections.find(name) {
            Found::Ready(connection) => connection,
            other => panic!("{name}: {other:?}"),
        }
    }

    const TWO: &str = r#"
[typedb]
endpoint = "localhost:1729"

[connection.virustotal]
description = "File reputation"
url = "https://www.virustotal.com/api/v3"
headers = { x-tool = "gecko" }
evidence = true

[connection.model]
url = "http://127.0.0.1:11434/v1/"
methods = ["POST", "GET"]
timeout_secs = 300
"#;

    /// catches: a default that allows more than the owner wrote.
    #[test]
    fn a_connection_is_read_with_its_defaults() {
        let connections = parse(TWO);
        let vt = ready(&connections, "virustotal");
        assert_eq!(vt.url.as_str(), "https://www.virustotal.com/api/v3/");
        assert_eq!(vt.methods, BTreeSet::from([HttpMethod::Get]));
        assert_eq!((vt.evidence, vt.has_key), (true, false));
        assert_eq!(vt.timeout, Duration::from_secs(30));
        let model = ready(&connections, "model");
        assert_eq!(model.methods.len(), 2);
        assert!(!model.evidence);
        assert!(matches!(connections.find("other"), Found::Missing));
    }

    /// catches: a table with a mistake used as if it had none, or one that takes the other
    /// connections with it.
    #[test]
    fn a_mistake_makes_its_own_connection_unusable() {
        for (table, why) in [
            ("url = \"ftp://a.com\"", "neither"),
            ("url = \"a.com\"", "no address"),
            ("url = \"https://me:pw@a.com\"", "user name"),
            ("url = \"https://a.com/?key=1\"", "query"),
            ("url = \"https://a.com/#x\"", "fragment"),
            ("url = \"http://a.com\"", "allow_http"),
            ("url = \"http://[::ffff:127.0.0.1]/\"", "allow_http"),
            ("url = \"https://a.com\"\nmethods = [\"DELETE\"]", "DELETE"),
            ("url = \"https://a.com\"\nmethods = []", "`methods`"),
            (
                "url = \"https://a.com\"\ntimeout_secs = 601",
                "`timeout_secs`",
            ),
            ("url = \"https://a.com\"\nevidense = true", "evidense"),
            (
                "url = \"https://a.com\"\nheaders = { Host = \"b.com\" }",
                "`Host`",
            ),
            (
                "url = \"https://a.com\"\nheaders = { x = \"a\\r\\nb\" }",
                "`x`",
            ),
            ("methods = [\"GET\"]", "url"),
        ] {
            let connections = parse(&format!(
                "[connection.bad]\n{table}\n[connection.good]\nurl = \"https://b.com\"\n"
            ));
            assert!(
                matches!(connections.find("bad"), Found::NotReady),
                "{table}"
            );
            let problems = connections.problems();
            assert_eq!(problems.len(), 1, "{problems:?}");
            assert!(problems[0].contains(why), "{table}: {problems:?}");
            ready(&connections, "good");
        }
        for name in ["\"a.b\"", "\"a:b\"", "\"a b\"", "\"\""] {
            let connections = parse(&format!("[connection.{name}]\nurl = \"https://b.com\"\n"));
            assert_eq!(connections.problems().len(), 1, "{name}");
        }
        assert!(matches!(
            parse("[connection.a\n").find("a"),
            Found::NotReady
        ));
    }

    /// catches: a connection used without its key because the credentials were refused; a
    /// local model stopped by the same.
    #[test]
    fn refused_credentials_stop_every_connection_but_a_local_one() {
        let connections = Connections::parse(TWO, &Err("refused".to_string()));
        assert!(matches!(connections.find("virustotal"), Found::NotReady));
        ready(&connections, "model");
    }

    /// catches: a key left out, or one that `gecko.toml` replaces.
    #[test]
    fn a_connection_carries_the_key_of_its_origin() {
        let dir = tempfile::tempdir().unwrap();
        let (config, file) = (
            dir.path().join("gecko.toml"),
            dir.path().join(crate::http::credentials::CREDENTIALS_FILE),
        );
        std::fs::write(&config, TWO).unwrap();
        crate::private_file::create_private_file(
            &file,
            b"[\"www.virustotal.com\"]\nx-apikey = \"k\"\n",
        )
        .unwrap();
        let source = ConnectionSource::Files {
            config: config.clone(),
            dir: Ok(dir.path().to_path_buf()),
        };
        let connections = source.load().connections;
        let vt = ready(&connections, "virustotal");
        assert!(vt.has_key);
        assert!(vt.headers.iter().any(|(n, v)| n == "x-apikey" && v == "k"));
        assert!(!ready(&connections, "model").has_key);

        std::fs::write(&config, TWO.replace("x-tool", "x-apikey")).unwrap();
        let connections = source.load().connections;
        assert!(matches!(connections.find("virustotal"), Found::NotReady));
        assert!(connections.problems()[0].contains("twice"));
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(256))]

        /// catches: a file read while it is half written that allows more than the whole one.
        /// The review covers `url`, `methods`, `headers` and `evidence`, so a narrower one is
        /// only off.
        #[test]
        fn no_prefix_of_the_file_widens_a_connection(cut in 0..TWO.len()) {
            let whole = parse(TWO);
            let part = parse(&TWO[..cut]);
            for name in ["virustotal", "model"] {
                if let Found::Ready(part) = part.find(name) {
                    let whole = ready(&whole, name);
                    prop_assert!(whole.methods.is_superset(&part.methods));
                    prop_assert!(whole.evidence || !part.evidence);
                    prop_assert_eq!(&whole.origin, &part.origin);
                }
            }
        }
    }
}
