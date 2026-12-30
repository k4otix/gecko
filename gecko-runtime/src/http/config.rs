//! The `[connection.<name>]` tables: the addresses the owner lets playbooks use.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use ureq::http::{HeaderName, HeaderValue};
use url::Url;

use crate::owner::named::{Kind, Named};

use super::credentials::Credentials;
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

impl Kind for Connection {
    const KIND: &'static str = "connection";
}

/// The connections as the files have them now.
pub(crate) type Connections = Named<Connection>;

impl Connections {
    /// The connections of `config` that `wanted` asks for by name.
    pub(crate) fn parse(
        config: &str,
        credentials: &Result<Credentials, String>,
        wanted: impl Fn(&str) -> bool,
    ) -> Connections {
        let none = Credentials::default();
        Named::from_config(config, wanted, |name, table: ConnectionTable| {
            let known = credentials.as_ref().unwrap_or(&none);
            let connection = Connection::new(name, table, known)?;
            match credentials {
                // Without its key a request would go out as somebody else's, or as nobody's.
                Err(why) if !connection.origin.names_loopback() => Err(why.clone()),
                _ => Ok(connection),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner::named::Found;
    use crate::owner::source::OwnerFiles;

    fn parse(config: &str) -> Connections {
        Connections::parse(config, &Ok(Credentials::default()), |_| true)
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
        let connections = Connections::parse(TWO, &Err("refused".to_string()), |_| true);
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
        let source = OwnerFiles::Files {
            config: config.clone(),
            dir: Ok(dir.path().to_path_buf()),
        };
        let connections = source.load(None, |_| true).connections;
        let vt = ready(&connections, "virustotal");
        assert!(vt.has_key);
        assert!(vt.headers.iter().any(|(n, v)| n == "x-apikey" && v == "k"));
        assert!(!ready(&connections, "model").has_key);

        std::fs::write(&config, TWO.replace("x-tool", "x-apikey")).unwrap();
        let connections = source.load(None, |_| true).connections;
        assert!(matches!(connections.find("virustotal"), Found::NotReady));
        assert!(connections.problems()[0].contains("twice"));
    }
}
