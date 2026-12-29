//! What a playbook asks of a connection, made into a request that cannot leave it.

use serde::Deserialize;
use serde_json::{Map, Value};
use ureq::http::{HeaderName, HeaderValue, Uri, header};

use super::config::{Connection, HttpMethod};

/// The longest body a request sends, in bytes.
pub(crate) const MAX_REQUEST_LEN: usize = 1024 * 1024;
/// The longest address a request has, in bytes.
const MAX_URL_LEN: usize = 8 * 1024;

/// The arguments of a call, as the guest gives them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    #[serde(default)]
    method: Option<HttpMethod>,
    #[serde(default)]
    path: Option<PathArg>,
    #[serde(default)]
    query: Map<String, Value>,
    #[serde(default)]
    headers: Map<String, Value>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    json: Option<Value>,
}

/// A path as text, cut at each `/`, or as its parts, which may hold a `/` themselves.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PathArg {
    Text(String),
    Parts(Vec<String>),
}

/// A request that is ready to send.
#[derive(Debug)]
pub(crate) struct Prepared {
    pub(crate) method: HttpMethod,
    pub(crate) uri: Uri,
    pub(crate) headers: Vec<(HeaderName, HeaderValue)>,
    pub(crate) body: Option<Vec<u8>>,
}

/// Builds the request that `args` describe on `connection`, or says what is wrong with them.
pub(crate) fn prepare(connection: &Connection, args: &Value) -> Result<Prepared, String> {
    let call = Call::deserialize(args).map_err(|e| format!("invalid request: {e}"))?;
    let method = call.method.unwrap_or(HttpMethod::Get);
    if !connection.methods.contains(&method) {
        return Err(format!(
            "the connection `{}` does not allow {}",
            connection.name,
            method.as_str()
        ));
    }
    let mut headers = guest_headers(&call.headers)?;
    let body = match (call.body, call.json) {
        (Some(_), Some(_)) => return Err("give `body` or `json`, not both".to_string()),
        (Some(text), None) => Some(text.into_bytes()),
        (None, Some(json)) => {
            if !headers.iter().any(|(name, _)| name == header::CONTENT_TYPE) {
                let json = HeaderValue::from_static("application/json");
                headers.push((header::CONTENT_TYPE, json));
            }
            Some(json.to_string().into_bytes())
        }
        (None, None) => None,
    };
    if method == HttpMethod::Get && body.is_some() {
        return Err("a GET has no body".to_string());
    }
    if body.as_ref().is_some_and(|b| b.len() > MAX_REQUEST_LEN) {
        return Err("the request body is over 1 MiB".to_string());
    }
    let uri = address(connection, call.path, &call.query)?;
    headers.extend(connection.headers.iter().cloned());
    Ok(Prepared {
        method,
        uri,
        headers,
        body,
    })
}

/// The two headers a playbook may set.
fn guest_headers(headers: &Map<String, Value>) -> Result<Vec<(HeaderName, HeaderValue)>, String> {
    let mut out: Vec<(HeaderName, HeaderValue)> = Vec::new();
    for (name, value) in headers {
        let known = [header::ACCEPT, header::CONTENT_TYPE]
            .into_iter()
            .find(|known| name.eq_ignore_ascii_case(known.as_str()))
            .ok_or_else(|| {
                format!("a playbook sets only `accept` and `content-type`, not `{name}`")
            })?;
        let value = value
            .as_str()
            .and_then(|v| HeaderValue::from_str(v).ok())
            .ok_or_else(|| format!("the header `{known}` has a value no header can carry"))?;
        if out.iter().any(|(name, _)| *name == known) {
            return Err(format!("the header `{known}` is given twice"));
        }
        out.push((known, value));
    }
    Ok(out)
}

/// The connection's `url` with `path` added part by part, each encoded, and `query`. Joined
/// as text, a path such as `@evil.example/x` would name another host.
fn address(
    connection: &Connection,
    path: Option<PathArg>,
    query: &Map<String, Value>,
) -> Result<Uri, String> {
    let parts: Vec<String> = match path {
        None => Vec::new(),
        Some(PathArg::Text(text)) => {
            if text.starts_with('/') || text.contains(['\\', '?', '#']) {
                return Err(
                    "`path` is relative to the connection's address: no leading `/`, and no \
                     `\\`, `?` or `#` (give `query` apart)"
                        .to_string(),
                );
            }
            text.split('/').map(str::to_string).collect()
        }
        Some(PathArg::Parts(parts)) => parts,
    };
    // A server may decode a part once more than it should, so a `..` inside one counts.
    let climbs = |part: &str| part.split(['/', '\\']).any(|p| p == ".." || p == ".");
    if parts.iter().any(|part| climbs(part)) {
        return Err("`path` holds a `.` or `..` part".to_string());
    }
    let mut url = connection.url.clone();
    if parts.iter().any(|part| !part.is_empty()) {
        url.path_segments_mut()
            .map_err(|()| "the connection's address has no path".to_string())?
            .pop_if_empty()
            .extend(&parts);
    }
    for (key, value) in query {
        let values = match value {
            Value::Array(values) => values.iter().collect(),
            one => vec![one],
        };
        for value in values {
            let text = match value {
                Value::String(text) => text.clone(),
                Value::Number(_) | Value::Bool(_) => value.to_string(),
                _ => {
                    return Err(format!(
                        "`query.{key}` is not a text, a number, a boolean or a list of these"
                    ));
                }
            };
            url.query_pairs_mut().append_pair(key, &text);
        }
    }
    if url.as_str().len() > MAX_URL_LEN {
        return Err("the request's address is over 8 KiB".to_string());
    }
    // The rules above are meant to make this impossible; the key must not depend on them.
    // It is asked of what the client is given, which another parser reads.
    let leaves = || "the request would leave the connection's address".to_string();
    let uri: Uri = url.as_str().parse().map_err(|_| leaves())?;
    if stays(connection, &uri) {
        Ok(uri)
    } else {
        Err(leaves())
    }
}

/// Whether `uri` is at the connection's origin, under its path.
fn stays(connection: &Connection, uri: &Uri) -> bool {
    let base = &connection.url;
    let https = uri.scheme_str() == Some("https");
    uri.scheme_str() == Some(base.scheme())
        && uri.host() == base.host_str()
        && uri.port_u16().unwrap_or(if https { 443 } else { 80 }) == connection.origin.port()
        && uri.authority().is_some_and(|a| !a.as_str().contains('@'))
        && uri.path().starts_with(base.path())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::json;
    use url::Url;

    use super::*;
    use crate::http::origin::Origin;
    use crate::http::tests::connection;

    fn url(base: &str, args: Value) -> Result<String, String> {
        prepare(&connection(base, "methods = [\"GET\", \"POST\"]"), &args)
            .map(|p| p.uri.to_string())
    }

    /// catches: a path put together wrongly, or encoded twice or not at all.
    #[test]
    fn a_path_is_added_to_the_connections_address() {
        for (base, args, want) in [
            ("https://a.com/v1", json!({}), "https://a.com/v1/"),
            (
                "https://a.com/v1/",
                json!({ "path": "files/x" }),
                "https://a.com/v1/files/x",
            ),
            (
                "https://a.com",
                json!({ "path": "files/" }),
                "https://a.com/files/",
            ),
            (
                "https://a.com",
                json!({ "path": "a b/ü%" }),
                "https://a.com/a%20b/%C3%BC%25",
            ),
            (
                "https://a.com/v4",
                json!({ "path": ["projects", "me/repo", "x?y#z"] }),
                "https://a.com/v4/projects/me%2Frepo/x%3Fy%23z",
            ),
            (
                "https://a.com",
                json!({ "path": "s", "query": { "q": "a&b=c", "n": 2, "t": ["x", true] } }),
                "https://a.com/s?q=a%26b%3Dc&n=2&t=x&t=true",
            ),
        ] {
            let mut sorted = url(base, args.clone()).unwrap();
            // The order of a JSON object's keys is not the guest's.
            if args.get("query").is_some() {
                let (path, query) = sorted.split_once('?').unwrap();
                let mut pairs: Vec<&str> = query.split('&').collect();
                pairs.sort_by_key(|p| "qnt".find(&p[..1]));
                sorted = format!("{path}?{}", pairs.join("&"));
            }
            assert_eq!(sorted, want);
        }
    }

    /// catches: a path that names another host, port or part of the server.
    #[test]
    fn a_path_cannot_leave_the_connection() {
        for path in [
            "/etc",
            "//evil.com/x",
            "..",
            "a/../../x",
            "a/..",
            ".",
            "a\\..\\x",
            "x?key=1",
            "x#y",
        ] {
            assert!(
                url("https://a.com/v1", json!({ "path": path })).is_err(),
                "{path}"
            );
        }
        for parts in [json!([".."]), json!(["a/../.."]), json!(["..\\x"])] {
            assert!(
                url("https://a.com/v1", json!({ "path": parts })).is_err(),
                "{parts}"
            );
        }
        // Harmless as a part of the path, though it looks like a host.
        for path in [
            "@evil.example/x",
            ".evil.example/x",
            ":8443/x",
            "https://evil.example/x",
        ] {
            let got = url("https://a.com", json!({ "path": path })).unwrap();
            assert!(got.starts_with("https://a.com/"), "{path}: {got}");
        }
    }

    /// catches: a playbook that replaces the key or the host, or sends what the owner did not
    /// allow.
    #[test]
    fn only_what_a_playbook_may_set_is_taken() {
        let get = connection("https://a.com", "headers = { x-tool = \"t\" }");
        for (args, why) in [
            (json!({ "method": "POST" }), "does not allow POST"),
            (json!({ "method": "DELETE" }), "invalid request"),
            (
                json!({ "headers": { "Authorization": "x" } }),
                "`Authorization`",
            ),
            (json!({ "headers": { "x-tool": "x" } }), "`x-tool`"),
            (json!({ "headers": { "accept": "a\r\nx: y" } }), "`accept`"),
            (
                json!({ "headers": { "accept": "a", "Accept": "b" } }),
                "twice",
            ),
            (json!({ "body": "x" }), "no body"),
            (json!({ "url": "https://evil.com" }), "invalid request"),
            (json!({ "query": { "a": { "b": 1 } } }), "`query.a`"),
        ] {
            let error = prepare(&get, &args).expect_err("refused");
            assert!(error.contains(why), "{args}: {error}");
        }
        let post = connection("https://a.com", "methods = [\"POST\"]");
        let both = json!({ "method": "POST", "body": "x", "json": 1 });
        assert!(prepare(&post, &both).unwrap_err().contains("not both"));
        let sent = prepare(&post, &json!({ "method": "POST", "json": { "a": 1 } })).unwrap();
        assert_eq!(sent.body.as_deref(), Some(&b"{\"a\":1}"[..]));
        assert_eq!(sent.headers[0].1, "application/json");
        let long = "x".repeat(MAX_REQUEST_LEN);
        for (body, sent) in [(long.clone(), true), (long + "x", false)] {
            let args = json!({ "method": "POST", "body": body });
            assert_eq!(prepare(&post, &args).is_ok(), sent);
        }
    }

    proptest! {
        #![proptest_config(crate::prop::prop_config(2000))]

        /// catches: any path or query that takes the key elsewhere.
        #[test]
        fn nothing_a_playbook_gives_leaves_the_connection(
            base in prop::sample::select(vec![
                "https://api.example.com", "https://api.example.com/", "https://a.com:8443/v1",
                "https://a.com/v1/", "http://127.0.0.1:11434/a/b", "https://[2001:db8::1]/x",
            ]),
            text in "[a-z@:/.%\\\\?#&= \\-\u{ff0f}\u{2025}0-9]{0,24}",
            parts in prop::collection::vec("[a-z@:/.%\\\\?#2eEfF ]{0,8}", 0..4),
            as_parts in any::<bool>(),
            query in "\\PC{0,12}",
        ) {
            let connection = connection(base, "");
            let path = if as_parts { json!(parts) } else { json!(text) };
            let args = json!({ "path": path, "query": { query.clone(): query } });
            if let Ok(prepared) = prepare(&connection, &args) {
                prop_assert!(stays(&connection, &prepared.uri), "{}", prepared.uri);
                // And as a server that reads it once more would.
                let sent = Url::parse(&prepared.uri.to_string()).unwrap();
                prop_assert_eq!(Origin::of(&sent).unwrap(), connection.origin);
                prop_assert!(sent.path().starts_with(connection.url.path()), "{}", sent);
                let decoded = sent.path().replace("%2F", "/").replace("%2E", ".").replace("%5C", "/");
                prop_assert!(!decoded.split('/').any(|p| p == ".."), "{}", sent);
            }
        }
    }
}
