//! Sends one request, once.

use std::error::Error as _;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use serde_json::{Map, Value, json};
use ureq::http::{HeaderMap, Uri};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{
    ConnectionDetails, Connector, DefaultConnector, NextTimeout, Transport,
};
use ureq::{Agent, Proxy, config::Config};

use super::address::Judge;
use super::request::Prepared;

/// The longest answer read, in bytes, after it is unpacked.
pub(crate) const MAX_ANSWER_LEN: u64 = 4 * 1024 * 1024;

/// The headers of an answer that a playbook sees.
const ANSWER_HEADERS: [&str; 4] = ["content-type", "link", "location", "retry-after"];

/// An answer, whatever its status.
#[derive(Debug, PartialEq)]
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) headers: Map<String, Value>,
    pub(crate) body: String,
}

impl Answer {
    pub(crate) fn into_json(self) -> Value {
        json!({ "status": self.status, "headers": self.headers, "body": self.body })
    }
}

/// Why there is no answer to give.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum SendError {
    /// Nothing reached the server.
    NotSent(String),
    /// The server may have received the request, and done what it asks.
    MaybeSent(String),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SendError::NotSent(why) => write!(f, "the request was not sent: {why}"),
            SendError::MaybeSent(why) => {
                write!(f, "no answer: {why}; the request may have been carried out")
            }
        }
    }
}

/// An address that no request may go to.
#[derive(Debug, thiserror::Error)]
#[error("the host leads to {0}")]
struct RefusedAddress(&'static str);

/// Resolves as ureq does, and gives only addresses the judge allows.
#[derive(Debug)]
struct JudgingResolver {
    inner: DefaultResolver,
    judge: Judge,
}

impl Resolver for JudgingResolver {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, ureq::Error> {
        let resolved = self.inner.resolve(uri, config, timeout)?;
        // The owner's proxy is asked for here too. It is where they said it is.
        if config.proxy().is_some_and(|proxy| proxy.uri() == uri) {
            return Ok(resolved);
        }
        let mut allowed = self.empty();
        let mut refusal = "no address";
        for addr in resolved.iter() {
            match self.judge.check(*addr) {
                Ok(()) => allowed.push(*addr),
                Err(why) => refusal = why,
            }
        }
        if allowed.is_empty() {
            return Err(ureq::Error::Other(Box::new(RefusedAddress(refusal))));
        }
        Ok(allowed)
    }
}

/// The last link of the way to a server: notes that there is one, TLS and all. Until then
/// nothing of the request has left; ureq's own error does not say which side it was on.
#[derive(Debug)]
struct NoteReached {
    reached: Arc<AtomicBool>,
    proxy: Option<Uri>,
}

impl<In: Transport> Connector<In> for NoteReached {
    type Out = In;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<In>, ureq::Error> {
        // The way to the proxy goes through here first, and is not yet one to the server.
        if chained.is_some() && self.proxy.as_ref() != Some(details.uri) {
            self.reached.store(true, Ordering::Relaxed);
        }
        Ok(chained)
    }
}

/// Sends `request` and reads its answer, within `timeout` in all. It is never sent again, a
/// redirect is an answer like any other, and no connection is kept for a later request.
pub(crate) fn send(
    request: &Prepared,
    judge: Judge,
    timeout: Duration,
) -> Result<Answer, SendError> {
    send_through(request, judge, timeout, Proxy::try_from_env())
}

/// [`send`], by way of `proxy`, but for a request to this computer, which ureq would send
/// through it too.
fn send_through(
    request: &Prepared,
    judge: Judge,
    timeout: Duration,
    proxy: Option<Proxy>,
) -> Result<Answer, SendError> {
    let proxy = proxy.filter(|_| !judge.names_loopback);
    let not_sent = |why: &str| SendError::NotSent(why.to_string());
    let reached = Arc::new(AtomicBool::new(false));
    let connector = DefaultConnector::default().chain(NoteReached {
        reached: Arc::clone(&reached),
        proxy: proxy.as_ref().map(|proxy| proxy.uri().clone()),
    });
    let config = Agent::config_builder()
        .http_status_as_error(false)
        .https_only(request.uri.scheme_str() == Some("https"))
        .max_redirects(0)
        .max_idle_connections(0)
        .proxy(proxy)
        .user_agent("gecko")
        .timeout_global(Some(timeout))
        .build();
    let resolver = JudgingResolver {
        inner: DefaultResolver::default(),
        judge,
    };
    let agent = Agent::with_parts(config, connector, resolver);

    let mut builder = ureq::http::Request::builder()
        .method(request.method.as_str())
        .uri(request.uri.clone());
    for (name, value) in &request.headers {
        builder = builder.header(name, value);
    }
    let answer = match &request.body {
        Some(body) => {
            let request = builder
                .body(body.as_slice())
                .map_err(|_| not_sent("it is not a valid request"))?;
            agent.run(request)
        }
        None => {
            let request = builder
                .body(())
                .map_err(|_| not_sent("it is not a valid request"))?;
            agent.run(request)
        }
    };
    let mut answer = answer.map_err(|e| {
        if reached.load(Ordering::Relaxed) {
            SendError::MaybeSent(reason(&e))
        } else {
            SendError::NotSent(reason(&e))
        }
    })?;
    let status = answer.status().as_u16();
    let headers = answer_headers(answer.headers());
    let bytes = answer
        .body_mut()
        .with_config()
        .limit(MAX_ANSWER_LEN)
        .read_to_vec()
        .map_err(|e| match e {
            ureq::Error::BodyExceedsLimit(_) => {
                SendError::MaybeSent("the answer is over 4 MiB".to_string())
            }
            e => SendError::MaybeSent(reason(&e)),
        })?;
    let body = String::from_utf8(bytes)
        .map_err(|_| SendError::MaybeSent("the answer is not UTF-8 text".to_string()))?;
    Ok(Answer {
        status,
        headers,
        body,
    })
}

fn answer_headers(headers: &HeaderMap) -> Map<String, Value> {
    let mut shown = Map::new();
    for name in ANSWER_HEADERS {
        let values: Vec<_> = headers
            .get_all(name)
            .iter()
            .map(|v| String::from_utf8_lossy(v.as_bytes()))
            .collect();
        if !values.is_empty() {
            shown.insert(name.to_string(), json!(values.join(", ")));
        }
    }
    shown
}

/// The failure in words. ureq's own name no header and no body.
fn reason(error: &ureq::Error) -> String {
    match error {
        ureq::Error::Timeout(_) => "it took too long".to_string(),
        e => match e.source() {
            Some(source) => format!("{e} ({source})"),
            None => e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;
    use crate::http::request::prepare;
    use crate::http::tests::{TestServer, connection, http_answer};

    fn local() -> Judge {
        Judge {
            names_loopback: true,
            own_ports: vec![],
        }
    }

    fn get(server: &TestServer, table: &str, args: Value) -> Result<Answer, SendError> {
        let connection = connection(&server.url(), table);
        let request = prepare(&connection, &args).unwrap();
        send(&request, local(), Duration::from_secs(10))
    }

    /// catches: a redirect that takes the key to wherever the server says.
    #[test]
    fn a_redirect_is_an_answer_and_is_not_followed() {
        let elsewhere = TestServer::start(|_, _| http_answer(200, &[], b"reached"));
        let target = elsewhere.url();
        let server = TestServer::start(move |_, _| {
            http_answer(302, &[("location", &target), ("set-cookie", "s=1")], b"")
        });
        let answer = get(
            &server,
            "headers = { x-tool = \"t\" }",
            json!({ "path": "a" }),
        )
        .unwrap();
        assert_eq!(answer.status, 302);
        assert_eq!(answer.headers.keys().collect::<Vec<_>>(), ["location"]);
        assert_eq!(elsewhere.requests().len(), 0);
        let sent = &server.requests()[0];
        assert!(sent.starts_with("GET /a HTTP/1.1\r\n"), "{sent}");
        assert!(sent.contains("x-tool: t\r\n"), "{sent}");
    }

    /// catches: a request sent again after the server had it; a loss reported as if nothing
    /// had been sent.
    #[test]
    fn a_request_is_sent_once_when_the_server_hangs_up() {
        let server = TestServer::start(|_, _| Vec::new());
        let lost = get(&server, "", json!({})).unwrap_err();
        assert!(matches!(lost, SendError::MaybeSent(_)), "{lost:?}");
        assert_eq!(server.requests().len(), 1);
    }

    /// catches: a request that never left reported as one that may have been carried out.
    #[test]
    fn a_refused_connection_is_known_not_to_be_sent() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let connection = connection(&format!("http://127.0.0.1:{port}"), "");
        let request = prepare(&connection, &json!({})).unwrap();
        let error = send(&request, local(), Duration::from_secs(10)).unwrap_err();
        assert!(matches!(error, SendError::NotSent(_)), "{error:?}");
    }

    /// catches: a server whose certificate is refused taken for one that has the request.
    #[test]
    fn a_failed_handshake_is_known_not_to_be_sent() {
        let server = TestServer::start(|_, _| b"no TLS here".to_vec());
        let connection = connection(&format!("https://127.0.0.1:{}", server.port()), "");
        let request = prepare(&connection, &json!({})).unwrap();
        let error = send(&request, local(), Duration::from_secs(10)).unwrap_err();
        assert!(matches!(error, SendError::NotSent(_)), "{error:?}");
    }

    /// catches: a request to this computer handed to the proxy of the environment; one to
    /// another that goes around it, or is refused for the proxy's own address.
    #[test]
    fn a_proxy_is_used_for_other_computers_alone() {
        let proxy = TestServer::start(|_, _| http_answer(502, &[], b""));
        let through = || Some(Proxy::new(&proxy.url()).unwrap());
        let server = TestServer::start(|_, _| http_answer(200, &[], b""));
        let limit = Duration::from_secs(10);

        let here = connection(&server.url(), "");
        let here = prepare(&here, &json!({})).unwrap();
        assert_eq!(
            send_through(&here, local(), limit, through())
                .unwrap()
                .status,
            200
        );
        assert_eq!(proxy.requests().len(), 0);

        let there = connection("https://there.invalid", "headers = { x-tool = \"t\" }");
        let there = prepare(&there, &json!({})).unwrap();
        let error = send_through(&there, Judge::default(), limit, through()).unwrap_err();
        assert!(matches!(error, SendError::NotSent(_)), "{error:?}");
        let seen = &proxy.requests()[0];
        assert!(seen.starts_with("CONNECT there.invalid:443 "), "{seen}");
        assert!(!seen.contains("x-tool"), "{seen}");
    }

    /// catches: the judge left out of the way a request goes.
    #[test]
    fn a_refused_address_gets_no_request() {
        let server = TestServer::start(|_, _| http_answer(200, &[], b"reached"));
        let connection = connection(&server.url(), "");
        let request = prepare(&connection, &json!({})).unwrap();
        let own_port = Judge {
            names_loopback: true,
            own_ports: vec![server.port()],
        };
        let remote = Judge::default();
        for judge in [own_port, remote] {
            let error = send(&request, judge, Duration::from_secs(10)).unwrap_err();
            let SendError::NotSent(why) = &error else {
                panic!("{error:?}");
            };
            assert!(why.contains("the host leads to"), "{why}");
        }
        assert_eq!(server.requests().len(), 0);
    }

    /// catches: an answer without a limit, or one that counts the packed bytes.
    #[test]
    fn an_answer_over_the_limit_is_refused_packed_or_not() {
        let gzip = |bytes: &[u8]| {
            let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
            packed.write_all(bytes).unwrap();
            packed.finish().unwrap()
        };
        let whole = vec![b'x'; MAX_ANSWER_LEN as usize];
        let over = vec![b'x'; MAX_ANSWER_LEN as usize + 1];
        for (body, packed, fits) in [
            (&whole, false, true),
            (&over, false, false),
            (&whole, true, true),
            (&over, true, false),
        ] {
            let sent = if packed {
                http_answer(200, &[("content-encoding", "gzip")], &gzip(body))
            } else {
                http_answer(200, &[], body)
            };
            let server = TestServer::start(move |_, _| sent.clone());
            match get(&server, "", json!({})) {
                Ok(answer) => assert!(fits && answer.body.len() == body.len()),
                Err(e) => assert!(!fits && e.to_string().contains("over 4 MiB"), "{e}"),
            }
        }
    }

    /// catches: bytes passed off as text.
    #[test]
    fn an_answer_that_is_no_text_is_an_error() {
        let server = TestServer::start(|_, _| http_answer(200, &[], &[0xff, 0xfe]));
        let error = get(&server, "", json!({})).unwrap_err();
        assert!(error.to_string().contains("not UTF-8"), "{error}");
    }
}
