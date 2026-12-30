//! The host's side of a playbook's calls to the extension `http`, whose functions are the
//! names of the connections.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use gecko_engine::sandbox::RunControl;
use gecko_engine::sandbox::observe::digest;
use gecko_extension_api::ledger::{CallOutcome, ObservationDraft};
use gecko_extension_api::{ExtensionCallback, RunContext};
use serde_json::{Value, json};
use tracing::info;

use super::address::Judge;
use super::client::{Answer, SendError, send};
use super::config::Connection;
use super::request::{Prepared, prepare};

/// The extension name of the connections, as in the scope `http:virustotal`.
pub(crate) const HTTP: &str = "http";

/// The most calls one run makes, each counted whether it was answered or not.
const MAX_CALLS: u32 = 100;

/// How often a waiting call looks at the run's cancel, which is a flag.
const CANCEL_POLL: Duration = Duration::from_millis(20);

/// What one run may use of the network, fixed when it starts.
pub(crate) struct HttpRun {
    pub(crate) database: String,
    pub(crate) concept_id: String,
    /// The connections a person approved for this program, by name.
    pub(crate) connections: BTreeMap<String, Connection>,
    /// The ports of TypeDB and gecko-server on this computer.
    pub(crate) own_ports: Vec<u16>,
    pub(crate) control: Arc<RunControl>,
    pub(crate) ctx: RunContext,
}

/// The callback that services every call to [`HTTP`] for `run`, and hands every other to
/// `next`. It belongs outside the callback that records calls: a call of a connection is
/// recorded here, and only when its answer is a fact that a belief may cite.
///
/// A call blocks its worker, which `block_in_place` hands back meanwhile, so the runtime must
/// be a multi-thread one.
pub(crate) fn http_layer(run: HttpRun, next: ExtensionCallback) -> ExtensionCallback {
    let handle = tokio::runtime::Handle::current();
    let calls = AtomicU32::new(0);
    Arc::new(move |extension, function, args| {
        if extension != HTTP {
            return next(extension, function, args);
        }
        // The scope gate runs first, so this is a connection approved for the run.
        let connection = run
            .connections
            .get(function)
            .ok_or_else(|| format!("there is no connection `{function}` for this run"))?;
        let request = prepare(connection, &args)?;
        // No deadline: nothing would end the wait.
        let deadline = run
            .control
            .deadline()
            .ok_or("the run has no deadline, and a request needs one")?;
        if calls.fetch_add(1, Ordering::Relaxed) >= MAX_CALLS {
            return Err(format!("a run makes at most {MAX_CALLS} requests"));
        }
        let judge = Judge {
            names_loopback: connection.origin.names_loopback(),
            own_ports: run.own_ports.clone(),
        };
        let method = request.method.as_str();
        let started = Instant::now();
        let answer = tokio::task::block_in_place(|| {
            handle.block_on(wait(
                request,
                judge,
                connection.timeout,
                deadline,
                &run.control,
            ))
        });
        info!(
            database = run.database,
            concept_id = run.concept_id,
            actor = %run.ctx.actor,
            run_id = %run.ctx.run_id,
            connection = connection.name,
            method,
            status = answer.as_ref().ok().map(|a| a.status),
            bytes = answer.as_ref().ok().map(|a| a.body.len()),
            outcome = match &answer {
                Ok(_) => "answered",
                Err(SendError::NotSent(_)) => "not sent",
                Err(SendError::MaybeSent(_)) => "no answer",
            },
            duration_ms = started.elapsed().as_millis() as u64,
            "http.call"
        );
        let answer = answer.map_err(|e| e.to_string())?;
        let status = answer.status;
        let reply = answer.into_json();
        if connection.evidence && (200..300).contains(&status) {
            record(&run.ctx, connection, method, status, &args, &reply);
        }
        Ok(reply)
    })
}

/// Sends `request` on a thread of its own, and waits for the answer, the run's deadline or its
/// cancel, whichever is first. A request left behind ends by its own timeout; the thread is no
/// task of the runtime, whose shutdown would wait for it.
async fn wait(
    request: Prepared,
    judge: Judge,
    timeout: Duration,
    deadline: Instant,
    control: &RunControl,
) -> Result<Answer, SendError> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        return Err(SendError::NotSent("the run is out of time".to_string()));
    }
    let (answered, mut answer) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("gecko-http".to_string())
        .spawn(move || {
            // Nobody listens any more once the run has stopped.
            let _ = answered.send(send(&request, judge, timeout.min(left)));
        })
        .map_err(|e| SendError::NotSent(format!("no thread to send it: {e}")))?;
    let lost = |why: &str| Err(SendError::MaybeSent(why.to_string()));
    let mut poll = tokio::time::interval(CANCEL_POLL);
    loop {
        tokio::select! {
            answer = &mut answer => {
                return answer.unwrap_or_else(|_| lost("the request ended without one"));
            }
            () = tokio::time::sleep_until(deadline.into()) => return lost("the run is out of time"),
            _ = poll.tick() => {
                if control.is_requested() {
                    return lost("the run was cancelled");
                }
            }
        }
    }
}

/// Keeps the call for a belief of the run to cite. The path is left out: it can hold what was
/// asked about, and whoever sees the belief reads this.
fn record(
    ctx: &RunContext,
    connection: &Connection,
    method: &str,
    status: u16,
    args: &Value,
    reply: &Value,
) {
    let reply = reply.to_string();
    ctx.push_observation(ObservationDraft {
        extension: HTTP.to_string(),
        function: connection.name.clone(),
        args_digest: digest(&args.to_string()),
        result_digest: digest(&reply),
        result_size: reply.len() as u64,
        outcome: CallOutcome::Ok,
        summary: json!({ "connection": connection.name, "method": method, "status": status }),
    });
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use gecko_engine::sandbox::engine::{ExecutionResult, FailureKind, HostImports};
    use gecko_engine::sandbox::wasm_executor::{SandboxRun, WasmExecutor};
    use gecko_extension_api::{ActorId, ProvenanceSource};

    use super::*;
    use crate::http::tests::{TestServer, connection, http_answer};

    /// What a test run ends with.
    struct Ran {
        result: ExecutionResult,
        ctx: RunContext,
        /// The calls that went past the layer.
        passed_on: Vec<String>,
    }

    /// Runs `code` in the sandbox with the connection `c`.
    async fn run(c: Connection, code: &str, timeout_ms: u64, control: Arc<RunControl>) -> Ran {
        let ctx = RunContext::new(
            ActorId::new("ada"),
            ProvenanceSource::Manual,
            chrono::Utc::now(),
        );
        let passed_on = Arc::new(std::sync::Mutex::new(Vec::new()));
        let next: ExtensionCallback = {
            let passed_on = Arc::clone(&passed_on);
            Arc::new(move |extension, function, _| {
                passed_on
                    .lock()
                    .unwrap()
                    .push(format!("{extension}.{function}"));
                Ok(json!("next"))
            })
        };
        let layer = http_layer(
            HttpRun {
                database: "db".to_string(),
                concept_id: "p".to_string(),
                connections: BTreeMap::from([("c".to_string(), c)]),
                own_ports: vec![],
                control: Arc::clone(&control),
                ctx: ctx.clone(),
            },
            next,
        );
        let scopes = ["http:c", "http:d", "x:f"].map(str::to_string);
        let sandbox_run = SandboxRun {
            code,
            scopes: &scopes,
            refused: &[],
            timeout_ms: Some(timeout_ms),
            args: None,
            stop: None,
            cancel: Some(&control),
            logs: None,
        };
        let result = WasmExecutor::new()
            .unwrap()
            .evaluate(
                sandbox_run,
                Default::default(),
                &HostImports::default(),
                Some(layer),
            )
            .await;
        let passed_on = passed_on.lock().unwrap().clone();
        Ran {
            result,
            ctx,
            passed_on,
        }
    }

    const CALL: &str = r#"gecko.callExtension("http", "c", {})"#;

    /// catches: a model's answer, a redirect or an error page that a belief could cite as a
    /// tool's fact; a fact that none can cite.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_facts_answer_is_recorded() {
        for (evidence, status, recorded) in [
            (true, 200, true),
            (true, 204, true),
            (true, 302, false),
            (true, 404, false),
            (false, 200, false),
        ] {
            let server = TestServer::start(move |_, _| http_answer(status, &[], b""));
            let c = connection(&server.url(), &format!("evidence = {evidence}"));
            let ran = run(c, CALL, 30_000, Arc::default()).await;
            assert_eq!(ran.result.output["status"], status, "{:?}", ran.result);
            let kept: Vec<Value> = ran
                .ctx
                .observations()
                .into_iter()
                .map(|o| o.draft.summary)
                .collect();
            let want = json!({ "connection": "c", "method": "GET", "status": status });
            assert_eq!(kept, if recorded { vec![want] } else { vec![] }, "{status}");
        }
    }

    /// catches: a call of another extension kept from it, and one of a connection that the run
    /// does not have passed on to it.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_http_is_answered_here() {
        let code = r#"let said; try { gecko.callExtension("http", "d", {}) } catch (e) { said = String(e) }
            [gecko.callExtension("x", "f", {}), said]"#;
        let ran = run(
            connection("https://a.com", ""),
            code,
            30_000,
            Arc::default(),
        )
        .await;
        assert_eq!(ran.result.output[0], "next", "{:?}", ran.result);
        assert!(
            ran.result.output[1]
                .as_str()
                .unwrap()
                .contains("no connection `d`")
        );
        assert_eq!(ran.passed_on, ["x.f"]);
    }

    /// A server that says when it has a request, and answers nothing until `release` is
    /// dropped.
    fn silent_server() -> (TestServer, mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (arrived, has_request) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();
        let server = TestServer::start(move |_, _| {
            let _ = arrived.send(());
            let _ = held.recv();
            Vec::new()
        });
        (server, has_request, release)
    }

    /// catches: a server that never answers holding a run past its timeout.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_silent_server_does_not_outlast_the_run() {
        let (server, has_request, _release) = silent_server();
        let c = connection(&server.url(), "timeout_secs = 600");
        let started = Instant::now();
        let ran = run(c, CALL, 1_000, Arc::default()).await;
        assert!(started.elapsed() < Duration::from_secs(20));
        assert_eq!(ran.result.failure_kind(), Some(FailureKind::Timeout));
        has_request.try_recv().expect("the server had the request");
    }

    /// catches: a cancel that waits for the server.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_cancel_leaves_a_silent_server() {
        let (server, has_request, _release) = silent_server();
        let c = connection(&server.url(), "timeout_secs = 600");
        let control = Arc::new(RunControl::default());
        let canceller = {
            let control = Arc::clone(&control);
            std::thread::spawn(move || {
                has_request
                    .recv_timeout(Duration::from_secs(20))
                    .expect("the server had the request");
                control.request();
            })
        };
        let started = Instant::now();
        run(c, CALL, 40_000, Arc::clone(&control)).await;
        assert!(started.elapsed() < Duration::from_secs(20));
        assert!(control.stopped());
        canceller.join().unwrap();
    }

    /// catches: a playbook told that a request which never left may have been carried out.
    #[tokio::test]
    async fn a_request_with_no_time_left_is_not_sent() {
        let server = TestServer::start(|_, _| http_answer(200, &[], b""));
        let c = connection(&server.url(), "");
        let judge = Judge {
            names_loopback: true,
            own_ports: vec![],
        };
        let request = prepare(&c, &json!({})).unwrap();
        let now = Instant::now();
        let answer = wait(request, judge, c.timeout, now, &RunControl::default()).await;
        assert!(matches!(answer, Err(SendError::NotSent(_))), "{answer:?}");
        assert_eq!(server.requests(), Vec::<String>::new());
    }

    /// catches: a playbook that loops over a paid service without an end.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_run_makes_a_limited_number_of_calls() {
        let server = TestServer::start(|_, _| http_answer(200, &[], b""));
        let code = r#"let n = 0, said; try { while (true) { gecko.callExtension("http", "c", {}); n++; } } catch (e) { said = String(e) }
            [n, said]"#;
        let ran = run(connection(&server.url(), ""), code, 30_000, Arc::default()).await;
        assert_eq!(ran.result.output[0], MAX_CALLS, "{:?}", ran.result);
        assert!(
            ran.result.output[1]
                .as_str()
                .unwrap()
                .contains("at most 100")
        );
        assert_eq!(server.requests().len(), MAX_CALLS as usize);
    }
}
