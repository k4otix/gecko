//! The `gecko-server` binary over real sockets against live TypeDB
//! (`localhost:1729`): startup checks, the Host check, the token, and graceful
//! shutdown. Every database is a throwaway.

#![cfg(unix)]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use common::created;
use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_gecko-server");
const TOKEN: &str = "0123456789abcdef0123456789abcdef";
const LISTENING: &str = "gecko-server listening on 127.0.0.1:";

/// A `gecko.toml` in a temp directory whose cache root is `<dir>/cache`.
struct Setup {
    dir: tempfile::TempDir,
}

impl Setup {
    /// A config with the stub-embedder semantic index `enabled` or not, plus `extra`.
    fn new(index: bool, extra: &str) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        Setup::write(dir, &cache.display().to_string(), index, extra)
    }

    fn write(dir: tempfile::TempDir, cache_dir: &str, index: bool, extra: &str) -> Setup {
        let text = format!(
            "cache_dir = \"{cache_dir}\"\n\n[typedb]\nendpoint = \"127.0.0.1:1729\"\n\n\
             [semantic_index]\nenabled = {index}\nembedder = \"stub\"\n\n{extra}"
        );
        std::fs::write(dir.path().join("gecko.toml"), text).unwrap();
        Setup { dir }
    }

    fn config(&self) -> PathBuf {
        self.dir.path().join("gecko.toml")
    }

    fn cache(&self) -> PathBuf {
        self.dir.path().join("cache")
    }

    /// The binary with this config, a clean environment for the variables that
    /// steer it, and `RUST_LOG=info` so the listening line is logged.
    fn command(&self, args: &[&str], token: Option<&str>) -> Command {
        let mut cmd = Command::new(BIN);
        cmd.arg("--config")
            .arg(self.config())
            .args(args)
            .current_dir(self.dir.path())
            .env_remove("GECKO_CACHE_DIR")
            .env_remove("GECKO_LOG_FILE")
            .env_remove("GECKO_SERVER_TOKEN")
            .env_remove("GECKO_TYPEDB_PASSWORD")
            .env("RUST_LOG", "info")
            .stdin(Stdio::null());
        if let Some(token) = token {
            cmd.env("GECKO_SERVER_TOKEN", token);
        }
        cmd
    }
}

/// A running server, killed when dropped so a failing test leaves no process.
struct Server {
    child: Child,
    port: u16,
    log: mpsc::Receiver<String>,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Server {
    /// Starts the server on an ephemeral port with the test token and waits for its
    /// listening line.
    fn start(setup: &Setup) -> Server {
        Server::start_with(setup, &[])
    }

    /// [`Server::start`], with `flags` too.
    fn start_with(setup: &Setup, flags: &[&str]) -> Server {
        let mut child = setup
            .command(&[&["--port", "0"], flags].concat(), Some(TOKEN))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn gecko-server");
        let stderr = child.stderr.take().unwrap();
        let (tx, log) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut server = Server {
            child,
            port: 0,
            log,
        };
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut seen = Vec::new();
        while server.port == 0 {
            let left = deadline.saturating_duration_since(Instant::now());
            match server.log.recv_timeout(left) {
                Ok(line) => {
                    if let Some(rest) = line.split(LISTENING).nth(1) {
                        let digits: String =
                            rest.chars().take_while(char::is_ascii_digit).collect();
                        server.port = digits.parse().expect("listening port");
                    }
                    seen.push(line);
                }
                Err(_) => panic!("no listening line; stderr so far:\n{}", seen.join("\n")),
            }
        }
        assert!(
            !seen.iter().any(|l| l.contains(TOKEN)),
            "the token was logged:\n{}",
            seen.join("\n")
        );
        server
    }

    fn url(&self, path: &str) -> String {
        format!("http://127.0.0.1:{}{path}", self.port)
    }

    /// Sends SIGTERM and waits up to `limit` for the exit.
    fn terminate(&mut self, limit: Duration) -> Option<ExitStatus> {
        let pid = libc::pid_t::try_from(self.child.id()).unwrap();
        // SAFETY: `kill` takes a pid and a signal number and touches no memory.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                return Some(status);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        None
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .http_status_as_error(false)
        .build()
        .into()
}

/// A GET with the test token; status and body.
fn get(server: &Server, path: &str) -> (u16, String) {
    let mut res = agent()
        .get(server.url(path))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .call()
        .expect("GET");
    let body = res.body_mut().read_to_string().unwrap_or_default();
    (res.status().as_u16(), body)
}

/// A JSON POST with the test token; status and body.
fn post(server: &Server, path: &str, body: &Value) -> (u16, String) {
    let mut res = agent()
        .post(server.url(path))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .header("Content-Type", "application/json")
        .send(body.to_string())
        .expect("POST");
    let body = res.body_mut().read_to_string().unwrap_or_default();
    (res.status().as_u16(), body)
}

/// A raw HTTP/1.1 GET that names `host` in its `Host` header; the status code.
fn get_with_host(port: u16, path: &str, host: &str) -> u16 {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {TOKEN}\r\n\
         Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response.split_whitespace().nth(1).expect("status line");
    status.parse().unwrap()
}

/// Every file under `dir` whose name ends with `suffix`.
fn files_ending(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return found;
    };
    for entry in entries.map_while(Result::ok) {
        let path = entry.path();
        if path.is_dir() {
            found.extend(files_ending(&path, suffix));
        } else if path.to_string_lossy().ends_with(suffix) {
            found.push(path);
        }
    }
    found
}

#[test]
fn serves_with_an_ephemeral_port_and_checks_host() {
    let setup = Setup::new(false, "");
    let server = Server::start(&setup);
    assert_ne!(server.port, 0);

    let (status, body) = get(&server, "/api/v1/health");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        get_with_host(server.port, "/api/v1/health", "evil.example"),
        403
    );
    assert_eq!(
        get_with_host(
            server.port,
            "/api/v1/health",
            &format!("localhost:{}", server.port)
        ),
        200
    );
    assert!(
        !setup.cache().join("server").exists(),
        "an ephemeral port wrote under the cache root"
    );
}

/// catches: the wrong file, start or override wired into the binary. The port is given by a flag
/// and the token by a variable, so a change of either setting waits for nothing.
#[test]
fn an_edited_file_waits_for_a_restart() {
    const PENDING: &str = "/api/v1/config/pending";
    let setup = Setup::new(false, "");
    let ask = |server: &Server| -> Value {
        let (status, body) = get(server, PENDING);
        assert_eq!(status, 200, "{body}");
        serde_json::from_str(&body).unwrap()
    };
    let server = Server::start(&setup);
    assert_eq!(ask(&server), json!({"state": "current"}));

    let text = std::fs::read_to_string(setup.config()).unwrap();
    let edited = text.replace("127.0.0.1:1729", "127.0.0.1:1730")
        + "\n[server]\nport = 7999\ntoken_file = \"/t\"\n[identity]\nactor = \"ann\"\n";
    std::fs::write(setup.config(), edited).unwrap();
    assert_eq!(
        ask(&server),
        json!({"state": "changed", "settings": ["identity.actor", "typedb.endpoint"]})
    );

    drop(server);
    assert_eq!(ask(&Server::start(&setup)), json!({"state": "current"}));
}

#[test]
fn a_recall_on_an_unknown_database_is_not_found() {
    let setup = Setup::new(true, "");
    let server = Server::start(&setup);
    for db in ["no%20such%20db", "a%252Fb"] {
        let (status, body) = post(
            &server,
            &format!("/api/v1/db/{db}/memory/recall"),
            &json!({"text": "anything"}),
        );
        assert_eq!(status, 404, "{db}: {body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["error"]["code"], "DATABASE_NOT_FOUND", "{db}");
    }
    let (status, body) = post(
        &server,
        "/api/v1/db/a%2Fb/memory/recall",
        &json!({"text": "anything"}),
    );
    assert!(matches!(status, 400 | 404), "a%2Fb: {status} {body}");
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_after_a_write_exits_cleanly() {
    let guard = created().await;
    let name = guard.0.clone();
    let setup = Setup::new(true, "");
    let mut server = Server::start(&setup);

    let (status, body) = post(
        &server,
        &format!("/api/v1/db/{name}/memory/beliefs"),
        &json!({"text": "the sky is blue", "evidence": [], "method": "human-assertion"}),
    );
    assert_eq!(status, 200, "{body}");

    let status = server
        .terminate(Duration::from_secs(10))
        .expect("the server did not exit within 10 s of SIGTERM");
    // The process has exited, so its stderr reaches end of file and the reader
    // thread hangs up once every line is through.
    let mut log = Vec::new();
    while let Ok(line) = server.log.recv_timeout(Duration::from_secs(5)) {
        log.push(line);
    }
    assert!(status.success(), "{status:?}; stderr:\n{}", log.join("\n"));
}

#[test]
fn print_token_prints_the_port_token() {
    let setup = Setup::new(false, "[server]\nport = 7491\n");
    let out = run_bounded(setup.command(&["--print-token"], None));
    assert!(out.status.success(), "{}", out.stderr);
    let printed = out.stdout.trim();
    assert_eq!(printed.len(), 64, "{printed}");
    assert!(printed.bytes().all(|b| b.is_ascii_hexdigit()), "{printed}");
    let file = std::fs::read_to_string(setup.cache().join("server").join("7491.token")).unwrap();
    assert_eq!(file.trim(), printed);
    assert!(!out.stderr.contains(printed), "the token reached stderr");

    let out = run_bounded(setup.command(&["--print-token", "--port", "0"], None));
    assert!(!out.status.success(), "{}", out.stderr);
    assert!(out.stdout.is_empty(), "{}", out.stdout);
}

#[test]
fn print_token_prints_the_environment_token_and_writes_no_file() {
    let setup = Setup::new(false, "[server]\nport = 7492\n");
    let out = run_bounded(setup.command(&["--print-token"], Some(TOKEN)));
    assert!(out.status.success(), "{}", out.stderr);
    assert_eq!(out.stdout.trim(), TOKEN);
    let tokens = files_ending(&setup.cache(), ".token");
    assert!(tokens.is_empty(), "token files: {tokens:?}");
}

#[test]
fn print_token_ignores_an_unusable_allowed_root() {
    let setup = Setup::new(
        false,
        "[server]\nport = 7493\nallowed_roots = [\"/nonexistent/gecko-bundles\"]\n",
    );
    let out = run_bounded(setup.command(
        &["--print-token", "--allow-root", "/nonexistent/flag-root"],
        Some(TOKEN),
    ));
    assert!(out.status.success(), "{}", out.stderr);
    assert_eq!(out.stdout.trim(), TOKEN);
}

#[test]
fn an_unusable_root_fails_startup_naming_its_source() {
    let missing = "/nonexistent/gecko-bundles";
    let setup = Setup::new(false, "");
    let out = run_bounded(setup.command(&["--port", "0", "--allow-root", missing], Some(TOKEN)));
    assert!(!out.status.success(), "{}", out.stderr);
    assert!(out.stderr.contains("--allow-root"), "{}", out.stderr);
    assert!(
        !out.stderr.contains("server.allowed_roots"),
        "{}",
        out.stderr
    );

    let setup = Setup::new(
        false,
        &format!("[server]\nallowed_roots = [\"{missing}\"]\n"),
    );
    let out = run_bounded(setup.command(&["--port", "0"], Some(TOKEN)));
    assert!(!out.status.success(), "{}", out.stderr);
    assert!(
        out.stderr.contains("server.allowed_roots"),
        "{}",
        out.stderr
    );
}

/// catches: a server that writes where it may not read; reading allowed taken for writing allowed.
#[test]
fn an_editable_root_is_inside_an_allowed_one_and_not_implied_by_it() {
    let root = tempfile::tempdir().unwrap();
    let (kb, other) = (root.path().join("kb"), root.path().join("other"));
    std::fs::create_dir(&kb).unwrap();
    std::fs::create_dir(&other).unwrap();
    let setup = Setup::new(
        false,
        &format!("[server]\nallowed_roots = [{kb:?}]\neditable_roots = [{other:?}]\n"),
    );
    let out = run_bounded(setup.command(&["--port", "0"], Some(TOKEN)));
    assert!(!out.status.success(), "{}", out.stderr);
    assert!(
        out.stderr.contains("server.editable_roots"),
        "{}",
        out.stderr
    );

    let shown = |extra: &str, flags: &[&str]| {
        let setup = Setup::new(false, extra);
        let server = Server::start_with(&setup, flags);
        let (status, body) = get(&server, "/api/v1/health");
        assert_eq!(status, 200, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()["editable_roots"].clone()
    };
    let allowed = format!("[server]\nallowed_roots = [{kb:?}]\n");
    assert_eq!(shown(&allowed, &[]), json!([]));
    // A root that a flag allows counts.
    let editable = format!("[server]\neditable_roots = [{kb:?}]\n");
    assert_eq!(
        shown(&editable, &["--allow-root", kb.to_str().unwrap()]),
        json!([kb.canonicalize().unwrap()])
    );
}

#[test]
fn a_relative_cache_dir_fails_startup() {
    let dir = tempfile::tempdir().unwrap();
    let setup = Setup::write(dir, "relative/cache", false, "");
    let Run { status, stderr, .. } = run_bounded(setup.command(&["--port", "0"], Some(TOKEN)));
    assert!(!status.success(), "{stderr}");
    assert!(stderr.contains("cache_dir"), "{stderr}");
    assert!(!setup.dir.path().join("relative").exists());
}

/// What a bounded run of the binary left behind.
struct Run {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

/// Reads `pipe` to its end on its own thread.
fn drain(mut pipe: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = pipe.read_to_string(&mut text);
        text
    })
}

/// Runs `cmd` to completion, killing it if it runs past 30 s.
fn run_bounded(mut cmd: Command) -> Run {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn gecko-server");
    let stdout = drain(child.stdout.take().unwrap());
    let stderr = drain(child.stderr.take().unwrap());
    let deadline = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("gecko-server still running after 30 s");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    Run {
        status,
        stdout: stdout.join().unwrap(),
        stderr: stderr.join().unwrap(),
    }
}

#[test]
fn a_token_on_the_command_line_is_refused() {
    let setup = Setup::new(false, "");
    let Run { status, stderr, .. } =
        run_bounded(setup.command(&["--port", "0", "--token", TOKEN], None));
    assert!(!status.success(), "{stderr}");
    assert!(stderr.contains("--token"), "{stderr}");
    assert!(!stderr.contains("listening"), "{stderr}");
}

#[test]
fn a_non_utf8_token_variable_is_refused() {
    use std::os::unix::ffi::OsStringExt;

    let setup = Setup::new(false, "");
    let mut cmd = setup.command(&["--port", "0"], None);
    cmd.env(
        "GECKO_SERVER_TOKEN",
        std::ffi::OsString::from_vec(vec![b'a', 0xff, b'b']),
    );
    let Run { status, stderr, .. } = run_bounded(cmd);
    assert!(!status.success(), "{stderr}");
    assert!(stderr.contains("GECKO_SERVER_TOKEN"), "{stderr}");
    assert!(stderr.contains("UTF-8"), "{stderr}");
}

/// A playbook that spins until its `timeout-ms` stops it.
fn spin_playbook(timeout_ms: u64) -> String {
    format!(
        "---\ntype: playbook\ntitle: spin\nengine: quickjs\ntimeout-ms: {timeout_ms}\n---\n\n\
         # spin\n\n```javascript\nwhile (true) {{}}\n```\n"
    )
}

/// A throwaway database holding `playbooks/spin`, which spins for `timeout_ms`.
async fn synced_spin(timeout_ms: u64) -> common::Throwaway {
    let guard = common::Throwaway(common::throwaway_name());
    let dir = tempfile::tempdir().unwrap();
    let okf = dir.path();
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(
        okf.join("bundle.json"),
        json!({ "name": guard.0 }).to_string(),
    )
    .unwrap();
    std::fs::write(okf.join("playbooks/spin.md"), spin_playbook(timeout_ms)).unwrap();
    common::runtime()
        .database(guard.0.clone())
        .sync_okf(okf)
        .await
        .expect("sync the playbook");
    guard
}

/// Starts a run of `playbooks/spin` in `db` and returns its job id.
fn start_spin(server: &Server, db: &str) -> String {
    let (status, body) = post(
        server,
        &format!("/api/v1/db/{db}/playbooks/run?id=playbooks/spin"),
        &json!({}),
    );
    assert_eq!(status, 202, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    body["id"].as_str().expect("a job id").to_string()
}

/// Waits, up to 30 s, until job `id` is running: the drain cancels a job still queued,
/// so a test of what shutdown does to a running job must not signal before then.
fn wait_running(server: &Server, id: &str) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    loop {
        let mut res = agent()
            .get(server.url(&format!("/api/v1/jobs/{id}")))
            .header("Authorization", format!("Bearer {TOKEN}"))
            .call()
            .expect("GET job");
        let body: Value =
            serde_json::from_str(&res.body_mut().read_to_string().unwrap_or_default()).unwrap();
        match body["status"].as_str() {
            Some("running") => return,
            Some("queued") if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            other => panic!("job {id} is {other:?}, not running: {body}"),
        }
    }
}

/// Opens the event stream of job `id`; once this returns the connection is open, and
/// the handle yields the whole body when the server ends it.
fn open_events(server: &Server, id: &str) -> std::thread::JoinHandle<String> {
    let res = agent()
        .get(server.url(&format!("/api/v1/jobs/{id}/events")))
        .header("Authorization", format!("Bearer {TOKEN}"))
        .call()
        .expect("GET events");
    assert_eq!(res.status().as_u16(), 200);
    let mut reader = res.into_body().into_reader();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = reader.read_to_string(&mut text);
        text
    })
}

/// The `(event, data)` pairs of an SSE body.
fn sse_frames(body: &str) -> Vec<(String, Value)> {
    body.split("\n\n")
        .filter_map(|block| {
            let mut event = None;
            let mut data = None;
            for line in block.lines() {
                if let Some(v) = line.strip_prefix("event:") {
                    event = Some(v.trim().to_string());
                } else if let Some(v) = line.strip_prefix("data:") {
                    data = Some(serde_json::from_str(v.trim()).expect("JSON data"));
                }
            }
            Some((event?, data?))
        })
        .collect()
}

/// Every stderr line of an exited server.
fn exited_log(server: &Server) -> Vec<String> {
    let mut log = Vec::new();
    while let Ok(line) = server.log.recv_timeout(Duration::from_secs(5)) {
        log.push(line);
    }
    log
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_waits_for_a_short_running_job() {
    let db = synced_spin(1_000).await;
    let setup = Setup::new(false, "");
    let mut server = Server::start(&setup);
    let id = start_spin(&server, &db.0);
    wait_running(&server, &id);
    let events = open_events(&server, &id);

    let status = server
        .terminate(Duration::from_secs(30))
        .expect("the server did not exit within 30 s of SIGTERM");
    let log = exited_log(&server);
    assert!(status.success(), "{status:?}; stderr:\n{}", log.join("\n"));

    let body = events.join().unwrap();
    let frames = sse_frames(&body);
    let (event, data) = frames.last().expect("a frame");
    assert_eq!(event, "result", "{body}");
    assert_eq!(data["record"]["status"], "succeeded", "{body}");
    assert_eq!(data["record"]["id"], id.as_str(), "{body}");
    assert!(
        log.iter().any(|l| l.contains("every running job finished")),
        "no drain logged:\n{}",
        log.join("\n")
    );
    assert!(
        !log.iter().any(|l| l.contains("abandoning")),
        "{}",
        log.join("\n")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn sigterm_with_an_open_stream_exits_within_the_deadline() {
    let db = synced_spin(60_000).await;
    let setup = Setup::new(false, "");
    let mut server = Server::start(&setup);
    let id = start_spin(&server, &db.0);
    wait_running(&server, &id);
    let events = open_events(&server, &id);

    let status = server
        .terminate(Duration::from_secs(30))
        .expect("the server did not exit within 30 s of SIGTERM");
    let log = exited_log(&server);
    assert!(status.success(), "{status:?}; stderr:\n{}", log.join("\n"));

    let body = events.join().unwrap();
    assert!(
        sse_frames(&body)
            .iter()
            .all(|(event, _)| event != "result" && event != "error"),
        "the abandoned job sent a terminal frame: {body}"
    );
    assert!(
        log.iter()
            .any(|l| l.contains("1 job still running after 10 s; abandoning it")),
        "no abandonment logged:\n{}",
        log.join("\n")
    );
    // Closing the streams lets the server stop at once, without waiting out the
    // in-flight request limit.
    assert!(
        !log.iter()
            .any(|l| l.contains("in-flight requests did not finish")),
        "{}",
        log.join("\n")
    );
}

#[test]
fn relative_log_file_refuses_startup() {
    let setup = Setup::new(false, "");
    let out = setup
        .command(
            &["--port", "0", "--log-file", "rel/server.jsonl"],
            Some(TOKEN),
        )
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--log-file"), "{stderr}");
}
