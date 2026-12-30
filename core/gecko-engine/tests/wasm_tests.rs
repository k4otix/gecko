use gecko_engine::sandbox::engine::{ExecutionResult, ExtensionCallback, FailureKind, HostImports};
use gecko_engine::sandbox::wasm_executor::{
    MAX_RUN_ARGS_LEN, MAX_TIMEOUT_MS, SandboxRun, WasmExecutor,
};
use gecko_engine::sandbox::{LogSink, RunControl};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

#[tokio::test]
async fn test_wasm_simple_execution() {
    let executor = WasmExecutor::new().unwrap();
    let code = "({ result: 40 + 2, status: 'success' })";

    let result = executor
        .evaluate(
            SandboxRun {
                code,
                scopes: &[],
                refused: &[],
                timeout_ms: None,
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            None,
        )
        .await;

    assert!(result.success());
    assert_eq!(
        result.output,
        serde_json::json!({"result": 42, "status": "success"})
    );
}

#[tokio::test]
async fn test_wasm_host_bindings() {
    let executor = WasmExecutor::new().unwrap();
    let code = r#"
        const res = gecko.callExtension("test-ext", "echo", { msg: "hello" });
        ({ result: res.msg })
    "#;

    let cb: ExtensionCallback = Arc::new(|ext, func, args| {
        assert_eq!(ext, "test-ext");
        assert_eq!(func, "echo");
        Ok(args) // just echo back
    });

    // The concept must be granted the "test-ext:echo" scope for the call (S3).
    let result = executor
        .evaluate(
            SandboxRun {
                code,
                scopes: &["test-ext:echo".to_string()],
                refused: &[],
                timeout_ms: None,
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;

    assert!(result.success());
    assert_eq!(result.output, serde_json::json!({"result": "hello"}));
}

#[tokio::test]
async fn test_wasm_scope_denied() {
    // Default-deny (S3): a host call the concept was not scoped for must fail,
    // and the callback must never be invoked.
    let executor = WasmExecutor::new().unwrap();
    let code = r#"gecko.callExtension("test-ext", "echo", { msg: "hello" });"#;

    let cb: ExtensionCallback = Arc::new(|_ext, _func, _args| {
        panic!("callback must not run when the scope is not granted");
    });

    let result = executor
        .evaluate(
            SandboxRun {
                code,
                scopes: &[], // no scopes granted
                refused: &[],
                timeout_ms: None,
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;

    assert!(!result.success(), "call without a granted scope must fail");
    let err = result.error().unwrap_or_default();
    assert!(
        err.contains("not granted"),
        "error should explain the scope denial, got: {err}"
    );
}

#[tokio::test]
async fn test_wasm_epoch_timeout() {
    let executor = WasmExecutor::new().unwrap();
    let code = "while(true) {}";

    // Set a very short timeout (50ms).
    let result = executor
        .evaluate(
            SandboxRun {
                code,
                scopes: &[],
                refused: &[],
                timeout_ms: Some(50),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            None,
        )
        .await;

    assert!(
        !result.success(),
        "Infinite loop should have timed out and failed"
    );
    assert_eq!(result.error(), Some("execution timed out after 50 ms"));
}

/// Evaluates `code` with the timeout `timeout_ms`, recording whether a granted host
/// call ran.
async fn eval_with_timeout(code: &str, timeout_ms: Option<u64>) -> (ExecutionResult, bool) {
    let ran = Arc::new(AtomicBool::new(false));
    let flag = ran.clone();
    let cb: ExtensionCallback = Arc::new(move |_, _, _| {
        flag.store(true, Ordering::SeqCst);
        Ok(serde_json::Value::Null)
    });
    let result = WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code,
                scopes: &["t:hit".to_string()],
                refused: &[],
                timeout_ms,
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;
    (result, ran.load(Ordering::SeqCst))
}

#[tokio::test]
async fn a_zero_timeout_is_refused() {
    let (result, ran) =
        eval_with_timeout(r#"gecko.callExtension("t", "hit", {}); 1"#, Some(0)).await;
    assert!(!result.success());
    let err = result.error().expect("an error");
    assert!(err.contains("timeout") && err.contains("600000"), "{err}");
    assert!(!ran, "the guest must never run");
}

#[tokio::test]
async fn a_timeout_over_the_ceiling_is_refused() {
    let (result, ran) = eval_with_timeout(
        r#"gecko.callExtension("t", "hit", {}); 1"#,
        Some(MAX_TIMEOUT_MS + 1),
    )
    .await;
    assert!(!result.success());
    let err = result.error().expect("an error");
    assert!(err.contains("timeout") && err.contains("600000"), "{err}");
    assert!(!ran, "the guest must never run");
}

#[tokio::test]
async fn the_ceiling_itself_is_accepted() {
    let (result, _) = eval_with_timeout("1 + 1", Some(MAX_TIMEOUT_MS)).await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(result.output, serde_json::json!(2));
}

// ── The host-call boundary ───────────────────────────────────────────────────

use serde_json::{Value, json};
use std::sync::Mutex;
use std::sync::atomic::AtomicUsize;

/// The `(ext, func, args)` of every call a recording callback received.
type Calls = Arc<Mutex<Vec<(String, String, Value)>>>;

/// A callback that records each call and answers with `reply(func)`.
fn recording(reply: fn(&str) -> Result<Value, String>) -> (ExtensionCallback, Calls) {
    let calls: Calls = Arc::default();
    let seen = calls.clone();
    let cb: ExtensionCallback = Arc::new(move |ext, func, args| {
        seen.lock()
            .unwrap()
            .push((ext.to_string(), func.to_string(), args));
        reply(func)
    });
    (cb, calls)
}

/// A callback that counts its runs and answers with `reply`.
fn counting(reply: Result<Value, String>) -> (ExtensionCallback, Arc<AtomicUsize>) {
    let count = Arc::new(AtomicUsize::new(0));
    let runs = count.clone();
    let cb: ExtensionCallback = Arc::new(move |_ext, _func, _args| {
        runs.fetch_add(1, Ordering::SeqCst);
        reply.clone()
    });
    (cb, count)
}

async fn run(code: &str, scopes: &[&str], cb: ExtensionCallback) -> (bool, Value, String) {
    let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    let result = WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code,
                scopes: &scopes,
                refused: &[],
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;
    let error = result.error().unwrap_or_default().to_string();
    (result.success(), result.output, error)
}

const MEM_SCOPES: [&str; 9] = [
    "mem:observe",
    "mem:assert",
    "mem:end",
    "mem:withdraw",
    "mem:contest",
    "mem:rests_on",
    "mem:recall",
    "mem:observations",
    "mem:ingest",
];

/// A mem callback's canned reply: `{ chunks: [] }` for recall, `{ id }` otherwise.
fn mem_reply(func: &str) -> Result<Value, String> {
    Ok(if func == "recall" {
        json!({ "chunks": [] })
    } else {
        json!({ "id": "x" })
    })
}

/// Asserts each program fails with a `TypeError` mentioning `needle`, and that no
/// host call was made.
async fn assert_type_error(programs: &[&str], needle: &str) {
    for program in programs {
        let (cb, calls) = recording(mem_reply);
        let (ok, _, err) = run(program, &MEM_SCOPES, cb).await;
        assert!(!ok, "{program} must fail");
        assert!(err.contains("TypeError"), "{program}: {err}");
        assert!(err.contains(needle), "{program}: {err} names {needle}");
        assert!(calls.lock().unwrap().is_empty(), "{program}: no host call");
    }
}

#[tokio::test]
async fn a_reply_over_one_mib_arrives_intact_and_runs_once() {
    let blob = "abcdefgh".repeat((2 << 20) / 8);
    let want: u64 = blob.bytes().step_by(4096).map(u64::from).sum();
    let (cb, count) = counting(Ok(json!({ "blob": blob })));
    let code = r#"
        const b = gecko.callExtension("e", "f", {}).blob;
        let sum = 0;
        for (let i = 0; i < b.length; i += 4096) sum += b.charCodeAt(i);
        ({ len: b.length, sum })
    "#;
    let (ok, out, err) = run(code, &["e:f"], cb).await;
    assert!(ok, "{err}");
    assert_eq!(out, json!({ "len": 2 << 20, "sum": want }));
    assert_eq!(count.load(Ordering::SeqCst), 1, "the callback ran once");
}

#[tokio::test]
async fn a_reply_over_the_cap_is_refused_after_one_run() {
    let (cb, count) = counting(Ok(Value::String("x".repeat(17 << 20))));
    let (ok, _, err) = run(r#"gecko.callExtension("e", "f", {})"#, &["e:f"], cb).await;
    assert!(!ok);
    assert!(err.contains("host response exceeded 16 MiB"), "{err}");
    assert_eq!(count.load(Ordering::SeqCst), 1, "the callback ran once");
}

#[tokio::test]
async fn a_callback_error_reaches_the_guest() {
    let (cb, _) = counting(Err("boom".to_string()));
    let (ok, _, err) = run(r#"gecko.callExtension("e", "f", {})"#, &["e:f"], cb).await;
    assert!(!ok);
    assert!(err.contains("Host call failed: boom"), "{err}");
}

#[tokio::test]
async fn an_empty_callback_error_arrives_with_a_message() {
    let (cb, _) = counting(Err(String::new()));
    let (ok, _, err) = run(r#"gecko.callExtension("e", "f", {})"#, &["e:f"], cb).await;
    assert!(!ok);
    assert!(err.contains("Host call failed: "), "{err}");
    assert!(err.contains("empty error"), "{err}");
}

#[tokio::test]
async fn ungranted_call_with_oversized_args_reports_not_granted() {
    let (cb, count) = counting(Ok(json!({})));
    let code = r#"gecko.callExtension("e", "f", { s: "x".repeat(9 << 20) })"#;
    let (ok, _, err) = run(code, &[], cb).await;
    assert!(!ok);
    assert!(err.contains("not granted"), "{err}");
    assert_eq!(count.load(Ordering::SeqCst), 0, "the callback never ran");
}

#[tokio::test]
async fn call_extension_requires_string_names() {
    for code in [
        r#"gecko.callExtension(undefined, "f", {})"#,
        r#"gecko.callExtension("e", 5, {})"#,
    ] {
        let (cb, count) = counting(Ok(json!({})));
        let (ok, _, err) = run(code, &["e:f"], cb).await;
        assert!(!ok, "{code}");
        assert!(err.contains("TypeError"), "{code}: {err}");
        assert_eq!(count.load(Ordering::SeqCst), 0, "{code}: no host call");
    }
}

#[tokio::test]
async fn call_extension_refuses_unconvertible_args() {
    for code in [
        r#"const o = {}; o.o = o; gecko.callExtension("e", "f", o)"#,
        r#"gecko.callExtension("e", "f", () => 1)"#,
        r#"gecko.callExtension("e", "f", NaN)"#,
    ] {
        let (cb, count) = counting(Ok(json!({})));
        let (ok, _, err) = run(code, &["e:f"], cb).await;
        assert!(!ok, "{code}");
        assert!(err.contains("TypeError"), "{code}: {err}");
        assert_eq!(count.load(Ordering::SeqCst), 0, "{code}: no host call");
    }
}

#[tokio::test]
async fn call_extension_sends_absent_args_as_an_empty_object() {
    let (cb, calls) = recording(|_| Ok(json!({})));
    let (ok, _, err) = run(r#"gecko.callExtension("e", "f")"#, &["e:f"], cb).await;
    assert!(ok, "{err}");
    assert_eq!(calls.lock().unwrap()[0].2, json!({}));
}

#[tokio::test]
async fn mem_bags_must_be_objects() {
    assert_type_error(&[r#"mem.recall("q", 5)"#], "budget").await;
    assert_type_error(&[r#"mem.assert("t", [], "opts")"#], "opts").await;
    assert_type_error(&[r#"mem.observe("t", [1])"#], "opts").await;
    assert_type_error(&[r#"mem.ingest([], [], "team")"#], "opts").await;
    assert_type_error(
        &[r#"mem.end("b", "t")"#, r#"mem.end("b", ["t"])"#],
        "successor",
    )
    .await;
}

#[tokio::test]
async fn mem_bags_refuse_unknown_keys() {
    assert_type_error(
        &[
            r#"mem.recall("q", { maxChunk: 3 })"#,
            r#"mem.recall("q", { maxChunk: undefined })"#,
        ],
        "maxChunk",
    )
    .await;
    assert_type_error(&[r#"mem.recall("q", { 0: 5 })"#], "0").await;
    assert_type_error(&[r#"mem.ingest([], [], { method: "m" })"#], "method").await;
    assert_type_error(
        &[
            r#"mem.end("b", { text: "t", reason: "r" })"#,
            r#"mem.end("b", null, { reason: "r", mode: "correction" })"#,
        ],
        "does not accept",
    )
    .await;
}

#[tokio::test]
async fn mem_values_must_be_json() {
    assert_type_error(
        &[
            r#"mem.recall("q", { maxChunks: NaN })"#,
            r#"mem.recall("q", { maxChunks: () => 5 })"#,
        ],
        "maxChunks",
    )
    .await;
    assert_type_error(
        &[
            r#"mem.assert("t", [], { confidence: Symbol() })"#,
            r#"mem.end("b", { text: "t", confidence: Symbol() })"#,
        ],
        "confidence",
    )
    .await;
    assert_type_error(&[r#"mem.assert("t", NaN)"#], "evidence").await;
    assert_type_error(&[r#"mem.withdraw("e", Symbol())"#], "reason").await;
}

#[tokio::test]
async fn mem_functions_need_their_string_arguments() {
    for (programs, argument) in [
        (["mem.observe()", "mem.observe(5)"], "text"),
        (["mem.assert()", "mem.assert(5)"], "text"),
        (["mem.end()", "mem.end(5)"], "id"),
        (["mem.withdraw()", "mem.withdraw(5)"], "id"),
        (["mem.restsOn()", "mem.restsOn(5, [])"], "resting"),
        (["mem.recall()", "mem.recall(5)"], "query"),
    ] {
        assert_type_error(&programs, argument).await;
    }
}

/// catches: an argument or option that is lost, renamed wrongly, converted, or sent when it
/// was not given, and a function that calls another one.
#[tokio::test]
async fn mem_functions_send_what_they_are_given() {
    let draft = r#"confidence: 0.5, validFrom: "a", validTo: "b", visibility: "team", method: "m""#;
    let sent = json!({
        "confidence": 0.5, "valid_from": "a", "valid_to": "b", "visibility": "team",
        "method": "m",
    });
    let with = |mut more: Value| {
        let fields = more.as_object_mut().unwrap();
        fields.extend(sent.as_object().unwrap().clone());
        more
    };
    let cases = [
        (
            r#"mem.observe("t", { eventTime: "a" })"#.to_string(),
            "observe",
            json!({ "text": "t", "event_time": "a" }),
        ),
        (
            r#"mem.assert("t")"#.into(),
            "assert",
            json!({ "text": "t" }),
        ),
        (
            format!(r#"mem.assert("t", ["e"], {{ {draft}, proceed: true, replaces: "b" }})"#),
            "assert",
            with(json!({ "text": "t", "evidence": ["e"], "proceed": true, "replaces": "b" })),
        ),
        (r#"mem.end("b")"#.into(), "end", json!({ "id": "b" })),
        (
            r#"mem.end("b", null, { reason: "r", effectiveAt: "a", sameClaim: false })"#.into(),
            "end",
            json!({ "id": "b", "reason": "r", "effective_at": "a", "same_claim": false }),
        ),
        (
            format!(r#"mem.end("b", {{ text: "t", evidence: ["e"], {draft} }})"#),
            "end",
            json!({ "id": "b", "successor": with(json!({ "text": "t", "evidence": ["e"] })) }),
        ),
        (
            // The host says what an empty successor lacks.
            r#"mem.end("b", {})"#.into(),
            "end",
            json!({ "id": "b", "successor": {} }),
        ),
        (
            r#"mem.withdraw("e", 5)"#.into(),
            "withdraw",
            json!({ "id": "e", "reason": 5 }),
        ),
        (
            r#"mem.withdraw("e")"#.into(),
            "withdraw",
            json!({ "id": "e" }),
        ),
        (
            r#"mem.contest(["a", "b"])"#.into(),
            "contest",
            json!({ "claims": ["a", "b"] }),
        ),
        ("mem.contest()".into(), "contest", json!({})),
        (
            r#"mem.restsOn("r", ["a"])"#.into(),
            "rests_on",
            json!({ "resting": "r", "assumptions": ["a"] }),
        ),
        (
            r#"mem.restsOn("r")"#.into(),
            "rests_on",
            json!({ "resting": "r" }),
        ),
        (
            r#"mem.recall("q", { maxChunks: 2.5, asOf: 7, knownAt: null, minTier: "llm", edgeKind: "k", excludeContested: true })"#.into(),
            "recall",
            json!({
                "text": "q", "max_chunks": 2.5, "as_of": 7, "known_at": null,
                "min_tier": "llm", "edge_kind": "k", "exclude_contested": true,
            }),
        ),
        (
            r#"mem.recall("q", { asOf: undefined, maxChunks: 3 })"#.into(),
            "recall",
            json!({ "text": "q", "max_chunks": 3 }),
        ),
        ("mem.observations()".into(), "observations", json!({})),
        (
            r#"mem.ingest([{ text: "m", at: "a", who: 1 }], [{ from: [0.5] }], { visibility: "team" })"#.into(),
            "ingest",
            json!({
                "messages": [{ "text": "m", "at": "a", "who": 1 }],
                "candidates": [{ "from": [0.5] }], "visibility": "team",
            }),
        ),
        ("mem.ingest()".into(), "ingest", json!({})),
    ];
    for (code, function, payload) in cases {
        let (cb, calls) = recording(mem_reply);
        let (ok, _, err) = run(&code, &MEM_SCOPES, cb).await;
        assert!(ok, "{code}: {err}");
        assert_eq!(
            *calls.lock().unwrap(),
            [("mem".to_string(), function.to_string(), payload)],
            "{code}"
        );
    }
}

/// catches: a function that keeps part of the host's reply to itself.
#[tokio::test]
async fn mem_functions_return_the_hosts_reply() {
    for code in [
        r#"mem.observe("t")"#,
        r#"mem.assert("t")"#,
        r#"mem.end("b")"#,
        r#"mem.withdraw("e")"#,
        r#"mem.contest(["a", "b"])"#,
        r#"mem.restsOn("r", ["a"])"#,
        "mem.observations()",
        "mem.ingest([], [])",
    ] {
        let reply = json!([{ "edge_id": "e", "undermined": null, "more": [true] }]);
        let (cb, _) = counting(Ok(reply.clone()));
        let (ok, out, err) = run(code, &MEM_SCOPES, cb).await;
        assert!(ok, "{code}: {err}");
        assert_eq!(out, reply, "{code}");
    }
}

/// catches: a `mem` that still offers an operation the ledger does not have.
#[tokio::test]
async fn mem_has_these_functions_and_no_other() {
    let (cb, _) = recording(mem_reply);
    let (ok, out, err) = run("Object.getOwnPropertyNames(mem).sort()", &[], cb).await;
    assert!(ok, "{err}");
    assert_eq!(
        out,
        json!([
            "assert",
            "contest",
            "end",
            "ingest",
            "observations",
            "observe",
            "recall",
            "restsOn",
            "withdraw"
        ])
    );
}

/// catches: a function that is granted under the scope of another one.
#[tokio::test]
async fn each_mem_function_needs_its_own_scope() {
    for (code, scope) in [
        (r#"mem.observe("t")"#, "mem:observe"),
        (r#"mem.assert("t")"#, "mem:assert"),
        (r#"mem.end("b")"#, "mem:end"),
        (r#"mem.withdraw("e")"#, "mem:withdraw"),
        (r#"mem.contest(["a", "b"])"#, "mem:contest"),
        (r#"mem.restsOn("r", ["a"])"#, "mem:rests_on"),
        (r#"mem.recall("q")"#, "mem:recall"),
        ("mem.observations()", "mem:observations"),
        ("mem.ingest([], [])", "mem:ingest"),
    ] {
        let others: Vec<&str> = MEM_SCOPES.into_iter().filter(|s| *s != scope).collect();
        let (cb, calls) = recording(mem_reply);
        let (ok, _, err) = run(code, &others, cb).await;
        assert!(!ok, "{code}");
        assert!(err.contains("not granted"), "{code}: {err}");
        assert!(calls.lock().unwrap().is_empty(), "{code}: no host call");

        let (cb, calls) = recording(mem_reply);
        let (ok, _, err) = run(code, &[scope], cb).await;
        assert!(ok, "{code}: {err}");
        assert_eq!(calls.lock().unwrap().len(), 1, "{code}");
    }
}

#[tokio::test]
async fn mem_recall_requires_a_chunks_array() {
    for reply in [
        (|_: &str| Ok(json!({}))) as fn(&str) -> Result<Value, String>,
        |_: &str| Ok(json!({ "chunks": "bad" })),
    ] {
        let (cb, _) = recording(reply);
        let (ok, _, err) = run(r#"mem.recall("q")"#, &MEM_SCOPES, cb).await;
        assert!(!ok, "a reply without a chunks array throws");
        assert!(err.contains("chunks"), "{err}");
    }
}

#[tokio::test]
async fn an_error_over_the_cap_reaches_the_guest_truncated() {
    let (cb, _) = counting(Err("x".repeat(17 << 20)));
    let code = r#"
        let len = -1;
        try { gecko.callExtension("e", "f", {}); } catch (e) { len = String(e.message).length; }
        ({ len })
    "#;
    let (ok, out, err) = run(code, &["e:f"], cb).await;
    assert!(ok, "{err}");
    let len = out["len"].as_u64().unwrap();
    let cap = 16u64 << 20;
    let prefix = "Host call failed: ".len() as u64;
    assert!(len > cap - 4 && len <= cap + prefix, "len {len}");
}

#[tokio::test]
async fn mem_recall_does_not_echo_a_bad_reply() {
    let (cb, _) = recording(|_| Ok(json!({ "chunks": "x".repeat(1 << 20) })));
    let (ok, _, err) = run(r#"mem.recall("q")"#, &MEM_SCOPES, cb).await;
    assert!(!ok);
    assert!(err.contains("chunks"), "{err}");
    assert!(err.len() < 300, "a {}-byte error", err.len());
}

/// Evaluates `code` with the run arguments `args` and no host calls.
async fn eval_with_args(code: &str, args: Option<&serde_json::Value>) -> ExecutionResult {
    WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code,
                scopes: &[],
                refused: &[],
                timeout_ms: None,
                args: args.map(|a| a.as_object().expect("an object")),
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            None,
        )
        .await
}

fn sample_args() -> serde_json::Value {
    serde_json::json!({"logic_id": "detections/x", "n": 3, "a": {"b": 1}, "list": [1, 2]})
}

#[tokio::test]
async fn run_args_reach_the_guest() {
    let result = eval_with_args(
        "({ id: gecko.args.logic_id, n: gecko.args.n, b: gecko.args.a.b, len: gecko.args.list.length })",
        Some(&sample_args()),
    )
    .await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(
        result.output,
        serde_json::json!({"id": "detections/x", "n": 3, "b": 1, "len": 2})
    );
}

#[tokio::test]
async fn absent_run_args_are_an_empty_object() {
    let result = eval_with_args(
        "(() => { const { x } = gecko.args; return { keys: Object.keys(gecko.args).length, x: x === undefined }; })()",
        None,
    )
    .await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(result.output, serde_json::json!({"keys": 0, "x": true}));
}

#[tokio::test]
async fn run_args_are_deep_frozen_in_sloppy_mode() {
    let code = r#"
        gecko.args = 1;
        gecko.args.n = 9;
        gecko.args.a.b = 9;
        gecko.args.extra = 1;
        try { gecko.args.list.push(3); } catch (e) {}
        delete gecko.args;
        ({ n: gecko.args.n, b: gecko.args.a.b, len: gecko.args.list.length,
           extra: "extra" in gecko.args, same: typeof gecko.args })
    "#;
    let result = eval_with_args(code, Some(&sample_args())).await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(
        result.output,
        serde_json::json!({"n": 3, "b": 1, "len": 2, "extra": false, "same": "object"})
    );
}

#[tokio::test]
async fn run_args_are_deep_frozen_in_strict_mode() {
    let code = r#"
        "use strict";
        const throws = (f) => { try { f(); return false; } catch (e) { return e instanceof TypeError; } };
        [
            throws(() => { gecko.args.n = 9; }),
            throws(() => { gecko.args.extra = 1; }),
            throws(() => { gecko.args.a.b = 9; }),
            throws(() => { gecko.args.list.push(3); }),
            throws(() => { gecko.args = 1; }),
            throws(() => { delete gecko.args; }),
        ]
    "#;
    let result = eval_with_args(code, Some(&sample_args())).await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(
        result.output,
        serde_json::json!([true, true, true, true, true, true])
    );
}

#[tokio::test]
async fn oversized_run_args_are_refused() {
    let args = serde_json::json!({ "s": "x".repeat(MAX_RUN_ARGS_LEN) });
    let ran = Arc::new(AtomicBool::new(false));
    let flag = ran.clone();
    let cb: ExtensionCallback = Arc::new(move |_, _, _| {
        flag.store(true, Ordering::SeqCst);
        Ok(serde_json::Value::Null)
    });
    let result = WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code: r#"gecko.callExtension("t", "hit", {}); 1"#,
                scopes: &["t:hit".to_string()],
                refused: &[],
                timeout_ms: None,
                args: args.as_object(),
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await;
    assert!(!result.success());
    assert_eq!(result.output, serde_json::Value::Null);
    let err = result.error().expect("an error");
    assert!(
        err.contains("GECKO_ARGS") && err.contains("1048576"),
        "{err}"
    );
    assert!(!ran.load(Ordering::SeqCst), "the guest must never run");
}

#[tokio::test]
async fn run_args_just_under_the_cap_reach_the_guest() {
    // `{"s":"…"}` adds 8 bytes around the string.
    let len = MAX_RUN_ARGS_LEN - 16 - 8;
    let args = serde_json::json!({ "s": "x".repeat(len) });
    assert_eq!(
        serde_json::to_string(&args).unwrap().len(),
        MAX_RUN_ARGS_LEN - 16
    );
    let result = eval_with_args("gecko.args.s.length", Some(&args)).await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(result.output, serde_json::json!(len));
}

#[tokio::test]
async fn a_returned_success_false_is_output() {
    let result = eval_with_args("({ success: false })", None).await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(result.output, serde_json::json!({ "success": false }));
}

#[tokio::test]
async fn a_returned_err_key_is_output() {
    let result = eval_with_args("({ err: 'x' })", None).await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(result.output, serde_json::json!({ "err": "x" }));
}

#[tokio::test]
async fn undefined_is_null_output() {
    let result = eval_with_args("undefined", None).await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(result.output, serde_json::Value::Null);
}

#[tokio::test]
async fn a_throw_is_a_script_failure_with_null_output() {
    let result = eval_with_args("throw new Error('boom')", None).await;
    assert_eq!(result.failure_kind(), Some(FailureKind::Script));
    assert!(result.error().unwrap_or_default().contains("boom"));
    assert_eq!(result.output, serde_json::Value::Null);
}

#[tokio::test]
async fn throwing_a_non_error_is_a_script_failure() {
    let result = eval_with_args("throw 5", None).await;
    assert_eq!(result.failure_kind(), Some(FailureKind::Script));
    assert!(!result.error().unwrap_or_default().trim().is_empty());
}

/// Run arguments nested `depth` objects deep, built without a parser so no parse
/// limit applies on the host.
fn nested_args(depth: usize) -> serde_json::Value {
    let mut v = serde_json::json!(1);
    for _ in 0..depth {
        v = serde_json::json!({ "a": v });
    }
    v
}

#[tokio::test]
async fn deeply_nested_args_freeze() {
    let code =
        "let o = gecko.args; while (typeof o.a === 'object') { o = o.a; } Object.isFrozen(o)";
    let result = eval_with_args(code, Some(&nested_args(127))).await;
    assert!(result.success(), "{:?}", result.error());
    assert_eq!(result.output, serde_json::json!(true));
}

#[tokio::test]
async fn args_past_the_parse_limit_fail_cleanly() {
    let result = eval_with_args("1", Some(&nested_args(200))).await;
    assert_eq!(result.failure_kind(), Some(FailureKind::Script));
    assert!(
        result
            .error()
            .unwrap_or_default()
            .contains("recursion limit"),
        "{:?}",
        result.error()
    );
}

#[tokio::test]
async fn output_over_the_cap_names_the_cap() {
    let executor = WasmExecutor::new().unwrap();
    let result = executor
        .evaluate(
            SandboxRun {
                code: "'x'.repeat(11 * 1024 * 1024)",
                scopes: &[],
                refused: &[],
                timeout_ms: None,
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            None,
        )
        .await;

    assert!(!result.success());
    assert_eq!(
        result.error(),
        Some("guest output exceeded the 10 MiB limit")
    );
}

/// Runs `code` with `scopes` granted and the callback `cb`, returning the result.
async fn run_result(code: &str, scopes: &[&str], cb: ExtensionCallback) -> ExecutionResult {
    let scopes: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code,
                scopes: &scopes,
                refused: &[],
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            Uuid::new_v4(),
            &HostImports::default(),
            Some(cb),
        )
        .await
}

#[tokio::test]
async fn a_malformed_granted_scope_refuses_the_run() {
    for (scopes, bad) in [
        (&["e:f", ":f"][..], ":f"),
        (&["e:"][..], "e:"),
        (&["a:b:c"][..], "a:b:c"),
        (&["bare"][..], "bare"),
    ] {
        let (cb, count) = counting(Ok(json!({})));
        let result = run_result(r#"gecko.callExtension("e", "f", {})"#, scopes, cb).await;
        assert_eq!(
            result.failure_kind(),
            Some(FailureKind::Setup),
            "{scopes:?}"
        );
        let err = result.error().unwrap_or_default();
        assert!(err.contains(&format!("'{bad}'")), "{scopes:?}: {err}");
        assert_eq!(count.load(Ordering::SeqCst), 0, "{scopes:?}: no host call");
    }
}

#[tokio::test]
async fn a_colon_in_a_call_name_cannot_borrow_a_scope() {
    // The grant deliberately differs from the call: the name refusal comes before any
    // scope lookup, so the test is about the ':' in the name.
    for code in [
        r#"gecko.callExtension("a:b", "c", {})"#,
        r#"gecko.callExtension("a", "b:c", {})"#,
    ] {
        let (cb, count) = counting(Ok(json!({})));
        let (ok, _, err) = run(code, &["a:b_c"], cb).await;
        assert!(!ok, "{code}");
        assert!(err.contains("':'"), "{code}: {err}");
        assert_eq!(count.load(Ordering::SeqCst), 0, "{code}: no host call");
    }
}

#[tokio::test]
async fn a_blank_call_name_is_refused() {
    let (cb, count) = counting(Ok(json!({})));
    let (ok, _, err) = run(r#"gecko.callExtension("", "f", {})"#, &["e:f"], cb).await;
    assert!(!ok);
    assert!(err.contains("non-empty"), "{err}");
    assert_eq!(count.load(Ordering::SeqCst), 0, "no host call");
}

/// Regression: every unscopable call name is refused by name, before any scope lookup.
#[tokio::test]
async fn whitespace_and_empty_call_names_are_refused() {
    for code in [
        r#"gecko.callExtension("e", "", {})"#,
        r#"gecko.callExtension("e", "f g", {})"#,
        r#"gecko.callExtension("e f", "g", {})"#,
        r#"gecko.callExtension("e", "f\t", {})"#,
    ] {
        let (cb, count) = counting(Ok(json!({})));
        let (ok, _, err) = run(code, &["e:f"], cb).await;
        assert!(!ok, "{code}");
        assert!(err.contains("non-empty"), "{code}: {err}");
        assert_eq!(count.load(Ordering::SeqCst), 0, "{code}: no host call");
    }
}

/// Regression (S3 order): a bad call name is refused before its args are read, so an
/// oversized payload never shows through.
#[tokio::test]
async fn a_bad_call_name_with_oversized_args_reports_the_name() {
    let (cb, count) = counting(Ok(json!({})));
    let code = r#"gecko.callExtension("e:x", "f", { s: "x".repeat(9 << 20) })"#;
    let (ok, _, err) = run(code, &["e:f"], cb).await;
    assert!(!ok);
    assert!(err.contains("non-empty"), "{err}");
    assert!(!err.contains("8 MiB"), "{err}");
    assert_eq!(count.load(Ordering::SeqCst), 0, "the callback never ran");
}

/// A sink that records what a run sends and requests the run's cancel on its first
/// line (`on_line`) or on the cut notice.
struct Watch {
    lines: std::sync::Mutex<Vec<String>>,
    cut: AtomicBool,
    cancel: Arc<RunControl>,
    on_line: bool,
}

impl Watch {
    fn new(on_line: bool) -> Arc<Self> {
        Arc::new(Self {
            lines: std::sync::Mutex::new(Vec::new()),
            cut: AtomicBool::new(false),
            cancel: Arc::new(RunControl::default()),
            on_line,
        })
    }

    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }
}

impl LogSink for Watch {
    fn line(&self, line: String) {
        self.lines.lock().unwrap().push(line);
        if self.on_line {
            self.cancel.request();
        }
    }

    fn truncated(&self, _limit_bytes: usize, _limit_lines: usize) {
        self.cut.store(true, Ordering::SeqCst);
        if !self.on_line {
            self.cancel.request();
        }
    }
}

/// Evaluates `code` for up to 30 s with `watch` as its log sink and cancel.
async fn eval_watched(code: &str, watch: &Arc<Watch>) -> ExecutionResult {
    let sink: Arc<dyn LogSink> = watch.clone();
    WasmExecutor::new()
        .unwrap()
        .evaluate(
            SandboxRun {
                code,
                scopes: &[],
                refused: &[],
                timeout_ms: Some(30_000),
                args: None,
                stop: None,
                cancel: Some(&watch.cancel),
                logs: Some(&sink),
            },
            Uuid::new_v4(),
            &HostImports::default(),
            None,
        )
        .await
}

#[tokio::test]
async fn a_line_reaches_the_sink_while_the_guest_runs() {
    let watch = Watch::new(true);
    let result = eval_watched(r#"console.log("up"); while (true) {}"#, &watch).await;
    assert_eq!(result.error(), Some("the run was cancelled"), "{result:?}");
    assert!(watch.cancel.stopped());
    assert_eq!(result.logs, vec!["up".to_string()]);
    assert_eq!(watch.lines(), result.logs);
}

#[tokio::test]
async fn the_cut_notice_arrives_while_the_guest_runs() {
    let watch = Watch::new(false);
    let code = r#"const s = "x".repeat(1023);
for (let i = 0; i < 2048; i++) console.log(s);
while (true) {}"#;
    let result = eval_watched(code, &watch).await;
    assert_eq!(
        result.error(),
        Some("the run was cancelled"),
        "{:?}",
        result.error()
    );
    assert!(result.logs_truncated);
    assert!(watch.cut.load(Ordering::SeqCst));
    assert_eq!(watch.lines(), result.logs);
}

#[tokio::test]
async fn a_real_runs_streamed_lines_equal_its_logs() {
    let watch = Watch {
        lines: std::sync::Mutex::new(Vec::new()),
        cut: AtomicBool::new(false),
        cancel: Arc::new(RunControl::default()),
        on_line: false,
    };
    let watch = Arc::new(watch);
    let code = r#"console.log("a", 1); console.log(""); console.log("é€😀"); ({})"#;
    let result = eval_watched(code, &watch).await;
    assert!(result.success(), "{result:?}");
    let expected: Vec<String> = ["a 1", "", "é€😀"].map(String::from).to_vec();
    assert_eq!(watch.lines(), expected);
    assert_eq!(result.logs, expected);
    assert!(!watch.cut.load(Ordering::SeqCst));
}

/// catches: a guest function that sends its arguments in the wrong place, or under a name
/// the host does not read.
#[tokio::test]
async fn http_functions_send_what_they_are_given() {
    for (code, want) in [
        (r#"http.get("c")"#, json!({ "method": "GET" })),
        (
            r#"http.get("c", "files/x", { query: { a: 1 }, headers: { accept: "t" } })"#,
            json!({ "method": "GET", "path": "files/x", "query": { "a": 1 },
                    "headers": { "accept": "t" } }),
        ),
        (
            r#"http.post("c", ["a/b", "c"], { json: { q: ["x"] } })"#,
            json!({ "method": "POST", "path": ["a/b", "c"], "json": { "q": ["x"] } }),
        ),
        (
            r#"http.post("c", undefined, { body: "text" })"#,
            json!({ "method": "POST", "body": "text" }),
        ),
        (
            r#"http.request("c", { method: "POST", path: "p", json: 1 })"#,
            json!({ "method": "POST", "path": "p", "json": 1 }),
        ),
        (r#"http.request("c")"#, json!({})),
    ] {
        let (cb, calls) = recording(|_| Ok(json!({ "status": 404, "headers": {}, "body": "b" })));
        let (ok, out, err) = run(code, &["http:c"], cb).await;
        assert!(ok, "{code}: {err}");
        assert_eq!(out["status"], 404, "{code}");
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "{code}");
        assert_eq!((calls[0].0.as_str(), calls[0].1.as_str()), ("http", "c"));
        assert_eq!(calls[0].2, want, "{code}");
    }
}

/// catches: a `read` that lists; a path left out or converted on the way; a mistake that
/// reaches the host.
#[tokio::test]
async fn files_functions_send_what_they_are_given() {
    for (code, want) in [
        (r#"files.list("f")"#, json!({ "op": "list" })),
        (
            r#"files.list("f", "a/b")"#,
            json!({ "op": "list", "path": "a/b" }),
        ),
        (
            r#"files.read("f", "a/x")"#,
            json!({ "op": "read", "path": "a/x" }),
        ),
    ] {
        let (cb, calls) = recording(|_| Ok(json!({ "it": "is" })));
        let (ok, out, err) = run(code, &["files:f"], cb).await;
        assert!(ok, "{code}: {err}");
        assert_eq!(out, json!({ "it": "is" }), "{code}");
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 1, "{code}");
        assert_eq!((calls[0].0.as_str(), calls[0].1.as_str()), ("files", "f"));
        assert_eq!(calls[0].2, want, "{code}");
    }
    for (code, needle) in [
        ("files.list()", "folder"),
        ("files.read(1, \"x\")", "folder"),
        (r#"files.read("f")"#, "path"),
        (r#"files.read("f", ["a", "x"])"#, "path"),
        (r#"files.list("f", 1)"#, "path"),
    ] {
        let (cb, count) = counting(Ok(json!({})));
        let (ok, _, err) = run(code, &["files:f"], cb).await;
        assert!(!ok, "{code}");
        assert!(
            err.contains("TypeError") && err.contains(needle),
            "{code}: {err}"
        );
        assert_eq!(count.load(Ordering::SeqCst), 0, "{code}: no host call");
    }
}

/// catches: a mistake in a request that is sent without what it says.
#[tokio::test]
async fn http_functions_refuse_what_they_do_not_know() {
    for (code, needle) in [
        ("http.get()", "connection"),
        (r#"http.get("c", "p", { params: {} })"#, "params"),
        (r#"http.get("c", "p", { json: {} })"#, "json"),
        (r#"http.post("c", "p", { path: "q" })"#, "path"),
        (
            r#"http.request("c", { url: "https://evil.example" })"#,
            "url",
        ),
        (r#"http.request("c", "p")"#, "request"),
    ] {
        let (cb, count) = counting(Ok(json!({})));
        let (ok, _, err) = run(code, &["http:c"], cb).await;
        assert!(!ok, "{code}");
        assert!(
            err.contains("TypeError") && err.contains(needle),
            "{code}: {err}"
        );
        assert_eq!(count.load(Ordering::SeqCst), 0, "{code}: no host call");
    }
}
