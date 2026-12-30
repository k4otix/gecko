use boa_engine::{
    Context, JsNativeError, JsObject, JsResult, JsValue, NativeFunction, Source, js_string,
    object::{IntegrityLevel, ObjectInitializer},
    property::{Attribute, PropertyKey},
};
use serde_json::{Value, json};
use std::io::{self, Read};

#[link(wasm_import_module = "env")]
unsafe extern "C" {
    fn host_call_extension(
        ext_name_ptr: *const u8,
        ext_name_len: usize,
        func_name_ptr: *const u8,
        func_name_len: usize,
        args_json_ptr: *const u8,
        args_json_len: usize,
    ) -> i32;

    fn host_read_reply(out_buf_ptr: *mut u8, out_buf_capacity: usize) -> i32;
}

fn type_error(message: String) -> boa_engine::JsError {
    JsNativeError::typ().with_message(message).into()
}

/// The shared host-call marshalling seam.
///
/// Serializes `args_json` and calls `host_call_extension`, which runs the call once
/// and returns the length of its outcome: `+len` for a JSON reply, `-len` for an
/// error message. The guest then allocates exactly that many bytes and reads the
/// outcome with `host_read_reply`.
fn host_call(ext: &str, func: &str, args_json: &Value) -> JsResult<Value> {
    let args_str = serde_json::to_string(args_json).map_err(|e| {
        JsNativeError::error().with_message(format!("failed to serialize host call args: {e}"))
    })?;

    let ret = unsafe {
        host_call_extension(
            ext.as_ptr(),
            ext.len(),
            func.as_ptr(),
            func.len(),
            args_str.as_ptr(),
            args_str.len(),
        )
    };
    if ret == 0 {
        return Err(JsNativeError::error()
            .with_message("host call returned no reply")
            .into());
    }

    let mut out_buf = vec![0u8; ret.unsigned_abs() as usize];
    let read = unsafe { host_read_reply(out_buf.as_mut_ptr(), out_buf.len()) };
    if read < 0 {
        return Err(JsNativeError::error()
            .with_message(format!("host reply could not be read (code {read})"))
            .into());
    }
    out_buf.truncate(read as usize);

    if ret < 0 {
        let err = String::from_utf8_lossy(&out_buf).into_owned();
        return Err(JsNativeError::error()
            .with_message(format!("Host call failed: {err}"))
            .into());
    }
    serde_json::from_slice(&out_buf).map_err(|e| {
        JsNativeError::error()
            .with_message(format!("host reply was not valid JSON: {e}"))
            .into()
    })
}

/// Reads a required string positional arg, throwing a JS error naming it if the
/// arg is absent or not a string — a fail-fast on the guest side (the host also
/// validates).
fn require_str_arg(args: &[JsValue], idx: usize, name: &str) -> JsResult<String> {
    args.get(idx)
        .and_then(JsValue::as_string)
        .map(|s| s.to_std_string_escaped())
        .ok_or_else(|| type_error(format!("mem: missing required string argument '{name}'")))
}

/// Converts a guest value to its JSON wire form: `undefined` is absent (`None`),
/// and a non-finite number, a function, or a value `to_json` cannot convert or
/// gives no JSON for (a `Symbol`, a cyclic object, a `BigInt`) is a `TypeError`
/// naming `name`. Anything else is forwarded as JSON unchanged; the host judges
/// its type.
fn to_wire(v: &JsValue, name: &str, context: &mut Context) -> JsResult<Option<Value>> {
    if v.is_undefined() {
        return Ok(None);
    }
    if v.as_number().is_some_and(|n| !n.is_finite()) {
        return Err(type_error(format!("'{name}' must be a finite number")));
    }
    if v.is_callable() {
        return Err(type_error(format!("'{name}' must not be a function")));
    }
    match v.to_json(context) {
        Ok(Some(json)) => Ok(Some(json)),
        Ok(None) => Err(type_error(format!("'{name}' has no JSON form"))),
        Err(e) => Err(type_error(format!(
            "'{name}' cannot be converted to JSON: {e}"
        ))),
    }
}

/// An optional positional arg in wire form: absent and `undefined` are `None`.
fn opt_arg(
    args: &[JsValue],
    idx: usize,
    name: &str,
    context: &mut Context,
) -> JsResult<Option<Value>> {
    match args.get(idx) {
        Some(v) => to_wire(v, name, context),
        None => Ok(None),
    }
}

/// The fields of a request, by wire key.
type Payload = serde_json::Map<String, Value>;

/// Reads the bag at `args[idx]`: `None` when it is absent, `undefined` or `null`, and a
/// `TypeError` naming `param` when it is no object. Its own keys must each appear in
/// `allowed` (`(guestKey, wire_key)` pairs), checked before any value is read; and each
/// value goes through [`to_wire`], an `undefined` value being omitted.
fn read_bag(
    args: &[JsValue],
    idx: usize,
    param: &str,
    allowed: &[(&str, &str)],
    context: &mut Context,
) -> JsResult<Option<Payload>> {
    let Some(bag) = args.get(idx).filter(|v| !v.is_undefined() && !v.is_null()) else {
        return Ok(None);
    };
    let obj = match bag.as_object() {
        Some(obj) if !bag.is_callable() && !obj.is_array() => obj,
        _ => return Err(type_error(format!("'{param}' must be an object"))),
    };
    let accepted = || {
        allowed
            .iter()
            .map(|(k, _)| *k)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut keys = Vec::new();
    for key in obj.own_property_keys(context)? {
        let name = match &key {
            PropertyKey::String(s) => s.to_std_string_escaped(),
            PropertyKey::Index(i) => i.get().to_string(),
            PropertyKey::Symbol(_) => continue,
        };
        let Some(&(_, wire)) = allowed.iter().find(|(k, _)| *k == name) else {
            return Err(type_error(format!(
                "'{param}' does not accept '{name}'; it accepts {}",
                accepted()
            )));
        };
        keys.push((key, name, wire));
    }
    let mut fields = Payload::new();
    for (key, name, wire) in keys {
        let value = obj.get(key, context)?;
        if let Some(json) = to_wire(&value, &name, context)? {
            fields.insert(wire.to_string(), json);
        }
    }
    Ok(Some(fields))
}

// ── mem.* namespace ──────────────────────────────────────────────────────────
//
// Each guest method checks argument shape, renames its options to the snake_case
// wire keys that `sandbox/mem_host/request.rs` in the engine parses, and forwards every
// value unconverted: the host is the single authority on types and ranges. A key is
// omitted when its value is absent. Who the run is, and with what authority it acts, is
// the host's to say; it refuses a payload that names them.

/// The options of a new belief, in `mem.assert` and in the successor of `mem.end`.
const BELIEF_OPTIONS: [(&str, &str); 5] = [
    ("confidence", "confidence"),
    ("validFrom", "valid_from"),
    ("validTo", "valid_to"),
    ("visibility", "visibility"),
    ("method", "method"),
];

/// Calls the host's `mem` function `func` and returns its reply.
fn call_mem(func: &str, payload: Payload, context: &mut Context) -> JsResult<JsValue> {
    let reply = host_call("mem", func, &Value::Object(payload))?;
    JsValue::from_json(&reply, context)
}

/// A payload that holds the required string argument `args[idx]` under `key`.
fn payload_with(args: &[JsValue], idx: usize, name: &str, key: &str) -> JsResult<Payload> {
    let text = require_str_arg(args, idx, name)?;
    Ok(Payload::from_iter([(key.to_string(), json!(text))]))
}

/// Adds the optional argument `args[idx]` to `payload` under its own name.
fn add_arg(
    payload: &mut Payload,
    args: &[JsValue],
    idx: usize,
    name: &str,
    context: &mut Context,
) -> JsResult<()> {
    if let Some(value) = opt_arg(args, idx, name, context)? {
        payload.insert(name.to_string(), value);
    }
    Ok(())
}

/// `mem.observe(text, { eventTime }?)` → `{ id }`.
fn mem_observe(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut payload = payload_with(args, 0, "text", "text")?;
    let opts = read_bag(args, 1, "opts", &[("eventTime", "event_time")], context)?;
    payload.extend(opts.unwrap_or_default());
    call_mem("observe", payload, context)
}

/// `mem.ingest(messages, candidates, { visibility }?)` → `{ uncited_messages, results }`, one
/// result for each candidate, in order. The host judges the two lists, entries included.
fn mem_ingest(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut payload = Payload::new();
    add_arg(&mut payload, args, 0, "messages", context)?;
    add_arg(&mut payload, args, 1, "candidates", context)?;
    let opts = read_bag(args, 2, "opts", &[("visibility", "visibility")], context)?;
    payload.extend(opts.unwrap_or_default());
    call_mem("ingest", payload, context)
}

/// `mem.assert(text, evidence?, opts?)` → `{ id }`, with `replaced` beside it when
/// `opts.replaces` names a belief, or `{ near_duplicates }` when nothing was written.
fn mem_assert(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut payload = payload_with(args, 0, "text", "text")?;
    add_arg(&mut payload, args, 1, "evidence", context)?;
    let mut allowed = BELIEF_OPTIONS.to_vec();
    allowed.extend([("proceed", "proceed"), ("replaces", "replaces")]);
    let opts = read_bag(args, 2, "opts", &allowed, context)?;
    payload.extend(opts.unwrap_or_default());
    call_mem("assert", payload, context)
}

/// `mem.end(id, successor?, { reason, effectiveAt, sameClaim }?)` →
/// `{ id, edge_id, successor, effective_at, undermined }`. `successor` is a new belief,
/// `{ text, evidence, …options }`, or `null`.
fn mem_end(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut payload = payload_with(args, 0, "id", "id")?;
    let mut allowed = BELIEF_OPTIONS.to_vec();
    allowed.extend([("text", "text"), ("evidence", "evidence")]);
    if let Some(successor) = read_bag(args, 1, "successor", &allowed, context)? {
        payload.insert("successor".to_string(), Value::Object(successor));
    }
    let allowed = [
        ("reason", "reason"),
        ("effectiveAt", "effective_at"),
        ("sameClaim", "same_claim"),
    ];
    let opts = read_bag(args, 2, "opts", &allowed, context)?;
    payload.extend(opts.unwrap_or_default());
    call_mem("end", payload, context)
}

/// `mem.withdraw(id, reason?)` →
/// `{ edge_id, kind, restored, ended_successor, undermined }`. `id` is that of an edge or
/// an anomaly.
fn mem_withdraw(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut payload = payload_with(args, 0, "id", "id")?;
    add_arg(&mut payload, args, 1, "reason", context)?;
    call_mem("withdraw", payload, context)
}

/// `mem.contest(claims)` → `{ anomaly, edge_id }`. A missing `claims` is sent as missing,
/// and the host refuses it.
fn mem_contest(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut payload = Payload::new();
    add_arg(&mut payload, args, 0, "claims", context)?;
    call_mem("contest", payload, context)
}

/// `mem.restsOn(resting, assumptions)` → `{ resting, edges }`. A missing `assumptions` is
/// sent as missing, and the host refuses it.
fn mem_rests_on(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut payload = payload_with(args, 0, "resting", "resting")?;
    add_arg(&mut payload, args, 1, "assumptions", context)?;
    call_mem("rests_on", payload, context)
}

/// `mem.recall(query, budget?)` → `[{ id, text, score, matched_identifiers }]`,
/// unwrapped from the host's `{ chunks }`.
fn mem_recall(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let mut payload = payload_with(args, 0, "query", "text")?;
    let allowed = [
        ("maxChunks", "max_chunks"),
        ("asOf", "as_of"),
        ("knownAt", "known_at"),
        ("minTier", "min_tier"),
        ("edgeKind", "edge_kind"),
        ("excludeContested", "exclude_contested"),
    ];
    let budget = read_bag(args, 1, "budget", &allowed, context)?;
    payload.extend(budget.unwrap_or_default());
    let reply = host_call("mem", "recall", &Value::Object(payload))?;
    match reply.get("chunks") {
        Some(chunks @ Value::Array(_)) => JsValue::from_json(chunks, context),
        _ => Err(JsNativeError::error()
            .with_message("mem.recall reply carries no chunks array")
            .into()),
    }
}

/// `mem.observations()` → `[{ id, extension, function, outcome }]`, the calls this run made.
fn mem_observations(
    _this: &JsValue,
    _args: &[JsValue],
    context: &mut Context,
) -> JsResult<JsValue> {
    call_mem("observations", Payload::new(), context)
}

/// A function of the `mem`, the `http` or the `files` object.
type GuestFn = fn(&JsValue, &[JsValue], &mut Context) -> JsResult<JsValue>;

/// An object's function: its name, and its number of parameters last.
type Named = (&'static str, GuestFn, usize);

/// The functions of the `mem` object, each with its name and its number of parameters.
const MEM_FUNCTIONS: [Named; 9] = [
    ("observe", mem_observe, 2),
    ("assert", mem_assert, 3),
    ("end", mem_end, 3),
    ("withdraw", mem_withdraw, 2),
    ("contest", mem_contest, 1),
    ("restsOn", mem_rests_on, 2),
    ("recall", mem_recall, 2),
    ("observations", mem_observations, 0),
    ("ingest", mem_ingest, 3),
];

// ── http.* namespace ─────────────────────────────────────────────────────────
//
// Each method checks argument shape and forwards every value unconverted: the host decides
// what a request may hold, and where it goes. A connection is a function of the extension
// `http`, so the scope that lets a playbook use one names it.

/// Sends the request `payload` over the connection `args[0]` and returns its answer.
fn call_http(args: &[JsValue], payload: Payload, context: &mut Context) -> JsResult<JsValue> {
    let connection = args
        .first()
        .and_then(JsValue::as_string)
        .map(|s| s.to_std_string_escaped())
        .ok_or_else(|| type_error("http: 'connection' must be a string".to_string()))?;
    let reply = host_call("http", &connection, &Value::Object(payload))?;
    JsValue::from_json(&reply, context)
}

/// A `method` request to `args[1]`, a path, with the options `allowed` at `args[2]`.
fn http_with(
    method: &str,
    allowed: &[(&str, &str)],
    args: &[JsValue],
    context: &mut Context,
) -> JsResult<JsValue> {
    let mut payload = Payload::from_iter([("method".to_string(), json!(method))]);
    add_arg(&mut payload, args, 1, "path", context)?;
    payload.extend(read_bag(args, 2, "opts", allowed, context)?.unwrap_or_default());
    call_http(args, payload, context)
}

/// `http.get(connection, path?, { query, headers }?)` → `{ status, headers, body }`.
fn http_get(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let allowed = [("query", "query"), ("headers", "headers")];
    http_with("GET", &allowed, args, context)
}

/// `http.post(connection, path?, { query, headers, body, json }?)` →
/// `{ status, headers, body }`.
fn http_post(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let allowed = [
        ("query", "query"),
        ("headers", "headers"),
        ("body", "body"),
        ("json", "json"),
    ];
    http_with("POST", &allowed, args, context)
}

/// `http.request(connection, { method, path, query, headers, body, json }?)` →
/// `{ status, headers, body }`.
fn http_request(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let allowed = [
        ("method", "method"),
        ("path", "path"),
        ("query", "query"),
        ("headers", "headers"),
        ("body", "body"),
        ("json", "json"),
    ];
    let payload = read_bag(args, 1, "request", &allowed, context)?.unwrap_or_default();
    call_http(args, payload, context)
}

/// The functions of the `http` object, each with its name and its number of parameters.
const HTTP_FUNCTIONS: [Named; 3] = [
    ("get", http_get, 3),
    ("post", http_post, 3),
    ("request", http_request, 2),
];

// ── files.* namespace ────────────────────────────────────────────────────────
//
// A folder is a function of the extension `files`, so the scope that lets a playbook read one
// names it. The host decides what a path may be.

/// The string at `args[idx]`, the parameter `what`.
fn files_string(args: &[JsValue], idx: usize, what: &str) -> JsResult<String> {
    args.get(idx)
        .and_then(JsValue::as_string)
        .map(|s| s.to_std_string_escaped())
        .ok_or_else(|| type_error(format!("files: '{what}' must be a string")))
}

/// `files.list(folder, path?)` → `{ entries: [{ name, kind, size, modified }], skipped }`, one
/// level: the folder itself, or `path` in it.
fn files_list(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let folder = files_string(args, 0, "folder")?;
    let mut payload = json!({ "op": "list" });
    if args.get(1).is_some_and(|path| !path.is_undefined()) {
        payload["path"] = json!(files_string(args, 1, "path")?);
    }
    JsValue::from_json(&host_call("files", &folder, &payload)?, context)
}

/// `files.read(folder, path)` → `{ text, size, modified }`, the whole file.
fn files_read(_this: &JsValue, args: &[JsValue], context: &mut Context) -> JsResult<JsValue> {
    let folder = files_string(args, 0, "folder")?;
    let payload = json!({ "op": "read", "path": files_string(args, 1, "path")? });
    JsValue::from_json(&host_call("files", &folder, &payload)?, context)
}

/// The functions of the `files` object, each with its name and its number of parameters.
const FILES_FUNCTIONS: [Named; 2] = [("list", files_list, 2), ("read", files_read, 2)];

/// `gecko.callExtension(ext, func, args?)` — the generic host-call surface. `ext`
/// and `func` must be strings; an absent, `undefined` or `null` `args` is sent as
/// `{}`, and any other `args` goes through [`to_wire`].
fn gecko_call_extension(
    _this: &JsValue,
    args: &[JsValue],
    context: &mut Context,
) -> JsResult<JsValue> {
    let name = |idx: usize, what: &str| {
        args.get(idx)
            .and_then(JsValue::as_string)
            .map(|s| s.to_std_string_escaped())
            .ok_or_else(|| type_error(format!("gecko.callExtension: '{what}' must be a string")))
    };
    let ext_name = name(0, "ext")?;
    let func_name = name(1, "func")?;
    let args_json = match opt_arg(args, 2, "args", context)? {
        None | Some(Value::Null) => json!({}),
        Some(v) => v,
    };

    let reply = host_call(&ext_name, &func_name, &args_json)?;
    JsValue::from_json(&reply, context)
}

/// Reads the run arguments from `GECKO_ARGS`, which the host always sets to a JSON
/// object.
fn read_run_args() -> Result<Value, String> {
    let raw = std::env::var("GECKO_ARGS").map_err(|e| format!("GECKO_ARGS is unreadable: {e}"))?;
    match serde_json::from_str::<Value>(&raw) {
        Ok(args @ Value::Object(_)) => Ok(args),
        Ok(_) => Err("GECKO_ARGS is not a JSON object".to_string()),
        Err(e) => Err(format!("GECKO_ARGS is not valid JSON: {e}")),
    }
}

/// Freezes `obj` and every object reachable through its own property values.
fn deep_freeze(obj: &JsObject, context: &mut Context) -> JsResult<()> {
    let mut pending = vec![obj.clone()];
    while let Some(o) = pending.pop() {
        if !o.set_integrity_level(IntegrityLevel::Frozen, context)? {
            return Err(type_error("gecko.args could not be frozen".to_string()));
        }
        for key in o.own_property_keys(context)? {
            if let Some(child) = o.get(key, context)?.as_object() {
                pending.push(child);
            }
        }
    }
    Ok(())
}

/// The run arguments as a deep-frozen guest object.
fn frozen_run_args(args: &Value, context: &mut Context) -> JsResult<JsValue> {
    let value = JsValue::from_json(args, context)?;
    let Some(obj) = value.as_object() else {
        return Err(type_error("gecko.args must be an object".to_string()));
    };
    deep_freeze(&obj, context)?;
    Ok(value)
}

#[allow(clippy::too_many_lines)]
fn main() {
    // Read the JavaScript code from standard input
    let mut code = String::new();
    if let Err(e) = io::stdin().read_to_string(&mut code) {
        print_err(&format!("Failed to read stdin: {e}"));
        return;
    }

    if code.is_empty() {
        print_err("No code provided");
        return;
    }

    let run_args = match read_run_args() {
        Ok(args) => args,
        Err(e) => {
            print_err(&e);
            return;
        }
    };

    // Initialize the Boa JavaScript context
    let mut context = Context::default();

    // Register a simple console.log polyfill
    let console_log = NativeFunction::from_fn_ptr(|_this, args, context| {
        let mut msg = String::new();
        for arg in args {
            if !msg.is_empty() {
                msg.push(' ');
            }
            if let Ok(s) = arg.to_string(context) {
                msg.push_str(&s.to_std_string_escaped());
            }
        }
        // Print to stderr so we don't corrupt JSON output on stdout
        eprintln!("{msg}");
        Ok(JsValue::undefined())
    });

    let console = ObjectInitializer::new(&mut context)
        .function(console_log, js_string!("log"), 1)
        .build();

    context
        .register_global_property(js_string!("console"), console, Attribute::all())
        .expect("Failed to register console");

    // Register the `gecko` global: the generic host-call surface, and the run's
    // arguments as `gecko.args`, a non-writable, non-configurable, deep-frozen
    // property.
    let args = match frozen_run_args(&run_args, &mut context) {
        Ok(args) => args,
        Err(e) => {
            print_err(&format!("Failed to expose gecko.args: {e}"));
            return;
        }
    };
    let gecko = ObjectInitializer::new(&mut context)
        .property(
            js_string!("args"),
            args,
            Attribute::READONLY | Attribute::ENUMERABLE,
        )
        .function(
            NativeFunction::from_fn_ptr(gecko_call_extension),
            js_string!("callExtension"),
            3,
        )
        .build();

    context
        .register_global_property(js_string!("gecko"), gecko, Attribute::all())
        .expect("Failed to register gecko");

    // Register the `mem` global, the run's memory, and `http` and `files`, the connections and
    // folders it may use.
    let namespaces: [(&str, &[Named]); 3] = [
        ("mem", &MEM_FUNCTIONS),
        ("http", &HTTP_FUNCTIONS),
        ("files", &FILES_FUNCTIONS),
    ];
    for (namespace, functions) in namespaces {
        let mut object = ObjectInitializer::new(&mut context);
        for &(name, function, parameters) in functions {
            object.function(
                NativeFunction::from_fn_ptr(function),
                js_string!(name),
                parameters,
            );
        }
        let object = object.build();
        context
            .register_global_property(js_string!(namespace), object, Attribute::all())
            .expect("Failed to register a namespace");
    }

    // Evaluate the code
    let source = Source::from_bytes(code.as_bytes());
    match context.eval(source) {
        Ok(value) => {
            // Attempt to convert the resulting value to JSON string
            // We use JS `JSON.stringify` equivalent via Boa
            match value.to_json(&mut context) {
                // A result with no JSON form (`undefined`) is `null`.
                Ok(json_val) => print_ok(json_val.unwrap_or(Value::Null)),
                Err(e) => {
                    print_err(&format!("Failed to stringify result: {e}"));
                }
            }
        }
        Err(e) => {
            let err_str = e.to_string();
            print_err(&format!("JS Execution Error: {err_str}"));
        }
    }
}

/// Prints the run's result as the one stdout line the host reads: `{"ok": value}`.
fn print_ok(value: Value) {
    let mut envelope = serde_json::Map::with_capacity(1);
    envelope.insert("ok".to_string(), value);
    println!("{}", Value::Object(envelope));
}

/// Prints the error that ended the run as the one stdout line the host reads:
/// `{"err": message}`.
fn print_err(message: &str) {
    println!("{}", json!({ "err": message }));
}
