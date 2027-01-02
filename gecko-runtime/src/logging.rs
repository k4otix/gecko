//! Process-wide tracing initialization with an optional append-only JSONL file sink.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::sync::Mutex;

use chrono::{SecondsFormat, Utc};
use serde::ser::{SerializeMap, Serializer as _};
use serde_json::{Map, Number, Value};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};
use tracing_subscriber::filter::filter_fn;
use tracing_subscriber::layer::{Context, SubscriberExt};
use tracing_subscriber::registry::LookupSpan;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer};

use crate::RuntimeError;
use crate::policy::absolute_required;

/// Validates that `path` is absolute and opens it for append-only writes.
pub fn open_log_file(path: &Path) -> Result<File, RuntimeError> {
    absolute_required("--log-file", path)?;
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| RuntimeError::Config {
            field: Some("--log-file".to_string()),
            message: format!("cannot open log file {}: {e}", path.display()),
            source: Some(Box::new(e)),
        })
}

/// Whether an event may be logged at all. `rmcp` traces whole protocol messages, and
/// those carry what the tools read and reply with: belief text and a check's output. `ureq`
/// hides the addresses and headers of its requests, but not in what it traces.
pub fn carries_no_payload(metadata: &Metadata<'_>) -> bool {
    let source = metadata.target().split("::").next();
    let payload = matches!(source, Some("rmcp" | "ureq" | "ureq_proto"));
    !(payload && *metadata.level() == Level::TRACE)
}

/// Installs the stderr `fmt` layer and, when `log_file` is given, an append-only
/// JSONL file layer behind one shared `RUST_LOG` filter (defaulting to `info`).
/// The trace events of `rmcp` and `ureq` are never logged.
pub fn init_subscriber(log_file: Option<&Path>) -> Result<(), RuntimeError> {
    let jsonl = log_file
        .map(open_log_file)
        .transpose()?
        .map(JsonlLayer::new);
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let stderr_layer = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false);
    tracing_subscriber::registry()
        .with(filter)
        .with(filter_fn(carries_no_payload))
        .with(stderr_layer)
        .with(jsonl)
        .try_init()
        .map_err(|e| RuntimeError::internal("initializing tracing subscriber", e))
}

/// Stored structured fields attached to an active span's extensions.
#[derive(Default)]
struct SpanFields(Map<String, Value>);

/// A [`Layer`] that emits one self-contained JSON object per line to `W`.
pub struct JsonlLayer<W> {
    writer: Mutex<W>,
}

impl<W> JsonlLayer<W> {
    /// Wraps `writer` behind a poison-safe mutex.
    pub fn new(writer: W) -> Self {
        Self {
            writer: Mutex::new(writer),
        }
    }
}

/// Collects structured event or span fields into a JSON object map.
struct JsonVisitor {
    fields: Map<String, Value>,
}

impl JsonVisitor {
    fn new() -> Self {
        Self { fields: Map::new() }
    }
}

impl Visit for JsonVisitor {
    fn record_f64(&mut self, field: &Field, value: f64) {
        let v = Number::from_f64(value)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(value.to_string()));
        self.fields.insert(field.name().to_string(), v);
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        self.fields
            .insert(field.name().to_string(), Value::Number(value.into()));
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        self.fields
            .insert(field.name().to_string(), Value::Number(value.into()));
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        let v = i64::try_from(value)
            .map(|n| Value::Number(n.into()))
            .unwrap_or_else(|_| Value::String(value.to_string()));
        self.fields.insert(field.name().to_string(), v);
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        let v = u64::try_from(value)
            .map(|n| Value::Number(n.into()))
            .unwrap_or_else(|_| Value::String(value.to_string()));
        self.fields.insert(field.name().to_string(), v);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        self.fields
            .insert(field.name().to_string(), Value::Bool(value));
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        self.fields
            .insert(field.name().to_string(), Value::String(value.to_string()));
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        self.fields
            .insert(field.name().to_string(), Value::String(value.to_string()));
    }

    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        self.fields.insert(
            field.name().to_string(),
            Value::String(format!("{value:?}")),
        );
    }
}

impl<S, W> Layer<S> for JsonlLayer<W>
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    W: Write + Send + 'static,
{
    fn on_new_span(&self, attrs: &Attributes<'_>, id: &Id, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = JsonVisitor::new();
        attrs.record(&mut visitor);
        span.extensions_mut().insert(SpanFields(visitor.fields));
    }

    fn on_record(&self, id: &Id, values: &Record<'_>, ctx: Context<'_, S>) {
        let Some(span) = ctx.span(id) else {
            return;
        };
        let mut visitor = JsonVisitor::new();
        values.record(&mut visitor);
        let mut exts = span.extensions_mut();
        if let Some(existing) = exts.get_mut::<SpanFields>() {
            existing.0.extend(visitor.fields);
        } else {
            exts.insert(SpanFields(visitor.fields));
        }
    }

    fn on_event(&self, event: &Event<'_>, ctx: Context<'_, S>) {
        let mut visitor = JsonVisitor::new();
        event.record(&mut visitor);
        let message = visitor.fields.remove("message");

        let mut buf = Vec::with_capacity(256);
        let serialize_ok = {
            let mut ser = serde_json::Serializer::new(&mut buf);
            (|| -> serde_json::Result<()> {
                let mut map = ser.serialize_map(None)?;
                let ts = Utc::now().to_rfc3339_opts(SecondsFormat::Micros, true);
                map.serialize_entry("timestamp", &ts)?;
                map.serialize_entry("level", event.metadata().level().as_str())?;
                map.serialize_entry("target", event.metadata().target())?;
                if let Some(msg) = &message {
                    map.serialize_entry("message", msg)?;
                }
                if let Some(scope) = ctx.event_scope(event) {
                    // Collect span fields only when at least one active span has fields.
                    let mut span_fields: Option<Map<String, Value>> = None;
                    for span in scope.from_root() {
                        if let Some(stored) = span.extensions().get::<SpanFields>()
                            && !stored.0.is_empty()
                        {
                            let target = span_fields.get_or_insert_with(Map::new);
                            for (k, v) in &stored.0 {
                                target.insert(k.clone(), v.clone());
                            }
                        }
                    }
                    if let Some(fields) = &span_fields {
                        map.serialize_entry("span", fields)?;
                    }
                }
                if !visitor.fields.is_empty() {
                    map.serialize_entry("fields", &visitor.fields)?;
                }
                map.end()
            })()
            .is_ok()
        };
        if !serialize_ok {
            return;
        }
        buf.push(b'\n');
        let mut guard = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        let _ = guard.write_all(&buf);
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::Arc;

    use serde_json::json;
    use tracing::info;

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
            inner.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn config_field(err: RuntimeError) -> Option<String> {
        match err {
            RuntimeError::Config { field, .. } => field,
            other => panic!("expected Config, got {other:?}"),
        }
    }

    #[test]
    fn relative_and_tilde_log_files_are_refused() {
        for raw in ["logs/gecko.jsonl", "~/gecko.jsonl"] {
            let err = open_log_file(Path::new(raw)).unwrap_err();
            assert_eq!(config_field(err).as_deref(), Some("--log-file"), "{raw}");
        }
    }

    #[test]
    fn directory_as_log_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let err = open_log_file(dir.path()).unwrap_err();
        assert_eq!(config_field(err).as_deref(), Some("--log-file"));
    }

    #[test]
    fn open_log_file_appends_without_truncating() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("events.jsonl");
        std::fs::write(&path, "{\"prior\":true}\n").unwrap();
        let mut f = open_log_file(&path).unwrap();
        f.write_all(b"{\"next\":true}\n").unwrap();
        drop(f);
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "{\"prior\":true}\n{\"next\":true}\n");
    }

    #[test]
    fn jsonl_layer_emits_typed_fields_message_and_span_context() {
        let buf = SharedBuf::default();
        let subscriber = tracing_subscriber::registry().with(JsonlLayer::new(buf.clone()));
        tracing::subscriber::with_default(subscriber, || {
            let span = tracing::info_span!(
                "mcp",
                tool = "recall",
                run_id = "01J",
                actor = "agent:claude-code"
            );
            let _enter = span.enter();
            info!(
                hits = 3u64,
                zero_hit = false,
                top_score = 0.875f64,
                nan_score = f64::NAN,
                "mem.recall"
            );
        });

        let raw = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = raw.lines().collect();
        assert_eq!(lines.len(), 1, "{raw}");
        let v: Value = serde_json::from_str(lines[0]).unwrap();
        assert!(chrono::DateTime::parse_from_rfc3339(v["timestamp"].as_str().unwrap()).is_ok());
        assert_eq!(v["level"], "INFO");
        assert_eq!(v["message"], "mem.recall");
        assert_eq!(
            v["span"],
            json!({
                "tool": "recall",
                "run_id": "01J",
                "actor": "agent:claude-code"
            })
        );
        assert_eq!(v["fields"]["hits"], 3);
        assert_eq!(v["fields"]["zero_hit"], false);
        assert_eq!(v["fields"]["top_score"], 0.875);
        assert_eq!(v["fields"]["nan_score"], "NaN");
    }
}
