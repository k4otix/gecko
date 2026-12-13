//! `GeckoRuntime::model_fetch` against a local fake model source: progress reaches
//! the observer as events, and a bad model id is refused before anything is touched.
//!
//! No TypeDB server is involved and nothing leaves the machine; the source is a
//! throwaway HTTP server on a loopback port, and every destination is a temp dir.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use gecko_runtime::{
    ConnectionOpts, GeckoConfig, GeckoRuntime, ModelFetchStatus, Observer, RuntimeError,
    RuntimeEvent, TlsMode,
};

/// Keeps every event in order.
#[derive(Default)]
struct Recorder(Mutex<Vec<RuntimeEvent>>);

impl Observer for Recorder {
    fn event(&self, event: RuntimeEvent) {
        self.0.lock().unwrap().push(event);
    }
}

fn runtime(cfg: GeckoConfig, observer: &Arc<Recorder>) -> GeckoRuntime {
    GeckoRuntime::new(
        cfg,
        ConnectionOpts {
            address: Some("127.0.0.1:1".to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
    .with_observer(Arc::clone(observer) as Arc<dyn Observer>)
}

/// Serves `body` to the next `requests` connections, each answered `200` and closed.
/// Returns the base URL.
fn serve(body: &'static [u8], requests: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for _ in 0..requests {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request);
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(body);
        }
    });
    base
}

fn config(source: Option<String>) -> GeckoConfig {
    let mut cfg = GeckoConfig::default();
    cfg.semantic_index.model_id = "tiny-model@rev1".to_string();
    cfg.semantic_index.model_source = source;
    cfg
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fetch_reports_each_step_as_events_instead_of_printing() {
    let dest = tempfile::tempdir().unwrap();
    let base = serve(b"fake model bytes", 3);
    let observer = Arc::new(Recorder::default());
    let rt = runtime(config(Some(base.clone())), &observer);

    let outcome = rt
        .model_fetch(None, Some(dest.path().join("staged").as_path()))
        .await
        .unwrap();
    assert_eq!(outcome.outcome, ModelFetchStatus::Downloaded);
    assert_eq!(outcome.files.len(), 3);

    let events = observer.0.lock().unwrap();
    match &events[0] {
        RuntimeEvent::FetchingModel {
            model_id,
            mirror,
            source,
            ..
        } => {
            assert_eq!(model_id, "tiny-model@rev1");
            assert_eq!(mirror.as_deref(), Some(base.as_str()));
            assert_eq!(source, &base);
        }
        other => panic!("first event was {other:?}"),
    }
    let started: Vec<&str> = events
        .iter()
        .filter_map(|e| match e {
            RuntimeEvent::FetchingModelFile { filename, url } => {
                assert_eq!(url, &format!("{base}/tiny-model@rev1/{filename}"));
                Some(filename.as_str())
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        started,
        ["config.json", "tokenizer.json", "model.safetensors"]
    );
    let hashed = events
        .iter()
        .filter(|e| matches!(e, RuntimeEvent::ModelFileHashed { .. }))
        .count();
    assert_eq!(
        hashed, 3,
        "an unpinned model's files are hashed, not verified"
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RuntimeEvent::ModelFileProgress { received: 16, .. })),
        "{events:?}"
    );
    assert!(matches!(events.last(), Some(RuntimeEvent::ModelFetchEnded)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_fetch_still_ends_the_model_events() {
    let observer = Arc::new(Recorder::default());
    // Nothing listens on port 1.
    let rt = runtime(config(Some("http://127.0.0.1:1".to_string())), &observer);
    let dest = tempfile::tempdir().unwrap();
    let err = rt.model_fetch(None, Some(dest.path())).await.unwrap_err();
    assert!(matches!(err, RuntimeError::Io { .. }), "{err:?}");
    let events = observer.0.lock().unwrap();
    assert!(matches!(events.last(), Some(RuntimeEvent::ModelFetchEnded)));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_model_id_is_refused_before_any_event_or_disk_access() {
    let observer = Arc::new(Recorder::default());
    let rt = runtime(config(None), &observer);
    let dest: PathBuf = tempfile::tempdir().unwrap().path().join("never-created");

    for bad in ["no-revision", "@rev", "model@", "../escape@rev", "/abs@rev"] {
        let err = rt.model_fetch(Some(bad), Some(&dest)).await.unwrap_err();
        assert!(
            matches!(&err, RuntimeError::InvalidInput { field, .. } if field == "model"),
            "{bad}: {err:?}"
        );
    }
    assert!(!dest.exists());
    assert!(observer.0.lock().unwrap().is_empty());

    // A bad configured id is a config error, not an input error.
    let mut cfg = config(None);
    cfg.semantic_index.model_id = "../escape@rev".to_string();
    let err = runtime(cfg, &observer)
        .model_fetch(None, Some(&dest))
        .await
        .unwrap_err();
    assert!(
        matches!(&err, RuntimeError::Config { field: Some(f), .. } if f == "semantic_index.model_id"),
        "{err:?}"
    );
    assert!(observer.0.lock().unwrap().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_explicit_destination_never_touches_the_cache_root() {
    let observer = Arc::new(Recorder::default());
    let cache = tempfile::tempdir().unwrap().path().join("cache");
    let mut cfg = config(Some("http://127.0.0.1:1".to_string()));
    cfg.cache_dir = Some(cache.to_str().unwrap().to_string());
    let dest = tempfile::tempdir().unwrap();
    let _ = runtime(cfg, &observer)
        .model_fetch(None, Some(dest.path()))
        .await;
    assert!(!cache.exists(), "the cache root was created");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_configured_model_path_never_touches_the_cache_root() {
    let observer = Arc::new(Recorder::default());
    let cache = tempfile::tempdir().unwrap().path().join("cache");
    let models = tempfile::tempdir().unwrap();
    let mut cfg = config(Some("http://127.0.0.1:1".to_string()));
    cfg.cache_dir = Some(cache.to_str().unwrap().to_string());
    cfg.semantic_index.model_path = Some(models.path().to_str().unwrap().to_string());
    let _ = runtime(cfg, &observer).model_fetch(None, None).await;
    assert!(!cache.exists(), "the cache root was created");
}
