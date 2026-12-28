//! The real, candle-backed [`Embedder`]: `bge-large-en-v1.5` (BERT, 1024-dim),
//! run in-process on CPU. Behind the NON-default `real-embedder` feature so the
//! fast/default build never compiles candle.
//!
//! ## Load-bearing rule #1 — the model is a runtime asset
//! No weights enter cargo's world: the struct holds only a `model_dir` PATH
//! (resolved from `model_id` by the caller, always OUTSIDE the build tree). The
//! ~1.3GB is loaded from disk, never `include_bytes!`'d.
//!
//! ## Lazy load
//! Construction touches NO files. The model + tokenizer load on the FIRST embed,
//! once, and are reused for the rest of the process (a `Mutex<Option<_>>` cell). A
//! documentation-only run (`enabled=[]`, no beliefs → no embed) never loads it.
//! On first embed, if the model dir is absent: `auto_fetch=false` (default) yields
//! an actionable error pointing at `gecko model fetch` — never a silent 1.3GB
//! pull; `auto_fetch=true` fetches then loads.
//!
//! ## BGE specifics
//! - Query/document asymmetry is enforced on the trait: [`Embedder::embed_query`]
//!   prepends the BGE search prefix; [`Embedder::embed_document`] does not; both
//!   run the same forward pass. [`Embedder::embed`] defaults to the document side.
//! - Pooling is **CLS-token** (BGE's recommended pooling), then **L2-normalize**
//!   so downstream cosine is a plain dot product.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use candle_core::{Device, IndexOp, Tensor};
use candle_nn::VarBuilder;
use candle_transformers::models::bert::{BertModel, Config as BertConfig, DTYPE};
use gecko_extension_api::{Embedder, EpistemicError};
use tokenizers::Tokenizer;

use crate::{QUERY_PREFIX, fetch, l2_normalize};

/// `bge-large-en-v1.5` output dimensionality.
const BGE_DIM: usize = 1024;

/// The real candle/BERT embedder. See the module docs for the lazy-load and
/// runtime-asset contracts.
pub struct CandleEmbedder {
    /// `"<model>@<revision>"` — the model identity recorded in the index header.
    model_id: String,
    /// The resolved on-disk model directory (weights + tokenizer + config). Always
    /// OUTSIDE the build tree; never dereferenced until the first embed.
    model_dir: PathBuf,
    /// Whether a missing model may be auto-downloaded on first embed. Default
    /// false — GECKO never silently pulls ~1.3GB.
    auto_fetch: bool,
    /// Optional mirror base URL for acquisition (`None` ⇒ HuggingFace).
    source: Option<String>,
    /// The lazily-loaded model+tokenizer, populated on first embed and reused.
    /// Held as an `Arc` so a concurrent embed can clone out the handle and run its
    /// forward pass WITHOUT holding the mutex (the mutex guards only the one-time
    /// load; the loaded state is immutable and shared read-only thereafter).
    loaded: Mutex<Option<Arc<Loaded>>>,
}

/// The loaded state: constructed once on first embed.
struct Loaded {
    model: BertModel,
    tokenizer: Tokenizer,
    device: Device,
}

impl CandleEmbedder {
    /// Constructs the embedder WITHOUT loading anything (lazy). No file access
    /// happens here — this is what lets a doc-only run skip the 1.3GB entirely.
    pub fn new(
        model_id: impl Into<String>,
        model_dir: impl Into<PathBuf>,
        auto_fetch: bool,
        source: Option<String>,
    ) -> Self {
        Self {
            model_id: model_id.into(),
            model_dir: model_dir.into(),
            auto_fetch,
            source,
            loaded: Mutex::new(None),
        }
    }

    /// Whether the model has been loaded yet (for the lazy-load assertion in
    /// tests: constructing + a doc-only run must leave this `false`). `Err` if
    /// the internal lock is poisoned (a prior panic mid-load), rather than
    /// panicking itself.
    pub fn is_loaded(&self) -> Result<bool, EpistemicError> {
        Ok(self.lock_loaded()?.is_some())
    }

    /// Locks `self.loaded`, mapping mutex poisoning to a caller-visible `Err`
    /// instead of panicking.
    fn lock_loaded(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<Arc<Loaded>>>, EpistemicError> {
        self.loaded
            .lock()
            .map_err(|_| EpistemicError::Embedding("embedder mutex poisoned".into()))
    }

    /// Resolves + verifies the model dir (fetching if allowed), then loads the
    /// weights, tokenizer, and config. Called once, under the lock.
    fn load(&self) -> Result<Loaded, EpistemicError> {
        let weights = self.model_dir.join("model.safetensors");
        if !fetch::is_cached(&self.model_dir) {
            if self.auto_fetch {
                fetch::fetch_model(
                    &self.model_id,
                    &self.model_dir,
                    self.source.as_deref(),
                    false,
                    fetch::known_checksums(&self.model_id),
                    &mut |_| {},
                )
                .map_err(|e| {
                    EpistemicError::Embedding(format!(
                        "auto-fetch of '{}' failed: {e:#}",
                        self.model_id
                    ))
                })?;
            } else {
                return Err(EpistemicError::Embedding(format!(
                    "embedding model '{}' is not staged at {}. Run `gecko model fetch` to \
                     download it (~1.3GB), point [semantic_index] model_path at a \
                     pre-provisioned dir, or set auto_fetch=true to fetch on first use.",
                    self.model_id,
                    self.model_dir.display()
                )));
            }
        }

        let device = Device::Cpu;
        let config_path = self.model_dir.join("config.json");
        let tok_path = self.model_dir.join("tokenizer.json");

        let config_str = std::fs::read_to_string(&config_path).map_err(|e| {
            EpistemicError::Embedding(format!("cannot read {}: {e}", config_path.display()))
        })?;
        let config: BertConfig = serde_json::from_str(&config_str).map_err(|e| {
            EpistemicError::Embedding(format!("cannot parse {}: {e}", config_path.display()))
        })?;

        let tokenizer = Tokenizer::from_file(&tok_path)
            .map_err(|e| EpistemicError::Embedding(format!("cannot load tokenizer: {e}")))?;

        // SAFETY: mmap of a read-only weights file we just verified is present.
        let vb = unsafe {
            VarBuilder::from_mmaped_safetensors(std::slice::from_ref(&weights), DTYPE, &device)
                .map_err(|e| {
                    EpistemicError::Embedding(format!("cannot mmap {}: {e}", weights.display()))
                })?
        };
        let model = BertModel::load(vb, &config)
            .map_err(|e| EpistemicError::Embedding(format!("cannot build BERT model: {e}")))?;

        Ok(Loaded {
            model,
            tokenizer,
            device,
        })
    }

    /// Runs the BERT forward pass over `text`, CLS-pools, and L2-normalizes.
    /// Loads the model on first call (lazy), reusing it thereafter.
    fn embed_pooled(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        // Hold the mutex only for the one-time lazy load, then clone out the shared
        // handle and DROP the guard — the forward pass below runs lock-free, so
        // concurrent embeds parallelize instead of serializing on the mutex.
        let loaded = {
            let mut guard = self.lock_loaded()?;
            if guard.is_none() {
                *guard = Some(Arc::new(self.load()?));
            }
            Arc::clone(guard.as_ref().expect("just loaded"))
        };

        let encoding = loaded
            .tokenizer
            .encode(text, true)
            .map_err(|e| EpistemicError::Embedding(format!("tokenization failed: {e}")))?;

        let ids = encoding.get_ids();
        let mask = encoding.get_attention_mask();

        let to_err = |e: candle_core::Error| EpistemicError::Embedding(format!("tensor op: {e}"));

        let input_ids = Tensor::new(ids, &loaded.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(to_err)?;
        let token_type_ids = input_ids.zeros_like().map_err(to_err)?;
        let attention_mask = Tensor::new(mask, &loaded.device)
            .and_then(|t| t.unsqueeze(0))
            .map_err(to_err)?;

        // sequence_output: [1, seq_len, hidden]
        let sequence = loaded
            .model
            .forward(&input_ids, &token_type_ids, Some(&attention_mask))
            .map_err(to_err)?;

        // CLS pooling: token 0 of the single batch row → [hidden].
        let cls = sequence.i((0, 0)).map_err(to_err)?;
        let vec: Vec<f32> = cls.to_vec1().map_err(to_err)?;
        Ok(l2_normalize(vec))
    }
}

/// The document input is the raw text; the query input prepends the BGE prefix.
/// Factored out (and unit-tested) so the query/document asymmetry can't drift.
fn query_input(text: &str) -> String {
    format!("{QUERY_PREFIX}{text}")
}

impl Embedder for CandleEmbedder {
    fn model_id(&self) -> &str {
        &self.model_id
    }

    fn dim(&self) -> usize {
        BGE_DIM
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.embed_pooled(&query_input(text))
    }

    fn embed_document(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.embed_pooled(text)
    }

    fn is_ready(&self) -> bool {
        self.is_loaded().unwrap_or(false) || fetch::is_cached(&self.model_dir)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_input_prepends_the_bge_prefix() {
        assert_eq!(
            query_input("lateral movement via smb"),
            "Represent this sentence for searching relevant passages: lateral movement via smb"
        );
        // The document side is left untouched (the asymmetry).
        assert_ne!(query_input("x"), "x");
    }

    #[test]
    fn construction_is_lazy_and_touches_no_files() {
        // A deliberately-nonexistent dir: constructing must NOT load or fetch.
        let e = CandleEmbedder::new(
            "bge-large-en-v1.5@abc",
            "/nonexistent/gecko-model-dir",
            false,
            None,
        );
        assert!(
            !e.is_loaded().unwrap(),
            "construction must not load the model"
        );
        assert_eq!(e.model_id(), "bge-large-en-v1.5@abc");
        assert_eq!(e.dim(), BGE_DIM);
        assert!(
            !e.is_loaded().unwrap(),
            "querying identity must not load the model"
        );
    }

    #[test]
    fn candle_is_ready_only_when_loaded_or_staged() {
        let dir = tempfile::tempdir().unwrap();
        let e = CandleEmbedder::new("bge-large-en-v1.5@abc", dir.path(), true, None);
        assert!(
            !e.is_ready(),
            "an empty dir is not ready, even with auto_fetch"
        );
        for f in fetch::REQUIRED_FILES {
            std::fs::write(dir.path().join(f), b"x").unwrap();
        }
        assert!(e.is_ready(), "a staged dir is ready");
    }

    #[test]
    fn missing_model_without_auto_fetch_is_an_actionable_error() {
        let e = CandleEmbedder::new(
            "bge-large-en-v1.5@abc",
            "/nonexistent/gecko-model-dir",
            false,
            None,
        );
        let err = e.embed_document("anything").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("gecko model fetch"),
            "error should point at `gecko model fetch`, got: {msg}"
        );
        // It must NOT have silently attempted a download / partial load.
        assert!(!e.is_loaded().unwrap());
    }

    // ── Tier 3 — real-model quality tests ──────────────────────────────────
    //
    // These are COMPILED ONLY under `--features integration-model` (which implies
    // `real-embedder`). That is the structural boundary: without the feature the
    // code below does not exist, so no default/Tier-1 build can instantiate the
    // real embedder or pull the ~1.3GB `bge-large-en-v1.5`. They assert the ONE
    // thing a stub cannot — real semantic behavior — and change only when the
    // model changes (near-never). They run on manual `workflow_dispatch` only
    // (`model-integration.yml`), never on a schedule or per-push.
    //
    // Each resolves the staged model from `GECKO_SMOKE_MODEL_DIR` and SKIPS (green)
    // when it is unset, so `cargo test --features integration-model` stays green as
    // a compile+contract check even where the 1.3GB model is not on disk. In the
    // Tier-3 CI job the model is fetched/cached and that env var points at it, so
    // the assertions actually execute.
    #[cfg(feature = "integration-model")]
    mod integration_model {
        use super::*;

        /// Cosine of two L2-normalized vectors is a plain dot product.
        fn cos(a: &[f32], b: &[f32]) -> f32 {
            a.iter().zip(b).map(|(x, y)| x * y).sum::<f32>()
        }

        /// Builds an embedder over the staged real model, or `None` (skip) when
        /// `GECKO_SMOKE_MODEL_DIR` is unset. `auto_fetch=false` so a skip never
        /// silently triggers a 1.3GB download.
        fn staged_embedder() -> Option<CandleEmbedder> {
            let dir = std::env::var("GECKO_SMOKE_MODEL_DIR").ok()?;
            Some(CandleEmbedder::new(
                "bge-large-en-v1.5@main",
                dir,
                false,
                None,
            ))
        }

        /// Real-weights smoke: exercises the BERT forward pass, CLS pooling,
        /// L2-normalization, lazy load, and the BGE query prefix end-to-end.
        #[test]
        fn real_weights_smoke_embed() {
            let Some(e) = staged_embedder() else {
                eprintln!("GECKO_SMOKE_MODEL_DIR unset — skipping real-weights smoke test");
                return;
            };
            // Lazy: not loaded until the first embed.
            assert!(!e.is_loaded().unwrap());

            let query = e
                .embed_query("How do I persist an OAuth access token?")
                .unwrap();
            assert_eq!(query.len(), 1024, "bge-large is 1024-dim");
            assert!(e.is_loaded().unwrap(), "first embed must load the model");

            // L2-normalized ⇒ unit norm.
            let norm: f32 = query.iter().map(|x| x * x).sum::<f32>().sqrt();
            assert!((norm - 1.0).abs() < 1e-3, "expected unit norm, got {norm}");
        }

        /// The plan's canonical semantic-relevance claim: a query about OAuth
        /// persistence must rank the topically-related document above an unrelated
        /// one under cosine.
        #[test]
        fn related_doc_outranks_unrelated() {
            let Some(e) = staged_embedder() else {
                eprintln!("GECKO_SMOKE_MODEL_DIR unset — skipping semantic-relevance test");
                return;
            };
            let query = e
                .embed_query("How do I persist an OAuth access token?")
                .unwrap();
            let related = e
                .embed_document(
                    "Securely store the OAuth token so it can be reused for later API calls.",
                )
                .unwrap();
            let unrelated = e
                .embed_document("The croissants at the Paris bakery were warm and buttery.")
                .unwrap();

            let sim_related = cos(&query, &related);
            let sim_unrelated = cos(&query, &unrelated);
            assert!(
                sim_related > sim_unrelated,
                "related text ({sim_related:.4}) must score above unrelated \
                 ({sim_unrelated:.4})"
            );
        }

        /// What a second text says of the first, both about one project.
        const PAIRS: [(&str, &str, &str); 30] = [
            (
                "opposite",
                "The near-duplicate check cannot find a full rewording of a claim.",
                "The near-duplicate check can find a full rewording of a claim.",
            ),
            (
                "opposite",
                "The ledger accepts cycles of rests-on edges.",
                "The ledger refuses cycles of rests-on edges.",
            ),
            (
                "opposite",
                "A finished job is kept for one hour.",
                "A finished job is kept forever.",
            ),
            (
                "opposite",
                "Ana wants the weekly report on Monday.",
                "Ana no longer wants the weekly report on Monday.",
            ),
            (
                "opposite",
                "The gateway at 10.0.0.1 is patched.",
                "The gateway at 10.0.0.1 is still vulnerable.",
            ),
            (
                "opposite",
                "Deploys are allowed on Fridays.",
                "Deploys are forbidden on Fridays.",
            ),
            (
                "opposite",
                "The cache is written before the database.",
                "The database is written before the cache.",
            ),
            (
                "opposite",
                "The service listens on port 8080.",
                "The service listens on port 9090.",
            ),
            (
                "opposite",
                "Retries make the import safe to repeat.",
                "Repeating the import writes every row twice.",
            ),
            (
                "opposite",
                "The team chose Postgres for the event store.",
                "The team rejected Postgres for the event store.",
            ),
            (
                "same",
                "The build fails when the disk is full.",
                "A full disk makes the build fail.",
            ),
            (
                "same",
                "Tokens expire after fifteen minutes.",
                "A token is valid for 15 minutes.",
            ),
            (
                "same",
                "Backups run every night at two.",
                "There is a nightly backup at 02:00.",
            ),
            (
                "same",
                "The parser rejects files with a byte order mark.",
                "Files that begin with a BOM are refused by the parser.",
            ),
            (
                "same",
                "Maria owns the billing service.",
                "The billing service is owned by Maria.",
            ),
            (
                "same",
                "Logs are deleted after thirty days.",
                "Log retention is 30 days.",
            ),
            (
                "same",
                "The mobile client does not support dark mode.",
                "Dark mode is missing from the mobile app.",
            ),
            (
                "same",
                "Host alpha beacons to an external address.",
                "There is outbound beaconing from host alpha.",
            ),
            (
                "same",
                "Integration tests need a running TypeDB.",
                "Without a running TypeDB the integration tests cannot run.",
            ),
            (
                "same",
                "The invoice export times out for large customers.",
                "Large customers hit a timeout when they export invoices.",
            ),
            (
                "unrelated",
                "The login page loads a font from a CDN.",
                "The scheduler skips jobs without an owner.",
            ),
            (
                "unrelated",
                "Metrics are scraped every ten seconds.",
                "The legal team reviews each new vendor.",
            ),
            (
                "unrelated",
                "The queue drops messages over one megabyte.",
                "Interns get access to staging only.",
            ),
            (
                "unrelated",
                "The search index is rebuilt on Sundays.",
                "The office router was replaced in May.",
            ),
            (
                "unrelated",
                "Feature flags are read once at startup.",
                "The logo must not be stretched.",
            ),
            (
                "unrelated",
                "The API returns dates in UTC.",
                "Support answers tickets within one day.",
            ),
            (
                "unrelated",
                "The worker holds a lock while it writes.",
                "Travel is booked through the portal.",
            ),
            (
                "unrelated",
                "The schema has twelve entity types.",
                "The pager rotates each Wednesday.",
            ),
            (
                "unrelated",
                "Passwords are hashed with Argon2.",
                "The demo uses a smaller dataset.",
            ),
            (
                "unrelated",
                "The graph is drawn with SVG.",
                "Contracts are renewed every spring.",
            ),
        ];

        /// How often what an ingest answers for a text names the text it speaks of: as a near
        /// duplicate, or among the five most like it. A measurement, which prints its counts;
        /// `docs/KNOWN-LIMITATIONS.md` has them.
        #[test]
        fn opposites_and_repetitions_on_the_real_model() {
            let Some(e) = staged_embedder() else {
                eprintln!("GECKO_SMOKE_MODEL_DIR unset — skipping the measurement of pairs");
                return;
            };
            let embed = |text: &str| e.embed_document(text).unwrap();
            let stored: Vec<Vec<f32>> = PAIRS.iter().map(|(_, text, _)| embed(text)).collect();
            for wanted in ["opposite", "same", "unrelated"] {
                let (mut near, mut related, mut neither) = (0, 0, 0);
                let mut scores = Vec::new();
                for (i, (kind, _, text)) in PAIRS.iter().enumerate() {
                    if *kind != wanted {
                        continue;
                    }
                    let new = embed(text);
                    let score = cos(&new, &stored[i]);
                    let closer = stored.iter().filter(|other| cos(&new, other) > score);
                    match closer.count() {
                        _ if score >= 0.92 => near += 1,
                        0..5 => related += 1,
                        _ => neither += 1,
                    }
                    scores.push(score);
                }
                assert_eq!(scores.len(), 10, "{wanted}");
                scores.sort_by(f32::total_cmp);
                let (least, most) = (scores[0], scores[9]);
                println!(
                    "{wanted}: {near} near duplicates, {related} related, {neither} neither, cosine {least:.3} to {most:.3}"
                );
            }
        }

        /// Nearest-neighbour ranking over a small corpus: the consent-grant
        /// detection — not an unrelated cyber concept — must be the top hit for the
        /// OAuth-persistence query (the plan's worked example).
        #[test]
        fn query_surfaces_the_semantically_nearest_concept() {
            let Some(e) = staged_embedder() else {
                eprintln!("GECKO_SMOKE_MODEL_DIR unset — skipping nearest-concept test");
                return;
            };
            let query = e
                .embed_query("persisting OAuth consent so the token survives across sessions")
                .unwrap();

            let corpus = [
                (
                    "consent-grant",
                    "Detects when an OAuth consent grant persists a refresh token for long-lived access.",
                ),
                (
                    "smb-lateral-movement",
                    "Detects lateral movement between hosts over SMB using stolen credentials.",
                ),
                (
                    "dns-exfiltration",
                    "Detects data exfiltration encoded into DNS queries to an attacker domain.",
                ),
            ];

            let scored: Vec<(&str, f32)> = corpus
                .iter()
                .map(|(id, text)| (*id, cos(&query, &e.embed_document(text).unwrap())))
                .collect();

            let top = scored
                .iter()
                .max_by(|a, b| a.1.partial_cmp(&b.1).unwrap())
                .unwrap()
                .0;
            assert_eq!(
                top, "consent-grant",
                "OAuth-persistence query should surface the consent-grant concept; scores: {scored:?}"
            );
        }

        /// The BGE query/document asymmetry is real at the weights level: the same
        /// text embedded as a query vs. a document differs (the prefix changes the
        /// forward pass), yet both remain unit-norm 1024-dim vectors.
        #[test]
        fn query_and_document_embeddings_differ() {
            let Some(e) = staged_embedder() else {
                eprintln!("GECKO_SMOKE_MODEL_DIR unset — skipping query/document asymmetry test");
                return;
            };
            let text = "rotate the signing key on a fixed schedule";
            let as_query = e.embed_query(text).unwrap();
            let as_doc = e.embed_document(text).unwrap();
            assert_eq!(as_query.len(), 1024);
            assert_eq!(as_doc.len(), 1024);
            // Very high but not identical — the prefix perturbs, it doesn't replace.
            let sim = cos(&as_query, &as_doc);
            assert!(
                sim < 0.9999,
                "query/document embeddings of the same text must differ (cos={sim:.6})"
            );
        }
    }
}
