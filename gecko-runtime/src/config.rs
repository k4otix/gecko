//! Runtime extension selection via `gecko.toml`.
//!
//! One binary ships every compiled-in extension, those of this crate and those a
//! program registers on [`GeckoRuntime::builder`](crate::GeckoRuntime::builder);
//! the operator's `gecko.toml` decides which are **activated** at runtime. There is
//! no dynamic loading and no ABI. See [`build_extensions`].
//!
//! ```toml
//! [extensions]
//! enabled = ["cyber"]   # mem is substrate — always-on, regardless of this list
//! ```

use std::fmt;
use std::path::Path;

use gecko_engine::sandbox::mem_host::MEM;
use gecko_extension_api::GeckoExtension;
use gecko_ledger::{BeliefEdgeRegistry, ExtensionFragment, Thresholds};
use gecko_semantic_index::fetch::PINNED_MODEL_REVISION;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::RuntimeError;

/// Parsed `gecko.toml`.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct GeckoConfig {
    #[serde(default)]
    pub extensions: ExtSel,
    /// The `[semantic_index]` table. Absent ⇒ semantic recall disabled
    /// (a bare checkout stays fully functional and drag-free).
    #[serde(default)]
    pub semantic_index: SemanticIndexConfig,
    /// The `[typedb]` table. Absent ⇒ the default endpoint in orchestrated mode.
    #[serde(default)]
    pub typedb: TypedbConfig,
    /// The `[identity]` table. Absent ⇒ the `system` actor.
    #[serde(default)]
    pub identity: IdentityConfig,
    /// The `[intel]` table. Absent ⇒ no agent reads a restricted intelligence source.
    #[serde(default)]
    pub intel: IntelConfig,
    /// The `[check.<name>]` tables, by name: the commands that may be run as checks.
    #[serde(
        default,
        rename = "check",
        skip_serializing_if = "std::collections::BTreeMap::is_empty"
    )]
    pub checks: std::collections::BTreeMap<String, CheckConfig>,
    /// Optional override for the GECKO cache root — where all RUNTIME assets
    /// (the ~1.3GB model, a downloaded TypeDB, and the compiled sandbox guest)
    /// live.
    /// This is a runtime asset location OUTSIDE the build tree; see
    /// [`cache_dir`] for the full precedence. Absent ⇒ `XDG_CACHE_HOME/gecko`
    /// (fallback `~/.cache/gecko`), overridable by the `GECKO_CACHE_DIR` env.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_dir: Option<String>,
}

/// The `[intel]` table: who may read which intelligence source.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntelConfig {
    /// Whether agents, over MCP and in a playbook run without a person's authority, read the
    /// sources marked `red`, `amber+strict` or with a marking that is not understood. For an
    /// owner whose model runs on their own machine.
    #[serde(default)]
    pub agents_read_restricted: bool,
}

/// The `[identity]` table: who the runtime acts as.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct IdentityConfig {
    /// The actor stamped on every belief the runtime writes. Default `"system"`.
    #[serde(default)]
    pub actor: ActorName,
}

/// Why a string is not a valid [`ActorName`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ActorNameError {
    /// The name is empty or only whitespace.
    #[error("actor name must not be empty")]
    Empty,
    /// The name has a control character.
    #[error("actor name must not contain control characters")]
    ControlCharacter,
    /// The name is longer than [`ActorName::MAX_CHARS`] characters.
    #[error("actor name is {len} characters; it must be at most {max}", max = ActorName::MAX_CHARS)]
    TooLong { len: usize },
}

/// A validated actor name: trimmed, non-empty, free of control characters and at
/// most [`ActorName::MAX_CHARS`] characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct ActorName(String);

impl ActorName {
    /// The longest name accepted, in characters.
    pub const MAX_CHARS: usize = 128;

    /// The validated name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for ActorName {
    fn default() -> Self {
        ActorName("system".to_string())
    }
}

impl AsRef<str> for ActorName {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl fmt::Display for ActorName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl TryFrom<String> for ActorName {
    type Error = ActorNameError;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        let name = raw.trim();
        if name.is_empty() {
            return Err(ActorNameError::Empty);
        }
        if name.chars().any(char::is_control) {
            return Err(ActorNameError::ControlCharacter);
        }
        let len = name.chars().count();
        if len > Self::MAX_CHARS {
            return Err(ActorNameError::TooLong { len });
        }
        Ok(ActorName(name.to_string()))
    }
}

/// The `[semantic_index]` table: semantic recall through TypeDB's native vector
/// search.
///
/// Each belief carries its embedding in the graph, written in the belief's own
/// transaction; the vectors are derived state, rebuildable from the beliefs'
/// text (invariant 8). When `enabled = false` the writer embeds nothing and recall
/// falls back to the non-vector path, adding no drag.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SemanticIndexConfig {
    /// Whether semantic recall is active. Default `false` (substrate-only).
    #[serde(default)]
    pub enabled: bool,
    /// Which embedder to build: `"stub"` (the deterministic hash embedder) or
    /// `"candle"` (bge-large-en-v1.5, compiled only with the `real-embedder` feature).
    #[serde(default = "default_embedder")]
    pub embedder: String,
    /// The lowest similarity recall returns, in `-1.0..=1.0`, but for a belief that contains
    /// an identifier of the text, which it always returns. Unset, it is
    /// 0.55 for `"candle"` and -1.0, which is no floor, for `"stub"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recall_floor: Option<f64>,
    /// The SINGLE SOURCE OF TRUTH for the embedding model, of the form
    /// `"<model>@<revision-hash>"`. The model is a RUNTIME asset: its
    /// on-disk path is DERIVED as `cache_dir/models/<model_id>/` ([`model_path`])
    /// and is content-addressed by this id — never a build dependency, never
    /// hand-configured. Changing the revision changes the cache location.
    #[serde(default = "default_model_id")]
    pub model_id: String,
    /// Whether to automatically fetch the model if absent. Default `false` —
    /// GECKO never silently pulls ~1.3GB; the operator opts in.
    #[serde(default)]
    pub auto_fetch: bool,
    /// Optional explicit override for the model directory, bypassing the derived
    /// `cache_dir/models/<model_id>/` path. For air-gapped / pre-provisioned
    /// deployments that stage weights out-of-band.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_path: Option<String>,
    /// Optional mirror / base URL for model acquisition.
    /// `None` ⇒ the default source (HuggingFace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_source: Option<String>,
}

fn default_embedder() -> String {
    "stub".to_string()
}
// The Tier-3-validated, pinned model revision is the SINGLE SOURCE OF TRUTH in
// `gecko_semantic_index::fetch::PINNED_MODEL_REVISION` (imported above), where it
// also keys the enforced download checksums. It is kept in lockstep with
// `MODEL_REVISION` in `.github/workflows/model-integration.yml`; a bump is caught
// by the `model-bump-gate` CI job, which requires a fresh Tier-3 run + the
// `tier3-validated` label before merge.

fn default_model_id() -> String {
    // The HuggingFace org prefix is REQUIRED: the fetch builds
    // `huggingface.co/{model}/resolve/{revision}/...`, and the bare
    // `bge-large-en-v1.5` path 401s — the canonical repo is `BAAI/bge-large-en-v1.5`.
    format!("BAAI/bge-large-en-v1.5@{PINNED_MODEL_REVISION}")
}

impl Default for SemanticIndexConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            embedder: default_embedder(),
            recall_floor: None,
            model_id: default_model_id(),
            auto_fetch: false,
            model_path: None,
            model_source: None,
        }
    }
}

/// How GECKO obtains the TypeDB server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum TypedbMode {
    /// GECKO downloads/manages the TypeDB server itself. This is the
    /// default (best local UX — `gecko up` manages a pinned TypeDB child).
    #[default]
    Orchestrated,
    /// TypeDB is brought up via a bundled `docker compose` stack.
    Compose,
    /// GECKO connects to an externally-managed TypeDB at `endpoint`.
    External,
}

/// The `[typedb]` table: how to reach (and how to run) the TypeDB server.
/// `endpoint` is the connection target; `mode` selects whether `gecko up`/`down`
/// manage the server (orchestrated), defer to Docker (compose), or leave it to
/// the operator (external).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TypedbConfig {
    /// The TypeDB server address. Default `"localhost:1729"`. The CLI
    /// `--address` flag overrides this when passed.
    #[serde(default = "default_endpoint")]
    pub endpoint: String,
    /// The TypeDB run mode. **Default `Orchestrated`**: `gecko up` manages a
    /// pinned TypeDB child process. Set `external` to connect to a server you run,
    /// or `compose` for the Docker stack.
    #[serde(default)]
    pub mode: TypedbMode,
}

fn default_endpoint() -> String {
    "localhost:1729".to_string()
}

impl Default for TypedbConfig {
    fn default() -> Self {
        Self {
            endpoint: default_endpoint(),
            mode: TypedbMode::default(),
        }
    }
}

impl SemanticIndexConfig {
    /// The similarities the ledger goes by: `recall_floor` (default by embedder), and its own
    /// default for a near duplicate. A floor outside `-1.0..=1.0` is a config error naming
    /// its key.
    pub fn thresholds(&self) -> Result<Thresholds, RuntimeError> {
        let floor = self.recall_floor.unwrap_or(if self.embedder == "candle" {
            CANDLE_FLOOR
        } else {
            STUB_FLOOR
        });
        Thresholds::default().with_recall(floor).ok_or_else(|| {
            RuntimeError::config_message(
                Some("semantic_index.recall_floor"),
                format!("semantic_index.recall_floor {floor} is outside -1.0..=1.0"),
            )
        })
    }
}

/// The recall floor for bge-large-en-v1.5, whose unrelated texts still score well above 0.
const CANDLE_FLOOR: f64 = 0.55;
/// The recall floor for the stub, whose similarities say nothing: every one passes.
const STUB_FLOOR: f64 = -1.0;

/// Refuses the obsolete `[semantic_index]` keys, each with guidance: `dir` and `path`
/// (belief embeddings live in TypeDB, and the old `cache_dir/index/` directory may be
/// deleted), `backend` and `recall_mode` (TypeDB's native vector search is the only backend,
/// asked in one way) and `record_retrieval_provenance` (what a recall records is not
/// configurable).
pub(crate) fn refuse_removed_index_keys(raw: &toml::Table) -> Result<(), RuntimeError> {
    let Some(sic) = raw.get("semantic_index").and_then(toml::Value::as_table) else {
        return Ok(());
    };
    for key in ["dir", "path"] {
        if sic.contains_key(key) {
            return Err(RuntimeError::config_message(
                Some(&format!("semantic_index.{key}")),
                format!(
                    "`[semantic_index] {key}` is obsolete: belief embeddings live in TypeDB, \
                     so remove the key; the old index directory (cache_dir/index/) may be \
                     deleted"
                ),
            ));
        }
    }
    if sic.contains_key("backend") {
        return Err(RuntimeError::config_message(
            Some("semantic_index.backend"),
            "`[semantic_index] backend` is obsolete: TypeDB's native vector search is the \
             only backend, so remove the key",
        ));
    }
    if sic.contains_key("recall_mode") {
        return Err(RuntimeError::config_message(
            Some("semantic_index.recall_mode"),
            "`[semantic_index] recall_mode` is obsolete: recall asks the vector search in \
             one way, so remove the key",
        ));
    }
    if sic.contains_key("record_retrieval_provenance") {
        return Err(RuntimeError::config_message(
            Some("semantic_index.record_retrieval_provenance"),
            "`[semantic_index] record_retrieval_provenance` is obsolete: what a recall \
             records is not configurable, so remove the key",
        ));
    }
    Ok(())
}

/// The `[extensions]` table: the operator's runtime selection.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ExtSel {
    /// Short names of extensions to activate (e.g. `"cyber"`). The `mem`
    /// substrate is always-on and need not be listed; unknown names error.
    #[serde(default)]
    pub enabled: Vec<String>,
}

impl GeckoConfig {
    /// Load and parse `gecko.toml` at `path`.
    ///
    /// A missing file is not an error: it yields the default (substrate-only)
    /// configuration, so a bare checkout runs `mem` alone. Ship a `gecko.toml`
    /// to activate domain extensions.
    pub fn load(path: &Path) -> Result<Self, RuntimeError> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse(&text, path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!(
                    path = %path.display(),
                    "No gecko.toml found — running with the mem substrate only"
                );
                Ok(GeckoConfig::default())
            }
            Err(e) => Err(RuntimeError::io(
                &format!("Failed to read {}", path.display()),
                e,
            )),
        }
    }

    /// Parses the text of the `gecko.toml` at `path`. A failure names
    /// `identity.actor` when that key is present and is not a valid actor name,
    /// even if another key is also at fault; a config that parses but sets a
    /// removed `[semantic_index]` key is refused naming it
    /// ([`refuse_removed_index_keys`]), and one with an unusable `[check.<name>]` value
    /// naming that; any other failure names no field.
    pub fn parse(text: &str, path: &Path) -> Result<Self, RuntimeError> {
        let parse_err = match toml::from_str::<GeckoConfig>(text) {
            Ok(cfg) => {
                if let Ok(raw) = toml::from_str::<toml::Table>(text) {
                    refuse_removed_index_keys(&raw)?;
                }
                for (name, check) in &cfg.checks {
                    check.validate(name)?;
                }
                return Ok(cfg);
            }
            Err(e) => e,
        };
        let context = format!("Failed to parse {}", path.display());
        let actor = toml::from_str::<toml::Table>(text)
            .ok()
            .and_then(|doc| doc.get("identity")?.get("actor").cloned());
        Err(match actor {
            Some(toml::Value::String(raw)) => match ActorName::try_from(raw) {
                Err(actor_err) => RuntimeError::config(
                    Some("identity.actor"),
                    &format!("{context}: invalid `identity.actor`"),
                    actor_err,
                ),
                Ok(_) => RuntimeError::config(None, &context, parse_err),
            },
            // The parse error may be about another key, so it is not attached here.
            Some(other) => RuntimeError::config_message(
                Some("identity.actor"),
                format!(
                    "{context}: `identity.actor` must be a string, not {}",
                    other.type_str()
                ),
            ),
            None => RuntimeError::config(None, &context, parse_err),
        })
    }
}

// ── Runtime asset layout ────────────────────────────────────────────────────
//
// The cache-root / model-dir precedence resolvers live in the
// `paths` submodule (keeping this file focused on the config schema itself). Load-
// bearing rule #1 — the model is a RUNTIME asset resolved to a PATH, never a build
// dependency — is enforced there and covered by that module's own tests.
mod checks;
mod paths;
mod pending;
pub(crate) use checks::check_field;
pub use checks::{CheckConfig, MAX_CHECK_OUTPUT_BYTES};
#[doc(hidden)]
pub use paths::ensure_cache_root;
pub use paths::{
    PathEnv, PathSource, cache_dir, cache_root, cache_root_in, model_path, path_sources,
};
pub(crate) use paths::{guest_cache_dir, model_dir_for, validate_model_id};
pub use pending::{PendingConfig, StartedWith};

/// The documented default `gecko.toml` written by `gecko init`. Reflects the
/// struct defaults above so it round-trips through [`GeckoConfig::load`].
pub fn default_gecko_toml() -> &'static str {
    r#"# GECKO runtime configuration.
#
# One binary ships every compiled-in extension; this file decides which are
# activated at runtime — no rebuild required. Registration is the gate: only
# activated extensions get their host functions loaded and write-paths opened.

[extensions]
# Domain extensions to activate. The `mem` substrate is always-on and does not
# need to be listed. Unknown or not-compiled names cause startup to fail.
enabled = []

# The GECKO cache root — where all RUNTIME assets live (the ~1.3GB embedding
# model, a downloaded TypeDB, and the compiled sandbox guest).
# Kept OUTSIDE the repo.
# Precedence: GECKO_CACHE_DIR env > this key > XDG_CACHE_HOME/gecko > ~/.cache/gecko.
# cache_dir = "/path/to/cache"

# Semantic recall by similarity computed in TypeDB. Each belief carries its
# embedding in the graph, rebuildable from its text (invariant 8). When
# `enabled = false` (or this table is absent) nothing is embedded: recall ranks by
# shared words and identifiers, confidence and recency, drag-free.
[semantic_index]
enabled  = false
embedder = "stub"          # deterministic hash stub; "candle" is bge-large-en-v1.5
# The lowest similarity returned, but for a belief that contains an identifier of the
# text; default 0.55 for candle, -1.0 for stub.
# recall_floor = 0.55
# The SINGLE SOURCE OF TRUTH for the model. The model directory is DERIVED as
# cache_dir/models/<model_id>/ (content-addressed) — never hand-configured.
model_id = "BAAI/bge-large-en-v1.5@d4aa6901d3a41ba39fb536a557fa166f842b0e09"
# Never silently pull ~1.3GB; the operator opts in.
auto_fetch = false
# model_path = "/pre/provisioned/model/dir"   # optional override (air-gapped)
# model_source = "https://mirror.example/models"  # optional mirror; default: HuggingFace

# How to reach (and how to run) the TypeDB server.
[typedb]
endpoint = "localhost:1729"
# Run mode: "orchestrated" | "compose" | "external".
#   orchestrated (default): `gecko up` downloads a PINNED TypeDB once into the
#                cache and runs it as a managed child process; `gecko down` stops
#                it. No database install, no Docker required.
#   compose:     bring TypeDB up yourself via `docker compose up -d` (see the
#                repo's docker-compose.yml).
#   external:    point `endpoint` at a TypeDB you run yourself; gecko connects but
#                never manages a process.
mode = "orchestrated"

# Who the runtime acts as. The actor is stamped on every belief it writes, and a
# belief with `private` visibility is visible to that actor alone, so changing the
# actor hides the previous actor's private beliefs from later runs.
# [identity]
# actor = "system"

# The commands that may be run as checks, one table each, by the name they are asked for.
# A command runs without a shell, sees no environment variable `env` does not name, and is
# stopped with every process of its group when its time is up.
# `description` is shown to every client of `gecko-server`; the rest, but for the time, is not.
# [check.unit-tests]
# description = "Unit tests, no database needed"
# command = ["cargo", "test"]
# cwd = "/abs/project"       # required; absolute
# timeout_secs = 300
# env = ["PATH", "HOME"]     # names only; the values are the host's
# max_output_bytes = 65536   # how much of the end of the output is kept; all of it is digested

# The `gecko-mcp` server's tool policy. Absent, only `status`, `run`, `recall` and the belief
# reads `beliefs`, `belief`, `provenance`, `blast_radius` and `observations` are listed.
# [mcp]
# allow_query = false        # true lists `query`, which reads every actor's beliefs, whatever their visibility
# allow_writes = false       # true lists observe, assert, end, withdraw, contest, rests_on, check when a [check.<name>] is configured, and the cyber writes when cyber is enabled; not run, sync or recall
# sync_roots = []            # absolute folders; non-empty lists `sync` for bundle directories inside one
# max_concurrent_runs = 4    # runs beyond this wait for a permit

# The `gecko-server` HTTP API, bound on 127.0.0.1 only. Its bearer token comes from
# GECKO_SERVER_TOKEN, else `token_file`, else `<cache root>/server/<port>.token`.
# [server]
# port = 7429
# token_file = "/abs/path"   # optional; an absolute file readable by its owner alone
# allowed_origins = []       # browser origins that may call, as scheme://host[:port]
# allow_query = false        # true serves the admin TypeQL route
# allowed_roots = []         # absolute folders; non-empty serves the sync routes for bundle directories inside one
# editable_roots = []        # absolute folders, each inside an allowed one; non-empty lets a person write the playbooks of synced bundles inside one
# max_concurrent_runs = 4    # playbook runs beyond this wait for a permit

# A connection is an address a playbook may call over the network, by its name. None is
# reachable by default: a person turns each on for one playbook. A key goes in
# credentials.toml in the config directory, never here. Read each time it is used, so no restart.
# [connection.virustotal]
# description = "File reputation"                # optional; shown to whoever decides
# url = "https://www.virustotal.com/api/v3"      # https; http only to this computer, or with allow_http
# methods = ["GET"]                              # "GET" (the default) and "POST"
# headers = { x-tool = "gecko" }                 # optional; a header the client sets is refused
# evidence = false                               # true: a 2xx answer may be cited as a tool's fact
# timeout_secs = 30                              # 1 to 600
# allow_http = false                             # true allows http to another computer, unencrypted

# A folder is a directory whose files a playbook may list and read, by its name; it writes
# none. None is readable by default: a person turns each on for one playbook. Hidden files and
# links are left out. Read each time it is used, so no restart.
# [folder.notes]
# path = "/abs/path/to/notes"   # not your home directory: a folder that holds GECKO's own files is refused
# description = "Daily notes"   # optional; shown to whoever decides
# evidence = false              # true: a file may be cited as a tool's fact
"#
}

/// Resolve the config into the ordered list of extensions to register.
///
/// **Registration order = schema-application order.** The `mem` substrate is
/// registered first, unconditionally (forced-on even if absent from the config),
/// so its types are defined before any domain extension that subtypes them.
///
/// **Registration is the gate:** only extensions returned here get their host
/// functions loaded and their write-paths opened. A `cyber` entry that names a
/// not-compiled extension is a hard error, so the `#[cfg]` arms below and the
/// operator's config can never silently disagree. Any other key names an
/// extension registered on the runtime builder (`custom`); an unregistered key is
/// refused. Two activated extensions with one `name()` are refused, because host
/// calls are dispatched by that name; `mem` is the substrate's.
pub(crate) fn build_extensions(
    cfg: &GeckoConfig,
    custom: &[(String, crate::builder::ExtensionFactory)],
) -> Result<Vec<Box<dyn GeckoExtension>>, RuntimeError> {
    // Substrate — always-on, always first (mem types must exist before any
    // domain extension can subtype them).
    let mut extensions: Vec<Box<dyn GeckoExtension>> = vec![substrate()];
    // The `enabled` key each extension was activated by, parallel to `extensions`.
    let mut keys: Vec<&str> = vec!["mem"];
    info!(extension = MEM, "Registered substrate (forced-on)");

    let mut seen = std::collections::HashSet::new();
    for name in &cfg.extensions.enabled {
        if !seen.insert(name.as_str()) {
            return Err(RuntimeError::config_message(
                Some("extensions.enabled"),
                format!("extension '{name}' is listed more than once"),
            ));
        }
        match name.as_str() {
            // Already forced-on; listing it explicitly is a harmless no-op.
            "mem" => {}

            #[cfg(feature = "cyber")]
            "cyber" => {
                extensions.push(cyber_gecko::extension());
                keys.push("cyber");
                info!(extension = "cyber-gecko", "Registered from gecko.toml");
            }
            #[cfg(not(feature = "cyber"))]
            "cyber" => {
                return Err(RuntimeError::config_message(
                    Some("extensions.enabled"),
                    "extension 'cyber' is enabled in gecko.toml but was not compiled \
                     into this binary (this is a --no-default-features build); rebuild \
                     with the 'cyber' feature or remove it from gecko.toml",
                ));
            }

            other => match custom.iter().find(|(key, _)| key == other) {
                Some((key, factory)) => {
                    let extension = factory();
                    info!(extension = extension.name(), key = %key, "Registered from gecko.toml");
                    extensions.push(extension);
                    keys.push(key);
                }
                None => {
                    return Err(RuntimeError::config_message(
                        Some("extensions.enabled"),
                        format!("unknown or not-compiled extension: {other}"),
                    ));
                }
            },
        }
    }

    let mut named: std::collections::HashMap<&str, &str> = std::collections::HashMap::new();
    for (extension, key) in extensions.iter().zip(&keys) {
        let hosts = [
            (crate::http::layer::HTTP, "connections'"),
            (crate::files::layer::FILES, "folders'"),
        ];
        if let Some((name, whose)) = hosts.iter().find(|(name, _)| *name == extension.name()) {
            return Err(RuntimeError::config_message(
                Some("extensions.enabled"),
                format!("extension '{key}' has the name `{name}`, which is the {whose}"),
            ));
        }
        if let Some(first) = named.insert(extension.name(), key) {
            let name = extension.name();
            let message = if first == "mem" {
                // mem is forced on, so only the other extension can give way.
                format!(
                    "extension '{key}' is named '{name}', the name of the always-on mem \
                     substrate; host calls are dispatched by that name, so rename or remove \
                     '{key}'"
                )
            } else {
                format!(
                    "extensions '{first}' and '{key}' are both named '{name}'; host calls are \
                     dispatched by that name, so enable only one of them"
                )
            };
            return Err(RuntimeError::config_message(
                Some("extensions.enabled"),
                message,
            ));
        }
    }

    // Host calls are granted as `ext:func` scopes, so a name that cannot be a scope
    // half could never be called.
    const SCOPE_RULE: &str = "'ext:func' halves must be non-empty, with no ':' or whitespace";
    for (extension, key) in extensions.iter().zip(&keys) {
        let name = extension.name();
        if !gecko_extension_api::is_scope_part(name) {
            return Err(RuntimeError::config_message(
                Some("extensions.enabled"),
                format!(
                    "extension '{key}' is named '{name}', which cannot be granted as a scope ({SCOPE_RULE})"
                ),
            ));
        }
        for import in extension.host_imports() {
            if !gecko_extension_api::is_scope_part(&import.name) {
                return Err(RuntimeError::config_message(
                    Some("extensions.enabled"),
                    format!(
                        "extension '{key}' has a host import '{}', which cannot be granted as a scope ({SCOPE_RULE})",
                        import.name
                    ),
                ));
            }
        }
    }

    Ok(extensions)
}

/// The memory substrate among the extensions: it brings the ledger's schema and no plain
/// host import. The `mem.*` functions of a run are the host bridge's.
struct MemSubstrate;

/// The memory substrate, which every runtime has.
pub(crate) fn substrate() -> Box<dyn GeckoExtension> {
    Box::new(MemSubstrate)
}

impl GeckoExtension for MemSubstrate {
    fn name(&self) -> &str {
        MEM
    }

    fn schema(&self) -> &str {
        gecko_ledger::SCHEMA
    }

    fn host_imports(&self) -> Vec<gecko_extension_api::HostImportDef> {
        vec![]
    }

    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!("mem has no plain host import '{name}'"))
    }
}

/// Builds the belief-edge registry from the core schema and every extension, refusing
/// any extension schema that modifies what core or the ledger introduces. Run
/// before any extension schema reaches the database.
pub(crate) fn check_extension_schemas(
    core_schema: &str,
    extensions: &[Box<dyn GeckoExtension>],
) -> Result<BeliefEdgeRegistry, RuntimeError> {
    // The registry knows the ledger's schema itself.
    let fragments: Vec<ExtensionFragment<'_>> = extensions
        .iter()
        .filter(|ext| ext.name() != MEM)
        .map(|ext| ExtensionFragment::of(ext.as_ref()))
        .collect();
    BeliefEdgeRegistry::build(core_schema, &fragments)
        .map_err(|e| RuntimeError::schema("extension schema check", e))
}

/// An extension whose schema undefines the `belief` type, for registry-refusal tests.
#[cfg(test)]
pub(crate) struct BadExt;

#[cfg(test)]
impl GeckoExtension for BadExt {
    fn name(&self) -> &str {
        "bad-ext"
    }

    fn schema(&self) -> &str {
        "define entity bad-thing;\nundefine belief;"
    }

    fn host_imports(&self) -> Vec<gecko_extension_api::HostImportDef> {
        vec![]
    }

    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!("bad-ext exposes no import '{name}'"))
    }
}

/// An extension with a given name, a one-type schema and no imports, for
/// assembly tests.
#[cfg(test)]
pub(crate) struct NamedExt(pub(crate) &'static str);

#[cfg(test)]
impl GeckoExtension for NamedExt {
    fn name(&self) -> &str {
        self.0
    }

    fn schema(&self) -> &str {
        "define\n  entity custom-thing @doc(\"A test entity of a custom extension.\");"
    }

    fn host_imports(&self) -> Vec<gecko_extension_api::HostImportDef> {
        vec![]
    }

    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!("{} exposes no import '{name}'", self.0))
    }
}

/// An extension with a given name and one host import, for assembly tests.
#[cfg(test)]
pub(crate) struct ImportExt(pub(crate) &'static str, pub(crate) &'static str);

#[cfg(test)]
impl GeckoExtension for ImportExt {
    fn name(&self) -> &str {
        self.0
    }

    fn schema(&self) -> &str {
        "define\n  entity import-thing @doc(\"A test entity of an extension with an import.\");"
    }

    fn host_imports(&self) -> Vec<gecko_extension_api::HostImportDef> {
        vec![gecko_extension_api::HostImportDef {
            name: self.1.to_string(),
            description: "A test import.".to_string(),
        }]
    }

    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!("{} does not run '{name}' in tests", self.0))
    }
}

/// An extension whose schema declares one belief edge, `custom-link`, from a
/// belief to a concept, for edge-writer tests.
#[cfg(test)]
pub(crate) struct EdgeExt;

#[cfg(test)]
static EDGE_EXT_EDGES: [gecko_extension_api::BeliefEdgeDecl; 1] =
    [gecko_extension_api::BeliefEdgeDecl {
        relation: "custom-link",
        belief_role: "linking-belief",
        roles: &[gecko_extension_api::RoleDecl {
            role: "linked-concept",
            player: "concept",
            key: "concept-id",
        }],
        owned_attrs: &[],
        scope: gecko_extension_api::EdgeScope::EVERYWHERE,
    }];

#[cfg(test)]
impl GeckoExtension for EdgeExt {
    fn name(&self) -> &str {
        "edge-ext"
    }

    fn schema(&self) -> &str {
        "define\n  relation custom-link @doc(\"Links a belief to a concept, for tests.\"),\n      \
         relates linked-concept @card(1) @doc(\"The concept the belief is about.\"),\n      \
         relates linking-belief @card(1) @doc(\"The belief carrying the link.\");\n  \
         concept plays custom-link:linked-concept;\n  \
         belief plays custom-link:linking-belief;"
    }

    fn belief_edges(&self) -> &[gecko_extension_api::BeliefEdgeDecl] {
        &EDGE_EXT_EDGES
    }

    fn host_imports(&self) -> Vec<gecko_extension_api::HostImportDef> {
        vec![]
    }

    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!("edge-ext exposes no import '{name}'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_engine::db::CORE_SCHEMA;

    #[test]
    fn check_refuses_an_extension_that_undefines_a_mem_type() {
        let exts: Vec<Box<dyn GeckoExtension>> = vec![substrate(), Box::new(BadExt)];
        let err = check_extension_schemas(CORE_SCHEMA, &exts).unwrap_err();
        assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
        let source = std::error::Error::source(&err).expect("the registry error is the source");
        match source.downcast_ref::<gecko_ledger::RegistryError>() {
            Some(gecko_ledger::RegistryError::ModifiesBase {
                extension,
                mode: "undefine",
                label,
            }) => {
                assert_eq!(extension, "bad-ext");
                assert_eq!(label, "belief");
            }
            other => panic!("expected ModifiesBase, got {other:?}"),
        }
    }

    #[test]
    fn actor_name_validation() {
        assert_eq!(ActorName::default().as_str(), "system");
        for ok in ["human:eddie", "agent:ci"] {
            assert_eq!(ActorName::try_from(ok.to_string()).unwrap().as_str(), ok);
        }
        assert_eq!(
            ActorName::try_from(" human:eddie ".to_string())
                .unwrap()
                .as_str(),
            "human:eddie"
        );
        assert_eq!(
            ActorName::try_from(String::new()),
            Err(ActorNameError::Empty)
        );
        assert_eq!(
            ActorName::try_from("   ".to_string()),
            Err(ActorNameError::Empty)
        );
        assert_eq!(
            ActorName::try_from("bad\nactor".to_string()),
            Err(ActorNameError::ControlCharacter)
        );
        assert_eq!(
            ActorName::try_from("bad\x00actor".to_string()),
            Err(ActorNameError::ControlCharacter)
        );
        assert_eq!(
            ActorName::try_from("a".repeat(129)),
            Err(ActorNameError::TooLong { len: 129 })
        );
        assert!(ActorName::try_from("a".repeat(128)).is_ok());
        assert_eq!(ActorName::default().to_string(), "system");
        assert_eq!(ActorName::default().as_ref(), "system");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gecko.toml");
        std::fs::write(&path, "[identity]\nactor = \"   \"\n").unwrap();
        match GeckoConfig::load(&path) {
            Err(RuntimeError::Config { field, message, .. }) => {
                assert_eq!(field.as_deref(), Some("identity.actor"));
                assert!(message.contains("identity.actor"), "{message}");
            }
            other => panic!("expected a Config error on identity.actor, got {other:?}"),
        }

        std::fs::write(&path, "[identity]\nactor = \" human:eddie \"\n").unwrap();
        let cfg = GeckoConfig::load(&path).unwrap();
        assert_eq!(cfg.identity.actor.as_str(), "human:eddie");
    }

    #[test]
    fn a_non_string_actor_names_the_field() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gecko.toml");
        std::fs::write(&path, "[identity]\nactor = 123\n").unwrap();
        match GeckoConfig::load(&path) {
            Err(RuntimeError::Config { field, message, .. }) => {
                assert_eq!(field.as_deref(), Some("identity.actor"));
                assert!(
                    message.contains("must be a string, not integer"),
                    "{message}"
                );
            }
            other => panic!("expected a Config error on identity.actor, got {other:?}"),
        }
    }

    /// Whichever key the parser reports first, the actor's error is about the
    /// actor only.
    #[test]
    fn a_non_string_actor_error_does_not_carry_another_keys_parse_error() {
        use std::error::Error;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gecko.toml");
        std::fs::write(
            &path,
            "[typedb]\nmode = \"nonsense\"\n[identity]\nactor = 123\n",
        )
        .unwrap();
        let err = GeckoConfig::load(&path).unwrap_err();
        match &err {
            RuntimeError::Config { field, message, .. } => {
                assert_eq!(field.as_deref(), Some("identity.actor"));
                assert!(
                    message.ends_with("must be a string, not integer"),
                    "{message}"
                );
            }
            other => panic!("expected a Config error on identity.actor, got {other:?}"),
        }
        assert!(err.source().is_none(), "{:?}", err.source());
        assert!(!err.to_string().contains("nonsense"), "{err}");
    }

    #[test]
    fn an_unrelated_parse_error_names_no_field_beside_a_valid_actor() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gecko.toml");
        std::fs::write(
            &path,
            "[identity]\nactor = \"human:eddie\"\n[typedb]\nmode = \"nonsense\"\n",
        )
        .unwrap();
        match GeckoConfig::load(&path) {
            Err(RuntimeError::Config { field, message, .. }) => {
                assert_eq!(field, None);
                assert!(message.contains("mode"), "{message}");
            }
            other => panic!("expected a Config error, got {other:?}"),
        }
    }

    #[test]
    fn a_duplicate_extension_name_is_a_config_error() {
        let cases: &[[&str; 2]] = &[
            ["mem", "mem"],
            #[cfg(feature = "cyber")]
            ["cyber", "cyber"],
        ];
        for names in cases {
            let cfg = GeckoConfig {
                extensions: ExtSel {
                    enabled: names.iter().map(|n| n.to_string()).collect(),
                },
                ..GeckoConfig::default()
            };
            match build_extensions(&cfg, &[]) {
                Err(RuntimeError::Config { field, message, .. }) => {
                    assert_eq!(field.as_deref(), Some("extensions.enabled"));
                    assert!(message.contains(names[0]), "{message}");
                    assert!(message.contains("more than once"), "{message}");
                }
                other => panic!("expected a Config error, got {:?}", other.err()),
            }
        }
    }

    #[test]
    fn load_reports_unparseable_and_unreadable_config() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gecko.toml");
        std::fs::write(&path, "[extensions\n").unwrap();
        match GeckoConfig::load(&path) {
            Err(RuntimeError::Config { field: None, .. }) => {}
            other => panic!("expected an unscoped Config error, got {other:?}"),
        }
        let err = GeckoConfig::load(&path.join("nested")).unwrap_err();
        assert!(matches!(err, RuntimeError::Io { .. }), "{err}");
        assert!(err.to_string().starts_with("Failed to read "), "{err}");
        assert!(GeckoConfig::load(&dir.path().join("absent.toml")).is_ok());
    }

    #[test]
    fn check_builds_the_registry_from_mem_alone() {
        check_extension_schemas(CORE_SCHEMA, &[substrate()]).unwrap();
    }

    #[cfg(feature = "cyber")]
    #[test]
    fn check_builds_the_registry_from_the_real_extensions() {
        let exts = build_extensions(&cfg_with(&["cyber"]), &[]).unwrap();
        let reg = check_extension_schemas(CORE_SCHEMA, &exts).unwrap();
        assert_eq!(reg.owner("technique-detection"), Some("cyber-gecko"));
        assert_eq!(reg.owner("alert-disposition"), Some("cyber-gecko"));
    }

    fn cfg_with(enabled: &[&str]) -> GeckoConfig {
        GeckoConfig {
            extensions: ExtSel {
                enabled: enabled.iter().map(|s| s.to_string()).collect(),
            },
            ..Default::default()
        }
    }

    /// A registration of `NamedExt(name)` under `key`, counting its builds.
    fn registered(
        key: &str,
        name: &'static str,
    ) -> (
        (String, crate::builder::ExtensionFactory),
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        registered_ext(key, move || Box::new(NamedExt(name)))
    }

    /// A registration of the extension `make` builds under `key`, counting its builds.
    fn registered_ext(
        key: &str,
        make: impl Fn() -> Box<dyn GeckoExtension> + Send + Sync + 'static,
    ) -> (
        (String, crate::builder::ExtensionFactory),
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        let built = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = std::sync::Arc::clone(&built);
        let factory: crate::builder::ExtensionFactory = std::sync::Arc::new(move || {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            make()
        });
        ((key.to_string(), factory), built)
    }

    #[test]
    fn an_extension_name_that_cannot_be_scoped_is_refused() {
        for name in ["x:y", "x y", ""] {
            let (custom, _) = registered("x", name);
            let message = config_error(build_extensions(&cfg_with(&["x"]), &[custom]));
            assert!(message.contains("cannot be granted"), "{name:?}: {message}");
        }
    }

    /// catches: an extension whose scopes read as connections or folders, which a person's
    /// approval of an address or a path would then turn on.
    #[test]
    fn an_extension_cannot_take_a_name_of_the_hosts() {
        for (name, whose) in [("http", "connections'"), ("files", "folders'")] {
            let (custom, _) = registered("x", name);
            let message = config_error(build_extensions(&cfg_with(&["x"]), &[custom]));
            assert!(
                message.contains(&format!("which is the {whose}")),
                "{message}"
            );
        }
    }

    #[test]
    fn a_host_import_name_that_cannot_be_scoped_is_refused() {
        for import in ["do:it", "do it", "", "do\tit"] {
            let (custom, _) = registered_ext("x", move || Box::new(ImportExt("x-ext", import)));
            let message = config_error(build_extensions(&cfg_with(&["x"]), &[custom]));
            assert!(
                message.contains(&format!("'{import}'")),
                "{import:?}: {message}"
            );
            assert!(
                message.contains("cannot be granted"),
                "{import:?}: {message}"
            );
        }
    }

    fn config_error(result: Result<Vec<Box<dyn GeckoExtension>>, RuntimeError>) -> String {
        match result {
            Err(RuntimeError::Config { field, message, .. }) => {
                assert_eq!(field.as_deref(), Some("extensions.enabled"));
                message
            }
            other => panic!("expected a Config error, got {:?}", other.err()),
        }
    }

    #[test]
    fn a_registered_but_unlisted_extension_is_not_assembled() {
        let (custom, built) = registered("x", "x-ext");
        let exts = build_extensions(&cfg_with(&[]), &[custom]).unwrap();
        assert_eq!(names(&exts), vec!["mem"]);
        assert_eq!(built.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[test]
    fn a_listed_custom_extension_is_assembled_in_order() {
        let (custom, built) = registered("x", "x-ext");
        let exts = build_extensions(&cfg_with(&["x"]), &[custom]).unwrap();
        assert_eq!(names(&exts), vec!["mem", "x-ext"]);
        assert_eq!(built.load(std::sync::atomic::Ordering::SeqCst), 1);
        check_extension_schemas(gecko_engine::db::CORE_SCHEMA, &exts)
            .expect("a custom type passes the registry");
    }

    #[test]
    fn an_unregistered_enabled_name_is_the_same_config_error() {
        let (custom, _) = registered("x", "x-ext");
        let message = config_error(build_extensions(&cfg_with(&["nope"]), &[custom]));
        assert_eq!(message, "unknown or not-compiled extension: nope");
    }

    #[test]
    fn a_custom_key_listed_twice_is_a_config_error() {
        let (custom, _) = registered("x", "x-ext");
        let message = config_error(build_extensions(&cfg_with(&["x", "x"]), &[custom]));
        assert!(message.contains("more than once"), "{message}");
    }

    #[test]
    fn two_extensions_with_one_name_are_refused() {
        let (first, _) = registered("first-key", "dup");
        let (second, _) = registered("second-key", "dup");
        let message = config_error(build_extensions(
            &cfg_with(&["first-key", "second-key"]),
            &[first, second],
        ));
        for part in ["first-key", "second-key", "dup"] {
            assert!(message.contains(part), "{part}: {message}");
        }

        let (shadow, _) = registered("shadow-mem", "mem");
        let message = config_error(build_extensions(&cfg_with(&["shadow-mem"]), &[shadow]));
        for part in ["shadow-mem", "mem", "rename or remove"] {
            assert!(message.contains(part), "{part}: {message}");
        }
        assert!(
            !message.contains("enable only one"),
            "mem cannot be disabled: {message}"
        );

        #[cfg(feature = "cyber")]
        {
            let (shadow, _) = registered("shadow-cyber", "cyber-gecko");
            let message = config_error(build_extensions(
                &cfg_with(&["cyber", "shadow-cyber"]),
                &[shadow],
            ));
            assert!(message.contains("shadow-cyber"), "{message}");
        }
    }

    #[test]
    fn a_custom_extension_that_undefines_a_mem_type_is_refused() {
        let factory: crate::builder::ExtensionFactory = std::sync::Arc::new(|| Box::new(BadExt));
        let exts = build_extensions(&cfg_with(&["bad"]), &[("bad".to_string(), factory)])
            .expect("assembly does not read schemas");
        let err = check_extension_schemas(gecko_engine::db::CORE_SCHEMA, &exts).unwrap_err();
        assert!(matches!(err, RuntimeError::Schema { .. }), "{err}");
    }

    fn names(exts: &[Box<dyn GeckoExtension>]) -> Vec<&str> {
        exts.iter().map(|e| e.name()).collect()
    }

    #[test]
    fn parses_enabled_list() {
        let cfg: GeckoConfig = toml::from_str("[extensions]\nenabled = [\"cyber\"]\n").unwrap();
        assert_eq!(cfg.extensions.enabled, vec!["cyber".to_string()]);
    }

    #[test]
    fn semantic_index_defaults_to_disabled_and_drag_free() {
        // No [semantic_index] table ⇒ native recall off (bare checkout stays drag-free).
        let cfg = GeckoConfig::default();
        assert!(!cfg.semantic_index.enabled);
        assert_eq!(cfg.semantic_index.embedder, "stub");
        assert!(cfg.semantic_index.recall_floor.is_none());
    }

    #[test]
    fn parses_semantic_index_table() {
        let cfg: GeckoConfig = toml::from_str(
            "[semantic_index]\nenabled = true\nembedder = \"stub\"\nrecall_floor = 0.3\n",
        )
        .unwrap();
        assert!(cfg.semantic_index.enabled);
        assert_eq!(cfg.semantic_index.recall_floor, Some(0.3));
    }

    fn floor(value: f64) -> Thresholds {
        Thresholds::default().with_recall(value).unwrap()
    }

    #[test]
    fn the_recall_floor_defaults_by_embedder() {
        let sic = |embedder: &str| SemanticIndexConfig {
            enabled: true,
            embedder: embedder.into(),
            ..Default::default()
        };
        assert_eq!(sic("stub").thresholds().unwrap(), floor(-1.0));
        assert_eq!(sic("candle").thresholds().unwrap(), floor(0.55));

        let set = SemanticIndexConfig {
            recall_floor: Some(0.3),
            ..sic("candle")
        };
        assert_eq!(set.thresholds().unwrap(), floor(0.3));
    }

    #[test]
    fn a_bad_recall_floor_is_refused() {
        let with = |floor: f64| SemanticIndexConfig {
            recall_floor: Some(floor),
            ..Default::default()
        };
        for bad in [1.5, -1.01, f64::NAN] {
            match with(bad).thresholds() {
                Err(RuntimeError::Config { field, .. }) => {
                    assert_eq!(
                        field.as_deref(),
                        Some("semantic_index.recall_floor"),
                        "{bad}"
                    );
                }
                other => panic!("expected a config error, got {other:?}"),
            }
        }
        for good in [-1.0, 0.0, 1.0] {
            assert_eq!(with(good).thresholds().unwrap(), floor(good));
        }
    }

    /// catches: a setting that has no effect accepted, so that an owner who turned the
    /// record of recalls off believes that it is off.
    #[test]
    fn an_obsolete_recall_setting_is_refused_by_name() {
        for (key, value) in [
            ("recall_mode", "\"topk\""),
            ("record_retrieval_provenance", "false"),
        ] {
            let text = format!("[semantic_index]\nenabled = true\n{key} = {value}\n");
            match GeckoConfig::parse(&text, Path::new("gecko.toml")) {
                Err(RuntimeError::Config { field, message, .. }) => {
                    assert_eq!(field, Some(format!("semantic_index.{key}")));
                    assert!(message.contains("remove the key"), "{message}");
                }
                other => panic!("{key}: expected a config error, got {other:?}"),
            }
        }
    }

    #[test]
    fn empty_config_is_substrate_only() {
        let cfg = GeckoConfig::default();
        assert_eq!(names(&build_extensions(&cfg, &[]).unwrap()), vec!["mem"]);
    }

    #[cfg(feature = "cyber")]
    #[test]
    fn mem_is_forced_on_and_first() {
        // Even listing only cyber, mem is registered first (schema subtyping order).
        let exts = build_extensions(&cfg_with(&["cyber"]), &[]).unwrap();
        assert_eq!(exts[0].name(), "mem");
    }

    #[test]
    fn listing_mem_is_a_harmless_noop() {
        let exts = build_extensions(&cfg_with(&["mem"]), &[]).unwrap();
        assert_eq!(names(&exts), vec!["mem"]);
    }

    /// The CI model-mirror config template must parse as a single, complete,
    /// valid document: a standalone `[semantic_index]` table with the mirror
    /// wired up via `model_source` (not a second table appended onto the
    /// committed `gecko.toml`, which would be a duplicate table that fails to
    /// parse). This is the exact template `model-integration.yml` generates.
    #[test]
    fn ci_mirror_config_template_parses_without_duplicate_table() {
        let rendered = concat!(
            "[extensions]\n",
            "enabled = [\"cyber\"]\n",
            "\n",
            "[typedb]\n",
            "endpoint = \"localhost:1729\"\n",
            "mode = \"external\"\n",
            "\n",
            "[semantic_index]\n",
            "enabled = true\n",
            "embedder = \"stub\"\n",
            "model_id = \"BAAI/bge-large-en-v1.5@d4aa6901d3a41ba39fb536a557fa166f842b0e09\"\n",
            "model_source = \"https://mirror.example/models\"\n",
        );
        let cfg: GeckoConfig = toml::from_str(rendered)
            .expect("standalone mirror config must parse cleanly (no duplicate table)");
        assert_eq!(cfg.extensions.enabled, vec!["cyber".to_string()]);
        assert_eq!(cfg.typedb.endpoint, "localhost:1729");
        assert_eq!(cfg.typedb.mode, TypedbMode::External);
        assert!(cfg.semantic_index.enabled);
        assert_eq!(
            cfg.semantic_index.model_id,
            "BAAI/bge-large-en-v1.5@d4aa6901d3a41ba39fb536a557fa166f842b0e09"
        );
        assert_eq!(
            cfg.semantic_index.model_source.as_deref(),
            Some("https://mirror.example/models")
        );
    }

    fn expect_err(cfg: &GeckoConfig) -> String {
        match build_extensions(cfg, &[]) {
            Ok(_) => panic!("expected build_extensions to error"),
            Err(e) => e.to_string(),
        }
    }

    /// catches: a setting that is misspelled and so does nothing, in silence.
    #[test]
    fn a_misspelled_intel_key_is_refused() {
        let read = |key: &str| toml::from_str::<GeckoConfig>(&format!("[intel]\n{key} = true"));
        let config = read("agents_read_restricted").expect("the setting");
        assert!(config.intel.agents_read_restricted);
        let err = read("agents_read_restrcited").expect_err("misspelled");
        assert!(err.to_string().contains("agents_read_restrcited"), "{err}");
    }

    #[test]
    fn unknown_extension_errors() {
        assert!(
            expect_err(&cfg_with(&["bogus"])).contains("unknown or not-compiled extension: bogus")
        );
    }

    #[cfg(feature = "cyber")]
    #[test]
    fn cyber_registered_after_mem_when_compiled() {
        let exts = build_extensions(&cfg_with(&["cyber"]), &[]).unwrap();
        assert_eq!(names(&exts), vec!["mem", "cyber-gecko"]);
    }

    #[cfg(not(feature = "cyber"))]
    #[test]
    fn cyber_rejected_when_not_compiled() {
        assert!(expect_err(&cfg_with(&["cyber"])).contains("not compiled"));
    }

    // ── cache layout + config schema ────────────────────────────────────────
    // (The cache/model/index path-resolution tests live alongside their code in
    // the `paths` submodule — see `config/paths.rs`.)

    #[test]
    fn typedb_defaults_to_orchestrated_endpoint() {
        // Orchestrated is the default local-UX mode; endpoint unchanged.
        let cfg = GeckoConfig::default();
        assert_eq!(cfg.typedb.endpoint, "localhost:1729");
        assert_eq!(cfg.typedb.mode, TypedbMode::Orchestrated);
    }

    #[test]
    fn typedb_mode_external_still_parses() {
        // External remains selectable for bring-your-own deployments.
        let cfg: GeckoConfig = toml::from_str("[typedb]\nmode = \"external\"\n").unwrap();
        assert_eq!(cfg.typedb.mode, TypedbMode::External);
    }

    #[test]
    fn typedb_mode_serde_rename() {
        let cfg: GeckoConfig = toml::from_str("[typedb]\nmode = \"orchestrated\"\n").unwrap();
        assert_eq!(cfg.typedb.mode, TypedbMode::Orchestrated);
        let cfg: GeckoConfig = toml::from_str("[typedb]\nmode = \"compose\"\n").unwrap();
        assert_eq!(cfg.typedb.mode, TypedbMode::Compose);
        // Serializes back to the lowercase rename.
        let s = toml::to_string(&TypedbConfig {
            endpoint: "localhost:1729".to_string(),
            mode: TypedbMode::Orchestrated,
        })
        .unwrap();
        assert!(s.contains("mode = \"orchestrated\""), "got: {s}");
    }

    #[test]
    fn semantic_index_new_fields_default() {
        let sic = SemanticIndexConfig::default();
        assert_eq!(
            sic.model_id,
            "BAAI/bge-large-en-v1.5@d4aa6901d3a41ba39fb536a557fa166f842b0e09"
        );
        assert!(!sic.auto_fetch, "never silently pull 1.3GB");
        assert!(sic.model_path.is_none());
        assert!(sic.model_source.is_none());
    }

    /// Every `gecko.toml` snippet the user docs show parses, names an embedder
    /// `build_epistemic_writer` accepts, and enables only extensions
    /// `build_extensions` knows.
    #[test]
    fn documented_config_snippets_are_accepted() {
        let docs = [
            ("README.md", include_str!("../../README.md")),
            ("docs/INSTALL.md", include_str!("../../docs/INSTALL.md")),
            ("gecko.toml", include_str!("../../gecko.toml")),
        ];
        let mut snippets = 0;
        for (file, text) in docs {
            let blocks: Vec<&str> = if file.ends_with(".toml") {
                vec![text]
            } else {
                text.split("```toml\n")
                    .skip(1)
                    .map(|rest| rest.split("```").next().unwrap_or(""))
                    .collect()
            };
            for block in blocks {
                snippets += 1;
                let cfg = GeckoConfig::parse(block, Path::new(file))
                    .unwrap_or_else(|e| panic!("{file}: a snippet is refused: {e}\n{block}"));
                let embedder = cfg.semantic_index.embedder.as_str();
                assert!(
                    ["stub", "candle"].contains(&embedder),
                    "{file}: embedder {embedder:?} is not one the binary accepts\n{block}"
                );
                for ext in &cfg.extensions.enabled {
                    assert!(
                        ["mem", "cyber"].contains(&ext.as_str()),
                        "{file}: extension {ext:?} is not one the binary knows\n{block}"
                    );
                }
            }
        }
        assert!(snippets >= 4, "found only {snippets} snippets");
    }

    #[test]
    fn the_default_config_names_the_always_listed_mcp_tools() {
        let lines: Vec<&str> = default_gecko_toml().lines().collect();
        let at = lines
            .iter()
            .position(|l| l.contains("tool policy"))
            .expect("the [mcp] comment");
        let line = lines[at..=at + 1].join(" ");
        for tool in [
            "status",
            "run",
            "recall",
            "beliefs",
            "belief",
            "provenance",
            "blast_radius",
        ] {
            assert!(line.contains(&format!("`{tool}`")), "{tool}: {line}");
        }
    }

    #[test]
    fn default_gecko_toml_parses_to_valid_config() {
        let cfg: GeckoConfig = toml::from_str(default_gecko_toml()).unwrap();
        assert!(cfg.extensions.enabled.is_empty());
        assert!(!cfg.semantic_index.enabled);
        assert_eq!(
            cfg.semantic_index.model_id,
            "BAAI/bge-large-en-v1.5@d4aa6901d3a41ba39fb536a557fa166f842b0e09"
        );
        assert!(!cfg.semantic_index.auto_fetch);
        assert_eq!(cfg.typedb.endpoint, "localhost:1729");
        assert_eq!(cfg.typedb.mode, TypedbMode::Orchestrated);
    }

    /// Regression guard for the documented first-run golden path: a shipped
    /// default `model_id` containing the literal `<revision>` placeholder
    /// would make `gecko model fetch` (and `gecko doctor`'s model check)
    /// hard-fail against the exact config `gecko init` writes. Pin both the
    /// absence of the placeholder and the exact Tier-3-validated SHA so a
    /// future edit can't silently reintroduce a broken golden path.
    #[test]
    fn default_model_id_has_no_unresolved_revision_placeholder() {
        let id = default_model_id();
        assert!(
            !id.contains("<revision>"),
            "default_model_id() must not ship the unresolved placeholder: {id}"
        );
        assert_eq!(
            id, "BAAI/bge-large-en-v1.5@d4aa6901d3a41ba39fb536a557fa166f842b0e09",
            "must match the Tier-3-pinned MODEL_REVISION in \
             .github/workflows/model-integration.yml"
        );
        // The `gecko init` template must carry the same pinned SHA, not the
        // placeholder — it's what a fresh user's gecko.toml actually ships.
        assert!(
            default_gecko_toml().contains(&format!("model_id = \"{id}\"")),
            "gecko init template must embed the same pinned model_id"
        );
    }
}
