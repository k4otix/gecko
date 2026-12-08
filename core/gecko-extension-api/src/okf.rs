//! The OKF data structures extensions and the engine share.
//!
//! Data models for Open Knowledge Format (OKF) concepts, bundles, and relations, including
//! GECKO-specific frontmatter keys (`engine`, `scopes`, `timeout-ms`).
//! An extension that imports content (such as a STIX bundle) builds these types
//! directly; the engine parses, syncs and executes them.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// The scripting engine to use for executing a concept's program.
///
/// GECKO runs all synced code as untrusted inside one WebAssembly sandbox boundary.
/// QuickJS (JavaScript, via a WASM guest) is the only supported engine; this stays an
/// enum so additional WASM-guest engines can be added later.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScriptEngine {
    QuickJs,
}

impl ScriptEngine {
    /// The canonical engine token stored in the graph and accepted in frontmatter.
    pub fn as_str(&self) -> &'static str {
        match self {
            ScriptEngine::QuickJs => "quickjs",
        }
    }

    /// Resolves a code-fence language tag (or a frontmatter `engine` value) to the
    /// engine that executes it. Returns `None` for any other language (`python`,
    /// `sql`, `mermaid`, plain text, …): a fence in one is documentation, and an
    /// `engine` naming one is refused by the parser.
    pub fn from_lang(lang: &str) -> Option<Self> {
        let lang = lang.trim().to_lowercase();
        SCRIPT_ENGINE_LANGS
            .contains(&lang.as_str())
            .then_some(ScriptEngine::QuickJs)
    }
}

/// The spellings [`ScriptEngine::from_lang`] accepts, for both an `engine` value and a
/// code fence's language, compared after trimming and lowercasing.
pub const SCRIPT_ENGINE_LANGS: [&str; 3] = ["js", "javascript", "quickjs"];

/// A single parsed OKF concept document, with its metadata and extracted content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OkfConcept {
    /// Path-based concept identifier (e.g. "tables/orders").
    pub concept_id: String,

    /// Required OKF concept type (e.g. "Table", "Playbook").
    pub concept_type: String,

    /// Optional specific sub-type to insert as, instead of the generic `concept`.
    #[serde(default)]
    pub type_hint: Option<String>,

    pub title: Option<String>,
    pub description: Option<String>,
    pub resource_uri: Option<String>,
    pub tags: Vec<String>,
    pub timestamp: Option<DateTime<Utc>>,

    /// Raw markdown body after frontmatter.
    pub body: String,

    /// The concept's executable program: the fenced code blocks whose language
    /// matches the declared `engine`, concatenated in document order. `None` when
    /// the concept declares no engine — such a concept is documentation, not
    /// executable. The parser refuses a declared engine with no non-blank matching
    /// fence, so a parsed concept with an engine always has a program. One program
    /// per concept: multiple fences are a literate-programming affordance, joined
    /// into a single program at parse time (TypeDB attribute sets are unordered, so
    /// the join must happen here).
    pub program: Option<String>,

    /// Arbitrary extension frontmatter keys not consumed by the parser.
    pub extra_metadata: HashMap<String, String>,

    /// Schema-typed attributes an extension attaches beyond the core OKF fields.
    /// Each is persisted as a real typed `owns` on the concept's entity (see
    /// [`TypedAttribute`]), not folded into the `metadata-json` blob.
    #[serde(default)]
    pub typed_attributes: Vec<TypedAttribute>,

    /// SHA-256 hash of the raw concept file content.
    pub file_hash: String,

    /// Original file path relative to bundle root.
    pub source_path: String,

    // -- GECKO-specific extension fields (design §3.1) --
    /// Scripting engine to use for execution (from frontmatter `engine`).
    pub engine: Option<ScriptEngine>,

    /// Required permission scopes for host API access (from frontmatter `scopes`).
    pub scopes: Vec<String>,

    /// Maximum execution time in milliseconds (from frontmatter `timeout-ms`), from 1 to
    /// the engine's ceiling (`gecko_engine::sandbox::wasm_executor::MAX_TIMEOUT_MS`).
    pub timeout_ms: Option<u64>,

    /// The OKF provenance, trust and lifecycle facts the file states (`generated.by`,
    /// `verified`, `status`, `stale_after`); `generated.at` fills [`Self::timestamp`].
    #[serde(default)]
    pub provenance: OkfProvenance,
}

/// A concept's OKF trust tier, derived from its current `verified` events (OKF §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TrustTier {
    MachineConfirmed,
    HumanReviewed,
}

impl TrustTier {
    /// The tier's OKF name, as stored in the graph.
    pub fn as_str(self) -> &'static str {
        match self {
            TrustTier::MachineConfirmed => "machine-confirmed",
            TrustTier::HumanReviewed => "human-reviewed",
        }
    }
}

/// One OKF `verified` event: who confirmed the concept, and when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub by: String,
    pub at: DateTime<Utc>,
}

/// The OKF provenance, trust and lifecycle facts of a concept. Every field is
/// empty for a concept that states none of them, including every extension-built one.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct OkfProvenance {
    /// The `generated.by` actor, as written.
    pub generated_by: Option<String>,
    /// The tier from the current `verified` events, those at or after the content
    /// time; `None` when none is current.
    pub trust_tier: Option<TrustTier>,
    /// The `status`, as written; absence means `stable`.
    pub status: Option<String>,
    /// The instant from which the concept is stale.
    pub stale_after: Option<DateTime<Utc>>,
    /// The valid `verified` events, without exact duplicates, in file order.
    pub verifications: Vec<Verification>,
}

/// A single schema-typed attribute an extension attaches to a concept. The
/// `name` is a fixed schema label defined by the extension's own schema fragment
/// (validated as a TypeQL identifier before use); the value is written through
/// the parameterized `given` stage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TypedAttribute {
    pub name: String,
    pub value: TypedAttrValue,
}

/// The value of a [`TypedAttribute`], covering the TypeDB value types extensions
/// currently attach.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TypedAttrValue {
    String(String),
    Bool(bool),
    Datetime(DateTime<Utc>),
}

/// A relative markdown link between two concepts within the bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OkfLink {
    pub source_id: String,
    pub target_id: String,
    pub link_text: String,
}

/// A deprecated concept's OKF `superseded_by` (§5.4), resolved to the concept of the
/// same bundle that replaces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OkfSupersession {
    /// The deprecated concept.
    pub source_id: String,
    /// The concept that replaces it.
    pub target_id: String,
}

/// What a citation cites: a concept of the same bundle, or a source outside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CitationTarget {
    /// A concept of the bundle, by its id.
    Concept(String),
    /// A source outside the bundle, as written: a URL, a locator nobody can follow, or
    /// a scope descriptor.
    External(String),
}

/// Where a citation comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CitationOrigin {
    /// An http(s) link in the body of a concept that has no `sources`.
    BodyLink {
        /// The link's display text.
        link_text: String,
    },
    /// An entry of the concept's OKF `sources` (§5.1), with its signals.
    Source(OkfSourceSignals),
}

/// The keys of one OKF `sources` entry (§5.1) besides its `resource`. Each is `None`
/// when the entry does not state it, or states it in a form that cannot be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OkfSourceSignals {
    /// The key a footnote label names to attribute a claim to this source.
    pub id: Option<String>,
    /// A label for humans.
    pub title: Option<String>,
    /// Who or what made the source, as an actor.
    pub author: Option<String>,
    /// How often something used the resource during `usage_window`.
    pub usage_count: Option<i64>,
    /// When the source itself last changed.
    pub last_modified: Option<DateTime<Utc>>,
    /// The `(from, to)` range of `usage_count`; present only with a count.
    pub usage_window: Option<(DateTime<Utc>, DateTime<Utc>)>,
}

/// A concept's citation of a source: an OKF `sources` entry, or a body link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OkfCitation {
    /// The citing concept.
    pub source_id: String,
    /// What it cites.
    pub target: CitationTarget,
    /// Where the citation comes from.
    pub origin: CitationOrigin,
}

/// A parent-child directory hierarchy edge.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HierarchyEdge {
    /// Empty string if parent is the root.
    pub parent_id: String,
    pub child_id: String,
}

/// The parsed content of a complete OKF bundle: its concepts, links, citations, and
/// directory hierarchy.
///
/// By default one bundle maps to one TypeDB database; bundles may share a database
/// with `--database`. Concept IDs are pure OKF bundle-relative paths (e.g.
/// `tables/orders`) with no namespace prefix, and must not collide across the
/// bundles of one database. `bundle_name` comes from an optional `bundle.json`
/// manifest (falling back to the directory name) and keys the bundle entity; it is
/// NOT used to namespace concept IDs. `bundle_title`, `bundle_description` and
/// `bundle_license` come from the bundle-root `index.md` (OKF §8.1), and the
/// description falls back to `bundle.json`'s.
#[derive(Debug, Clone, Default)]
pub struct OkfBundle {
    pub bundle_path: String,
    pub bundle_name: String,
    pub bundle_description: Option<String>,
    /// The bundle-root `index.md`'s `title`.
    pub bundle_title: Option<String>,
    /// The bundle-root `index.md`'s `license`, as written: an SPDX expression or a path.
    pub bundle_license: Option<String>,
    pub concepts: Vec<OkfConcept>,
    pub links: Vec<OkfLink>,
    /// The bundle's citations: the http(s) body links of each concept without
    /// `sources`, then the resolved `sources` entries of each concept with them, each
    /// group in concept order.
    pub citations: Vec<OkfCitation>,
    pub hierarchy: Vec<HierarchyEdge>,
    /// Each deprecated concept's resolved `superseded_by`, in concept order.
    pub supersessions: Vec<OkfSupersession>,
    /// The `okf_version` the bundle-root `index.md` declares, as written.
    pub okf_version: Option<String>,
    /// Warnings about what the parser skipped or could not read: the root index's
    /// metadata, then each skipped symlink in walk order, then each Markdown file
    /// that is not a concept and each unreadable concept value, in file order, then each
    /// `superseded_by` that gives no edge, then each `sources` entry that names its own
    /// concept or repeats an earlier target, then each footnote label that matches no
    /// `sources` id, in concept order. A concept's value stays in
    /// its `metadata-json` as written; an unreadable root-index value (`okf_version`,
    /// `title`, `description` or `license`) is not recorded.
    pub warnings: Vec<String>,
}
