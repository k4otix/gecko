//! What threat intelligence sources say, kept beside ATT&CK.
//!
//! A source is one STIX file that a person chose: a report, or an event of a MISP server. It
//! is one bundle with one concept, an `intel-source`, both named `intel/<name>`. Each object
//! the file holds or names becomes an `intel-record` of that source, each relationship an
//! `intel-statement`, each object that a report or another record names an
//! `intel-mention`, and each arrow of an Attack Flow an `intel-next`. Those are not concepts: they are in no list of documents, no coverage
//! counts them, and no belief can refer to them.
//!
//! [`Content`] is what one file says. [`to_okf`] gives the concept and [`write::import_writes`]
//! the rest, for one sync, so a source is replaced whole or not at all.

pub mod convert;
mod flow;
mod labels;
pub(crate) mod marking;
pub mod read;
pub mod resolve;
pub mod write;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use chrono::{DateTime, SecondsFormat, Utc};
use gecko_extension_api::okf::{OkfBundle, OkfConcept, TypedAttrValue, TypedAttribute};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// The most objects a file may hold, and the most it may hold and name together: a report or
/// an event, not a feed of indicators.
pub const MAX_OBJECTS: usize = 5_000;
/// The most mentions a file may have: a MISP event names each object once for the event and
/// again for each attribute it is part of.
pub const MAX_MENTIONS: usize = 20_000;

/// The most arrows that a file's Attack Flow may have between its steps.
pub const MAX_NEXT: usize = 20_000;

/// The STIX type of an Attack Flow: the order in which someone did things, or might.
pub const FLOW: &str = "attack-flow";

/// Whether `kind` is the STIX type of a step of an Attack Flow.
pub fn is_step(kind: &str) -> bool {
    matches!(
        kind,
        "attack-action" | "attack-condition" | "attack-operator"
    )
}

/// Changes when a file would be stored otherwise than before.
const INTEL_MAPPING_VERSION: &str = "2";

/// What one file says.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Content {
    /// By key, without the source's name.
    pub records: BTreeMap<String, Record>,
    /// By the relationship's STIX id.
    pub statements: BTreeMap<String, Statement>,
    /// The record that names, and the record it names.
    pub mentions: BTreeSet<(String, String)>,
    /// The arrows of the file's Attack Flow: a step, or the flow itself for a step that it
    /// starts with, and the step that follows.
    pub next: BTreeSet<(String, String, When)>,
    /// How many things of each kind were not stored.
    pub left_out: BTreeMap<String, usize>,
    pub marking: Option<Marking>,
    /// The ids and labels that could not be read as a marking.
    pub unread_markings: BTreeSet<String>,
    /// How many objects the file holds.
    pub objects: usize,
}

/// One object of a file, or one that the file only names.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Record {
    /// The STIX type.
    pub kind: String,
    /// Whether the file names the object by its STIX id and does not hold it.
    pub stub: bool,
    pub stix_id: Option<String>,
    pub attack_id: Option<String>,
    pub cve_id: Option<String>,
    pub title: Option<String>,
    pub description: Option<String>,
    pub other_names: BTreeSet<String>,
    pub pattern: Option<String>,
    pub valid_until: Option<DateTime<Utc>>,
    /// The type and the value, as an ATT&CK bundle's observables have them.
    pub observable: Option<(&'static str, String)>,
    /// Who wrote a report, by name.
    pub author: Option<String>,
    pub published: Option<DateTime<Utc>>,
    /// What an Attack Flow describes, such as a campaign, as its file writes it.
    pub scope: Option<String>,
    /// The tactic id that a step gives, as written.
    pub tactic: Option<String>,
    /// How sure the source is that a step happened, from 0 to 100.
    pub step_confidence: Option<i64>,
    pub began: Option<DateTime<Utc>>,
    pub ended: Option<DateTime<Utc>>,
}

/// When a step of an Attack Flow follows what is before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum When {
    /// The flow starts with it.
    Start,
    /// After an action or an operator.
    Then,
    /// When the condition before it holds.
    True,
    /// When the condition before it does not hold.
    False,
}

impl When {
    pub fn as_str(self) -> &'static str {
        match self {
            When::Start => "start",
            When::Then => "then",
            When::True => "true",
            When::False => "false",
        }
    }

    /// The one that a stored `text` names.
    pub(crate) fn of(text: &str) -> Option<When> {
        let all = [When::Start, When::Then, When::True, When::False];
        all.into_iter().find(|when| when.as_str() == text)
    }
}

/// One relationship, between two records by their keys.
#[derive(Debug, Clone, PartialEq)]
pub struct Statement {
    pub subject: String,
    pub object: String,
    pub verb: String,
    pub text: Option<String>,
    pub confidence: Option<i64>,
    pub start: Option<DateTime<Utc>>,
    pub stop: Option<DateTime<Utc>>,
}

/// With whom a source may be shared, in TLP's levels, the least restrictive first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
pub enum Marking {
    Clear,
    Green,
    Amber,
    /// The file has a marking that is not understood, so it counts as restricted.
    Unknown,
    #[serde(rename = "amber+strict")]
    AmberStrict,
    Red,
}

impl Marking {
    pub fn as_str(self) -> &'static str {
        match self {
            Marking::Clear => "clear",
            Marking::Green => "green",
            Marking::Amber => "amber",
            Marking::Unknown => "unknown",
            Marking::AmberStrict => "amber+strict",
            Marking::Red => "red",
        }
    }

    /// Whether an agent may not see a source with this marking unless the owner allows it.
    pub fn is_restricted(self) -> bool {
        match self {
            Marking::Clear | Marking::Green | Marking::Amber => false,
            Marking::Unknown | Marking::AmberStrict | Marking::Red => true,
        }
    }
}

/// Whether `name` can name a source: letters, digits, `.`, `_` and `-`, beginning with a
/// letter or digit, so that it is one segment of a URL and never `..`.
pub fn is_valid_source_name(name: &str) -> bool {
    name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The name of the source's bundle, which is also its concept's id.
pub fn source_id(name: &str) -> String {
    format!("intel/{name}")
}

/// The name in a source's id, or `id` itself when it has no `intel/` before it.
pub fn source_name(id: &str) -> &str {
    id.strip_prefix("intel/").unwrap_or(id)
}

/// The source's bundle, with its one concept. The core writes a concept only when its hash
/// changes, so the hash covers `now`: every import writes the marking and the time again.
/// The `bundle_path` is the source's id until the caller sets the file's.
pub fn to_okf(name: &str, content: &Content, file_sha256: &str, now: DateTime<Utc>) -> OkfBundle {
    let mut hasher = Sha256::new();
    let at = now.to_rfc3339_opts(SecondsFormat::Nanos, true);
    for part in [INTEL_MAPPING_VERSION, file_sha256, &at] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    let file_hash = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let id = source_id(name);
    let concept = OkfConcept {
        concept_id: id.clone(),
        concept_type: "intel-source".to_string(),
        type_hint: Some("intel-source".to_string()),
        title: Some(name.to_string()),
        body: String::new(),
        description: None,
        resource_uri: None,
        tags: Vec::new(),
        timestamp: Some(now),
        program: None,
        source_path: String::new(),
        engine: None,
        scopes: Vec::new(),
        timeout_ms: None,
        provenance: Default::default(),
        file_hash,
        extra_metadata: HashMap::new(),
        typed_attributes: content
            .marking
            .map(|marking| TypedAttribute {
                name: "tlp".to_string(),
                value: TypedAttrValue::String(marking.as_str().to_string()),
            })
            .into_iter()
            .collect(),
    };
    OkfBundle {
        bundle_path: id,
        concepts: vec![concept],
        ..empty_okf(name)
    }
}

/// The source's bundle without its concept, whose sync removes the source. It has no path, so
/// a source that is kept as retired does not say where its file was.
pub fn empty_okf(name: &str) -> OkfBundle {
    OkfBundle {
        bundle_path: String::new(),
        bundle_name: source_id(name),
        bundle_description: None,
        bundle_title: None,
        bundle_license: None,
        concepts: Vec::new(),
        links: Vec::new(),
        citations: Vec::new(),
        hierarchy: Vec::new(),
        supersessions: Vec::new(),
        okf_version: None,
        warnings: Vec::new(),
    }
}
