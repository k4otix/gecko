//! OKF concept and bundle parsing.
//!
//! Reads markdown files with YAML frontmatter, extracts typed metadata, code blocks, and
//! links, and assembles bundles from directory trees.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Component, Path};

use gecko_extension_api::Scope;
use sha2::{Digest, Sha256};
use thiserror::Error;

use super::linker::{BodyExtract, extract_body, has_uri_scheme, resolve_path};
use super::provenance::{is_empty_value, take_provenance};
use super::sources::{ConceptSources, take_sources};
use super::types::{
    CitationOrigin, CitationTarget, HierarchyEdge, OkfBundle, OkfCitation, OkfConcept,
    OkfSourceSignals, OkfSupersession, SCRIPT_ENGINE_LANGS, ScriptEngine,
};
use crate::sandbox::wasm_executor::MAX_TIMEOUT_MS;

#[derive(Debug, Error)]
pub enum ParseError {
    #[error("I/O error reading '{path}': {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },

    #[error(
        "Concept file '{path}' has an invalid 'timeout-ms' ({value}); it must be an integer from 1 to {max}",
        max = MAX_TIMEOUT_MS
    )]
    InvalidTimeout { path: String, value: String },

    #[error(
        "Concept file '{path}' has an invalid 'engine' ({value}); it must be one of {}",
        SCRIPT_ENGINE_LANGS.join(", ")
    )]
    InvalidEngine { path: String, value: String },

    #[error(
        "Concept file '{path}' has an invalid 'scopes' ({value}); it must be a list of 'ext:func' strings, each half non-empty with no ':' or whitespace"
    )]
    InvalidScopes { path: String, value: String },

    #[error(
        "Concept file '{path}' declares engine '{engine}' but has no code in a {} fence",
        or_list(&SCRIPT_ENGINE_LANGS)
    )]
    MissingProgram { path: String, engine: String },

    #[error("Concept file '{path}' {reason}, so it has no concept ID")]
    InvalidConceptPath { path: String, reason: &'static str },

    #[error("Concept ID(s) {} are derived from more than one file", ids.join(", "))]
    DuplicateConceptId { ids: Vec<String> },

    #[error(
        "Concept file '{path}' has {bytes} bytes of frontmatter; at most {max} are read",
        max = MAX_FRONTMATTER_BYTES
    )]
    FrontmatterTooLarge { path: String, bytes: usize },

    #[error("YAML parsing error in '{path}': {source}")]
    Yaml {
        path: String,
        source: serde_yaml::Error,
    },
}

/// Derives a concept ID from a file path relative to the bundle root.
///
/// The concept ID is the pure OKF bundle-relative path with the `.md` extension
/// removed and no namespace prefix, matching the OKF spec exactly. Each path
/// component must be valid UTF-8 without a `\`, so two files never share an ID. IDs
/// must not collide across the bundles that share a database; a colliding sync is
/// refused.
///
/// # Example
/// ```
/// use std::path::Path;
/// use gecko_engine::okf::parser::file_to_concept_id;
///
/// assert_eq!(
///     file_to_concept_id(Path::new("bundle/tables/orders.md"), Path::new("bundle")).unwrap(),
///     "tables/orders"
/// );
/// ```
pub fn file_to_concept_id(file_path: &Path, bundle_root: &Path) -> Result<String, ParseError> {
    let invalid = |reason| ParseError::InvalidConceptPath {
        path: file_path.display().to_string(),
        reason,
    };
    let outside = "is not under the bundle root";
    let relative = file_path
        .strip_prefix(bundle_root)
        .map_err(|_| invalid(outside))?;
    let mut parts = Vec::new();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(invalid(outside));
        };
        let part = part.to_str().ok_or_else(|| invalid("is not valid UTF-8"))?;
        if part.contains('\\') {
            return Err(invalid("contains a backslash"));
        }
        parts.push(part);
    }
    let last = parts.last_mut().ok_or_else(|| invalid(outside))?;
    *last = last.strip_suffix(".md").unwrap_or(last);
    Ok(parts.join("/"))
}

/// Every concept ID that more than one of `concepts` carries, sorted.
pub fn duplicate_concept_ids(concepts: &[OkfConcept]) -> Vec<String> {
    let mut seen = HashSet::new();
    let duplicates: BTreeSet<&str> = concepts
        .iter()
        .map(|c| c.concept_id.as_str())
        .filter(|id| !seen.insert(*id))
        .collect();
    duplicates.into_iter().map(str::to_string).collect()
}

/// The hierarchy edges of one concept: the root edge `("", id)` for a root-level
/// concept, otherwise an edge from each directory to the next one down the ID's
/// path, ending at the concept. A top-level directory has no root edge.
fn hierarchy_edges(concept_id: &str) -> Vec<HierarchyEdge> {
    let edge = |parent: &str, child: &str| HierarchyEdge {
        parent_id: parent.to_string(),
        child_id: child.to_string(),
    };
    if !concept_id.contains('/') {
        return vec![edge("", concept_id)];
    }
    let mut edges = Vec::new();
    let mut child = concept_id;
    while let Some((parent, _)) = child.rsplit_once('/') {
        edges.push(edge(parent, child));
        child = parent;
    }
    edges
}

/// Wraps an I/O error with the path that triggered it.
fn io_err(path: &Path, source: std::io::Error) -> ParseError {
    ParseError::Io {
        path: path.display().to_string(),
        source,
    }
}

/// Returns true if the file matches reserved names (index.md, log.md).
pub fn is_reserved_file(file_path: &Path) -> bool {
    if let Some(name) = file_path.file_name() {
        let name_lower = name.to_string_lossy().to_lowercase();
        matches!(name_lower.as_str(), "index.md" | "log.md")
    } else {
        false
    }
}

/// The version of how this parser reads an OKF file, salted into every concept's
/// `file-hash`. Bump it whenever a parser change alters what an unchanged file stores:
/// every stored hash then differs once, so the next sync re-reads each file.
pub const OKF_READ_VERSION: &str = "4";

/// A concept's change-detection hash: SHA-256 over [`OKF_READ_VERSION`], a NUL
/// separator, then the file's raw bytes, as lowercase hex.
pub fn concept_file_hash(content: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(OKF_READ_VERSION.as_bytes());
    hasher.update([0]);
    hasher.update(content);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The most frontmatter bytes a concept or the bundle index may carry. serde_yaml
/// already refuses an alias bomb and deep nesting; this bounds the YAML it is given.
pub const MAX_FRONTMATTER_BYTES: usize = 1024 * 1024;

/// The most bytes of `bundle.json` read; a larger manifest is not read.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;

/// The OKF keys GECKO reads whose null, empty-string or empty-list value is an absent
/// key (OKF §11.2). `type` is handled where it is read.
const OKF_KEYS: &[&str] = &[
    "title",
    "description",
    "resource",
    "tags",
    "generated",
    "timestamp",
    "verified",
    "status",
    "stale_after",
    "superseded_by",
    "sources",
    "usage_window",
];

/// What a Markdown file's leading frontmatter block is, if any.
#[derive(Debug, PartialEq)]
enum Frontmatter<'a> {
    /// The file has no frontmatter.
    None,
    /// The first line opens frontmatter that no later line closes.
    Unclosed,
    /// The first non-blank line looks like a delimiter but the first line is not one:
    /// a delimiter after blank lines, or a dash line (`--- # x`, `----`, ` ---`) that a
    /// later dash line closes.
    NearMiss,
    /// A frontmatter block and the body after it.
    Block { yaml: &'a str, body: &'a str },
}

/// What one Markdown file of a bundle is: a concept with its warnings, or a file that
/// is not a concept (OKF §3.2), with the warning to show when the author likely meant
/// one.
#[derive(Debug)]
pub(crate) enum ParsedFile {
    /// A concept with its warnings, body-extracted links/citations/footnotes, and the
    /// values only the whole bundle can resolve: its string `superseded_by` and its
    /// `sources`.
    Concept {
        concept: Box<OkfConcept>,
        warnings: Vec<String>,
        superseded_by: Option<String>,
        sources: Option<ConceptSources>,
        extracted: Box<BodyExtract>,
    },
    NotAConcept(Option<String>),
}

/// Splits raw file content into its frontmatter block and Markdown body (OKF §4).
///
/// One leading UTF-8 BOM is ignored. A delimiter is a line that is `---` once trailing
/// spaces, tabs and `\r` are trimmed. The block opens only on the first line and closes
/// at the next delimiter line.
fn split_frontmatter(content: &str) -> Frontmatter<'_> {
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let is_delimiter = |line: &str| line.trim_end_matches([' ', '\t', '\r', '\n']) == "---";
    let mut lines = content.split_inclusive('\n');
    let Some(first) = lines.next() else {
        return Frontmatter::None;
    };
    if !is_delimiter(first) {
        // Like a delimiter but not one: a dash line after blank lines, indented, or
        // with more on it, either alone or closed by a later dash line.
        let dashes = |line: &str| line.trim().starts_with("---");
        let mut rest = content
            .split_inclusive('\n')
            .skip_while(|l| l.trim().is_empty());
        let near_miss = rest
            .next()
            .is_some_and(|opener| dashes(opener) && (is_delimiter(opener) || rest.any(dashes)));
        return if near_miss {
            Frontmatter::NearMiss
        } else {
            Frontmatter::None
        };
    }
    let yaml_start = first.len();
    let mut offset = yaml_start;
    for line in lines {
        if is_delimiter(line) {
            let yaml = &content[yaml_start..offset];
            let body = content[offset + line.len()..].trim_start_matches(['\r', '\n']);
            return Frontmatter::Block { yaml, body };
        }
        offset += line.len();
    }
    Frontmatter::Unclosed
}

/// Parses one Markdown file of a bundle. A file with frontmatter and a non-empty `type`
/// is a concept, returned with its frontmatter, links and code, and a warning for each
/// OKF value it could not read; any other file is not a concept (OKF §3.2).
pub(crate) fn parse_concept(
    file_path: &Path,
    bundle_root: &Path,
) -> Result<ParsedFile, ParseError> {
    let bytes = std::fs::read(file_path).map_err(|e| io_err(file_path, e))?;
    parse_concept_bytes(&bytes, file_path, bundle_root)
}

/// [`parse_document`] without the warnings, for fuzzing.
#[doc(hidden)]
pub fn parse_concept_source(
    bytes: &[u8],
    file_path: &Path,
    bundle_root: &Path,
) -> Result<Option<OkfConcept>, ParseError> {
    Ok(parse_document(bytes, file_path, bundle_root)?.0)
}

/// Parses `bytes` as the content of the bundle file `file_path`, without reading it: the
/// concept it yields, `None` for a file that is not a concept, and the warnings about it. An
/// error is the one [`parse_bundle`] would return for that content. What only the whole bundle
/// can resolve is left out.
pub fn parse_document(
    bytes: &[u8],
    file_path: &Path,
    bundle_root: &Path,
) -> Result<(Option<OkfConcept>, Vec<String>), ParseError> {
    Ok(match parse_concept_bytes(bytes, file_path, bundle_root)? {
        ParsedFile::Concept {
            concept, warnings, ..
        } => (Some(*concept), warnings),
        ParsedFile::NotAConcept(warning) => (None, warning.into_iter().collect()),
    })
}

/// Parses `bytes`, the content of the bundle file `file_path`, as [`parse_concept`]
/// does after reading it.
pub(crate) fn parse_concept_bytes(
    bytes: &[u8],
    file_path: &Path,
    bundle_root: &Path,
) -> Result<ParsedFile, ParseError> {
    let file_hash = concept_file_hash(bytes);

    let path = file_path.display();
    let not_a_concept = |why: &str| {
        Ok(ParsedFile::NotAConcept(Some(format!(
            "Markdown file '{path}' {why}; it is not a concept and is not synced"
        ))))
    };
    // A concept is a UTF-8 Markdown file (OKF §4).
    let Ok(raw_content) = std::str::from_utf8(bytes) else {
        return not_a_concept("is not valid UTF-8");
    };
    let (yaml, body) = match split_frontmatter(raw_content) {
        Frontmatter::Block { yaml, body } => (yaml, body),
        Frontmatter::None => return Ok(ParsedFile::NotAConcept(None)),
        Frontmatter::Unclosed => {
            return not_a_concept("opens frontmatter with '---' but never closes it");
        }
        Frontmatter::NearMiss => {
            return not_a_concept(
                "looks like it opens frontmatter, but frontmatter must open with a first \
                 line that is exactly '---'",
            );
        }
    };

    if yaml.len() > MAX_FRONTMATTER_BYTES {
        return Err(ParseError::FrontmatterTooLarge {
            path: path.to_string(),
            bytes: yaml.len(),
        });
    }

    // Empty or null frontmatter is an empty mapping; anything but a mapping is refused.
    let yaml_err = |source| ParseError::Yaml {
        path: path.to_string(),
        source,
    };
    let mut metadata: HashMap<String, serde_yaml::Value> =
        match serde_yaml::from_str(yaml).map_err(yaml_err)? {
            serde_yaml::Value::Null => HashMap::new(),
            value => serde_yaml::from_value(value).map_err(yaml_err)?,
        };

    // A null, empty-string or empty-list value of an OKF key is an absent key (§11.2).
    for key in OKF_KEYS {
        if metadata.get(*key).is_some_and(is_empty_value) {
            metadata.remove(*key);
        }
    }

    // A non-empty scalar `type` makes the file a concept (OKF §3.2).
    let concept_type = extract_string(&mut metadata, "type")
        .map(|t| t.trim().to_string())
        .unwrap_or_default();
    if concept_type.is_empty() {
        return not_a_concept("has no 'type'");
    }

    // Extract standard fields
    let mut warnings = Vec::new();
    let path_str = path.to_string();
    let title = take_scalar(&mut metadata, "title", &path_str, &mut warnings);
    let description = take_scalar(&mut metadata, "description", &path_str, &mut warnings);
    let resource_uri = take_scalar(&mut metadata, "resource", &path_str, &mut warnings);
    let tags = take_tags(&mut metadata, &path_str, &mut warnings);
    let provenance = take_provenance(
        &mut metadata,
        &file_path.display().to_string(),
        &mut warnings,
    );
    let superseded_by = take_superseded_by(&mut metadata, &path_str, &mut warnings);
    let sources = take_sources(&mut metadata, &path_str, &mut warnings);
    let timestamp = provenance.timestamp;
    let provenance = provenance.provenance;

    // GECKO-specific extension fields
    // A present `engine` must name a supported engine; it is never coerced or dropped.
    let engine = match metadata.remove("engine") {
        None => None,
        Some(v) => match &v {
            serde_yaml::Value::String(s) if let Some(e) = ScriptEngine::from_lang(s) => {
                Some((e, s.clone()))
            }
            _ => {
                return Err(ParseError::InvalidEngine {
                    path: file_path.display().to_string(),
                    value: yaml_as_written(&v),
                });
            }
        },
    };
    let scopes = take_scopes(&mut metadata, file_path)?;
    let timeout_ms = match metadata.remove("timeout-ms") {
        None => None,
        Some(v) => match v.as_u64() {
            Some(t) if (1..=MAX_TIMEOUT_MS).contains(&t) => Some(t),
            _ => {
                return Err(ParseError::InvalidTimeout {
                    path: file_path.display().to_string(),
                    value: yaml_as_written(&v),
                });
            }
        },
    };

    // Remaining keys become extra_metadata
    let extra_metadata: HashMap<String, String> = metadata
        .into_iter()
        .map(|(k, v)| (k, kept_as_written(v)))
        .collect();

    let concept_id = file_to_concept_id(file_path, bundle_root)?;
    let source_path = format!("{concept_id}.md");

    // Extract program, links, citations, and distinct footnote labels in a single
    // pass over the Markdown body.
    let mut extracted = extract_body(body, &concept_id, engine.as_ref().map(|(e, _)| e));
    let program = extracted.program.take();
    if let (Some((_, written)), None) = (&engine, &program) {
        return Err(ParseError::MissingProgram {
            path: file_path.display().to_string(),
            engine: written.clone(),
        });
    }
    let engine = engine.map(|(e, _)| e);

    Ok(ParsedFile::Concept {
        concept: Box::new(OkfConcept {
            concept_id,
            concept_type,
            type_hint: None,
            title,
            description,
            resource_uri,
            tags,
            timestamp,
            body: body.to_string(),
            program,
            extra_metadata,
            typed_attributes: Vec::new(),
            file_hash,
            source_path,
            engine,
            scopes,
            timeout_ms,
            provenance,
        }),
        warnings,
        superseded_by,
        sources,
        extracted: Box::new(extracted),
    })
}

/// Recursively parses a directory tree into a complete `OkfBundle`, finding all OKF
/// concepts.
pub fn parse_bundle(bundle_root_path: &Path) -> Result<OkfBundle, ParseError> {
    parse_bundle_with(bundle_root_path, None)
}

/// [`parse_bundle`] as if the file of one concept held other bytes: `in_place` is its ID and
/// those bytes, and its file is not read, nor need it be there. The caller answers for the ID,
/// which names a file a sync would read.
pub fn parse_bundle_with(
    bundle_root_path: &Path,
    in_place: Option<(&str, &[u8])>,
) -> Result<OkfBundle, ParseError> {
    let bundle_root = bundle_root_path
        .canonicalize()
        .map_err(|e| io_err(bundle_root_path, e))?;

    // Bundle identity/metadata comes from an optional `bundle.json` manifest,
    // falling back to the directory name. This is metadata only — concept IDs are
    // NOT namespaced by it (IDs are plain bundle-relative paths and must not collide
    // across the bundles of one database).
    let mut warnings = Vec::new();
    let (bundle_name, manifest_description) = read_bundle_manifest(&bundle_root, &mut warnings);

    let mut concepts = Vec::new();
    let mut links = Vec::new();
    let mut citations = Vec::new();
    let mut hierarchy = Vec::new();
    let mut superseded = Vec::new();
    let mut sources = Vec::new();
    let mut concept_footnotes = Vec::new();
    let root_index = read_root_index(&bundle_root, &mut warnings);

    // Collect and sort .md files for deterministic output
    let mut md_files: Vec<_> = walk_md_files(&bundle_root, &bundle_root, &mut warnings)?;
    let in_place = in_place.map(|(id, bytes)| (bundle_root.join(format!("{id}.md")), bytes));
    if let Some((path, _)) = &in_place
        && !md_files.contains(path)
    {
        md_files.push(path.clone());
    }
    md_files.sort();

    for file_path in &md_files {
        if is_reserved_file(file_path) {
            continue;
        }

        let parsed = match &in_place {
            Some((path, bytes)) if path == file_path => {
                parse_concept_bytes(bytes, file_path, &bundle_root)
            }
            _ => parse_concept(file_path, &bundle_root),
        };
        let (concept, concept_warnings, superseded_by, concept_sources, extracted) = match parsed? {
            ParsedFile::Concept {
                concept,
                warnings,
                superseded_by,
                sources,
                extracted,
            } => (*concept, warnings, superseded_by, sources, *extracted),
            ParsedFile::NotAConcept(w) => {
                warnings.extend(w);
                continue;
            }
        };
        warnings.extend(concept_warnings);

        // Links, and the body-link citations of a concept without `sources`.
        links.extend(extracted.links);
        if concept_sources.is_none() {
            citations.extend(extracted.citations);
        }

        // A directory's path is its concept ID, so the hierarchy follows the ID.
        hierarchy.extend(hierarchy_edges(&concept.concept_id));

        concepts.push(concept);
        superseded.push(superseded_by);
        sources.push(concept_sources);
        concept_footnotes.push(extracted.footnote_labels);
    }
    let duplicates = duplicate_concept_ids(&concepts);
    if !duplicates.is_empty() {
        return Err(ParseError::DuplicateConceptId { ids: duplicates });
    }
    let fallback = path_fallback(root_index.okf_version.as_deref());
    let ids: HashSet<String> = concepts.iter().map(|c| c.concept_id.clone()).collect();
    let (supersessions, superseded_outcomes) = resolve_supersessions(
        &bundle_root,
        &mut concepts,
        superseded,
        &ids,
        fallback,
        &mut warnings,
    );
    let resolution = resolve_sources(
        &bundle_root,
        &mut concepts,
        sources,
        &ids,
        fallback,
        &mut warnings,
    );
    citations.extend(resolution.citations);
    // A footnote label is the join key into `sources` (OKF §5.1); in a concept whose
    // sources declare no id, footnotes are plain GFM and are not checked.
    for ((concept, declared), labels) in concepts
        .iter()
        .zip(&resolution.declared_ids)
        .zip(&concept_footnotes)
    {
        if declared.is_empty() {
            continue;
        }
        for label in labels {
            if !declared.contains(label) {
                warnings.push(format!(
                    "Concept file '{}' cites footnote '[^{label}]', which matches no sources id",
                    bundle_root.join(&concept.source_path).display()
                ));
            }
        }
    }
    for ((concept, superseded), mut outcomes) in concepts
        .iter_mut()
        .zip(superseded_outcomes)
        .zip(resolution.outcomes)
    {
        outcomes.splice(0..0, superseded);
        if !outcomes.is_empty() {
            concept.file_hash = salt_with_outcomes(&concept.file_hash, &outcomes);
        }
    }

    // Deduplicate hierarchy edges
    let mut seen: HashSet<(String, String)> = HashSet::new();
    hierarchy.retain(|edge| seen.insert((edge.parent_id.clone(), edge.child_id.clone())));

    Ok(OkfBundle {
        bundle_path: bundle_root.to_string_lossy().to_string(),
        bundle_name,
        bundle_description: root_index.description.or(manifest_description),
        bundle_title: root_index.title,
        bundle_license: root_index.license,
        concepts,
        links,
        citations,
        hierarchy,
        supersessions,
        okf_version: root_index.okf_version,
        warnings,
    })
}

/// Reads a bundle's declared name (from `bundle.json`, falling back to the
/// directory name) without parsing the whole bundle. Used to derive the default
/// target database, one per bundle.
pub fn bundle_name(bundle_root_path: &Path) -> Result<String, ParseError> {
    let bundle_root = bundle_root_path
        .canonicalize()
        .map_err(|e| io_err(bundle_root_path, e))?;
    Ok(read_bundle_manifest(&bundle_root, &mut Vec::new()).0)
}

/// Reads bundle identity metadata from an optional `bundle.json` manifest at the
/// bundle root. Returns `(name, description)`. Falls back to the directory name
/// when the manifest is absent, unreadable, or has no `name` field. Parse/IO
/// errors are tolerated (OKF favors permissive consumption) — a bad manifest just
/// means we fall back to the directory name. A symlinked manifest, or one of more
/// than [`MAX_MANIFEST_BYTES`], is not read, and a warning says why; one that is not
/// a regular file is not read either.
fn read_bundle_manifest(
    bundle_root: &Path,
    warnings: &mut Vec<String>,
) -> (String, Option<String>) {
    let dir_name = bundle_root
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();

    let manifest_path = bundle_root.join("bundle.json");
    match manifest_path.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => {
            warnings.push("bundle.json is a symlink; it is not read".to_string());
            return (dir_name, None);
        }
        // A directory or FIFO is no manifest, and opening a FIFO would block.
        Ok(meta) if !meta.is_file() => return (dir_name, None),
        Ok(meta) if meta.len() > MAX_MANIFEST_BYTES => {
            warnings.push(format!(
                "bundle.json has more than {MAX_MANIFEST_BYTES} bytes; it is not read"
            ));
            return (dir_name, None);
        }
        Ok(_) => {}
        Err(_) => return (dir_name, None),
    }
    let Ok(file) = std::fs::File::open(&manifest_path) else {
        return (dir_name, None);
    };
    let mut bytes = Vec::new();
    if std::io::Read::read_to_end(
        &mut std::io::Read::take(file, MAX_MANIFEST_BYTES + 1),
        &mut bytes,
    )
    .is_err()
    {
        return (dir_name, None);
    }
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        warnings.push(format!(
            "bundle.json has more than {MAX_MANIFEST_BYTES} bytes; it is not read"
        ));
        return (dir_name, None);
    }
    manifest_fields(&bytes, dir_name)
}

/// The name a bundle has whose `bundle.json` holds `manifest`, in a directory named
/// `dir_name`: the rule of [`bundle_name`], for a caller that opened the file itself. A
/// manifest of more than [`MAX_MANIFEST_BYTES`] is not read.
pub fn bundle_name_in(manifest: &[u8], dir_name: &str) -> String {
    if manifest.len() as u64 > MAX_MANIFEST_BYTES {
        return dir_name.to_string();
    }
    manifest_fields(manifest, dir_name.to_string()).0
}

/// The name and description a `bundle.json` of `bytes` declares; `dir_name` stands in for a
/// name it does not.
fn manifest_fields(bytes: &[u8], dir_name: String) -> (String, Option<String>) {
    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(json) => {
            let name = json
                .get("name")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
                .unwrap_or(dir_name);
            let description = json
                .get("description")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string);
            (name, description)
        }
        Err(_) => (dir_name, None),
    }
}

/// The bundle metadata the bundle-root `index.md`'s frontmatter declares (OKF §8.1).
#[derive(Debug, Default, PartialEq)]
struct RootIndex {
    okf_version: Option<String>,
    title: Option<String>,
    description: Option<String>,
    license: Option<String>,
}

/// Reads the bundle metadata the bundle-root `index.md` declares (OKF §8.1, §12). The
/// file is matched by name as [`is_reserved_file`] matches it, and a symlinked one is
/// not read (OKF §3.2), with a warning. A missing file, frontmatter or key, or an empty
/// or null value, is absent; a file that cannot be read or frontmatter that is not a
/// YAML mapping records nothing, with a warning, never a failed parse. `okf_version`
/// must be a non-blank string or a finite number; `title`, `description` and `license`
/// must be scalars, and a blank one is absent. A value of the wrong shape is warned
/// about and not recorded.
fn read_root_index(bundle_root: &Path, warnings: &mut Vec<String>) -> RootIndex {
    let Ok(entries) = std::fs::read_dir(bundle_root) else {
        return RootIndex::default();
    };
    let files = entries
        .filter_map(Result::ok)
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file() || t.is_symlink()))
        .map(|e| e.path())
        .collect();
    let Some(index) = pick_root_index(files) else {
        return RootIndex::default();
    };
    let path = index.display();
    let mut skip = |why: String| {
        warnings.push(format!(
            "Bundle index '{path}' {why}; its bundle metadata is not recorded"
        ));
        RootIndex::default()
    };
    if index
        .symlink_metadata()
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return skip("is a symlink".to_string());
    }
    let content = match std::fs::read_to_string(&index) {
        Ok(content) => content,
        Err(e) => return skip(format!("could not be read ({e})")),
    };
    let yaml = match split_frontmatter(&content) {
        Frontmatter::Block { yaml, .. } => yaml,
        Frontmatter::Unclosed => {
            return skip("opens frontmatter with '---' but never closes it".to_string());
        }
        Frontmatter::NearMiss => {
            return skip(
                "looks like it opens frontmatter, but frontmatter must open with a first line \
                 that is exactly '---'"
                    .to_string(),
            );
        }
        Frontmatter::None => return RootIndex::default(),
    };
    if yaml.len() > MAX_FRONTMATTER_BYTES {
        return skip(format!(
            "has {} bytes of frontmatter, more than the {MAX_FRONTMATTER_BYTES} read",
            yaml.len()
        ));
    }
    let mut map = match serde_yaml::from_str::<serde_yaml::Value>(yaml) {
        Ok(serde_yaml::Value::Mapping(m)) => m,
        Ok(serde_yaml::Value::Null) => return RootIndex::default(),
        Ok(_) => return skip("has frontmatter that is not a mapping".to_string()),
        Err(_) => return skip("has frontmatter that is not valid YAML".to_string()),
    };
    let mut take = |key: &str, valid: fn(&serde_yaml::Value) -> Option<String>| {
        let value = map.remove(key).filter(|v| !is_empty_value(v))?;
        let read = valid(&value);
        if read.is_none() {
            warnings.push(format!(
                "Bundle index '{path}' has an invalid '{key}' ({}); it is not recorded",
                yaml_as_written(&value)
            ));
        }
        read
    };
    let okf_version = take("okf_version", |v| match v {
        serde_yaml::Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        serde_yaml::Value::Number(n) if n.as_f64().is_some_and(f64::is_finite) => {
            Some(yaml_as_written(v))
        }
        _ => None,
    });
    let text = |v: &serde_yaml::Value| match v {
        serde_yaml::Value::Sequence(_)
        | serde_yaml::Value::Mapping(_)
        | serde_yaml::Value::Tagged(_) => None,
        other => Some(scalar_string(other.clone()).unwrap_or_default()),
    };
    let blank_is_absent = |v: Option<String>| v.filter(|s| !s.trim().is_empty());
    RootIndex {
        okf_version,
        title: blank_is_absent(take("title", text)),
        description: blank_is_absent(take("description", text)),
        license: blank_is_absent(take("license", text)),
    }
}

/// Picks the bundle-root index file among the root's file paths: `index.md` exactly
/// when present, otherwise the first, in byte order, whose name matches it ignoring
/// case (as [`is_reserved_file`] does), so the choice never depends on directory order.
fn pick_root_index(mut paths: Vec<std::path::PathBuf>) -> Option<std::path::PathBuf> {
    paths.sort();
    let name = |p: &std::path::PathBuf| p.file_name().map(|n| n.to_string_lossy().into_owned());
    paths
        .iter()
        .position(|p| name(p).as_deref() == Some("index.md"))
        .or_else(|| {
            paths
                .iter()
                .position(|p| name(p).is_some_and(|n| n.eq_ignore_ascii_case("index.md")))
        })
        .map(|i| paths.swap_remove(i))
}

/// A frontmatter value as `metadata-json` keeps it: a string as is, anything else as
/// JSON, or as YAML when JSON cannot hold it (a non-finite number, a non-string key).
fn kept_as_written(v: serde_yaml::Value) -> String {
    match v {
        serde_yaml::Value::String(s) => s,
        other if has_non_finite(&other) => yaml_as_written(&other),
        other => serde_json::to_string(&other).unwrap_or_else(|_| yaml_as_written(&other)),
    }
}

/// Whether `v` holds a NaN or infinite number, which JSON would turn into `null`.
fn has_non_finite(v: &serde_yaml::Value) -> bool {
    match v {
        serde_yaml::Value::Number(n) => n.as_f64().is_some_and(|f| !f.is_finite()),
        serde_yaml::Value::Sequence(seq) => seq.iter().any(has_non_finite),
        serde_yaml::Value::Mapping(m) => m
            .iter()
            .any(|(k, v)| has_non_finite(k) || has_non_finite(v)),
        serde_yaml::Value::Tagged(t) => has_non_finite(&t.value),
        _ => false,
    }
}

/// Recursively finds the `.md` files of the bundle under `dir`, sorted (OKF §3.2).
///
/// `bundle_root` must be canonical. A file or directory whose name starts with `.` is
/// not part of the bundle and is skipped quietly. A symlink is never followed: its
/// target is either outside the bundle root, which a consumer must not read, or inside
/// it, where the walk reaches it at its own path if it is part of the bundle. A skipped
/// `.md` or directory symlink gets a warning naming why; a link to an asset, and a
/// root-level reserved name ([`read_root_index`] reports that one), are skipped quietly.
/// Any other `.md` entry that is not a regular file is skipped with a warning, since opening
/// a FIFO would block.
fn walk_md_files(
    dir: &Path,
    bundle_root: &Path,
    warnings: &mut Vec<String>,
) -> Result<Vec<std::path::PathBuf>, ParseError> {
    let mut entries = std::fs::read_dir(dir)
        .map_err(|e| io_err(dir, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io_err(dir, e))?;
    entries.sort_by_key(|e| e.file_name());

    let mut results = Vec::new();
    for entry in entries {
        if entry.file_name().to_string_lossy().starts_with('.') {
            continue;
        }
        let path = entry.path();
        let file_type = entry.file_type().map_err(|e| io_err(&path, e))?;
        if file_type.is_symlink() {
            if dir == bundle_root && is_reserved_file(&path) {
                continue;
            }
            // Only a link that could have been a concept or a directory of concepts is
            // worth a warning; a link to an asset is skipped quietly.
            let target = std::fs::canonicalize(&path);
            let is_md = path.extension().is_some_and(|ext| ext == "md");
            if !is_md && !target.as_ref().is_ok_and(|t| t.is_dir()) {
                continue;
            }
            let reason = match target {
                Err(_) => "is broken",
                Ok(target) if !target.starts_with(bundle_root) => "points outside the bundle root",
                Ok(_) => "points inside the bundle",
            };
            warnings.push(format!(
                "Symlink '{}' {reason}; it is not followed",
                path.display()
            ));
        } else if file_type.is_dir() {
            results.extend(walk_md_files(&path, bundle_root, warnings)?);
        } else if path.extension().is_some_and(|ext| ext == "md") {
            if file_type.is_file() {
                results.push(path);
            } else {
                warnings.push(format!(
                    "'{}' is not a regular file; it is not read",
                    path.display()
                ));
            }
        }
    }
    Ok(results)
}

// -- Helper functions for extracting typed values from YAML --

/// Joins `items` as an English list ending in "or": `a, b or c`.
fn or_list(items: &[&str]) -> String {
    match items.split_last() {
        None => String::new(),
        Some((last, [])) => (*last).to_string(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
    }
}

/// A frontmatter value shown as YAML, close to how the author wrote it (`.nan`,
/// `null`, `5`), on one line.
pub(crate) fn yaml_as_written(v: &serde_yaml::Value) -> String {
    serde_yaml::to_string(v)
        .map(|s| s.trim().replace('\n', " "))
        .unwrap_or_else(|_| format!("{v:?}"))
}

fn extract_string(map: &mut HashMap<String, serde_yaml::Value>, key: &str) -> Option<String> {
    map.remove(key).and_then(scalar_string)
}

/// A string, number or boolean as written; `None` for anything else.
pub(crate) fn scalar_string(v: serde_yaml::Value) -> Option<String> {
    match v {
        serde_yaml::Value::String(s) => Some(s),
        serde_yaml::Value::Number(n) => Some(n.to_string()),
        serde_yaml::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// The standard warning for a value of `key` the parser cannot read.
fn invalid_value(path: &str, key: &str, v: &serde_yaml::Value) -> String {
    format!(
        "Concept file '{path}' has an invalid '{key}' ({}); it is kept in metadata-json and \
         not typed",
        yaml_as_written(v)
    )
}

/// Takes `superseded_by` out of `map` when it is a string. Any other value is warned
/// about and stays in `map`, so it lands in `metadata-json`.
fn take_superseded_by(
    map: &mut HashMap<String, serde_yaml::Value>,
    path: &str,
    warnings: &mut Vec<String>,
) -> Option<String> {
    match map.remove("superseded_by")? {
        serde_yaml::Value::String(s) => Some(s),
        other => {
            warnings.push(invalid_value(path, "superseded_by", &other));
            map.insert("superseded_by".to_string(), other);
            None
        }
    }
}

/// Resolves each concept's `superseded_by` (OKF §5.4, §6) against the bundle's concepts.
/// It gives an edge only for a concept whose `status` is `deprecated` and a value that
/// resolves to another concept of the bundle. Otherwise the value goes back into the
/// concept's `extra_metadata` as written, with a warning unless it is an external URL
/// on a deprecated concept. It returns the edges and, per concept, the outcome its
/// hash is salted with, so a change in another file that changes it rewrites the
/// concept.
fn resolve_supersessions(
    bundle_root: &Path,
    concepts: &mut [OkfConcept],
    superseded: Vec<Option<String>>,
    ids: &HashSet<String>,
    fallback: bool,
    warnings: &mut Vec<String>,
) -> (Vec<OkfSupersession>, Vec<Option<Outcome>>) {
    let mut edges = Vec::new();
    let mut outcomes = Vec::new();
    for (concept, value) in concepts.iter_mut().zip(superseded) {
        let Some(value) = value else {
            outcomes.push(None);
            continue;
        };
        let path = bundle_root.join(&concept.source_path);
        let path = path.display();
        let problem = if concept.provenance.status.as_deref() != Some("deprecated") {
            Some("has meaning only with status 'deprecated'")
        } else if has_uri_scheme(&value) {
            None
        } else {
            match concept_target(&value, &concept.concept_id, ids, fallback) {
                Some(target) if target == concept.concept_id => Some("names the concept itself"),
                Some(target) => {
                    outcomes.push(Some(Outcome::Supersession(Some(target.clone()))));
                    edges.push(OkfSupersession {
                        source_id: concept.concept_id.clone(),
                        target_id: target,
                    });
                    continue;
                }
                None => Some("names no concept of this bundle"),
            }
        };
        if let Some(problem) = problem {
            warnings.push(format!(
                "Concept file '{path}' has a 'superseded_by' ({value}) that {problem}; it is \
                 kept in metadata-json"
            ));
        }
        outcomes.push(Some(Outcome::Supersession(None)));
        concept
            .extra_metadata
            .insert("superseded_by".to_string(), value);
    }
    (edges, outcomes)
}

/// What a source entry cites once the bundle is known.
#[derive(Debug, Clone, PartialEq, Eq)]
enum SourceOutcome {
    Concept(String),
    External(String),
    SelfCitation,
}

/// A resolution outcome that depends on other files, salted into a concept's hash.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    /// A `superseded_by`: its target, or `None` when the value is kept.
    Supersession(Option<String>),
    Source(SourceOutcome),
}

/// The citations resolved from the bundle's `sources`, and per concept, in concept
/// order, the outcomes to salt its hash with and the `id`s its entries declare.
struct SourceResolution {
    citations: Vec<OkfCitation>,
    outcomes: Vec<Vec<Outcome>>,
    declared_ids: Vec<Vec<String>>,
}

/// Resolves each concept's `sources` entries (OKF §5.1, §6) against the bundle's
/// concepts. A `resource` with a URI scheme cites an external resource as written;
/// one that resolves to another concept cites it; one that names the concept itself
/// cites nothing, with a warning; anything else cites an external resource as written.
/// A later entry without an `id` that cites the same target as an earlier one is
/// skipped, with a warning unless it is identical. When anything was skipped, left
/// untyped or unknown, the `sources` value goes back into `extra_metadata` as written.
fn resolve_sources(
    bundle_root: &Path,
    concepts: &mut [OkfConcept],
    sources: Vec<Option<ConceptSources>>,
    ids: &HashSet<String>,
    fallback: bool,
    warnings: &mut Vec<String>,
) -> SourceResolution {
    let mut resolution = SourceResolution {
        citations: Vec::new(),
        outcomes: Vec::new(),
        declared_ids: Vec::new(),
    };
    for (concept, concept_sources) in concepts.iter_mut().zip(sources) {
        let mut outcomes = Vec::new();
        let mut declared = Vec::new();
        if let Some(concept_sources) = concept_sources {
            let path = bundle_root.join(&concept.source_path);
            let path = path.display();
            let mut keep_raw = concept_sources.keep_raw;
            let mut unkeyed: Vec<(CitationTarget, &OkfSourceSignals)> = Vec::new();
            for entry in &concept_sources.entries {
                let resource = entry.resource.as_str();
                declared.extend(entry.signals.id.clone());
                let outcome = if has_uri_scheme(resource) {
                    SourceOutcome::External(resource.to_string())
                } else {
                    match concept_target(resource, &concept.concept_id, ids, fallback) {
                        Some(target) if target == concept.concept_id => SourceOutcome::SelfCitation,
                        Some(target) => SourceOutcome::Concept(target),
                        None => SourceOutcome::External(resource.to_string()),
                    }
                };
                outcomes.push(Outcome::Source(outcome.clone()));
                let target = match outcome {
                    SourceOutcome::Concept(id) => CitationTarget::Concept(id),
                    SourceOutcome::External(value) => CitationTarget::External(value),
                    SourceOutcome::SelfCitation => {
                        warnings.push(format!(
                            "Concept file '{path}' has a 'sources' entry ({resource}) that \
                             names the concept itself; it is kept in metadata-json"
                        ));
                        keep_raw = true;
                        continue;
                    }
                };
                if entry.signals.id.is_none() {
                    if let Some((_, earlier)) = unkeyed.iter().find(|(t, _)| *t == target) {
                        if **earlier != entry.signals {
                            warnings.push(format!(
                                "Concept file '{path}' has a 'sources' entry ({resource}) \
                                 without an id that cites what an earlier one does; it is \
                                 skipped and kept in metadata-json"
                            ));
                        }
                        keep_raw = true;
                        continue;
                    }
                    unkeyed.push((target.clone(), &entry.signals));
                }
                resolution.citations.push(OkfCitation {
                    source_id: concept.concept_id.clone(),
                    target,
                    origin: CitationOrigin::Source(entry.signals.clone()),
                });
            }
            if keep_raw {
                concept
                    .extra_metadata
                    .insert("sources".to_string(), kept_as_written(concept_sources.raw));
            }
        }
        resolution.outcomes.push(outcomes);
        resolution.declared_ids.push(declared);
    }
    resolution
}

/// Whether a bundle's path fields get the v0.2 root fallback (OKF §6.2, §12.1): it
/// declares no version, or exactly `<major>.<minor>` at or below 0.2.
fn path_fallback(okf_version: Option<&str>) -> bool {
    let Some(version) = okf_version else {
        return true;
    };
    let number = |part: &str| {
        (!part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse::<u32>().ok())
            .flatten()
    };
    match version.split_once('.') {
        Some((major, minor)) => match (number(major), number(minor)) {
            (Some(major), Some(minor)) => (major, minor) <= (0, 2),
            _ => false,
        },
        None => false,
    }
}

/// The concept of `ids` that an in-bundle path `value` in `source_id`'s file names, if
/// any. The path must name a `.md` file. With `fallback`, a value without a leading `/`
/// that names no concept from the file's directory is tried from the bundle root.
fn concept_target(
    value: &str,
    source_id: &str,
    ids: &HashSet<String>,
    fallback: bool,
) -> Option<String> {
    let from = |source: &str| {
        resolve_path(value, source)?
            .strip_suffix(".md")
            .map(str::to_string)
            .filter(|id| ids.contains(id))
    };
    from(source_id).or_else(|| {
        (fallback && !value.starts_with('/'))
            .then(|| from(""))
            .flatten()
    })
}

/// `file_hash` salted with the resolution `outcomes` of its concept: SHA-256 over the
/// hash, then each outcome's tag and value, each preceded by its byte length as a
/// big-endian `u64`, so adjacent outcomes cannot run together.
fn salt_with_outcomes(file_hash: &str, outcomes: &[Outcome]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(file_hash.as_bytes());
    let mut field = |bytes: &[u8]| {
        hasher.update((bytes.len() as u64).to_be_bytes());
        hasher.update(bytes);
    };
    for outcome in outcomes {
        let (tag, value) = match outcome {
            Outcome::Supersession(Some(target)) => ("edge", target.as_str()),
            Outcome::Supersession(None) => ("kept", ""),
            Outcome::Source(SourceOutcome::Concept(id)) => ("concept", id.as_str()),
            Outcome::Source(SourceOutcome::External(value)) => ("external", value.as_str()),
            Outcome::Source(SourceOutcome::SelfCitation) => ("self", ""),
        };
        field(tag.as_bytes());
        field(value.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Takes a scalar string field (`title`, `description`, `resource`) out of `map`, as
/// written. A list or mapping is warned about and stays in `map`, so it lands in
/// `metadata-json`.
fn take_scalar(
    map: &mut HashMap<String, serde_yaml::Value>,
    key: &str,
    path: &str,
    warnings: &mut Vec<String>,
) -> Option<String> {
    let v = map.remove(key)?;
    match &v {
        serde_yaml::Value::Sequence(_)
        | serde_yaml::Value::Mapping(_)
        | serde_yaml::Value::Tagged(_) => {
            warnings.push(invalid_value(path, key, &v));
            map.insert(key.to_string(), v);
            None
        }
        _ => scalar_string(v),
    }
}

/// Takes `tags` out of `map` (OKF §11.2): one scalar is one tag, never split at
/// commas, and a list's scalar items are tags as written, with null and empty items
/// dropped. A blank, list or mapping item, or a `tags` mapping, is warned about; the raw `tags` then stays
/// in `map`, so it lands in `metadata-json` as written.
fn take_tags(
    map: &mut HashMap<String, serde_yaml::Value>,
    path: &str,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    use serde_yaml::Value;
    // A blank string is malformed, as for `status`; an empty one is absent.
    let scalar = |v: &Value| match v {
        Value::String(s) if s.trim().is_empty() => None,
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    };
    let mut warn = |key: &str, v: &Value| warnings.push(invalid_value(path, key, v));
    let Some(v) = map.remove("tags") else {
        return Vec::new();
    };
    let mut keep = false;
    let tags = match &v {
        Value::Sequence(items) => items
            .iter()
            .enumerate()
            .filter(|(_, item)| !is_empty_value(item))
            .filter_map(|(i, item)| {
                let tag = scalar(item);
                if tag.is_none() {
                    warn(&format!("tags[{i}]"), item);
                    keep = true;
                }
                tag
            })
            .collect(),
        other => match scalar(other) {
            Some(tag) => vec![tag],
            None => {
                warn("tags", other);
                keep = true;
                Vec::new()
            }
        },
    };
    if keep {
        map.insert("tags".to_string(), v);
    }
    tags
}

/// Takes `scopes` out of `map`. It grants S3 capabilities, so only an absent key or a
/// YAML list of `ext:func` strings ([`Scope::parse_parts`]) is accepted; any other value,
/// `null` included, is refused with the value as written.
fn take_scopes(
    map: &mut HashMap<String, serde_yaml::Value>,
    path: &Path,
) -> Result<Vec<String>, ParseError> {
    let Some(v) = map.remove("scopes") else {
        return Ok(Vec::new());
    };
    let valid = |item: &serde_yaml::Value| {
        item.as_str()
            .is_some_and(|s| Scope::parse_parts(s).is_some())
    };
    match &v {
        serde_yaml::Value::Sequence(seq) if seq.iter().all(valid) => Ok(seq
            .iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect()),
        _ => Err(ParseError::InvalidScopes {
            path: path.display().to_string(),
            value: yaml_as_written(&v),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a forecast that misses a file whose link now resolves, or that still reads the
    /// file on disk, so that the one edit that repairs a bundle is refused.
    #[test]
    fn a_text_in_a_files_place_parses_as_that_file() {
        const PAGE: &str = "---\ntype: Note\ntitle: T\n---\n\nBody.\n";
        const CITES: &str = "---\ntype: Note\nsources:\n  - resource: /b/new.md\n---\n\nText.\n";
        let bundle = |files: &[(&str, &str)]| {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("kb");
            fs::create_dir_all(root.join("b")).unwrap();
            for (file, text) in files {
                fs::write(root.join(file), text).unwrap();
            }
            (dir, root)
        };
        // A path of a temporary directory differs with each run of it.
        let told = |parsed: OkfBundle, root: &Path| {
            format!("{parsed:#?}").replace(&*root.canonicalize().unwrap().to_string_lossy(), "")
        };
        for (what, before, id, text) in [
            (
                "an old file",
                vec![("a.md", PAGE), ("b/z.md", PAGE)],
                "a",
                CITES,
            ),
            (
                "a new file",
                vec![("b/a.md", PAGE), ("b/z.md", PAGE)],
                "b/new",
                PAGE,
            ),
            (
                "a new file that another cites",
                vec![("a.md", CITES)],
                "b/new",
                PAGE,
            ),
            (
                "a file the parser refuses",
                vec![("a.md", "---\ntype: [\n---\n"), ("z.md", PAGE)],
                "a",
                PAGE,
            ),
            (
                "one that is a concept no more",
                vec![("a.md", CITES), ("b/new.md", PAGE)],
                "b/new",
                "---\nno type\n",
            ),
        ] {
            let (_dir, root) = bundle(&before);
            let in_place = parse_bundle_with(&root, Some((id, text.as_bytes())))
                .unwrap_or_else(|e| panic!("{what}: {e}"));
            fs::write(root.join(format!("{id}.md")), text).unwrap();
            let written = parse_bundle(&root).unwrap();
            assert_eq!(told(in_place, &root), told(written, &root), "{what}");
        }
    }

    /// The concept a file parses to; panics when the file is not a concept.
    fn parse_concept(
        file_path: &Path,
        bundle_root: &Path,
    ) -> Result<(OkfConcept, Vec<String>), ParseError> {
        match super::parse_concept(file_path, bundle_root)? {
            ParsedFile::Concept {
                concept, warnings, ..
            } => Ok((*concept, warnings)),
            ParsedFile::NotAConcept(w) => panic!("not a concept: {w:?}"),
        }
    }

    /// Parses `content` as the file `page.md`.
    fn parse_file(content: &str) -> ParsedFile {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("page.md");
        fs::write(&path, content).unwrap();
        super::parse_concept(&path, dir.path()).unwrap()
    }

    /// The warning a file that is not a concept carries; panics on a concept or a quiet skip.
    fn skip_warning(content: &str) -> String {
        match parse_file(content) {
            ParsedFile::NotAConcept(Some(w)) => w,
            other => panic!("{content:?}: expected a skip with a warning, got {other:?}"),
        }
    }

    /// The concept `content` parses to; panics when it is not one.
    fn concept_of(content: &str) -> OkfConcept {
        match parse_file(content) {
            ParsedFile::Concept { concept, .. } => *concept,
            other => panic!("{content:?}: expected a concept, got {other:?}"),
        }
    }

    fn is_quiet_skip(content: &str) -> bool {
        matches!(parse_file(content), ParsedFile::NotAConcept(None))
    }

    #[test]
    fn a_file_that_is_not_utf8_is_not_a_concept() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("README.md"), b"# Caf\xe9\n").unwrap();
        fs::write(dir.path().join("a.md"), "---\ntype: guide\n---\n").unwrap();
        let bundle = parse_bundle(dir.path()).unwrap();
        assert_eq!(ids(&bundle), ["a"]);
        assert_eq!(bundle.warnings.len(), 1, "{:?}", bundle.warnings);
        let w = &bundle.warnings[0];
        assert!(w.contains("README.md") && w.contains("UTF-8"), "{w}");
    }

    #[test]
    fn a_file_without_frontmatter_is_skipped_quietly() {
        assert!(is_quiet_skip("# Readme\n\nText.\n"));
    }

    #[test]
    fn a_file_without_type_is_not_a_concept() {
        for content in [
            "---\ntitle: X\n---\n",
            "---\ntype: ~\n---\n",
            "---\ntype: \"\"\n---\n",
            "---\ntype: \"  \"\n---\n",
            "---\n---\n",
            "---\n~\n---\n",
            "---\ntype: [a]\n---\n",
        ] {
            let w = skip_warning(content);
            assert!(
                w.contains("page.md") && w.contains("'type'"),
                "{content:?}: {w}"
            );
        }
    }

    #[test]
    fn an_unclosed_frontmatter_is_skipped_with_a_warning() {
        let w = skip_warning("---\ntype: guide\nbody");
        assert!(w.contains("page.md") && w.contains("never closes"), "{w}");
    }

    #[test]
    fn delimiters_are_exact_lines() {
        assert!(is_quiet_skip("----\n\nA rule opens this README.\n"));
        let w = skip_warning("---\ntype: guide\n----\n");
        assert!(w.contains("never closes"), "{w}");

        let crlf = concept_of("---\r\ntype: guide\r\ntitle: T\r\n---\r\nBody\r\n");
        assert_eq!(crlf.title.as_deref(), Some("T"));
        assert!(crlf.body.starts_with("Body"), "{:?}", crlf.body);

        let spaced = concept_of("--- \ntype: guide\n---\t\nBody");
        assert_eq!(spaced.concept_type, "guide");
        assert!(spaced.body.starts_with("Body"), "{:?}", spaced.body);
    }

    #[test]
    fn a_numeric_type_is_read_as_written() {
        assert_eq!(concept_of("---\ntype: 5\n---\n").concept_type, "5");
    }

    #[test]
    fn a_bom_before_frontmatter_is_ignored() {
        let c = concept_of("\u{feff}---\ntype: guide\n---\nBody");
        assert_eq!(c.concept_type, "guide");
    }

    /// `parse_concept_source` over `bytes` as `page.md`, and `parse_concept` over the
    /// same bytes written to that file.
    fn both_parses(bytes: &[u8]) -> (Option<OkfConcept>, ParsedFile) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("page.md");
        fs::write(&path, bytes).unwrap();
        let source = parse_concept_source(bytes, &path, dir.path()).unwrap();
        let file = super::parse_concept(&path, dir.path()).unwrap();
        (source, file)
    }

    #[test]
    fn parse_concept_source_agrees_with_parse_concept() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/okf_v02");
        let mut inputs: Vec<Vec<u8>> = vec![
            b"---\ntype: 5\n---\n".to_vec(),
            "\u{feff}---\ntype: guide\n---\nBody".as_bytes().to_vec(),
        ];
        for entry in fs::read_dir(&fixtures).unwrap() {
            inputs.push(fs::read(entry.unwrap().path()).unwrap());
        }
        let mut non_concepts = 0;
        for bytes in &inputs {
            match both_parses(bytes) {
                (Some(source), ParsedFile::Concept { concept, .. }) => assert_eq!(
                    serde_json::to_value(&source).unwrap(),
                    serde_json::to_value(&*concept).unwrap()
                ),
                (None, ParsedFile::NotAConcept(_)) => non_concepts += 1,
                (source, file) => panic!("disagree: {source:?} vs {file:?}"),
            }
        }
        // `okf_v02/index.md` has no `type`.
        assert_eq!(non_concepts, 1);
    }

    #[test]
    fn parse_concept_source_is_none_for_a_non_concept() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("page.md");
        for bytes in [&b"\xff\xfe"[..], b"no frontmatter", b"---\ntitle: x\n---\n"] {
            let got = parse_concept_source(bytes, &path, dir.path()).unwrap();
            assert!(got.is_none(), "{bytes:?}: {got:?}");
        }
    }

    #[test]
    fn parse_concept_source_returns_the_parse_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("page.md");
        let big = format!(
            "---\ntype: x\nk: \"{}\"\n---\n",
            "a".repeat(MAX_FRONTMATTER_BYTES)
        );
        assert!(matches!(
            parse_concept_source(big.as_bytes(), &path, dir.path()),
            Err(ParseError::FrontmatterTooLarge { .. })
        ));
        assert!(matches!(
            parse_concept_source(b"---\ntype: [\n---\n", &path, dir.path()),
            Err(ParseError::Yaml { .. })
        ));
    }

    #[test]
    fn a_near_miss_opener_is_skipped_with_a_warning() {
        // Each of these opened frontmatter under the previous reader, or nearly does.
        for content in [
            "\n---\ntype: guide\n---\n",
            "  \n\n---\ntype: guide\n---\n",
            "--- # comment\ntype: guide\n---\n",
            "----\ntype: x\n----\n",
            "--- x\ntype: x\n---\n",
            " ---\ntype: guide\n---\n",
        ] {
            let w = skip_warning(content);
            assert!(
                w.contains("page.md") && w.contains("first line"),
                "{content:?}: {w}"
            );
        }
    }

    #[test]
    fn parse_bundle_skips_non_concepts() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("README.md"), "# Readme\n").unwrap();
        fs::write(dir.path().join("notype.md"), "---\ntitle: X\n---\n").unwrap();
        fs::write(dir.path().join("a.md"), "---\ntype: guide\n---\n").unwrap();
        let bundle = parse_bundle(dir.path()).unwrap();
        let ids: Vec<_> = bundle
            .concepts
            .iter()
            .map(|c| c.concept_id.as_str())
            .collect();
        assert_eq!(ids, ["a"]);
        assert_eq!(bundle.warnings.len(), 1, "{:?}", bundle.warnings);
        assert!(
            bundle.warnings[0].contains("notype.md"),
            "{:?}",
            bundle.warnings
        );
    }
    use std::fs;

    /// Creates a temporary bundle directory with test fixtures.
    fn create_test_bundle(dir: &Path) {
        // datasets/users.md
        let datasets = dir.join("datasets");
        fs::create_dir_all(&datasets).unwrap();
        fs::write(
            datasets.join("users.md"),
            r#"---
type: Dataset
title: Users Dataset
description: Contains user registration data
resource: db://myproject.users
tags: [users, demographics]
timestamp: 2026-01-01T00:00:00Z
custom_field: some-extension-value
---

The users dataset tracks registration data.

See [Orders](../tables/orders.md) for related data.
"#,
        )
        .unwrap();

        // tables/orders.md
        let tables = dir.join("tables");
        fs::create_dir_all(&tables).unwrap();
        fs::write(
            tables.join("orders.md"),
            r#"---
type: Table
title: Orders Table
---

Order records. Links to [Users](../datasets/users.md).
Check [Docs](https://example.com/docs).
"#,
        )
        .unwrap();

        // metrics/revenue.md (with code block)
        let metrics = dir.join("metrics");
        fs::create_dir_all(&metrics).unwrap();
        fs::write(
            metrics.join("revenue.md"),
            r#"---
type: Metric
title: Monthly Revenue
---

Revenue calculation:

```python
def calculate_monthly_revenue():
    return sum(orders)
```
"#,
        )
        .unwrap();

        // Reserved files (should be skipped)
        fs::write(dir.join("index.md"), "---\ntype: Index\n---\n").unwrap();
    }

    /// Creates a minimal bundle with just a type field.
    fn create_minimal_bundle(dir: &Path) {
        fs::write(
            dir.join("simple.md"),
            "---\ntype: Note\n---\n\nA minimal concept.\n",
        )
        .unwrap();
    }

    /// Creates an invalid bundle with missing type.
    fn create_invalid_bundle(dir: &Path) {
        fs::write(
            dir.join("no-type.md"),
            "---\ntitle: Missing Type\n---\n\nNo type field.\n",
        )
        .unwrap();
    }

    #[test]
    fn test_file_to_concept_id() {
        let root = Path::new("bundle");
        for (file, id) in [
            ("bundle/tables/orders.md", "tables/orders"),
            ("bundle/simple.md", "simple"),
            ("bundle/a/b/c.md", "a/b/c"),
            ("bundle/a.b.md", "a.b"),
        ] {
            assert_eq!(file_to_concept_id(Path::new(file), root).unwrap(), id);
        }
    }

    #[test]
    fn file_to_concept_id_outside_the_root_is_an_error() {
        for file in ["elsewhere/x.md", "bundle/../x.md"] {
            let err = file_to_concept_id(Path::new(file), Path::new("bundle")).unwrap_err();
            assert!(
                matches!(err, ParseError::InvalidConceptPath { reason, .. } if reason == "is not under the bundle root"),
                "{file}: {err}"
            );
        }
    }

    #[test]
    fn hierarchy_edges_follow_the_concept_id() {
        let pairs = |id| {
            hierarchy_edges(id)
                .into_iter()
                .map(|e| (e.parent_id, e.child_id))
                .collect::<Vec<_>>()
        };
        let p = |a: &str, b: &str| (a.to_string(), b.to_string());
        assert_eq!(pairs("root"), [p("", "root")]);
        assert_eq!(pairs("a/b/c"), [p("a/b", "a/b/c"), p("a", "a/b")]);
    }

    #[test]
    fn duplicate_concept_ids_are_found_sorted_once() {
        let concept = |id: &str| OkfConcept {
            concept_id: id.to_string(),
            ..concept_of("---\ntype: note\n---\n")
        };
        let concepts = [
            concept("b"),
            concept("a"),
            concept("b"),
            concept("a"),
            concept("b"),
            concept("c"),
        ];
        assert_eq!(duplicate_concept_ids(&concepts), ["a", "b"]);
        assert!(duplicate_concept_ids(&[concept("x")]).is_empty());
    }

    #[cfg(unix)]
    fn concept_file(dir: &Path, name: &std::ffi::OsStr) {
        fs::write(dir.join(name), "---\ntype: note\n---\nBody.\n").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_backslash_in_a_concept_file_name_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("a")).unwrap();
        concept_file(&dir.path().join("a"), "b.md".as_ref());
        concept_file(dir.path(), r"a\b.md".as_ref());
        let err = parse_bundle(dir.path()).unwrap_err();
        assert!(
            matches!(&err, ParseError::InvalidConceptPath { reason, .. } if *reason == "contains a backslash"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_concept_file_name_is_refused() {
        use std::os::unix::ffi::OsStrExt;
        let path = Path::new(std::ffi::OsStr::from_bytes(b"bundle/\xff.md"));
        let err = file_to_concept_id(path, Path::new("bundle")).unwrap_err();
        assert!(
            matches!(&err, ParseError::InvalidConceptPath { reason, .. } if *reason == "is not valid UTF-8"),
            "{err}"
        );
        let dir = tempfile::tempdir().unwrap();
        let name = std::ffi::OsStr::from_bytes(b"\xff.md");
        // Some file systems (APFS) refuse a name that is not UTF-8.
        if fs::write(dir.path().join(name), "---\ntype: note\n---\n").is_err() {
            return;
        }
        let err = parse_bundle(dir.path()).unwrap_err();
        assert!(
            matches!(&err, ParseError::InvalidConceptPath { reason, .. } if *reason == "is not valid UTF-8"),
            "{err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_non_concept_file_with_an_odd_name_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(r"notes\draft.md"), "No frontmatter.\n").unwrap();
        concept_file(dir.path(), "real.md".as_ref());
        let bundle = parse_bundle(dir.path()).unwrap();
        let ids: Vec<_> = bundle
            .concepts
            .iter()
            .map(|c| c.concept_id.as_str())
            .collect();
        assert_eq!(ids, ["real"]);
    }

    #[test]
    fn test_is_reserved_file() {
        assert!(is_reserved_file(Path::new("index.md")));
        assert!(is_reserved_file(Path::new("log.md")));
        assert!(is_reserved_file(Path::new("dir/INDEX.md")));
        assert!(!is_reserved_file(Path::new("concept.md")));
        assert!(!is_reserved_file(Path::new("myindex.md")));
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn the_read_version_salts_the_file_hash() {
        let raw = "---\ntype: guide\n---\n";
        let c = concept_of(raw);
        assert_eq!(OKF_READ_VERSION, "4");
        assert_eq!(c.file_hash, concept_file_hash(raw.as_bytes()));
        assert_ne!(c.file_hash, sha256_hex(raw.as_bytes()));
        assert_eq!(c.file_hash.len(), 64);
    }

    #[test]
    fn test_parse_concept_full() {
        let dir = tempfile::tempdir().unwrap();
        create_test_bundle(dir.path());

        let concept = parse_concept(&dir.path().join("datasets/users.md"), dir.path())
            .unwrap()
            .0;

        assert_eq!(concept.concept_id, "datasets/users");
        assert_eq!(concept.concept_type, "Dataset");
        assert_eq!(concept.title.as_deref(), Some("Users Dataset"));
        assert_eq!(
            concept.description.as_deref(),
            Some("Contains user registration data")
        );
        assert_eq!(
            concept.resource_uri.as_deref(),
            Some("db://myproject.users")
        );
        assert_eq!(concept.tags, vec!["users", "demographics"]);
        assert!(concept.timestamp.is_some());
        assert!(concept.body.contains("users dataset tracks"));
        assert_eq!(
            concept
                .extra_metadata
                .get("custom_field")
                .map(|s| s.as_str()),
            Some("some-extension-value")
        );
    }

    #[test]
    fn test_parse_concept_minimal() {
        let dir = tempfile::tempdir().unwrap();
        create_minimal_bundle(dir.path());

        let concept = parse_concept(&dir.path().join("simple.md"), dir.path())
            .unwrap()
            .0;

        assert_eq!(concept.concept_type, "Note");
        assert!(concept.title.is_none());
        assert!(concept.tags.is_empty());
        assert!(concept.body.contains("minimal concept"));
    }

    #[test]
    fn test_parse_concept_missing_type() {
        let dir = tempfile::tempdir().unwrap();
        create_invalid_bundle(dir.path());

        let result = super::parse_concept(&dir.path().join("no-type.md"), dir.path());
        assert!(matches!(result, Ok(ParsedFile::NotAConcept(Some(_)))));
    }

    #[test]
    fn test_parse_concept_program_none_for_documentation() {
        // metrics/revenue.md has a ```python fence but declares no engine, so its
        // code is documentation — no executable program is extracted.
        let dir = tempfile::tempdir().unwrap();
        create_test_bundle(dir.path());

        let concept = parse_concept(&dir.path().join("metrics/revenue.md"), dir.path())
            .unwrap()
            .0;

        assert!(concept.engine.is_none());
        assert!(concept.program.is_none());
    }

    #[test]
    fn test_parse_concept_program_concatenates_matching_fences() {
        // Engine-matched extraction: only fences whose language maps to the
        // declared engine form the program, concatenated in document order; other
        // languages (here python) are treated as prose.
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("calc.md"),
            r#"---
type: playbook
title: Calc
engine: quickjs
---

First we set up:

```js
const a = 1;
```

An illustrative aside (not executed):

```python
print("ignored")
```

Then compute:

```javascript
const b = a + 1;
```
"#,
        )
        .unwrap();

        let concept = parse_concept(&dir.path().join("calc.md"), dir.path())
            .unwrap()
            .0;

        assert_eq!(concept.engine, Some(ScriptEngine::QuickJs));
        let program = concept.program.expect("expected an executable program");
        assert_eq!(program, "const a = 1;\n\nconst b = a + 1;");
        assert!(!program.contains("ignored"));
    }

    #[test]
    fn test_parse_concept_gecko_extension_fields() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("playbook.md"),
            r#"---
type: Playbook
title: Containment
engine: quickjs
consumes: [alert, asset]
produces: [containment-result]
scopes: [mde:isolate]
timeout-ms: 5000
---

Playbook body.

```js
1
```
"#,
        )
        .unwrap();

        let concept = parse_concept(&dir.path().join("playbook.md"), dir.path())
            .unwrap()
            .0;

        assert_eq!(concept.engine, Some(ScriptEngine::QuickJs));
        assert_eq!(concept.extra_metadata["consumes"], r#"["alert","asset"]"#);
        assert_eq!(
            concept.extra_metadata["produces"],
            r#"["containment-result"]"#
        );
        assert_eq!(concept.scopes, vec!["mde:isolate"]);
        assert_eq!(concept.timeout_ms, Some(5000));
    }

    /// Parses a concept file with `frontmatter` lines and `body`.
    fn parse_with(frontmatter: &str, body: &str) -> Result<OkfConcept, ParseError> {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("playbook.md"),
            format!("---\ntype: playbook\n{frontmatter}\n---\n\n{body}"),
        )
        .unwrap();
        parse_concept(&dir.path().join("playbook.md"), dir.path()).map(|(c, _)| c)
    }

    const JS_FENCE: &str = "```js\nconsole.log(1)\n```\n";

    #[test]
    fn an_unsupported_engine_is_refused_as_written() {
        for (line, shown) in [
            ("engine: javscript", Some("javscript")),
            ("engine: python", Some("python")),
            ("engine: no", Some("no")),
            ("engine: on", Some("on")),
            ("engine: 1e3", Some("1000.0")),
            ("engine: 5", Some("5")),
            ("engine: true", Some("true")),
            ("engine: null", Some("null")),
            ("engine:", Some("null")),
            ("engine: [js]", None),
            ("engine: {a: 1}", None),
        ] {
            let err = parse_with(line, JS_FENCE).unwrap_err();
            let ParseError::InvalidEngine { value, .. } = &err else {
                panic!("{line}: {err}");
            };
            if let Some(shown) = shown {
                assert_eq!(value, shown, "{line}");
            }
            let msg = err.to_string();
            assert!(
                msg.contains("playbook.md") && msg.contains("one of js, javascript, quickjs"),
                "{line}: {msg}"
            );
        }
    }

    #[test]
    fn engine_spellings_from_lang_accepts_parse() {
        for line in ["engine: JS", "engine: \" javascript \"", "engine: quickjs"] {
            let concept = parse_with(line, JS_FENCE).unwrap_or_else(|e| panic!("{line}: {e}"));
            assert_eq!(concept.engine, Some(ScriptEngine::QuickJs), "{line}");
        }
    }

    #[test]
    fn a_declared_engine_without_a_program_is_refused() {
        for body in [
            "Prose only.\n",
            "```javscript\nconsole.log(1)\n```\n",
            "```python\nprint(1)\n```\n",
            "```js\n\n```\n",
            "```js\n```\n",
        ] {
            let err = parse_with("engine: quickjs", body).unwrap_err();
            let ParseError::MissingProgram { engine, .. } = &err else {
                panic!("{body:?}: {err}");
            };
            assert_eq!(engine, "quickjs");
            let msg = err.to_string();
            assert!(
                msg.contains("playbook.md")
                    && msg.contains("no code in a js, javascript or quickjs fence"),
                "{body:?}: {msg}"
            );
        }
    }

    #[test]
    fn a_blank_fence_beside_a_real_one_is_skipped() {
        let concept = parse_with(
            "engine: quickjs",
            "```js\n\n```\n\n```js\nconsole.log(1)\n```\n",
        )
        .unwrap();
        assert_eq!(concept.program.as_deref(), Some("console.log(1)"));
    }

    #[test]
    fn a_fence_language_is_matched_like_engine() {
        for body in [
            "```JS\nconsole.log(1)\n```\n",
            "```js   \nconsole.log(1)\n```\n",
        ] {
            let concept = parse_with("engine: quickjs", body).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(
                concept.program.as_deref(),
                Some("console.log(1)"),
                "{body:?}"
            );
        }
    }

    #[test]
    fn one_unrunnable_playbook_fails_the_whole_bundle() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("playbooks")).unwrap();
        fs::write(
            dir.path().join("playbooks/good.md"),
            format!("---\ntype: playbook\nengine: quickjs\n---\n\n{JS_FENCE}"),
        )
        .unwrap();
        fs::write(
            dir.path().join("playbooks/typo.md"),
            format!("---\ntype: playbook\nengine: javscript\n---\n\n{JS_FENCE}"),
        )
        .unwrap();
        let err = parse_bundle(dir.path()).unwrap_err();
        assert!(matches!(err, ParseError::InvalidEngine { .. }), "{err}");
        assert!(err.to_string().contains("typo.md"), "{err}");
    }

    #[test]
    fn a_fence_without_an_engine_stays_documentation() {
        let concept = parse_with("title: notes", JS_FENCE).unwrap();
        assert_eq!(concept.engine, None);
        assert_eq!(concept.program, None);
    }

    /// Parses a playbook whose frontmatter ends with `timeout_line` (none when empty).
    fn parse_timeout(timeout_line: &str) -> Result<OkfConcept, ParseError> {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("playbook.md"),
            format!("---\ntype: playbook\nengine: quickjs\n{timeout_line}\n---\n\n```js\n1\n```\n"),
        )
        .unwrap();
        parse_concept(&dir.path().join("playbook.md"), dir.path()).map(|(c, _)| c)
    }

    #[test]
    fn timeout_ms_accepts_an_integer_in_range() {
        assert_eq!(
            parse_timeout("timeout-ms: 500").unwrap().timeout_ms,
            Some(500)
        );
        assert_eq!(
            parse_timeout(&format!("timeout-ms: {MAX_TIMEOUT_MS}"))
                .unwrap()
                .timeout_ms,
            Some(MAX_TIMEOUT_MS)
        );
        assert_eq!(parse_timeout("").unwrap().timeout_ms, None);
    }

    #[test]
    fn an_invalid_timeout_is_shown_as_written() {
        let msg = parse_timeout("timeout-ms: .nan").unwrap_err().to_string();
        assert!(msg.to_lowercase().contains("nan"), "{msg}");
        let msg = parse_timeout("timeout-ms: [1, 2]").unwrap_err().to_string();
        assert!(msg.contains('1') && msg.contains('2'), "{msg}");
    }

    #[test]
    fn timeout_ms_refuses_anything_else() {
        for line in [
            "timeout-ms: 0",
            "timeout-ms: -1",
            "timeout-ms: 5.0",
            "timeout-ms: \"500ms\"",
            "timeout-ms: null",
            "timeout-ms:",
            "timeout-ms: 600001",
        ] {
            let err = parse_timeout(line).unwrap_err();
            assert!(
                matches!(err, ParseError::InvalidTimeout { .. }),
                "{line}: {err}"
            );
            let msg = err.to_string();
            assert!(
                msg.contains("playbook.md") && msg.contains("600000"),
                "{line}: {msg}"
            );
        }
    }

    #[test]
    fn test_parse_bundle() {
        let dir = tempfile::tempdir().unwrap();
        create_test_bundle(dir.path());

        let bundle = parse_bundle(dir.path()).unwrap();

        assert_eq!(bundle.concepts.len(), 3); // index.md skipped

        // Concept IDs are bundle-relative paths with no namespace prefix (OKF spec).
        let ids: HashSet<&str> = bundle
            .concepts
            .iter()
            .map(|c| c.concept_id.as_str())
            .collect();
        assert!(ids.contains("datasets/users"));
        assert!(ids.contains("tables/orders"));
        assert!(ids.contains("metrics/revenue"));

        // Check hierarchy edges exist (also prefix-free).
        let hierarchy_set: HashSet<(&str, &str)> = bundle
            .hierarchy
            .iter()
            .map(|h| (h.parent_id.as_str(), h.child_id.as_str()))
            .collect();
        assert!(hierarchy_set.contains(&("datasets", "datasets/users")));
        assert!(hierarchy_set.contains(&("tables", "tables/orders")));
        assert!(hierarchy_set.contains(&("metrics", "metrics/revenue")));
    }

    #[test]
    fn test_parse_bundle_reads_manifest() {
        let dir = tempfile::tempdir().unwrap();
        create_minimal_bundle(dir.path());
        fs::write(
            dir.path().join("bundle.json"),
            r#"{"name": "acme-playbooks", "description": "Acme's playbook bundle."}"#,
        )
        .unwrap();

        let bundle = parse_bundle(dir.path()).unwrap();
        assert_eq!(bundle.bundle_name, "acme-playbooks");
        assert_eq!(
            bundle.bundle_description.as_deref(),
            Some("Acme's playbook bundle.")
        );
    }

    #[test]
    fn test_parse_bundle_manifest_falls_back_to_dir_name() {
        let dir = tempfile::tempdir().unwrap();
        create_minimal_bundle(dir.path());
        // No bundle.json, and a malformed one should also fall back gracefully.
        fs::write(dir.path().join("bundle.json"), "{ not valid json").unwrap();

        let bundle = parse_bundle(dir.path()).unwrap();
        // Falls back to the (canonicalized) directory's file name.
        let expected = dir
            .path()
            .canonicalize()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert_eq!(bundle.bundle_name, expected);
        assert!(bundle.bundle_description.is_none());
    }

    fn dir_name(dir: &Path) -> String {
        dir.canonicalize()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string()
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_manifest_is_not_read_and_warns() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        create_minimal_bundle(dir.path());
        fs::write(outside.path().join("m.json"), r#"{"name": "elsewhere"}"#).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("m.json"),
            dir.path().join("bundle.json"),
        )
        .unwrap();
        let bundle = parse_bundle(dir.path()).unwrap();
        assert_eq!(bundle.bundle_name, dir_name(dir.path()));
        assert!(
            bundle
                .warnings
                .iter()
                .any(|w| w.contains("bundle.json is a symlink")),
            "{:?}",
            bundle.warnings
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_manifest_that_is_not_a_regular_file_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        create_minimal_bundle(dir.path());
        let status = std::process::Command::new("mkfifo")
            .arg(dir.path().join("bundle.json"))
            .status()
            .unwrap();
        assert!(status.success());
        let root = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(parse_bundle(&root).map(|b| b.bundle_name));
        });
        let name = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a FIFO manifest does not block the parse")
            .unwrap();
        assert_eq!(name, dir_name(dir.path()));
    }

    #[cfg(unix)]
    #[test]
    fn a_markdown_entry_that_is_not_a_regular_file_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        create_minimal_bundle(dir.path());
        let ids = |bundle: OkfBundle| -> Vec<String> {
            bundle.concepts.into_iter().map(|c| c.concept_id).collect()
        };
        let without_fifos = ids(parse_bundle(dir.path()).unwrap());
        for name in ["pipe.md", "pipe"] {
            let status = std::process::Command::new("mkfifo")
                .arg(dir.path().join(name))
                .status()
                .unwrap();
            assert!(status.success());
        }
        let root = dir.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(parse_bundle(&root));
        });
        let bundle = rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("a FIFO named *.md does not block the parse")
            .unwrap();
        let about_fifos: Vec<_> = bundle
            .warnings
            .iter()
            .filter(|w| w.contains("pipe"))
            .collect();
        assert!(
            matches!(about_fifos[..], [w] if w.contains("pipe.md' is not a regular file")),
            "{:?}",
            bundle.warnings
        );
        assert!(!without_fifos.is_empty());
        assert_eq!(ids(bundle), without_fifos);
    }

    #[test]
    fn oversized_manifest_is_not_read_and_warns() {
        let dir = tempfile::tempdir().unwrap();
        create_minimal_bundle(dir.path());
        let padding = " ".repeat(MAX_MANIFEST_BYTES as usize);
        fs::write(
            dir.path().join("bundle.json"),
            format!(r#"{{"name": "big"}}{padding}"#),
        )
        .unwrap();
        let bundle = parse_bundle(dir.path()).unwrap();
        assert_eq!(bundle.bundle_name, dir_name(dir.path()));
        assert!(
            bundle
                .warnings
                .iter()
                .any(|w| w.contains("bundle.json has more than")),
            "{:?}",
            bundle.warnings
        );
    }

    #[cfg(unix)]
    #[test]
    fn bundle_name_falls_back_to_the_directory_for_a_symlinked_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        create_minimal_bundle(dir.path());
        fs::write(outside.path().join("m.json"), r#"{"name": "elsewhere"}"#).unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("m.json"),
            dir.path().join("bundle.json"),
        )
        .unwrap();
        assert_eq!(bundle_name(dir.path()).unwrap(), dir_name(dir.path()));
    }

    #[test]
    fn test_parse_bundle_skips_reserved() {
        let dir = tempfile::tempdir().unwrap();
        create_test_bundle(dir.path());

        let bundle = parse_bundle(dir.path()).unwrap();
        for c in &bundle.concepts {
            assert!(!c.concept_id.contains("index"));
            assert!(!c.concept_id.contains("log"));
        }
    }

    #[test]
    fn test_split_frontmatter() {
        let content = "---\ntype: Test\ntitle: Hello\n---\n\nBody text here.\n";
        let Frontmatter::Block { yaml, body } = split_frontmatter(content) else {
            panic!("expected a block");
        };
        assert!(yaml.contains("type: Test"));
        assert!(body.contains("Body text here"));
    }

    #[test]
    fn test_split_frontmatter_no_yaml() {
        assert_eq!(split_frontmatter("Just body text.\n"), Frontmatter::None);
    }

    #[test]
    fn test_split_frontmatter_malformed() {
        let content = "---\ntype: Test\ntitle: Hello\n\nNo closing dashes.\n";
        assert_eq!(split_frontmatter(content), Frontmatter::Unclosed);
    }

    #[test]
    fn test_parse_concept_empty_type() {
        let dir = tempfile::tempdir().unwrap();
        let file_path = dir.path().join("no_type.md");
        let content = "---\ntitle: No Type\n---\nBody";
        std::fs::write(&file_path, content).unwrap();

        let result = super::parse_concept(&file_path, dir.path());
        assert!(matches!(result, Ok(ParsedFile::NotAConcept(Some(_)))));
    }

    // -- OKF provenance --

    use super::super::types::{OkfProvenance, TrustTier, Verification};
    use chrono::{DateTime, Utc};

    const AT: &str = "2026-11-28T02:42:19.865Z";

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    /// Parses a concept with `frontmatter` lines, returning it with its warnings.
    fn parse_warned(frontmatter: &str) -> (OkfConcept, Vec<String>) {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("page.md"),
            format!("---\ntype: guide\n{frontmatter}\n---\n\nBody.\n"),
        )
        .unwrap();
        parse_concept(&dir.path().join("page.md"), dir.path()).unwrap()
    }

    /// Asserts exactly one warning, naming the file, `key` and `value`.
    fn assert_one_warning(warnings: &[String], key: &str, value: &str) {
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        let w = &warnings[0];
        assert!(
            w.contains("page.md") && w.contains(&format!("'{key}'")) && w.contains(value),
            "{w}"
        );
    }

    #[test]
    fn generated_fills_timestamp_and_generated_by() {
        let (c, w) = parse_warned(&format!(
            "generated: {{ by: openwiki/0.9.0, at: \"{AT}\" }}"
        ));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.timestamp, Some(utc(AT)));
        assert_eq!(c.provenance.generated_by.as_deref(), Some("openwiki/0.9.0"));
        assert!(!c.extra_metadata.contains_key("generated"));
    }

    #[test]
    fn an_unconventional_actor_is_accepted() {
        let (c, w) = parse_warned(&format!("generated: {{ by: claude-code, at: {AT} }}"));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.provenance.generated_by.as_deref(), Some("claude-code"));
    }

    #[test]
    fn generated_wins_over_a_legacy_timestamp() {
        let b = "2020-01-01T00:00:00Z";
        let (c, w) = parse_warned(&format!(
            "generated: {{ by: x/1, at: {AT} }}\ntimestamp: {b}"
        ));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.timestamp, Some(utc(AT)));
        assert_eq!(
            c.extra_metadata.get("timestamp").map(String::as_str),
            Some(b)
        );
    }

    #[test]
    fn a_legacy_timestamp_is_read_without_generated() {
        let (c, w) = parse_warned(&format!("timestamp: {AT}"));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.timestamp, Some(utc(AT)));
        assert!(!c.extra_metadata.contains_key("timestamp"));
    }

    #[test]
    fn a_legacy_timestamp_is_read_when_generated_at_is_bad() {
        let (c, w) = parse_warned(&format!(
            "generated: {{ by: x/1, at: soon }}\ntimestamp: {AT}"
        ));
        assert_one_warning(&w, "generated.at", "soon");
        assert_eq!(c.timestamp, Some(utc(AT)));
        assert_eq!(c.provenance.generated_by.as_deref(), Some("x/1"));
        assert!(!c.extra_metadata.contains_key("timestamp"));
        assert!(c.extra_metadata.contains_key("generated"));
    }

    #[test]
    fn generated_without_by_keeps_its_at() {
        let (c, w) = parse_warned(&format!("generated: {{ at: {AT} }}"));
        assert_one_warning(&w, "generated.by", "at");
        assert_eq!(c.timestamp, Some(utc(AT)));
        assert_eq!(c.provenance.generated_by, None);
        assert!(c.extra_metadata.contains_key("generated"));
    }

    #[test]
    fn an_unknown_generated_subkey_is_kept_without_warning() {
        let (c, w) = parse_warned(&format!("generated: {{ by: x/1, at: {AT}, model: m }}"));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.timestamp, Some(utc(AT)));
        assert_eq!(c.provenance.generated_by.as_deref(), Some("x/1"));
        assert!(c.extra_metadata["generated"].contains("model"));
    }

    #[test]
    fn an_unknown_verified_subkey_is_kept_without_warning() {
        let (c, w) = parse_warned(&format!("verified: [{{ by: a/1, at: {AT}, note: n }}]"));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.provenance.verifications.len(), 1);
        assert!(c.extra_metadata.contains_key("verified"));
    }

    #[test]
    fn a_malformed_timestamp_warns_and_is_kept() {
        for (line, key, value) in [
            ("timestamp: yesterday", "timestamp", "yesterday"),
            ("stale_after: next tuesday", "stale_after", "next tuesday"),
            (
                "stale_after: \"2026-06-01T00:00:00\"",
                "stale_after",
                "2026-06-01T00:00:00",
            ),
            // ISO 8601 without seconds: only RFC 3339 forms are typed.
            (
                "stale_after: 2026-06-30T14:00Z",
                "stale_after",
                "2026-06-30T14:00Z",
            ),
        ] {
            let (c, w) = parse_warned(line);
            assert_one_warning(&w, key, value);
            assert_eq!(c.timestamp, None, "{line}");
            let stale = (key == "stale_after").then_some(super::super::provenance::STALE_SENTINEL);
            assert_eq!(c.provenance.stale_after, stale, "{line}");
            assert!(c.extra_metadata.contains_key(key), "{line}");
        }
    }

    #[test]
    fn a_date_only_value_is_midnight_utc() {
        let at = utc("2026-06-30T00:00:00Z");
        let midnight = Some(at);
        for d in ["2026-06-30", "\"2026-06-30\""] {
            let (c, w) = parse_warned(&format!("stale_after: {d}"));
            assert!(w.is_empty(), "{d}: {w:?}");
            assert_eq!(c.provenance.stale_after, midnight, "{d}");
            assert!(!c.extra_metadata.contains_key("stale_after"));

            let (c, w) = parse_warned(&format!("generated: {{ by: a/1, at: {d} }}"));
            assert!(w.is_empty(), "{d}: {w:?}");
            assert_eq!(c.timestamp, midnight, "{d}");

            let (c, w) = parse_warned(&format!("verified: [{{ by: a/1, at: {d} }}]"));
            assert!(w.is_empty(), "{d}: {w:?}");
            assert_eq!(c.provenance.verifications[0].at, at, "{d}");
        }
    }

    #[test]
    fn not_quite_dates_are_invalid() {
        for v in [
            "+2026-6-01",
            "2026- 6-30",
            "2026-06- 1",
            "-026-06-30",
            "2026-06-30T14:00:00",
        ] {
            let (_, w) = parse_warned(&format!("stale_after: \"{v}\""));
            assert_one_warning(&w, "stale_after", v);
        }
    }

    /// Regression: chrono's RFC 3339 reader already takes these variants.
    #[test]
    fn rfc3339_variants_are_accepted() {
        for (v, want) in [
            ("2026-06-30t14:00:00z", "2026-06-30T14:00:00Z"),
            ("2026-06-30 14:00:00Z", "2026-06-30T14:00:00Z"),
            ("2026-06-30T14:00:00.5+02:00", "2026-06-30T12:00:00.5Z"),
        ] {
            let (c, w) = parse_warned(&format!("generated: {{ by: a/1, at: \"{v}\" }}"));
            assert!(w.is_empty(), "{v}: {w:?}");
            assert_eq!(c.timestamp, Some(utc(want)), "{v}");
        }
    }

    #[test]
    fn sources_empty_forms_are_absent() {
        for v in ["[]", "\"\"", ""] {
            let content = format!("---\ntype: guide\nsources: {v}\n---\n");
            match parse_file(&content) {
                ParsedFile::Concept {
                    concept, sources, ..
                } => {
                    assert!(sources.is_none(), "sources: {v}");
                    assert!(!concept.extra_metadata.contains_key("sources"), "{v}");
                }
                ParsedFile::NotAConcept(w) => panic!("not a concept: {w:?}"),
            }
        }
    }

    #[test]
    fn empty_and_null_values_are_absent() {
        for key in [
            "title",
            "description",
            "resource",
            "tags",
            "generated",
            "timestamp",
            "verified",
            "status",
            "stale_after",
        ] {
            for v in ["~", "\"\"", "[]"] {
                let (c, w) = parse_warned(&format!("{key}: {v}"));
                assert!(w.is_empty(), "{key}: {v}: {w:?}");
                assert!(!c.extra_metadata.contains_key(key), "{key}: {v}");
                assert_eq!(c.title, None, "{key}: {v}");
                assert_eq!(c.description, None, "{key}: {v}");
                assert_eq!(c.resource_uri, None, "{key}: {v}");
                assert!(c.tags.is_empty(), "{key}: {v}");
                assert_eq!(c.timestamp, None, "{key}: {v}");
                assert_eq!(c.provenance, OkfProvenance::default(), "{key}: {v}");
            }
        }
        let (c, w) = parse_warned("generated: { by: a/1, at: ~ }");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.provenance.generated_by.as_deref(), Some("a/1"));
        assert_eq!(c.timestamp, None);
    }

    /// Regression: extension keys at any level are kept as written (OKF §4.1).
    #[test]
    fn extension_keys_land_in_metadata_json() {
        let (c, w) = parse_warned(&format!(
            "x-acme-owner: team:data\ngenerated: {{ by: a/1, at: {T1}, x-acme-run: 7 }}"
        ));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.extra_metadata["x-acme-owner"], "team:data");
        assert!(c.extra_metadata["generated"].contains("x-acme-run"));
        assert_eq!(c.provenance.generated_by.as_deref(), Some("a/1"));
    }

    #[test]
    fn a_scalar_tags_is_one_tag() {
        for (line, want) in [
            ("tags: \"a, b\"", "a, b"),
            ("tags: solo", "solo"),
            ("tags: 5", "5"),
        ] {
            let (c, w) = parse_warned(line);
            assert!(w.is_empty(), "{line}: {w:?}");
            assert_eq!(c.tags, [want], "{line}");
            assert!(!c.extra_metadata.contains_key("tags"), "{line}");
        }
    }

    #[test]
    fn tag_items_are_kept_as_written() {
        let (c, w) = parse_warned("tags: [a, 2024, true, ~]");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.tags, ["a", "2024", "true"]);

        let (c, w) = parse_warned("tags: [a, [b]]");
        assert_one_warning(&w, "tags[1]", "b");
        assert_eq!(c.tags, ["a"]);
        assert!(c.extra_metadata.contains_key("tags"));

        let (c, w) = parse_warned("tags: { a: b }");
        assert_one_warning(&w, "tags", "a: b");
        assert!(c.tags.is_empty());
        assert!(c.extra_metadata.contains_key("tags"));
    }

    #[test]
    fn empty_and_blank_tags_are_not_stored() {
        let (c, w) = parse_warned("tags: [\"\", a]");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.tags, ["a"]);

        let (c, w) = parse_warned("tags: [\"  \", a]");
        assert_one_warning(&w, "tags[0]", "'  '");
        assert_eq!(c.tags, ["a"]);
        assert!(c.extra_metadata.contains_key("tags"));

        let (c, w) = parse_warned("tags: \"   \"");
        assert_one_warning(&w, "tags", "'   '");
        assert!(c.tags.is_empty());
        assert!(c.extra_metadata.contains_key("tags"));
    }

    #[test]
    fn a_non_scalar_title_description_or_resource_warns_and_is_kept() {
        for key in ["title", "description", "resource"] {
            let (c, w) = parse_warned(&format!("{key}: [a, b]"));
            assert_one_warning(&w, key, "a");
            assert!(c.extra_metadata.contains_key(key), "{key}");
        }
        let (c, _) = parse_warned("title: [a, b]");
        assert_eq!(c.title, None);
    }

    #[test]
    fn status_is_trimmed() {
        let (c, w) = parse_warned("status: \" draft \"");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.provenance.status.as_deref(), Some("draft"));
    }

    /// Regression: a CRLF file reads exactly like its LF twin, nested mappings, lists,
    /// fences and links included.
    #[test]
    fn a_crlf_concept_reads_like_its_lf_twin() {
        let lf = format!(
            "---\ntype: playbook\ntitle: T\nengine: js\nscopes: [mem:recall]\n\
             tags: [a, b]\ngenerated: {{ by: g/1, at: {T1} }}\n\
             verified:\n  - by: human:alice\n    at: {T2}\nstatus: draft\n\
             stale_after: {T3}\nnotes: |\n  one\n  two\n---\n\n\
             See [other](other.md).\n\n```js\nconsole.log(1)\n```\n"
        );
        let a = concept_of(&lf);
        let b = concept_of(&lf.replace('\n', "\r\n"));
        assert_eq!(a.concept_type, b.concept_type);
        assert_eq!(a.title, b.title);
        assert_eq!(a.tags, b.tags);
        assert_eq!(a.scopes, b.scopes);
        assert_eq!(a.timestamp, b.timestamp);
        assert_eq!(a.provenance, b.provenance);
        assert_eq!(a.extra_metadata, b.extra_metadata);
        assert_eq!(
            a.program.as_deref().map(str::trim_end),
            b.program.as_deref().map(|p| p.trim_end())
        );
        assert_eq!(
            crate::okf::linker::extract_links(&a.body, "x").0.len(),
            crate::okf::linker::extract_links(&b.body, "x").0.len()
        );
    }

    #[test]
    fn a_non_list_scopes_is_refused_as_written() {
        for (v, shown) in [
            ("mem:recall", "mem:recall"),
            ("mem:recall, mem:derive", "mem:recall, mem:derive"),
            ("{ a: b }", "a: b"),
            ("", "null"),
            ("[mem:recall, 5]", "- mem:recall - 5"),
            ("[mem:recall, \"  \"]", "- mem:recall - '  '"),
            ("[\" mem:recall\"]", "- ' mem:recall'"),
        ] {
            let err = parse_with(&format!("engine: js\nscopes: {v}"), JS_FENCE).unwrap_err();
            let ParseError::InvalidScopes { path, value } = &err else {
                panic!("{v}: {err}")
            };
            assert!(path.ends_with("playbook.md"), "{v}: {path}");
            assert_eq!(value, shown, "{v}");
        }
    }

    #[test]
    fn a_malformed_scope_is_refused() {
        for v in [
            "[mem]",
            "[\":recall\"]",
            "[\"mem:\"]",
            "[\"a:b:c\"]",
            "[\"mem: recall\"]",
        ] {
            let err = parse_with(&format!("engine: js\nscopes: {v}"), JS_FENCE).unwrap_err();
            assert!(
                matches!(err, ParseError::InvalidScopes { .. }),
                "{v}: {err}"
            );
            assert!(err.to_string().contains("ext:func"), "{v}: {err}");
        }
    }

    #[test]
    fn a_list_of_scopes_is_kept_in_order() {
        let c = parse_with("engine: js\nscopes: [mem:recall, mem:derive]", JS_FENCE).unwrap();
        assert_eq!(c.scopes, ["mem:recall", "mem:derive"]);
        let c = parse_with("engine: js\nscopes: []", JS_FENCE).unwrap();
        assert!(c.scopes.is_empty());
        let c = parse_with("engine: js", JS_FENCE).unwrap();
        assert!(c.scopes.is_empty());
    }

    #[test]
    fn an_unreadable_stale_after_is_stale() {
        use super::super::provenance::STALE_SENTINEL;
        for (v, shown) in [
            ("next tuesday", "next tuesday"),
            ("\"  \"", "'  '"),
            ("2026-06-30T14:00:00", "2026-06-30T14:00:00"),
        ] {
            let (c, w) = parse_warned(&format!("stale_after: {v}"));
            assert_eq!(c.provenance.stale_after, Some(STALE_SENTINEL), "{v}");
            assert!(c.extra_metadata.contains_key("stale_after"), "{v}");
            assert_one_warning(&w, "stale_after", shown);
            assert!(w[0].contains("stored as stale"), "{w:?}");
        }
    }

    #[test]
    fn unquoted_and_quoted_timestamps_read_alike() {
        let (a, _) = parse_warned("stale_after: 2026-06-01T00:00:00Z");
        let (b, _) = parse_warned("stale_after: \"2026-06-01T00:00:00Z\"");
        assert_eq!(a.provenance.stale_after, Some(utc("2026-06-01T00:00:00Z")));
        assert_eq!(a.provenance.stale_after, b.provenance.stale_after);
        assert!(!a.extra_metadata.contains_key("stale_after"));
    }

    #[test]
    fn an_offset_timestamp_is_the_same_instant() {
        let (c, w) = parse_warned("stale_after: 2026-06-01T09:00:00+09:00");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.provenance.stale_after, Some(utc("2026-06-01T00:00:00Z")));
    }

    fn tier(verified: &str) -> Option<TrustTier> {
        parse_warned(verified).0.provenance.trust_tier
    }

    #[test]
    fn trust_tiers_follow_the_verifiers() {
        assert_eq!(tier("title: none"), None);
        assert_eq!(tier("verified: []"), None);
        let (bare, w) = parse_warned(&format!("verified: {{ by: openwiki/0.9.0, at: {AT} }}"));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(
            bare.provenance.trust_tier,
            Some(TrustTier::MachineConfirmed)
        );
        assert_eq!(
            bare.provenance.verifications,
            [Verification {
                by: "openwiki/0.9.0".into(),
                at: utc(AT)
            }]
        );
        assert_eq!(
            tier(&format!(
                "verified: [{{ by: a/1, at: {AT} }}, {{ by: human:alice, at: {AT} }}]"
            )),
            Some(TrustTier::HumanReviewed)
        );
        for by in ["HUMAN:alice", "\"human:\"", "\"human:  \""] {
            assert_eq!(
                tier(&format!("verified: [{{ by: {by}, at: {AT} }}]")),
                Some(TrustTier::MachineConfirmed),
                "{by}"
            );
        }
    }

    const T1: &str = "2026-06-01T00:00:00Z";
    const T2: &str = "2026-06-02T00:00:00Z";
    const T3: &str = "2026-06-03T00:00:00Z";

    /// Inputs of the currency rule, each with the tier it gives.
    fn currency_cases() -> Vec<(String, Option<TrustTier>)> {
        use TrustTier::{HumanReviewed as H, MachineConfirmed as M};
        vec![
            (
                format!(
                    "generated: {{ by: g/1, at: {T2} }}\n\
                     verified: [{{ by: human:alice, at: {T1} }}, {{ by: a/1, at: {T3} }}]"
                ),
                Some(M),
            ),
            (
                format!(
                    "generated: {{ by: g/1, at: {T2} }}\nverified: [{{ by: human:alice, at: {T2} }}]"
                ),
                Some(H),
            ),
            (
                format!("timestamp: {T2}\nverified: [{{ by: human:alice, at: {T1} }}]"),
                None,
            ),
            (
                format!("timestamp: {T2}\nverified: [{{ by: human:alice, at: {T3} }}]"),
                Some(H),
            ),
            (
                format!("generated: {{ at: {T2} }}\nverified: [{{ by: human:alice, at: {T1} }}]"),
                None,
            ),
            (
                format!("verified: [{{ by: human:alice, at: {T1} }}]"),
                Some(H),
            ),
            (
                format!("generated: {{ by: g/1 }}\nverified: [{{ by: human:alice, at: {T1} }}]"),
                Some(H),
            ),
            (
                format!(
                    "generated: {{ by: g/1, at: soon }}\nverified: [{{ by: human:alice, at: {T1} }}]"
                ),
                Some(H),
            ),
            (
                format!(
                    "generated: {{ by: g/1, at: {T3} }}\n\
                     verified: [{{ by: human:alice, at: {T1} }}, {{ by: a/1, at: {T2} }}]"
                ),
                None,
            ),
            ("verified: []".to_string(), None),
            ("verified: [{ by: b/1 }]".to_string(), None),
        ]
    }

    #[test]
    fn only_current_events_give_the_tier() {
        let (c, _) = parse_warned(&currency_cases()[0].0);
        assert_eq!(c.provenance.trust_tier, Some(TrustTier::MachineConfirmed));
        assert_eq!(c.provenance.verifications.len(), 2);
    }

    #[test]
    fn an_event_at_generated_at_is_current() {
        assert_eq!(tier(&currency_cases()[1].0), Some(TrustTier::HumanReviewed));
    }

    #[test]
    fn a_legacy_timestamp_is_the_currency_time() {
        assert_eq!(tier(&currency_cases()[2].0), None);
        assert_eq!(tier(&currency_cases()[3].0), Some(TrustTier::HumanReviewed));
    }

    #[test]
    fn generated_at_without_by_is_the_currency_time() {
        let (c, w) = parse_warned(&currency_cases()[4].0);
        assert_eq!(c.provenance.trust_tier, None);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("'generated.by'"), "{w:?}");
    }

    #[test]
    fn with_no_content_time_every_event_is_current() {
        for (input, want) in &currency_cases()[5..8] {
            assert_eq!(tier(input), *want, "{input}");
        }
    }

    #[test]
    fn no_current_event_writes_no_tier() {
        for (input, _) in &currency_cases()[8..] {
            assert_eq!(tier(input), None, "{input}");
        }
    }

    #[test]
    fn the_tier_agrees_with_the_stored_times() {
        for (input, want) in currency_cases() {
            let (c, _) = parse_warned(&input);
            let current: Vec<_> = c
                .provenance
                .verifications
                .iter()
                .filter(|e| c.timestamp.is_none_or(|t| e.at >= t))
                .collect();
            let from_graph = if current.iter().any(|e| e.by.starts_with("human:")) {
                Some(TrustTier::HumanReviewed)
            } else if current.is_empty() {
                None
            } else {
                Some(TrustTier::MachineConfirmed)
            };
            assert_eq!(c.provenance.trust_tier, from_graph, "{input}");
            assert_eq!(c.provenance.trust_tier, want, "{input}");
        }
    }

    #[test]
    fn a_malformed_verified_writes_no_tier() {
        let (c, w) = parse_warned("verified: 5");
        assert_one_warning(&w, "verified", "5");
        assert_eq!(c.provenance.trust_tier, None);
        assert!(c.provenance.verifications.is_empty());
        assert!(c.extra_metadata.contains_key("verified"));
    }

    #[test]
    fn a_bad_verified_entry_is_skipped() {
        let (c, w) = parse_warned(&format!(
            "verified: [{{ by: a/1, at: {AT} }}, {{ by: b/1 }}]"
        ));
        assert_one_warning(&w, "verified[1]", "b/1");
        assert_eq!(c.provenance.verifications.len(), 1);
        assert_eq!(c.provenance.trust_tier, Some(TrustTier::MachineConfirmed));
        assert!(c.extra_metadata.contains_key("verified"));

        let (c, w) = parse_warned("verified: [{ by: b/1 }]");
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(c.provenance.trust_tier, None);
    }

    #[test]
    fn a_duplicate_verification_event_is_written_once() {
        let (c, w) = parse_warned(&format!(
            "verified: [{{ by: a/1, at: {AT} }}, {{ by: a/1, at: {AT} }}]"
        ));
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.provenance.verifications.len(), 1);
    }

    #[test]
    fn status_is_stored_as_written() {
        let (c, w) = parse_warned("status: published");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.provenance.status.as_deref(), Some("published"));
        assert!(!c.extra_metadata.contains_key("status"));

        let (c, w) = parse_warned("status: 3");
        assert_one_warning(&w, "status", "3");
        assert_eq!(c.provenance.status, None);
        assert!(c.extra_metadata.contains_key("status"));
    }

    #[test]
    fn a_blank_status_stays_malformed() {
        let (c, w) = parse_warned("status: \"  \"");
        assert_one_warning(&w, "status", "'  '");
        assert_eq!(c.provenance.status, None);

        let (c, w) = parse_warned(&format!("verified: [{{ by: \"  \", at: {AT} }}]"));
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("'verified[0]'"), "{w:?}");
        assert_eq!(c.provenance.trust_tier, None);
    }

    #[test]
    fn a_v01_concept_has_no_provenance() {
        let (c, w) = parse_warned("title: Plain\ntags: [a]");
        assert!(w.is_empty(), "{w:?}");
        assert_eq!(c.provenance, OkfProvenance::default());
        assert_eq!(c.timestamp, None);
    }

    #[test]
    fn parse_bundle_collects_warnings_in_file_order() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["b.md", "a.md"] {
            fs::write(
                dir.path().join(name),
                format!("---\ntype: guide\nstale_after: bad-{name}\n---\n"),
            )
            .unwrap();
        }
        let bundle = parse_bundle(dir.path()).unwrap();
        assert_eq!(bundle.warnings.len(), 2, "{:?}", bundle.warnings);
        assert!(
            bundle.warnings[0].contains("bad-a.md"),
            "{:?}",
            bundle.warnings
        );
        assert!(
            bundle.warnings[1].contains("bad-b.md"),
            "{:?}",
            bundle.warnings
        );
    }

    fn parse_err(content: &str) -> ParseError {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("page.md");
        fs::write(&path, content).unwrap();
        super::parse_concept(&path, dir.path()).unwrap_err()
    }

    #[test]
    fn oversized_frontmatter_is_refused() {
        let padding = "#".repeat(MAX_FRONTMATTER_BYTES);
        let err = parse_err(&format!("---\ntype: note\n{padding}\n---\nBody.\n"));
        assert!(
            matches!(err, ParseError::FrontmatterTooLarge { bytes, .. } if bytes > MAX_FRONTMATTER_BYTES),
            "{err}"
        );
        // Frontmatter at the cap is read.
        let at_cap = "#".repeat(MAX_FRONTMATTER_BYTES - "type: note\n".len() - 1);
        assert!(matches!(
            parse_file(&format!("---\ntype: note\n{at_cap}\n---\n")),
            ParsedFile::Concept { .. }
        ));
    }

    #[test]
    fn a_yaml_alias_bomb_is_a_yaml_error() {
        let mut yaml = String::from("type: note\na: &a [x,x,x,x,x,x,x,x,x]\n");
        let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
        for pair in names.windows(2) {
            let refs = vec![format!("*{}", pair[0]); 9].join(",");
            yaml.push_str(&format!("{}: &{} [{refs}]\n", pair[1], pair[1]));
        }
        let err = parse_err(&format!("---\n{yaml}---\n"));
        assert!(matches!(err, ParseError::Yaml { .. }), "{err}");
    }

    #[test]
    fn an_oversized_root_index_is_warned_and_ignored() {
        let padding = "#".repeat(MAX_FRONTMATTER_BYTES);
        let bundle = bundle_with_index(Some(&format!("---\ntitle: Big\n{padding}\n---\n")));
        assert_eq!(bundle.bundle_title, None);
        assert!(
            bundle
                .warnings
                .iter()
                .any(|w| w.contains("bytes of frontmatter")),
            "{:?}",
            bundle.warnings
        );
    }

    /// Parses a one-concept bundle whose root `index.md` (when given) holds `index`.
    fn bundle_with_index(index: Option<&str>) -> OkfBundle {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("page.md"), "---\ntype: guide\n---\n").unwrap();
        if let Some(index) = index {
            fs::write(dir.path().join("index.md"), index).unwrap();
        }
        parse_bundle(dir.path()).unwrap()
    }

    /// Parses a one-concept bundle with an optional root `index.md` and `bundle.json`.
    fn bundle_with(index: Option<&str>, manifest: Option<&str>) -> OkfBundle {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("page.md"), "---\ntype: guide\n---\n").unwrap();
        if let Some(index) = index {
            fs::write(dir.path().join("index.md"), index).unwrap();
        }
        if let Some(manifest) = manifest {
            fs::write(dir.path().join("bundle.json"), manifest).unwrap();
        }
        parse_bundle(dir.path()).unwrap()
    }

    const MANIFEST: &str = r#"{ "name": "acme", "description": "From bundle.json." }"#;

    #[test]
    fn bundle_metadata_is_read_from_the_root_index() {
        let b = bundle_with(
            Some("---\ntitle: Acme\ndescription: Sales.\nlicense: CC-BY-4.0\n---\n"),
            None,
        );
        assert_eq!(b.bundle_title.as_deref(), Some("Acme"));
        assert_eq!(b.bundle_description.as_deref(), Some("Sales."));
        assert_eq!(b.bundle_license.as_deref(), Some("CC-BY-4.0"));
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);

        let b = bundle_with(Some("---\nlicense: /LICENSE.md\n---\n"), None);
        assert_eq!(b.bundle_license.as_deref(), Some("/LICENSE.md"));
    }

    #[test]
    fn the_index_description_wins_over_bundle_json() {
        let b = bundle_with(
            Some("---\ndescription: From the index.\n---\n"),
            Some(MANIFEST),
        );
        assert_eq!(b.bundle_description.as_deref(), Some("From the index."));
        assert_eq!(b.bundle_name, "acme");
    }

    #[test]
    fn bundle_json_gives_the_fallback_description() {
        for (index, warned) in [
            (None, false),
            (Some("---\ntitle: Acme\n---\n"), false),
            (Some("---\ndescription: \"  \"\n---\n"), false),
            (Some("---\ndescription: [a]\n---\n"), true),
        ] {
            let b = bundle_with(index, Some(MANIFEST));
            assert_eq!(
                b.bundle_description.as_deref(),
                Some("From bundle.json."),
                "{index:?}"
            );
            assert_eq!(b.warnings.len(), usize::from(warned), "{:?}", b.warnings);
        }
    }

    #[test]
    fn a_list_title_warns_and_is_not_recorded() {
        let b = bundle_with(Some("---\ntitle: [a]\n---\n"), None);
        assert_eq!(b.bundle_title, None);
        assert_eq!(b.warnings.len(), 1, "{:?}", b.warnings);
        assert!(
            b.warnings[0].contains("index.md") && b.warnings[0].contains("'title'"),
            "{:?}",
            b.warnings
        );
    }

    #[test]
    fn okf_version_is_read_from_the_root_index() {
        for (line, version) in [
            ("okf_version: \"0.2\"", "0.2"),
            ("okf_version: 0.2", "0.2"),
            ("okf_version: \"9.9\"", "9.9"),
        ] {
            let b = bundle_with_index(Some(&format!("---\n{line}\n---\n\n# Files\n")));
            assert_eq!(b.okf_version.as_deref(), Some(version), "{line}");
            assert!(b.warnings.is_empty(), "{:?}", b.warnings);
        }
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Index.md"),
            "---\nokf_version: \"0.2\"\n---\n",
        )
        .unwrap();
        assert_eq!(
            parse_bundle(dir.path()).unwrap().okf_version.as_deref(),
            Some("0.2")
        );
    }

    #[test]
    fn a_missing_or_keyless_root_index_records_no_version() {
        for index in [None, Some("# Files\n"), Some("---\ntitle: x\n---\n")] {
            let b = bundle_with_index(index);
            assert_eq!(b.okf_version, None, "{index:?}");
            assert!(b.warnings.is_empty(), "{:?}", b.warnings);
        }
    }

    #[test]
    fn an_invalid_okf_version_warns() {
        for line in ["okf_version: null", "okf_version:", "okf_version: \"\""] {
            let b = bundle_with_index(Some(&format!("---\n{line}\n---\n")));
            assert_eq!(b.okf_version, None, "{line}");
            assert!(b.warnings.is_empty(), "{line}: {:?}", b.warnings);
        }
        for (line, shown) in [
            ("okf_version: true", "true"),
            ("okf_version: [0.2]", "0.2"),
            ("okf_version: .nan", ".nan"),
            ("okf_version: .inf", ".inf"),
        ] {
            let b = bundle_with_index(Some(&format!("---\n{line}\n---\n")));
            assert_eq!(b.okf_version, None, "{line}");
            assert_eq!(b.warnings.len(), 1, "{line}: {:?}", b.warnings);
            let w = &b.warnings[0];
            assert!(
                w.contains("index.md") && w.contains("'okf_version'") && w.contains(shown),
                "{w}"
            );
        }
        for (bad, says) in [
            ("---\nokf_version: [\n---\n", "not valid YAML"),
            ("---\njust a scalar\n---\n", "not a mapping"),
        ] {
            let b = bundle_with_index(Some(bad));
            assert_eq!(b.okf_version, None);
            assert_eq!(b.warnings.len(), 1, "{bad:?}: {:?}", b.warnings);
            assert!(b.warnings[0].contains(says), "{:?}", b.warnings);
        }
    }

    #[test]
    fn a_subdirectory_index_version_is_ignored() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("sub")).unwrap();
        fs::write(
            dir.path().join("sub/index.md"),
            "---\nokf_version: \"0.2\"\n---\n",
        )
        .unwrap();
        let b = parse_bundle(dir.path()).unwrap();
        assert_eq!(b.okf_version, None);
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);
    }

    #[test]
    fn a_kept_value_without_a_json_form_is_kept_as_yaml() {
        let (c, w) = parse_warned("status: .nan");
        assert_eq!(w.len(), 1, "{w:?}");
        assert_eq!(c.extra_metadata["status"], ".nan");

        let (c, _) = parse_warned("generated: { by: x/1, ? [a, b] : c }");
        let kept = &c.extra_metadata["generated"];
        assert!(
            kept.contains("x/1") && kept.contains('a') && kept.contains('c'),
            "{kept:?}"
        );
    }

    #[test]
    fn an_unreadable_root_index_warns() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("index.md"), [0xff, 0xfe, 0x00]).unwrap();
        let b = parse_bundle(dir.path()).unwrap();
        assert_eq!(b.okf_version, None);
        assert_eq!(b.warnings.len(), 1, "{:?}", b.warnings);
        assert!(
            b.warnings[0].contains("could not be read"),
            "{:?}",
            b.warnings
        );
    }

    #[test]
    fn the_exact_index_name_is_preferred() {
        let names = |ns: &[&str]| ns.iter().map(std::path::PathBuf::from).collect::<Vec<_>>();
        assert_eq!(
            pick_root_index(names(&["Index.md", "index.md", "INDEX.md"])),
            Some("index.md".into())
        );
        assert_eq!(
            pick_root_index(names(&["Index.md", "INDEX.md", "notes.md"])),
            Some("INDEX.md".into()),
            "without the exact name, the first in byte order"
        );
        assert_eq!(pick_root_index(names(&["notes.md"])), None);
    }

    // -- The bundle walk (OKF §3.2) --

    const GUIDE: &str = "---\ntype: guide\n---\n";

    fn ids(bundle: &OkfBundle) -> Vec<&str> {
        bundle
            .concepts
            .iter()
            .map(|c| c.concept_id.as_str())
            .collect()
    }

    #[test]
    fn dot_paths_are_not_part_of_the_bundle() {
        let dir = tempfile::tempdir().unwrap();
        for rel in [".hidden/x.md", ".draft.md", "sub/.y.md", "sub/z.md"] {
            let path = dir.path().join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, GUIDE).unwrap();
        }
        let bundle = parse_bundle(dir.path()).unwrap();
        assert_eq!(ids(&bundle), ["sub/z"]);
        assert!(bundle.warnings.is_empty(), "{:?}", bundle.warnings);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_is_never_followed() {
        use std::os::unix::fs::symlink;
        let outside = tempfile::tempdir().unwrap();
        fs::write(outside.path().join("out.md"), GUIDE).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("real.md"), GUIDE).unwrap();
        symlink(outside.path().join("out.md"), root.join("a-out.md")).unwrap();
        symlink(root.join("missing.md"), root.join("b-broken.md")).unwrap();
        symlink(root.join("real.md"), root.join("c-alias.md")).unwrap();
        symlink(root, root.join("d-loop")).unwrap();

        let bundle = parse_bundle(root).unwrap();
        assert_eq!(ids(&bundle), ["real"]);
        let w = &bundle.warnings;
        assert_eq!(w.len(), 4, "{w:?}");
        for (warning, (name, reason)) in w.iter().zip([
            ("a-out.md", "outside the bundle root"),
            ("b-broken.md", "broken"),
            ("c-alias.md", "inside the bundle"),
            ("d-loop", "inside the bundle"),
        ]) {
            assert!(
                warning.contains(name) && warning.contains(reason),
                "{name}: {warning}"
            );
        }
    }

    /// A symlink to an asset is skipped quietly; one named like a concept whose target
    /// is never read says only that it points inside the bundle.
    #[cfg(unix)]
    #[test]
    fn symlink_warnings_claim_only_what_is_true() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("assets")).unwrap();
        fs::write(root.join("assets/pic.png"), b"png").unwrap();
        fs::create_dir_all(root.join(".hid")).unwrap();
        fs::write(root.join(".hid/h.md"), GUIDE).unwrap();
        symlink(root.join("assets/pic.png"), root.join("pic.png")).unwrap();
        symlink(root.join(".hid/h.md"), root.join("vis.md")).unwrap();

        let bundle = parse_bundle(root).unwrap();
        assert!(bundle.concepts.is_empty());
        let w = &bundle.warnings;
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("vis.md") && w[0].contains("inside the bundle"),
            "{w:?}"
        );
        assert!(!w[0].contains("read at its own path"), "{w:?}");
    }

    #[test]
    fn a_near_miss_root_index_warns() {
        let b = bundle_with_index(Some("\n---\nokf_version: \"0.3\"\n---\n"));
        assert_eq!(b.okf_version, None);
        assert_eq!(b.warnings.len(), 1, "{:?}", b.warnings);
        assert!(b.warnings[0].contains("index.md"), "{:?}", b.warnings);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_root_index_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("meta.txt"),
            "---\nokf_version: \"0.3\"\ntitle: T\nlicense: MIT\n---\n",
        )
        .unwrap();
        std::os::unix::fs::symlink(dir.path().join("meta.txt"), dir.path().join("index.md"))
            .unwrap();
        fs::write(
            dir.path().join("bundle.json"),
            r#"{ "description": "Manifest." }"#,
        )
        .unwrap();
        let bundle = parse_bundle(dir.path()).unwrap();
        assert_eq!(bundle.okf_version, None);
        assert_eq!(bundle.bundle_title, None);
        assert_eq!(bundle.bundle_license, None);
        assert_eq!(bundle.bundle_description.as_deref(), Some("Manifest."));
        assert_eq!(bundle.warnings.len(), 1, "{:?}", bundle.warnings);
        assert!(
            bundle.warnings[0].contains("index.md"),
            "{:?}",
            bundle.warnings
        );
    }

    /// Regression: the bundle path itself may be a symlink.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_bundle_root_is_read() {
        let dir = tempfile::tempdir().unwrap();
        let bundle_dir = dir.path().join("bundle");
        fs::create_dir(&bundle_dir).unwrap();
        fs::write(bundle_dir.join("page.md"), GUIDE).unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&bundle_dir, &link).unwrap();
        let bundle = parse_bundle(&link).unwrap();
        assert_eq!(ids(&bundle), ["page"]);
        assert!(bundle.warnings.is_empty(), "{:?}", bundle.warnings);
    }
}

#[cfg(test)]
mod supersession_tests {
    use super::*;
    use crate::okf::types::OkfSupersession;
    use std::fs;

    /// Parses a bundle of `(path, frontmatter)` concepts; a `None` frontmatter writes a
    /// file without any.
    fn bundle_of(files: &[(&str, Option<&str>)]) -> OkfBundle {
        let dir = tempfile::tempdir().unwrap();
        for (path, frontmatter) in files {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let content = match frontmatter {
                Some(f) => format!("---\ntype: guide\n{f}\n---\n\nBody.\n"),
                None => "No frontmatter.\n".to_string(),
            };
            fs::write(path, content).unwrap();
        }
        parse_bundle(dir.path()).unwrap()
    }

    fn concept<'a>(b: &'a OkfBundle, id: &str) -> &'a OkfConcept {
        b.concepts.iter().find(|c| c.concept_id == id).unwrap()
    }

    fn edge(source: &str, target: &str) -> OkfSupersession {
        OkfSupersession {
            source_id: source.into(),
            target_id: target.into(),
        }
    }

    /// Asserts `old` made no edge, kept `superseded_by` as written, and drew one
    /// warning naming its file, the key and the value.
    fn assert_kept_with_warning(b: &OkfBundle, shown: &str) {
        assert!(b.supersessions.is_empty(), "{:?}", b.supersessions);
        assert!(
            concept(b, "old")
                .extra_metadata
                .contains_key("superseded_by"),
            "{:?}",
            concept(b, "old").extra_metadata
        );
        assert_eq!(b.warnings.len(), 1, "{:?}", b.warnings);
        let w = &b.warnings[0];
        assert!(
            w.contains("old.md") && w.contains("'superseded_by'") && w.contains(shown),
            "{w}"
        );
    }

    #[test]
    fn path_fallback_reads_the_declared_version() {
        assert!(path_fallback(None));
        for v in ["0.2", "0.1", "0.0"] {
            assert!(path_fallback(Some(v)), "{v}");
        }
        for v in ["0.3", "0.10", "1", "0.2.0", "v0.2", "latest"] {
            assert!(!path_fallback(Some(v)), "{v}");
        }
    }

    const OLD_IN_SUB: &str = "status: deprecated\nsuperseded_by: new.md";

    #[test]
    fn superseded_by_falls_back_to_the_root_in_an_old_bundle() {
        let unversioned = bundle_of(&[("sub/old.md", Some(OLD_IN_SUB)), ("new.md", Some(""))]);
        assert_eq!(unversioned.supersessions, [edge("sub/old", "new")]);

        let v02 = bundle_of(&[
            ("index.md", Some("okf_version: \"0.2\"")),
            ("sub/old.md", Some(OLD_IN_SUB)),
            ("new.md", Some("")),
        ]);
        assert_eq!(v02.supersessions, [edge("sub/old", "new")]);

        let v03 = bundle_of(&[
            ("index.md", Some("okf_version: \"0.3\"")),
            ("sub/old.md", Some(OLD_IN_SUB)),
            ("new.md", Some("")),
        ]);
        assert!(v03.supersessions.is_empty(), "{:?}", v03.supersessions);
        assert!(
            v03.warnings.iter().any(|w| w.contains("names no concept")),
            "{:?}",
            v03.warnings
        );
    }

    /// Regression: the v0.2 fallback never applies to a root-absolute value.
    #[test]
    fn a_root_absolute_value_never_falls_back() {
        let b = bundle_of(&[
            (
                "sub/old.md",
                Some("status: deprecated\nsuperseded_by: /sub/new.md"),
            ),
            ("new.md", Some("")),
        ]);
        assert!(b.supersessions.is_empty(), "{:?}", b.supersessions);
        assert!(
            b.warnings.iter().any(|w| w.contains("names no concept")),
            "{:?}",
            b.warnings
        );
    }

    #[test]
    fn superseded_by_decodes_its_path() {
        let b = bundle_of(&[
            (
                "old.md",
                Some("status: deprecated\nsuperseded_by: my%20new.md"),
            ),
            ("my new.md", Some("")),
        ]);
        assert_eq!(b.supersessions, [edge("old", "my new")]);
    }

    /// Regression: the v0.2 fallback is for path fields only (OKF §6.2), never links.
    #[test]
    fn a_link_never_falls_back_to_the_root() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("sub")).unwrap();
        fs::write(
            dir.path().join("sub/a.md"),
            "---\ntype: guide\n---\n\n[x](new.md)\n",
        )
        .unwrap();
        fs::write(dir.path().join("new.md"), "---\ntype: guide\n---\n").unwrap();
        let b = parse_bundle(dir.path()).unwrap();
        let targets: Vec<_> = b.links.iter().map(|l| l.target_id.as_str()).collect();
        assert_eq!(targets, ["sub/new"]);
    }

    #[test]
    fn a_deprecated_concept_is_superseded_by_its_replacement() {
        let b = bundle_of(&[
            ("old.md", Some("status: deprecated\nsuperseded_by: /new.md")),
            ("new.md", Some("")),
        ]);
        assert_eq!(b.supersessions, [edge("old", "new")]);
        assert!(
            !concept(&b, "old")
                .extra_metadata
                .contains_key("superseded_by")
        );
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);

        let b = bundle_of(&[
            (
                "dir/old.md",
                Some("status: deprecated\nsuperseded_by: new.md#top"),
            ),
            ("dir/new.md", Some("")),
        ]);
        assert_eq!(b.supersessions, [edge("dir/old", "dir/new")]);
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);
    }

    #[test]
    fn superseded_by_without_deprecated_warns() {
        for status in ["status: stable\n", "", "status: Deprecated\n"] {
            let b = bundle_of(&[
                ("old.md", Some(&format!("{status}superseded_by: /new.md"))),
                ("new.md", Some("")),
            ]);
            assert_kept_with_warning(&b, "/new.md");
        }
    }

    #[test]
    fn a_non_deprecated_concept_with_an_external_replacement_warns() {
        let b = bundle_of(&[("old.md", Some("superseded_by: https://example.com/x"))]);
        assert_kept_with_warning(&b, "https://example.com/x");
    }

    #[test]
    fn an_external_replacement_is_kept_quietly() {
        let b = bundle_of(&[(
            "old.md",
            Some("status: deprecated\nsuperseded_by: https://example.com/x"),
        )]);
        assert!(b.supersessions.is_empty());
        assert!(
            concept(&b, "old")
                .extra_metadata
                .contains_key("superseded_by")
        );
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);
    }

    #[test]
    fn superseded_by_that_names_no_concept_warns() {
        for target in ["/missing.md", "../../out.md", "/new", "/notes.md"] {
            let b = bundle_of(&[
                (
                    "old.md",
                    Some(&format!("status: deprecated\nsuperseded_by: {target}")),
                ),
                ("new.md", Some("")),
                ("notes.md", None),
            ]);
            assert_kept_with_warning(&b, target);
        }
    }

    /// Regression: pins the workaround KNOWN-LIMITATIONS gives for a path whose first
    /// segment holds a colon.
    #[test]
    fn a_colon_in_the_first_segment_is_a_uri_unless_dot_slashed() {
        let b = bundle_of(&[
            (
                "old.md",
                Some("status: deprecated\nsuperseded_by: v2:new.md"),
            ),
            ("v2:new.md", Some("")),
        ]);
        assert!(b.supersessions.is_empty(), "a URI scheme");
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);

        let b = bundle_of(&[
            (
                "old.md",
                Some("status: deprecated\nsuperseded_by: ./v2:new.md"),
            ),
            ("v2:new.md", Some("")),
        ]);
        assert_eq!(b.supersessions, [edge("old", "v2:new")]);
    }

    #[test]
    fn a_concept_superseded_by_itself_warns() {
        let b = bundle_of(&[("old.md", Some("status: deprecated\nsuperseded_by: /old.md"))]);
        assert_kept_with_warning(&b, "/old.md");
    }

    #[test]
    fn an_empty_superseded_by_is_absent() {
        for v in ["null", "\"\"", "[]"] {
            let b = bundle_of(&[(
                "old.md",
                Some(&format!("status: deprecated\nsuperseded_by: {v}")),
            )]);
            assert!(b.supersessions.is_empty(), "{v}");
            assert!(
                !concept(&b, "old")
                    .extra_metadata
                    .contains_key("superseded_by"),
                "{v}"
            );
            assert!(b.warnings.is_empty(), "{v}: {:?}", b.warnings);
        }
    }

    #[test]
    fn a_non_string_superseded_by_warns() {
        for (v, shown) in [("[new.md]", "- new.md"), ("{ a: b }", "a: b")] {
            let b = bundle_of(&[
                (
                    "old.md",
                    Some(&format!("status: deprecated\nsuperseded_by: {v}")),
                ),
                ("new.md", Some("")),
            ]);
            assert_kept_with_warning(&b, shown);
        }
    }

    #[test]
    fn the_resolution_outcome_salts_the_hash() {
        let old = "status: deprecated\nsuperseded_by: /new.md";
        let with = bundle_of(&[("old.md", Some(old)), ("new.md", Some(""))]);
        let without = bundle_of(&[("old.md", Some(old))]);
        let untyped = bundle_of(&[("old.md", Some(old)), ("new.md", None)]);
        let hash = |b: &OkfBundle| concept(b, "old").file_hash.clone();
        assert_ne!(hash(&with), hash(&without), "an edge and a kept value");
        assert_ne!(hash(&with), hash(&untyped), "an edge and a kept value");
        assert_eq!(hash(&without), hash(&untyped), "both keep the value");
        let unsalted = bundle_of(&[("old.md", Some("status: deprecated"))]);
        assert_ne!(hash(&without), hash(&unsalted));

        let raw = "---\ntype: guide\n\n---\n\nBody.\n";
        assert_eq!(
            concept(&with, "new").file_hash,
            concept_file_hash(raw.as_bytes())
        );
    }
}

#[cfg(test)]
mod sources_resolution_tests {
    use super::*;
    use crate::okf::types::{CitationOrigin, CitationTarget};
    use std::fs;

    /// Parses a bundle of `(path, frontmatter, body)` files; a `None` frontmatter
    /// writes the body alone.
    fn bundle_with(files: &[(&str, Option<&str>, &str)]) -> OkfBundle {
        let dir = tempfile::tempdir().unwrap();
        for (path, frontmatter, body) in files {
            let path = dir.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let content = match frontmatter {
                Some(f) => format!("---\ntype: guide\n{f}\n---\n\n{body}\n"),
                None => format!("{body}\n"),
            };
            fs::write(path, content).unwrap();
        }
        parse_bundle(dir.path()).unwrap()
    }

    fn concept<'a>(b: &'a OkfBundle, id: &str) -> &'a OkfConcept {
        b.concepts.iter().find(|c| c.concept_id == id).unwrap()
    }

    fn targets<'a>(b: &'a OkfBundle, id: &str) -> Vec<&'a CitationTarget> {
        b.citations
            .iter()
            .filter(|c| c.source_id == id)
            .map(|c| &c.target)
            .collect()
    }

    fn external(v: &str) -> CitationTarget {
        CitationTarget::External(v.into())
    }

    fn cites(id: &str) -> CitationTarget {
        CitationTarget::Concept(id.into())
    }

    #[test]
    fn each_resource_form_cites_its_target() {
        let resources = [
            "https://x",
            "repo://a/b.rs",
            "v2:new.md",
            "/b.md",
            "b.md",
            "b.md#part",
            "all queries in project X",
            "missing.md",
            "data.csv",
            "../../out.md",
            "a%zz.md",
            "a%2Fb.md",
        ];
        let entries: String = resources
            .iter()
            .enumerate()
            .map(|(i, r)| format!("  - {{ id: s{i}, resource: \"{r}\" }}\n"))
            .collect();
        let b = bundle_with(&[
            ("a.md", Some(&format!("sources:\n{entries}")), "Body."),
            ("b.md", Some(""), "Body."),
        ]);
        assert!(b.warnings.is_empty(), "{:?}", b.warnings);
        let expected: Vec<CitationTarget> = resources
            .iter()
            .map(|r| match *r {
                "/b.md" | "b.md" | "b.md#part" => cites("b"),
                other => external(other),
            })
            .collect();
        assert_eq!(targets(&b, "a"), expected.iter().collect::<Vec<_>>());
        assert!(b.citations.iter().all(|c| matches!(
            &c.origin,
            CitationOrigin::Source(s) if s.id.is_some()
        )));
    }

    #[test]
    fn a_self_citation_gives_no_edge_and_keeps_the_raw_value() {
        let b = bundle_with(&[(
            "a.md",
            Some("sources:\n  - { id: me, resource: /a.md }"),
            "",
        )]);
        assert!(b.citations.is_empty(), "{:?}", b.citations);
        assert_eq!(b.warnings.len(), 1, "{:?}", b.warnings);
        assert!(
            b.warnings[0].contains("a.md") && b.warnings[0].contains("itself"),
            "{}",
            b.warnings[0]
        );
        assert!(concept(&b, "a").extra_metadata.contains_key("sources"));
    }

    /// Regression: a readable `sources` leaves `metadata-json`.
    #[test]
    fn a_valid_sources_leaves_metadata_json() {
        let b = bundle_with(&[(
            "a.md",
            Some("sources:\n  - { id: s, resource: https://x }"),
            "",
        )]);
        assert!(!concept(&b, "a").extra_metadata.contains_key("sources"));
    }

    #[test]
    fn a_kept_raw_sources_is_written_as_written() {
        let b = bundle_with(&[(
            "a.md",
            Some("sources:\n  - { resource: https://x, x-weight: 3 }"),
            "",
        )]);
        let kept = &concept(&b, "a").extra_metadata["sources"];
        assert!(
            kept.contains("x-weight") && kept.contains("https://x"),
            "{kept}"
        );
        assert_eq!(targets(&b, "a"), [&external("https://x")]);
    }

    #[test]
    fn a_repeated_target_without_id_is_skipped() {
        let differing = bundle_with(&[
            (
                "a.md",
                Some(
                    "sources:\n  - { resource: b.md, title: one }\n  - { resource: /b.md, title: two }",
                ),
                "",
            ),
            ("b.md", Some(""), ""),
        ]);
        assert_eq!(targets(&differing, "a"), [&cites("b")]);
        assert_eq!(differing.warnings.len(), 1, "{:?}", differing.warnings);
        assert!(
            concept(&differing, "a")
                .extra_metadata
                .contains_key("sources")
        );

        let identical = bundle_with(&[
            (
                "a.md",
                Some("sources:\n  - { resource: b.md }\n  - { resource: b.md }"),
                "",
            ),
            ("b.md", Some(""), ""),
        ]);
        assert_eq!(targets(&identical, "a"), [&cites("b")]);
        assert!(identical.warnings.is_empty(), "{:?}", identical.warnings);
        assert!(
            concept(&identical, "a")
                .extra_metadata
                .contains_key("sources")
        );
    }

    #[test]
    fn sources_suppress_body_link_citations() {
        let body_links = |frontmatter: &str| {
            let b = bundle_with(&[("a.md", Some(frontmatter), "See [y](https://y).")]);
            b.citations
                .iter()
                .filter(|c| matches!(c.origin, CitationOrigin::BodyLink { .. }))
                .count()
        };
        assert_eq!(body_links("sources:\n  - { resource: https://x }"), 0);
        assert_eq!(body_links("sources: 5"), 0);
        assert_eq!(body_links("sources:\n  - { title: no resource }"), 0);
        assert_eq!(body_links("sources: []"), 1);
        assert_eq!(body_links(""), 1);
    }

    #[test]
    fn a_source_falls_back_to_the_root_in_an_old_bundle() {
        let a = ("sub/a.md", Some("sources:\n  - { resource: b.md }"), "");
        let b_md = ("b.md", Some(""), "");
        let unversioned = bundle_with(&[a, b_md]);
        assert_eq!(targets(&unversioned, "sub/a"), [&cites("b")]);
        let v03 = bundle_with(&[("index.md", Some("okf_version: \"0.3\""), ""), a, b_md]);
        assert_eq!(targets(&v03, "sub/a"), [&external("b.md")]);
    }

    #[test]
    fn the_source_outcome_salts_the_hash() {
        let a = ("a.md", Some("sources:\n  - { resource: /b.md }"), "");
        let hash = |b: &OkfBundle, id: &str| concept(b, id).file_hash.clone();
        let missing = bundle_with(&[a]);
        let typed = bundle_with(&[a, ("b.md", Some(""), "")]);
        let untyped = bundle_with(&[a, ("b.md", None, "No frontmatter.")]);
        assert_ne!(
            hash(&missing, "a"),
            hash(&typed, "a"),
            "the target became a concept"
        );
        assert_ne!(
            hash(&typed, "a"),
            hash(&untyped, "a"),
            "the target lost its type"
        );
        assert_eq!(
            hash(&missing, "a"),
            hash(&untyped, "a"),
            "both cite the value"
        );

        let sub = ("sub/a.md", Some("sources:\n  - { resource: b.md }"), "");
        let b_md = ("b.md", Some(""), "");
        let old = bundle_with(&[sub, b_md]);
        let new = bundle_with(&[("index.md", Some("okf_version: \"0.3\""), ""), sub, b_md]);
        assert_ne!(
            hash(&old, "sub/a"),
            hash(&new, "sub/a"),
            "the fallback stopped"
        );

        let raw = "---\ntype: guide\n\n---\n\n\n";
        assert_eq!(hash(&typed, "b"), concept_file_hash(raw.as_bytes()));
    }

    /// The footnote warnings of a bundle.
    fn footnote_warnings(b: &OkfBundle) -> Vec<&String> {
        b.warnings
            .iter()
            .filter(|w| w.contains("footnote"))
            .collect()
    }

    #[test]
    fn an_unmatched_footnote_warns_once() {
        let b = bundle_with(&[(
            "a.md",
            Some("sources:\n  - { id: a, resource: https://x }"),
            "Claim.[^a] Typo.[^typo] Again.[^typo]",
        )]);
        let w = footnote_warnings(&b);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("a.md") && w[0].contains("[^typo]"),
            "{}",
            w[0]
        );
    }

    #[test]
    fn labels_match_ids_exactly() {
        let b = bundle_with(&[(
            "a.md",
            Some("sources:\n  - { id: a, resource: https://x }"),
            "Claim.[^A]",
        )]);
        assert_eq!(footnote_warnings(&b).len(), 1, "{:?}", b.warnings);
    }

    /// Regression: a footnote that needs no warning gets none.
    #[test]
    fn footnotes_without_ids_are_plain_gfm() {
        let b = bundle_with(&[
            ("a.md", Some(""), "A note.[^1]\n\n[^1]: Plain."),
            (
                "b.md",
                Some("sources:\n  - { resource: https://x }"),
                "A note.[^1]\n\n[^1]: Plain.",
            ),
        ]);
        assert!(footnote_warnings(&b).is_empty(), "{:?}", b.warnings);
    }

    /// Regression: a footnote that needs no warning gets none.
    #[test]
    fn a_self_citation_id_matches_its_footnote() {
        let b = bundle_with(&[(
            "a.md",
            Some("sources:\n  - { id: me, resource: /a.md }"),
            "Claim.[^me]",
        )]);
        assert!(footnote_warnings(&b).is_empty(), "{:?}", b.warnings);
    }

    #[test]
    fn outcomes_cannot_run_together() {
        let ext = |v: &str| Outcome::Source(SourceOutcome::External(v.into()));
        assert_ne!(
            salt_with_outcomes("h", &[ext("ab"), ext("c")]),
            salt_with_outcomes("h", &[ext("a"), ext("bc")])
        );
    }
}
