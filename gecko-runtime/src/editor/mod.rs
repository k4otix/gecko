//! What a person writes of a bundle: the file of one playbook, and what syncing it would do.
//!
//! The database says where a bundle is, and is not trusted: a path is compared with the editable
//! roots as text before the disk is touched, and then opened from its root without following a
//! link. No path and no text of a file comes from here into the log but the file's id.

use std::sync::Arc;

use gecko_engine::okf::parser::parse_document;
use gecko_engine::okf::types::OkfConcept;
use gecko_extension_api::{DocumentCheck, GraphReader};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::error::RuntimeError;
use crate::ops::status::{BundleStatus, STATUS_QUERY, bundle_status};
use crate::ops::{blocking, documents, non_blank};
use crate::owner::decision::PermissionReason;
use crate::policy::EditableRoots;
use crate::{Database, Extensions};

#[cfg(unix)]
mod dir;
mod preview;

use dir::BundleDir;

/// The longest file that is read or written, in bytes.
pub(crate) const MAX_TEXT_LEN: usize = 512 * 1024;

/// Why a file is not read or not written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum EditError {
    /// The bundle cannot be edited, whatever the file.
    #[error("{0}")]
    Bundle(String),
    /// The file cannot be edited, by its place or by what is there.
    #[error("{0}")]
    Id(String),
    #[error("there is no such file")]
    NotFound,
    /// The file is not the one its writer read, or one is there that they did not expect.
    #[error("the file changed since it was read")]
    Changed,
    /// Any other failure of the system, in its words.
    #[error("the system failed: {0}")]
    Failed(String),
}

/// One file, whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileText {
    pub(crate) text: String,
    pub(crate) revision: String,
}

/// The folders a new file can go in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Folders {
    /// Sorted, the bundle's own first, as the empty name.
    pub(crate) names: Vec<String>,
    /// Whether there are more.
    pub(crate) truncated: bool,
}

/// One bundle of a database, and whether its files can be edited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EditableBundle {
    pub name: String,
    /// The bundle's directory. Present when its files can be edited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The folders a new file can go in, sorted, the bundle's own as the empty name. Present when
    /// its files can be edited.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folders: Option<Vec<String>>,
    /// Whether the bundle has more folders than are listed.
    #[serde(default)]
    pub folders_truncated: bool,
    /// Why its files cannot be edited. Present when they cannot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The bundles of a database, for a person who wants to edit one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EditableBundlesOutcome {
    pub database: String,
    /// By name.
    pub bundles: Vec<EditableBundle>,
}

/// The file of one concept as it is on disk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConceptFile {
    pub bundle: String,
    /// The bundle's directory.
    pub bundle_path: String,
    pub concept_id: String,
    /// The file's own path.
    pub path: String,
    /// The file's bytes and nothing else: a byte order mark and the line ends are as they are.
    pub text: String,
    /// Stands for those bytes. A save repeats it.
    pub revision: String,
}

/// What a person wants a file to hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEdit {
    pub bundle: String,
    pub concept_id: String,
    pub text: String,
    /// The revision of the file that was read; `None` for a file that is not there yet.
    pub revision: Option<String>,
}

/// A file that was written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SavedFile {
    /// The bundle's directory: what a sync of what was saved takes.
    pub bundle_path: String,
    /// The file's own path.
    pub path: String,
    /// The revision of what was written.
    pub revision: String,
}

/// One scope that the text declares, and whether a run may use it once the text is synced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PermissionForecast {
    pub scope: String,
    pub allowed: bool,
    /// Why a connection or a folder is not allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<PermissionReason>,
}

/// Another concept that the sync would change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SyncedConcept {
    pub id: String,
    /// Whether it has a program: a new scope in one that is added or updated starts on.
    pub playbook: bool,
}

/// What syncing the bundle would do, if nothing else changed first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "state", rename_all = "lowercase")]
pub enum SyncForecast {
    /// It would go through. The lists hold the other concepts it changes, each by id and with at
    /// most 100.
    Known {
        added: Vec<SyncedConcept>,
        updated: Vec<SyncedConcept>,
        /// Those that are deleted, retired by this sync, or left to another bundle.
        removed: Vec<SyncedConcept>,
        /// How many the lists leave out.
        more: usize,
    },
    /// It would be refused.
    Refused {
        message: String,
        /// Whether it is this file that it would be refused for: `false` when it names others
        /// alone, absent when it names none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        this_file: Option<bool>,
    },
    /// Nothing can tell before a sync has added to the database's schema.
    Unknown { message: String },
}

/// What saving a text and syncing its bundle would do. Nothing is written for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FilePreview {
    /// One for each scope the text declares, by scope.
    pub permissions: Vec<PermissionForecast>,
    /// Whether the file, as it is on disk now, is what the database holds; absent when another
    /// file of the bundle cannot be read, so that nothing can tell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_synced: Option<bool>,
    /// What the sync would warn about, this file's first; at most 100.
    pub warnings: Vec<String>,
    pub forecast: SyncForecast,
}

/// An edit that a save would take.
struct Admitted {
    dir: Arc<BundleDir>,
    /// The bundle's directory.
    path: String,
    /// What the text holds, typed.
    concept: OkfConcept,
    /// What the text is warned about by itself.
    warnings: Vec<String>,
}

/// What the database holds of one concept.
struct Stored {
    hash: Option<String>,
    exact_type: String,
    bundles: Vec<String>,
    retired: bool,
}

fn invalid(field: &str, message: String) -> RuntimeError {
    RuntimeError::InvalidInput {
        field: field.to_string(),
        message,
    }
}

/// `err` about the concept `id` of `bundle`, for whoever asked for it.
fn edit_error(err: EditError, bundle: &str, id: &str) -> RuntimeError {
    match err {
        EditError::Bundle(why) => invalid(
            "bundle",
            format!("bundle `{bundle}` cannot be edited: {why}"),
        ),
        EditError::Id(why) => invalid("id", why),
        EditError::NotFound => RuntimeError::NotFound {
            resource: "file".to_string(),
            id: id.to_string(),
            message: format!("bundle `{bundle}` has no file for `{id}`"),
        },
        EditError::Changed => RuntimeError::FileChanged {
            message: format!(
                "the file of `{id}` is not as it was read; read it again, and nothing was written"
            ),
        },
        EditError::Failed(why) => RuntimeError::io_message(format!("the file of `{id}`: {why}")),
    }
}

/// The path of the concept `id`'s file in the bundle at `path`.
fn file_path(path: &str, id: &str) -> String {
    format!("{}/{id}.md", path.trim_end_matches('/'))
}

/// The playbook that `text` is as the file of `id`, typed, and what it is warned about. All that
/// can be wrong with the text by itself is refused here, on the field `text`, in the words of
/// whoever refuses it.
fn playbook_of(
    id: &str,
    text: &str,
    extensions: &Extensions,
) -> Result<(OkfConcept, Vec<String>), RuntimeError> {
    let wrong = |message: String| invalid("text", message);
    if text.len() > MAX_TEXT_LEN {
        return Err(wrong("the text is over 512 KiB".to_string()));
    }
    let file = format!("{id}.md");
    let (concept, mut warnings) = parse_document(text.as_bytes(), file.as_ref(), "".as_ref())
        .map_err(|e| wrong(e.to_string()))?;
    let Some(mut concept) = concept else {
        return Err(wrong(warnings.pop().unwrap_or_else(|| {
            "the text is no playbook: it needs frontmatter between two lines of `---`, with a \
             `type`"
                .to_string()
        })));
    };
    if concept
        .program
        .as_deref()
        .is_none_or(|p| p.trim().is_empty())
    {
        return Err(wrong(
            "the text is no playbook: it needs an `engine` in its frontmatter, and a code fence \
             of that language that is not empty"
                .to_string(),
        ));
    }
    let mut said = DocumentCheck::default();
    documents::type_document(&mut concept, extensions, &mut said);
    if !said.refusals.is_empty() {
        said.refusals.sort();
        return Err(wrong(said.refusals.join("; ")));
    }
    warnings.extend(said.warnings);
    Ok((concept, warnings))
}

impl Database {
    /// Where `bundle` is, as the database has it, when that lies in one of `roots`. Nothing here
    /// touches the disk, and the refusal is the same whatever is at the path.
    async fn editable_path(
        &self,
        roots: &EditableRoots,
        bundle: &str,
    ) -> Result<String, RuntimeError> {
        non_blank("bundle", bundle)?;
        let bundles = self.stored_bundles().await?;
        let Some(found) = bundles.into_iter().find(|b| b.name == bundle) else {
            return Err(invalid(
                "bundle",
                format!("database `{}` has no bundle `{bundle}`", self.name),
            ));
        };
        match found.path {
            Some(path) if roots.locate(&path).is_some() => Ok(path),
            _ => Err(edit_error(outside(), bundle, "")),
        }
    }

    /// The bundles of this database, each with the folders a new file can go in, or why its files
    /// cannot be edited in `roots`.
    pub async fn editable_bundles(
        &self,
        roots: &EditableRoots,
    ) -> Result<EditableBundlesOutcome, RuntimeError> {
        let mut bundles = self.stored_bundles().await?;
        bundles.sort_by(|a, b| a.name.cmp(&b.name));
        let roots = roots.clone();
        let bundles = blocking("bundle folders", move || {
            let look = |name: &str, path: &str| {
                let dir = open(&roots, path, name)?;
                dir.folders()
            };
            bundles
                .into_iter()
                .map(|bundle| {
                    let path = bundle.path.unwrap_or_default();
                    match look(&bundle.name, &path) {
                        Ok(folders) => EditableBundle {
                            name: bundle.name,
                            path: Some(path),
                            folders: Some(folders.names),
                            folders_truncated: folders.truncated,
                            reason: None,
                        },
                        Err(why) => EditableBundle {
                            name: bundle.name,
                            path: None,
                            folders: None,
                            folders_truncated: false,
                            reason: Some(why.to_string()),
                        },
                    }
                })
                .collect()
        })
        .await?;
        Ok(EditableBundlesOutcome {
            database: self.name.clone(),
            bundles,
        })
    }

    /// The file of the concept `id` in `bundle`, as it is on disk now.
    pub async fn concept_file(
        &self,
        roots: &EditableRoots,
        bundle: &str,
        id: &str,
    ) -> Result<ConceptFile, RuntimeError> {
        let bundle_path = self.editable_path(roots, bundle).await?;
        let (roots, name, concept) = (roots.clone(), bundle.to_string(), id.to_string());
        let path = bundle_path.clone();
        let file = blocking("concept file read", move || {
            open(&roots, &path, &name)?.read(&concept)
        })
        .await?
        .map_err(|e| edit_error(e, bundle, id))?;
        Ok(ConceptFile {
            bundle: bundle.to_string(),
            path: file_path(&bundle_path, id),
            bundle_path,
            concept_id: id.to_string(),
            text: file.text,
            revision: file.revision,
        })
    }

    /// Writes `edit` to its file, whole or not at all, and syncs nothing. It needs no other file
    /// of the bundle to be in order. A file that is not the one of its `revision` is
    /// [`RuntimeError::FileChanged`].
    pub async fn save_file(
        &self,
        roots: &EditableRoots,
        edit: &FileEdit,
    ) -> Result<SavedFile, RuntimeError> {
        let Admitted { dir, path, .. } = self.admit(roots, edit).await?;
        let written = edit.clone();
        // One blocking task: a caller that goes away does not stop it half-way.
        let revision = blocking("concept file write", move || {
            let revision = dir.save(
                &written.concept_id,
                &written.text,
                written.revision.as_deref(),
            )?;
            info!(
                bundle = written.bundle,
                concept_id = written.concept_id,
                from = written.revision,
                to = revision,
                "Saved a playbook's file"
            );
            Ok(revision)
        })
        .await?
        .map_err(|e| edit_error(e, &edit.bundle, &edit.concept_id))?;
        Ok(SavedFile {
            path: file_path(&path, &edit.concept_id),
            bundle_path: path,
            revision,
        })
    }

    /// Refuses all that a save of `edit` would be refused for, and writes nothing. A save and a
    /// preview both start here, so that they cannot differ.
    async fn admit(
        &self,
        roots: &EditableRoots,
        edit: &FileEdit,
    ) -> Result<Admitted, RuntimeError> {
        let path = self.editable_path(roots, &edit.bundle).await?;
        let extensions = self.inner.extensions()?;
        let (roots, looked, at) = (roots.clone(), edit.clone(), path.clone());
        let (dir, concept, warnings) = blocking("concept file check", move || {
            let refused = |e| edit_error(e, &looked.bundle, &looked.concept_id);
            let dir = open(&roots, &at, &looked.bundle).map_err(refused)?;
            dir.check(&looked.concept_id, looked.revision.as_deref())
                .map_err(refused)?;
            let (concept, warnings) = playbook_of(&looked.concept_id, &looked.text, &extensions)?;
            Ok::<_, RuntimeError>((dir, concept, warnings))
        })
        .await??;
        if edit.revision.is_none() {
            self.untaken(edit).await?;
        }
        Ok(Admitted {
            dir: Arc::new(dir),
            path,
            concept,
            warnings,
        })
    }

    /// Refuses a new file whose id something outside its bundle has, a concept or a memory: written,
    /// it would stop every later sync of the bundle.
    async fn untaken(&self, edit: &FileEdit) -> Result<(), RuntimeError> {
        let (id, doing) = (&edit.concept_id, "looking for the id");
        let reader = self.graph_store(doing).await?;
        let holder = match self.stored(&reader, id, false).await? {
            Some(stored) if stored.bundles.contains(&edit.bundle) => return Ok(()),
            Some(stored) => match stored.bundles.first() {
                Some(other) => format!("the bundle `{other}` has a concept of that id"),
                None => "the database has a concept of that id in no bundle".to_string(),
            },
            None => {
                let query = "given $id: string; \
                             match $x has concept-id $of; $of == $id; fetch { \"id\": $of };";
                let others = reader
                    .read(query, &["id".to_string()], &[id.as_str().into()])
                    .await
                    .map_err(|e| self.read_error(e, doing))?;
                if others.is_empty() {
                    return Ok(());
                }
                "a memory has that id".to_string()
            }
        };
        Err(invalid(
            "id",
            format!("`{id}` is taken: {holder}, and every sync would be refused for it"),
        ))
    }

    /// The bundles of this database, by [`Database::graph_store`], which tells a database without
    /// a schema from a broken query.
    async fn stored_bundles(&self) -> Result<Vec<BundleStatus>, RuntimeError> {
        let doing = "reading the bundles";
        let reader = self.graph_store(doing).await?;
        let docs = reader
            .read(STATUS_QUERY, &[], &[])
            .await
            .map_err(|e| self.read_error(e, doing))?;
        docs.into_iter().map(bundle_status).collect()
    }

    /// What the database holds of the concept `id`. One without `knows_retired` may lack the
    /// attribute, and nothing is retired in it.
    async fn stored(
        &self,
        reader: &dyn GraphReader,
        id: &str,
        knows_retired: bool,
    ) -> Result<Option<Stored>, RuntimeError> {
        let retired = if knows_retired {
            "$c.retired-at"
        } else {
            "$c.file-hash"
        };
        let query = format!(
            "given $id: string; \
             match $c isa! $t, has concept-id $cid; $cid == $id; $t sub concept; \
                   let $l = label($t); \
             fetch {{ \"type\": $l, \"hash\": [ $c.file-hash ], \"retired\": [ {retired} ], \
                      \"bundles\": [ match $r isa containment, links (container: $b, member: $c); \
                                           $b has bundle-name $n; fetch {{ \"name\": $n }}; ] }};"
        );
        let docs = reader
            .read(&query, &["id".to_string()], &[id.into()])
            .await
            .map_err(|e| self.read_error(e, "reading what is synced"))?;
        let Some(doc) = docs.first() else {
            return Ok(None);
        };
        let texts = |value: &serde_json::Value| -> Vec<String> {
            let all = value.as_array().into_iter().flatten();
            all.filter_map(|v| v.as_str().map(str::to_string)).collect()
        };
        let mut bundles: Vec<String> = doc["bundles"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|b| b["name"].as_str().map(str::to_string))
            .collect();
        bundles.sort();
        Ok(Some(Stored {
            hash: texts(&doc["hash"]).pop(),
            exact_type: doc["type"].as_str().unwrap_or_default().to_string(),
            bundles,
            retired: knows_retired && !texts(&doc["retired"]).is_empty(),
        }))
    }
}

/// Why a bundle whose path is in no editable root cannot be edited. It does not say what the path
/// is, nor what is there.
fn outside() -> EditError {
    EditError::Bundle("its path is in no directory listed under [server] editable_roots".into())
}

/// Opens the bundle `name` at `path`, which must lie in one of `roots`.
fn open(roots: &EditableRoots, path: &str, name: &str) -> Result<BundleDir, EditError> {
    let (root, parts) = roots.locate(path).ok_or_else(outside)?;
    BundleDir::open(root, &parts, name)
}

/// Nothing is edited where a directory cannot be opened by descriptor.
#[cfg(not(unix))]
mod dir {
    use std::path::Path;

    use super::{EditError, FileText, Folders};

    #[derive(Debug)]
    pub(crate) enum BundleDir {}

    impl BundleDir {
        pub(crate) fn open(_: &Path, _: &[&str], _: &str) -> Result<BundleDir, EditError> {
            Err(EditError::Bundle(
                "files are not edited on this system".to_string(),
            ))
        }

        pub(crate) fn is_at(&self, _: &Path) -> bool {
            match *self {}
        }

        pub(crate) fn read(&self, _: &str) -> Result<FileText, EditError> {
            match *self {}
        }

        pub(crate) fn check(&self, _: &str, _: Option<&str>) -> Result<(), EditError> {
            match *self {}
        }

        pub(crate) fn save(&self, _: &str, _: &str, _: Option<&str>) -> Result<String, EditError> {
            match *self {}
        }

        pub(crate) fn folders(&self) -> Result<Folders, EditError> {
            match *self {}
        }
    }
}
