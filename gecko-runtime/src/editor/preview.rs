//! What a sync would do with a text in a file's place. It reads what the sync reads, decides
//! with the sync's own code, and writes nothing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use gecko_engine::db::required::defines_type;
use gecko_engine::db::router::DbError;
use gecko_engine::okf::parser::parse_bundle_with;
use gecko_engine::okf::types::{OkfBundle, OkfConcept};
use gecko_engine::syncer::bundle::PlannedSync;
use gecko_extension_api::{DocumentCheck, GraphReader};

use super::{
    Admitted, EditError, FileEdit, FilePreview, PermissionForecast, SyncForecast, SyncedConcept,
    edit_error,
};
use crate::error::RuntimeError;
use crate::ops::sync_check::Stop;
use crate::ops::{blocking, documents};
use crate::policy::EditableRoots;
use crate::{Database, Extensions};

/// The most entries of each list, and the most warnings.
const MOST: usize = 100;

/// The bundle as a sync would find it, typed, and what the parser and the extensions warn about;
/// or the refusals that the sync would stop at.
struct Looked(Result<(OkfBundle, Vec<String>), Refusal>);

struct Refusal {
    message: String,
    this_file: Option<bool>,
}

/// Whether any of `refusals`, each of which starts with its file when it is about one, is about
/// `file`: `Some(false)` when they name others alone, `None` when they name none.
fn blames(refusals: &[String], file: &str, bundle: &OkfBundle) -> Option<bool> {
    let about = |it: &str| {
        let start = |r: &String| {
            r.strip_prefix(it)
                .is_some_and(|rest| rest.starts_with(": "))
        };
        refusals.iter().any(start)
    };
    if about(file) {
        return Some(true);
    }
    let named = bundle.concepts.iter().any(|c| about(&c.source_path));
    named.then_some(false)
}

/// Reads the bundle at `path`, with the text `in_place` in its file's place. A parser's refusal
/// is another file's: the text parsed by itself.
fn look(path: PathBuf, in_place: Option<(String, String)>, extensions: Extensions) -> Looked {
    let text = in_place
        .as_ref()
        .map(|(id, text)| (id.as_str(), text.as_bytes()));
    let mut bundle = match parse_bundle_with(&path, text) {
        Ok(bundle) => bundle,
        Err(e) => {
            return Looked(Err(Refusal {
                message: e.to_string(),
                this_file: Some(false),
            }));
        }
    };
    let mut said = DocumentCheck::default();
    for doc in &mut bundle.concepts {
        documents::type_document(doc, &extensions, &mut said);
    }
    if !said.refusals.is_empty() {
        said.refusals.sort();
        let file = in_place
            .map(|(id, _)| format!("{id}.md"))
            .unwrap_or_default();
        return Looked(Err(Refusal {
            this_file: blames(&said.refusals, &file, &bundle),
            message: said.refusals.join("; "),
        }));
    }
    let mut warnings = std::mem::take(&mut bundle.warnings);
    warnings.extend(said.warnings);
    Looked(Ok((bundle, warnings)))
}

fn concept_of<'b>(bundle: &'b OkfBundle, id: &str) -> Option<&'b OkfConcept> {
    bundle.concepts.iter().find(|c| c.concept_id == id)
}

/// The ids that a sync's refusal is about; `None` for an error that is no refusal.
fn refused_ids(err: &DbError) -> Option<Vec<&str>> {
    Some(match err {
        DbError::ConceptIdCollision { ids, .. } => ids.iter().map(|(id, _)| id.as_str()).collect(),
        DbError::TypeChangeReferenced { ids } | DbError::TypeChangeShared { ids } => {
            ids.iter().map(|(id, ..)| id.as_str()).collect()
        }
        DbError::InvalidTimeout { concept_id, .. } => vec![concept_id.as_str()],
        DbError::DuplicateConceptId { ids } => ids.iter().map(String::as_str).collect(),
        _ => return None,
    })
}

/// `entries` cut to [`MOST`], and how many that leaves out added to `more`.
fn cut<T>(mut entries: Vec<T>, more: &mut usize) -> Vec<T> {
    *more += entries.len().saturating_sub(MOST);
    entries.truncate(MOST);
    entries
}

/// What `warnings` say with paths inside the bundle, those about `file` first.
fn in_order(warnings: Vec<String>, root: &str, file: &str) -> Vec<String> {
    let inside: Vec<String> = warnings.iter().map(|w| within(w, root)).collect();
    let (quoted, start) = (format!("'{file}'"), format!("{file}: "));
    let (mut first, others): (Vec<String>, Vec<String>) = inside
        .into_iter()
        .partition(|w| w.contains(&quoted) || w.starts_with(&start));
    first.extend(others);
    cut(first, &mut 0)
}

/// `message` with the paths of the bundle at `root` told from there.
fn within(message: &str, root: &str) -> String {
    message.replace(&format!("{}/", root.trim_end_matches('/')), "")
}

impl Database {
    /// What saving `edit` and then syncing its bundle would do, as far as can be told. An edit
    /// that a save would refuse is refused with the same error.
    pub async fn preview_file(
        &self,
        roots: &EditableRoots,
        edit: &FileEdit,
    ) -> Result<FilePreview, RuntimeError> {
        self.preview_file_with(roots, edit, || {}).await
    }

    /// [`Database::preview_file`], running `after_parse` between the parse and the second look
    /// at the path. For tests that swap the directory during the parse.
    #[doc(hidden)]
    pub async fn preview_file_with(
        &self,
        roots: &EditableRoots,
        edit: &FileEdit,
        after_parse: impl FnOnce(),
    ) -> Result<FilePreview, RuntimeError> {
        let Admitted {
            dir,
            path,
            concept,
            warnings: own_warnings,
        } = self.admit(roots, edit).await?;
        let id = edit.concept_id.as_str();

        let mut scopes = concept.scopes.clone();
        scopes.sort();
        scopes.dedup();
        let program = concept.program.as_deref().unwrap_or_default();
        let permissions = self.playbook_permissions(id, program, &scopes).await?;
        let permissions = permissions
            .into_iter()
            .map(|p| PermissionForecast {
                scope: p.scope,
                allowed: p.allowed,
                reason: p.reason,
            })
            .collect();

        // The parser goes by the path, so the path must lead to the directory that was opened,
        // before and after. When the edited text matches the file already on disk, parse once
        // instead of scanning the entire bundle twice.
        let extensions = self.inner.extensions()?;
        let (held, edited) = (Arc::clone(&dir), edit.clone());
        let disk_matches_edit = blocking("disk text check", move || {
            let on_disk = held.read(&edited.concept_id);
            on_disk.is_ok_and(|file| file.text == edited.text)
        })
        .await?;
        let read = |in_place| {
            let (dir, extensions) = (Arc::clone(&dir), Arc::clone(&extensions));
            let path = PathBuf::from(&path);
            blocking("bundle parse", move || {
                dir.is_at(&path).then(|| look(path, in_place, extensions))
            })
        };
        let text = (id.to_string(), edit.text.clone());
        let (with, without) = if disk_matches_edit {
            (read(Some(text)).await?, None)
        } else {
            let (w, wo) = tokio::try_join!(read(Some(text)), read(None))?;
            (w, Some(wo))
        };
        after_parse();
        let (held, at) = (Arc::clone(&dir), PathBuf::from(&path));
        let still = blocking("bundle path check", move || held.is_at(&at)).await?;
        let (true, Some(Looked(with))) = (still, with) else {
            let moved = "its directory was replaced while it was read; try again";
            let moved = EditError::Bundle(moved.to_string());
            return Err(edit_error(moved, &edit.bundle, id));
        };
        let without = match without {
            None => None,
            Some(Some(Looked(wo))) => Some(wo),
            Some(None) => {
                let moved = "its directory was replaced while it was read; try again";
                let moved = EditError::Bundle(moved.to_string());
                return Err(edit_error(moved, &edit.bundle, id));
            }
        };

        let mut router = self.inner.router(&self.name);
        let doing = "reading the schema";
        let schema = router.database_schema().await;
        let schema = schema.map_err(|e| self.inner.db_error(e, Some(doing)))?;
        let reader = self.graph_store("reading what is synced").await?;

        let disk_view = without.as_ref().unwrap_or(&with);
        let file_synced = match (&with, disk_view) {
            (Err(_), _) => None,
            (Ok(_), Err(_)) => Some(false),
            (Ok(_), Ok((on_disk, _))) => {
                let knows_retired = defines_type(&schema, "retired-at");
                let stored = self.stored(&reader, id, knows_retired).await?;
                let stored = stored.filter(|s| !s.retired && s.bundles.contains(&edit.bundle));
                Some(match (concept_of(on_disk, id), stored) {
                    (None, None) => true,
                    (Some(file), Some(stored)) => {
                        stored.hash.as_ref() == Some(&file.file_hash)
                            && stored.exact_type == file.type_hint.as_deref().unwrap_or("concept")
                    }
                    _ => false,
                })
            }
        };

        let (warnings, forecast) = match with {
            Err(refusal) => (
                own_warnings,
                SyncForecast::Refused {
                    message: refusal.message,
                    this_file: refusal.this_file,
                },
            ),
            Ok((bundle, mut warnings)) => {
                let forecast = self
                    .forecast(id, &bundle, &schema, &reader, &extensions, &mut warnings)
                    .await?;
                (warnings, forecast)
            }
        };
        Ok(FilePreview {
            permissions,
            file_synced,
            warnings: in_order(warnings, &path, &format!("{id}.md")),
            forecast: match forecast {
                SyncForecast::Refused { message, this_file } => SyncForecast::Refused {
                    message: within(&message, &path),
                    this_file,
                },
                other => other,
            },
        })
    }

    /// What a sync of `bundle` would do beside the concept `id`, in a database of `schema`. What
    /// the extensions warn about is added to `warnings`.
    async fn forecast(
        &self,
        id: &str,
        bundle: &OkfBundle,
        schema: &str,
        reader: &dyn GraphReader,
        extensions: &Extensions,
        warnings: &mut Vec<String>,
    ) -> Result<SyncForecast, RuntimeError> {
        let foreseen = self.foresee(bundle, schema, reader, extensions, warnings);
        let stop = match foreseen.await? {
            Ok(plan) => return self.others(id, bundle, plan, reader).await,
            Err(stop) => stop,
        };
        Ok(match stop {
            Stop::EarlierMemory => SyncForecast::Refused {
                message: crate::earlier_memory_kept(&self.name).to_string(),
                this_file: None,
            },
            Stop::Lacks(lacks) => SyncForecast::Unknown {
                message: format!(
                    "database `{}` lacks `{lacks}`, which a sync adds before it decides what to \
                     write",
                    self.name
                ),
            },
            Stop::Documents(refusals) => SyncForecast::Refused {
                this_file: blames(&refusals, &format!("{id}.md"), bundle),
                message: refusals.join("; "),
            },
            Stop::Plan(e) => {
                let Some(ids) = refused_ids(&e) else {
                    return Err(self.inner.db_error(e, Some("reading what is synced")));
                };
                let this_file = Some(ids.contains(&id));
                let refusal = self.inner.db_error(e, None);
                #[cfg(feature = "cyber")]
                let refusal = crate::ops::sync::name_disabled_cyber(refusal, extensions);
                SyncForecast::Refused {
                    message: refusal.to_string(),
                    this_file,
                }
            }
        })
    }

    /// The concepts that `plan` changes beside `id`.
    async fn others(
        &self,
        id: &str,
        bundle: &OkfBundle,
        plan: PlannedSync,
        reader: &dyn GraphReader,
    ) -> Result<SyncForecast, RuntimeError> {
        let mut more = 0;
        let mut written = |indices: &[&[usize]]| {
            let concepts = indices.iter().flat_map(|some| some.iter());
            let by_id: BTreeMap<&str, bool> = concepts
                .map(|&i| &bundle.concepts[i])
                .filter(|c| c.concept_id != id)
                .map(|c| {
                    let program = c.program.as_deref().unwrap_or_default();
                    (c.concept_id.as_str(), !program.trim().is_empty())
                })
                .collect();
            let entries = by_id.into_iter().map(|(id, playbook)| SyncedConcept {
                id: id.to_string(),
                playbook,
            });
            cut(entries.collect(), &mut more)
        };
        let added = written(&[&plan.insert]);
        let updated = written(&[&plan.update, &plan.retyped]);

        let gone: BTreeSet<String> = [plan.delete, plan.retire, plan.release]
            .into_iter()
            .flatten()
            .filter(|gone| gone != id)
            .collect();
        let gone = cut(gone.into_iter().collect(), &mut more);
        let playbooks = if gone.is_empty() {
            BTreeSet::new()
        } else {
            self.stored_playbooks(reader).await?
        };
        let removed = gone.into_iter().map(|id| SyncedConcept {
            playbook: playbooks.contains(&id),
            id,
        });
        Ok(SyncForecast::Known {
            added,
            updated,
            removed: removed.collect(),
            more,
        })
    }

    /// The ids of the concepts with a program.
    async fn stored_playbooks(
        &self,
        reader: &dyn GraphReader,
    ) -> Result<BTreeSet<String>, RuntimeError> {
        let query = format!(
            "match $c isa concept, has concept-id $id, has code-block $b; $b like {}; \
             fetch {{ \"id\": $id }};",
            crate::NON_BLANK
        );
        let docs = reader
            .read(&query, &[], &[])
            .await
            .map_err(|e| self.read_error(e, "reading the playbooks"))?;
        let ids = docs.iter().filter_map(|d| d["id"].as_str());
        Ok(ids.map(str::to_string).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// catches: a list cut unsaid, or one cut that fits.
    #[test]
    fn a_list_is_cut_at_a_hundred_and_says_so() {
        for (len, left, told) in [(100, 100, 1), (101, 100, 2)] {
            let mut more = 1;
            assert_eq!(cut(vec![0; len], &mut more).len(), left);
            assert_eq!(more, told, "{len}");
        }
    }

    /// catches: what is wrong with this text cut off behind another file's warnings; a path of
    /// this computer in one.
    #[test]
    fn this_files_warnings_come_first_and_name_paths_in_the_bundle() {
        let mut said =
            vec!["Symlink '/abs/rig/ab.md' leads out; it is not followed".to_string(); MOST];
        said.push("Concept file 'b.md' has an invalid 'tags'".to_string());
        said.push("b.md: odd".to_string());
        let shown = in_order(said, "/abs/rig", "b.md");
        assert_eq!(shown.len(), MOST);
        assert_eq!(
            shown[..3],
            [
                "Concept file 'b.md' has an invalid 'tags'",
                "b.md: odd",
                "Symlink 'ab.md' leads out; it is not followed",
            ]
        );
    }
}
