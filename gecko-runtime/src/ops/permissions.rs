//! What a person lets a playbook call: the scopes it declares. Each is on unless a person
//! turned it off in this database, but for a connection of the network and a folder, which
//! are off until a person turns them on, on this computer, for the program as it is.

use std::collections::{BTreeMap, BTreeSet};

use gecko_engine::db::RouterGraphStore;
use gecko_engine::sandbox::mem_host::{MEM, MemHostFn};
use gecko_extension_api::{EpistemicError, GeckoExtension, GraphReader, GraphWrite};
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::error::RuntimeError;
use crate::ops::non_blank;
use crate::owner::approvals::Approvals;
use crate::owner::decision::{
    ConnectionInfo, FolderInfo, HostScope, Owned, PermissionReason, Program, Target, server_name,
};
use crate::{Database, OwnerFiles, RuntimeInner};

/// One scope a playbook declares, and whether its runs may use it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlaybookPermission {
    /// The declared scope, as in `mem:assert`.
    pub scope: String,
    /// Whether a run may make the call. False when a person turned it off, or, for a
    /// connection, `http:<name>`, or a folder, `files:<name>`, when nobody turned it on.
    pub allowed: bool,
    /// What the call does, when a loaded extension says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Why a connection or a folder is not allowed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<PermissionReason>,
    /// Where a connection leads, when `gecko.toml` has a valid one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<ConnectionInfo>,
    /// Where a folder is, when `gecko.toml` has one that can be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub folder: Option<FolderInfo>,
    /// Stands for all that turning a connection or a folder on approves: the program, its
    /// scopes and the connection or folder. The request that turns it on repeats it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review: Option<String>,
}

/// Why a run may not use a scope it declares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Off {
    /// A person turned it off.
    Revoked,
    /// It is a connection or a folder, and may not be used.
    Unapproved(PermissionReason),
    /// It is a connection or a folder, and the run has a person's authority: what nobody has
    /// read would be written as what that person says, which no agent can end.
    AsHuman,
}

impl Off {
    /// What a playbook that calls `scope` anyway is told.
    pub(crate) fn refusal(self, scope: &str) -> String {
        match self {
            Off::Revoked => format!("scope '{scope}' is turned off for this playbook"),
            Off::Unapproved(reason) => reason.refusal(scope),
            Off::AsHuman => format!(
                "scope '{scope}' is off for this run: a playbook run as human uses no {}",
                HostScope::of(scope).map_or("connection", HostScope::noun)
            ),
        }
    }
}

/// One declared scope as a run finds it.
#[derive(Debug)]
pub(crate) struct ScopeState<'a> {
    pub(crate) scope: &'a str,
    /// Why a run may not use it; `None` when it may.
    pub(crate) off: Option<Off>,
    /// What it names of the host's and the review of that.
    pub(crate) target: Option<(Target<'a>, String)>,
}

/// Decides every scope `program` declares, in their order. A run and every view of the
/// permissions decide here, so that they cannot differ.
pub(crate) fn decide<'a>(
    program: &Program<'a>,
    revoked: &BTreeSet<String>,
    owned: &'a Owned,
) -> Vec<ScopeState<'a>> {
    let scopes = program.scopes.iter();
    scopes
        .map(|scope| match HostScope::of(scope) {
            // Whoever writes the database has no say here.
            Some(named) => {
                let decision = owned.decide(program, scope, named);
                ScopeState {
                    scope,
                    off: decision.reason.map(Off::Unapproved),
                    target: decision.target,
                }
            }
            None => ScopeState {
                scope,
                off: revoked.contains(scope).then_some(Off::Revoked),
                target: None,
            },
        })
        .collect()
}

/// The permissions of one playbook after a change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlaybookPermissions {
    pub database: String,
    pub concept_id: String,
    /// One for each scope the playbook declares, by scope.
    pub permissions: Vec<PlaybookPermission>,
}

/// The types a database initialized before them lacks. No scope is off in one.
const TYPES: [&str; 3] = ["playbook-revocation", "revoked-playbook", "revoked-scope"];

/// Reads what is off for one playbook, and names nothing but [`TYPES`], so that a missing
/// type is told from any other failure.
const REVOKED: &str = "given $id: string; \
    match $r isa playbook-revocation, has revoked-playbook $p, has revoked-scope $s; $p == $id; \
    fetch { \"scope\": $s };";

/// Turns a scope off. Two at once may each write one, which means what one does.
const TURN_OFF: &str = "given $id: string, $scope: string; \
    put $r isa playbook-revocation, has revoked-playbook == $id, has revoked-scope == $scope;";

/// Turns a scope on: takes away every revocation of it.
const TURN_ON: &str = "given $id: string, $scope: string; \
    match $r isa playbook-revocation, has revoked-playbook $p, has revoked-scope $s; \
    $p == $id; $s == $scope; \
    delete $r;";

/// The tries at a change that another one, made at once, makes the database refuse.
const ATTEMPTS: usize = 3;

/// The scopes turned off for the playbook `concept_id`, declared or not. A run and every
/// view of the permissions read them here.
///
/// A database without the types has none off. Any other failure is an error: read as "none
/// off", it would let through a call that a person turned off.
pub(crate) async fn revoked_scopes(
    reader: &dyn GraphReader,
    concept_id: &str,
) -> Result<BTreeSet<String>, EpistemicError> {
    let docs = match reader
        .read(REVOKED, &["id".to_string()], &[concept_id.into()])
        .await
    {
        Err(EpistemicError::SchemaMismatch { label: Some(l), .. })
            if TYPES.contains(&l.as_str()) =>
        {
            return Ok(BTreeSet::new());
        }
        read => read?,
    };
    docs.iter()
        .map(|doc| match doc["scope"].as_str() {
            Some(scope) => Ok(scope.to_string()),
            None => Err(EpistemicError::Storage(format!(
                "a revocation of `{concept_id}` has no scope: {doc}"
            ))),
        })
        .collect()
}

/// What each function that a scope can name does, by scope: the memory's, and those of
/// `extensions`.
fn descriptions(extensions: &[Box<dyn GeckoExtension>]) -> BTreeMap<String, String> {
    let memory = MemHostFn::ALL.into_iter().map(|func| {
        (
            MEM,
            func.as_str().to_string(),
            func.description().to_string(),
        )
    });
    let others = extensions.iter().flat_map(|e| {
        let imports = e.host_imports().into_iter();
        imports.map(|import| (e.name(), import.name, import.description))
    });
    memory
        .chain(others)
        .map(|(ext, func, description)| (format!("{ext}:{func}"), description))
        .collect()
}

impl RuntimeInner {
    /// The ports of TypeDB and of this process, which no playbook reaches on this computer.
    pub(crate) fn own_ports(&self) -> Vec<u16> {
        let typedb = self.address.rsplit_once(':');
        typedb
            .and_then(|(_, port)| port.parse().ok())
            .into_iter()
            .chain(self.own_port)
            .collect()
    }

    /// Reads the connections, folders and approvals that `scopes` need, once, off the async
    /// workers: nothing is read when none names one.
    pub(crate) async fn owned(&self, scopes: &[String]) -> Result<Owned, RuntimeError> {
        let mut named: Vec<String> = scopes.to_vec();
        named.retain(|scope| HostScope::of(scope).is_some());
        named.sort();
        let needed = !named.is_empty();
        let source = if needed {
            self.owner_files.clone()
        } else {
            OwnerFiles::None
        };
        let cache_root = crate::config::cache_root(&self.cfg).ok();
        let (owned, named) = tokio::task::spawn_blocking(move || {
            let owned = source.load(cache_root, |it: HostScope<'_>| {
                named.iter().any(|scope| HostScope::of(scope) == Some(it))
            });
            (owned, named)
        })
        .await
        .map_err(|e| RuntimeError::internal("reading the connections and folders", e))?;
        if needed {
            const MAX_OWNED_PROBLEMS: usize = 256;
            let problems = owned.problems();
            let mut known = self
                .owned_problems
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !known.contains_key(&named) && known.len() >= MAX_OWNED_PROBLEMS {
                known.clear();
            }
            let last = known.entry(named).or_default();
            if *last != problems {
                for problem in &problems {
                    warn!(problem, "a playbook's connection or folder cannot be used");
                }
                *last = problems;
            }
        }
        Ok(owned)
    }
}

impl Database {
    /// The program `text` of the playbook `concept_id`, which declares `scopes`.
    pub(crate) fn program<'a>(
        &'a self,
        server: &'a str,
        concept_id: &'a str,
        text: &'a str,
        scopes: &'a [String],
    ) -> Program<'a> {
        Program {
            server,
            database: &self.name,
            concept_id,
            text,
            scopes,
        }
    }

    /// The graph of this database, to read or write while `doing`.
    pub(crate) async fn graph_store(&self, doing: &str) -> Result<RouterGraphStore, RuntimeError> {
        let mut router = self.inner.router(&self.name);
        let handle = router.graph_handle().await;
        handle
            .map(RouterGraphStore::from_handle)
            .map_err(|e| self.inner.db_error(e, Some(doing)))
    }

    /// The permissions of the playbook `concept_id`, whose program is `text` and which
    /// declares `scopes`, all from one read.
    pub(crate) async fn playbook_permissions(
        &self,
        concept_id: &str,
        text: &str,
        scopes: &[String],
    ) -> Result<Vec<PlaybookPermission>, RuntimeError> {
        if scopes.is_empty() {
            return Ok(Vec::new());
        }
        let doing = "reading a playbook's permissions";
        let store = self.graph_store(doing).await?;
        let revoked = revoked_scopes(&store, concept_id)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        // A read does not fail because an extension cannot be assembled; it says less.
        let descriptions = match self.inner.extensions() {
            Ok(extensions) => descriptions(&extensions),
            Err(_) => descriptions(&[]),
        };
        let owned = self.inner.owned(scopes).await?;
        let server = server_name(&self.inner.address);
        let program = self.program(&server, concept_id, text, scopes);
        Ok(decide(&program, &revoked, &owned)
            .into_iter()
            .map(|state| {
                let (target, review) = state.target.unzip();
                let (connection, folder) = match target {
                    Some(Target::Connection(it)) => (Some(ConnectionInfo::from(it)), None),
                    Some(Target::Folder(it)) => (None, Some(FolderInfo::from(it))),
                    None => (None, None),
                };
                PlaybookPermission {
                    scope: state.scope.to_string(),
                    allowed: state.off.is_none(),
                    description: descriptions.get(state.scope).cloned(),
                    reason: match state.off {
                        Some(Off::Unapproved(reason)) => Some(reason),
                        Some(Off::Revoked | Off::AsHuman) | None => None,
                    },
                    connection,
                    folder,
                    review,
                }
            })
            .collect())
    }

    /// Lets the runs of the playbook `concept_id` use `scope`, which it declares, or turns
    /// it off for them, until a person changes it again. A run already started keeps what
    /// it started with. Setting what is already set changes nothing.
    ///
    /// Turning a connection or a folder on, `http:<name>` or `files:<name>`, takes the `review`
    /// that the caller was shown with it: a program, its scopes or what it names that changed
    /// since is
    /// [`RuntimeError::PermissionStale`], and nothing is approved. It is approved on this
    /// computer alone.
    ///
    /// A database initialized before permissions refuses to turn one off, as
    /// [`RuntimeError::SchemaMissing`]. A change that keeps losing to others made at once is
    /// [`RuntimeError::LedgerContended`]: nothing was written. Any other error may come from
    /// the read that follows the change, so the caller reads the permissions again.
    pub async fn set_playbook_permission(
        &self,
        concept_id: &str,
        scope: &str,
        allowed: bool,
        review: Option<&str>,
    ) -> Result<PlaybookPermissions, RuntimeError> {
        non_blank("scope", scope)?;
        let hosts = HostScope::of(scope).is_some();
        if hosts && !allowed {
            // Before the playbook is looked at: one that is retired, or no longer declares it,
            // would be approved again once a sync brings the old program back.
            self.write_approval(concept_id, scope, None).await?;
        }
        let detail = self.playbook(concept_id).await?;
        let text = detail.program.unwrap_or_default();
        let scopes = detail.playbook.scopes;
        let mut permissions = detail.permissions.into_iter();
        let Some(shown) = permissions.find(|p| p.scope == scope) else {
            return Err(RuntimeError::InvalidInput {
                field: "scope".to_string(),
                message: format!("`{concept_id}` does not declare the scope `{scope}`"),
            });
        };
        if !hosts {
            self.write_permission(concept_id, scope, allowed).await?;
        } else if allowed {
            let review = approvable(shown, review)?;
            self.write_approval(concept_id, scope, Some(review)).await?;
        }
        Ok(PlaybookPermissions {
            database: self.name.clone(),
            concept_id: concept_id.to_string(),
            permissions: self
                .playbook_permissions(concept_id, &text, &scopes)
                .await?,
        })
    }

    /// Approves `review` for the connection or folder `scope`, or takes its approval away.
    async fn write_approval(
        &self,
        concept_id: &str,
        scope: &str,
        review: Option<String>,
    ) -> Result<(), RuntimeError> {
        let server = server_name(&self.inner.address);
        let subject = self.program(&server, concept_id, "", &[]).subject(scope);
        let source = self.inner.owner_files.clone();
        let allowed = review.is_some();
        tokio::task::spawn_blocking(move || {
            Approvals::change(source.dir()?, &subject, review.as_deref())
        })
        .await
        .map_err(|e| RuntimeError::internal("changing an approval", e))?
        .map_err(|why| RuntimeError::config_message(None, why))?;
        info!(database = %self.name, concept_id, scope, allowed, "playbook permission changed");
        Ok(())
    }

    async fn write_permission(
        &self,
        concept_id: &str,
        scope: &str,
        allowed: bool,
    ) -> Result<(), RuntimeError> {
        let doing = "changing a playbook's permissions";
        let store = self.graph_store(doing).await?;
        let change = GraphWrite::single(
            if allowed { TURN_ON } else { TURN_OFF },
            vec!["id".to_string(), "scope".to_string()],
            vec![concept_id.into(), scope.into()],
        );
        for _ in 0..ATTEMPTS {
            let revoked = revoked_scopes(&store, concept_id)
                .await
                .map_err(|e| self.read_error(e, doing))?;
            if revoked.contains(scope) != allowed {
                return Ok(());
            }
            match store.write_or_contend(std::slice::from_ref(&change)).await {
                Err(EpistemicError::Contended(_)) => {}
                Err(e) => return Err(self.inner.epistemic_error(e, &self.name, Some(doing))),
                Ok(()) => {
                    info!(database = %self.name, concept_id, scope, allowed, "playbook permission changed");
                    return Ok(());
                }
            }
        }
        Err(RuntimeError::LedgerContended {
            message: format!(
                "another change to playbook permissions came first on every attempt, and `{scope}` \
                 was not changed; try again"
            ),
        })
    }
}

/// The review to approve for the connection or folder that `now` describes, when it is the one
/// the person was `shown`.
fn approvable(now: PlaybookPermission, shown: Option<&str>) -> Result<String, RuntimeError> {
    let scope = now.scope;
    let Some(review) = now.review else {
        let reason = now.reason.unwrap_or(PermissionReason::NotReady);
        return Err(RuntimeError::InvalidInput {
            field: "scope".to_string(),
            message: reason.refusal(&scope),
        });
    };
    match shown {
        None => Err(RuntimeError::InvalidInput {
            field: "review".to_string(),
            message: format!("turning `{scope}` on takes the `review` shown with it"),
        }),
        Some(shown) if shown != review => Err(RuntimeError::PermissionStale {
            message: format!(
                "the program, its scopes or the {} changed since it was shown, and `{scope}` was \
                 not turned on; look at the playbook again",
                HostScope::of(&scope).map_or("connection", HostScope::noun)
            ),
        }),
        Some(_) => Ok(review),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use gecko_extension_api::GraphValue;

    /// A graph whose every read fails as its function says.
    struct Failing<F>(F);

    #[async_trait]
    impl<F: Fn() -> EpistemicError + Send + Sync> GraphReader for Failing<F> {
        async fn read(
            &self,
            _: &str,
            _: &[String],
            _: &[GraphValue],
        ) -> Result<Vec<serde_json::Value>, EpistemicError> {
            Err((self.0)())
        }
    }

    /// catches: a failed read taken for "nothing is turned off", which lets every call
    /// through.
    #[tokio::test]
    async fn only_the_missing_type_reads_as_nothing_off() {
        fn mismatch(label: Option<&str>) -> EpistemicError {
            EpistemicError::SchemaMismatch {
                label: label.map(str::to_string),
                message: "[INF2]".into(),
            }
        }
        for label in ["playbook-revocation", "revoked-playbook", "revoked-scope"] {
            let read = revoked_scopes(&Failing(|| mismatch(Some(label))), "p").await;
            assert_eq!(read.expect(label), BTreeSet::new());
        }
        let others: [fn() -> EpistemicError; 4] = [
            || mismatch(None),
            || mismatch(Some("ledger-head")),
            || EpistemicError::Storage("disk".into()),
            || EpistemicError::Unreachable("gone".into()),
        ];
        for error in others {
            let want = format!("{:?}", error());
            let read = revoked_scopes(&Failing(error), "p").await;
            assert_eq!(format!("{:?}", read.expect_err(&want)), want);
        }
    }
}
