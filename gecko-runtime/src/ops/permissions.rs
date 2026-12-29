//! What a person lets a playbook call: the scopes it declares, each on unless a person
//! turned it off in this database.

use std::collections::{BTreeMap, BTreeSet};

use gecko_engine::db::RouterGraphStore;
use gecko_engine::sandbox::mem_host::{MEM, MemHostFn};
use gecko_extension_api::{EpistemicError, GeckoExtension, GraphReader, GraphWrite};
use serde::{Deserialize, Serialize};
use tracing::info;

use crate::Database;
use crate::error::RuntimeError;
use crate::ops::non_blank;

/// One scope a playbook declares, and whether its runs may use it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PlaybookPermission {
    /// The declared scope, as in `mem:assert`.
    pub scope: String,
    /// Whether a run may make the call. False when a person turned it off.
    pub allowed: bool,
    /// What the call does, when a loaded extension says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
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

impl Database {
    /// The store the permissions are read and written through.
    async fn permission_store(&self, doing: &str) -> Result<RouterGraphStore, RuntimeError> {
        let mut router = self.inner.router(&self.name);
        let handle = router.graph_handle().await;
        handle
            .map(RouterGraphStore::from_handle)
            .map_err(|e| self.inner.db_error(e, Some(doing)))
    }

    /// The permissions of the playbook `concept_id`, which declares `scopes`.
    pub(crate) async fn playbook_permissions(
        &self,
        concept_id: &str,
        scopes: &[String],
    ) -> Result<Vec<PlaybookPermission>, RuntimeError> {
        if scopes.is_empty() {
            return Ok(Vec::new());
        }
        let doing = "reading a playbook's permissions";
        let store = self.permission_store(doing).await?;
        let revoked = revoked_scopes(&store, concept_id)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        // A read does not fail because an extension cannot be assembled; it says less.
        let descriptions = match self.inner.extensions() {
            Ok(extensions) => descriptions(&extensions),
            Err(_) => descriptions(&[]),
        };
        Ok(scopes
            .iter()
            .map(|scope| PlaybookPermission {
                scope: scope.clone(),
                allowed: !revoked.contains(scope),
                description: descriptions.get(scope).cloned(),
            })
            .collect())
    }

    /// Lets the runs of the playbook `concept_id` use `scope`, which it declares, or turns
    /// it off for them, until a person changes it again. A run already started keeps what
    /// it started with. Setting what is already set changes nothing.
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
    ) -> Result<PlaybookPermissions, RuntimeError> {
        non_blank("scope", scope)?;
        let scopes = self.playbook(concept_id).await?.playbook.scopes;
        if !scopes.iter().any(|declared| declared == scope) {
            return Err(RuntimeError::InvalidInput {
                field: "scope".to_string(),
                message: format!("`{concept_id}` does not declare the scope `{scope}`"),
            });
        }
        self.write_permission(concept_id, scope, allowed).await?;
        Ok(PlaybookPermissions {
            database: self.name.clone(),
            concept_id: concept_id.to_string(),
            permissions: self.playbook_permissions(concept_id, &scopes).await?,
        })
    }

    async fn write_permission(
        &self,
        concept_id: &str,
        scope: &str,
        allowed: bool,
    ) -> Result<(), RuntimeError> {
        let doing = "changing a playbook's permissions";
        let store = self.permission_store(doing).await?;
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
