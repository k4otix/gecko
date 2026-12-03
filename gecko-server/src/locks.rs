//! The per-database hold table every mutating request consults before touching TypeDB.

use std::sync::{Arc, Mutex, MutexGuard};

use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use crate::error::{ApiError, ServerErrorCode};

/// The operation a hold stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HoldKind {
    SyncOkf,
    SyncStix,
    SyncSensors,
    PlaybookRun,
    TypedbUp,
    TypedbDown,
    ModelFetch,
    SchemaInit,
    DropDatabase,
    MemoryWrite,
    CyberWrite,
    Recall,
}

impl HoldKind {
    /// The kind's wire name, as it serializes.
    pub fn as_str(self) -> &'static str {
        match self {
            HoldKind::SyncOkf => "sync_okf",
            HoldKind::SyncStix => "sync_stix",
            HoldKind::SyncSensors => "sync_sensors",
            HoldKind::PlaybookRun => "playbook_run",
            HoldKind::TypedbUp => "typedb_up",
            HoldKind::TypedbDown => "typedb_down",
            HoldKind::ModelFetch => "model_fetch",
            HoldKind::SchemaInit => "schema_init",
            HoldKind::DropDatabase => "drop_database",
            HoldKind::MemoryWrite => "memory_write",
            HoldKind::CyberWrite => "cyber_write",
            HoldKind::Recall => "recall",
        }
    }
}

/// Who holds a lock: a synchronous request, or a job with an id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Holder {
    pub kind: HoldKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub job_id: Option<String>,
}

impl Holder {
    /// A synchronous request's hold.
    pub fn request(kind: HoldKind) -> Self {
        Holder { kind, job_id: None }
    }

    /// A job's hold.
    pub fn job(kind: HoldKind, id: String) -> Self {
        Holder {
            kind,
            job_id: Some(id),
        }
    }
}

/// Which TypeDB lifecycle operation a lifecycle hold stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LifecycleScope {
    Up,
    Down,
}

/// A refused hold, carrying every holder that conflicted.
#[derive(Clone, Debug)]
pub struct Conflict {
    pub holders: Vec<Holder>,
}

impl From<Conflict> for ApiError {
    fn from(c: Conflict) -> Self {
        let message = match c.holders.first() {
            Some(h) => format!("busy: {} is holding the resource", h.kind.as_str()),
            None => "busy: the resource is held".to_string(),
        };
        let mut e = ApiError::server(ServerErrorCode::Conflict, message);
        e.details = Some(json!({ "holders": c.holders }));
        e
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Scope {
    Exclusive(String),
    Shared(String),
    Lifecycle(LifecycleScope),
    Named(&'static str),
}

impl Scope {
    fn db(&self) -> Option<&str> {
        match self {
            Scope::Exclusive(d) | Scope::Shared(d) => Some(d),
            _ => None,
        }
    }
}

#[derive(Debug)]
struct Entry {
    id: u64,
    scope: Scope,
    holder: Holder,
}

#[derive(Debug, Default)]
struct State {
    next_id: u64,
    entries: Vec<Entry>,
}

/// The hold table; cloning shares it.
#[derive(Clone, Default)]
pub struct DbLocks {
    inner: Arc<Mutex<State>>,
}

/// A held lock; dropping it releases.
#[derive(Debug)]
#[must_use = "dropping the guard releases the hold"]
pub struct HoldGuard {
    inner: Arc<Mutex<State>>,
    id: u64,
}

impl Drop for HoldGuard {
    fn drop(&mut self) {
        let mut s = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        s.entries.retain(|e| e.id != self.id);
    }
}

impl DbLocks {
    fn state(&self) -> MutexGuard<'_, State> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn acquire(
        &self,
        scope: Scope,
        holder: Holder,
        conflicts: impl Fn(&Scope) -> bool,
    ) -> Result<HoldGuard, Conflict> {
        let mut s = self.state();
        let holders: Vec<Holder> = s
            .entries
            .iter()
            .filter(|e| conflicts(&e.scope))
            .map(|e| e.holder.clone())
            .collect();
        if !holders.is_empty() {
            return Err(Conflict { holders });
        }
        let id = s.next_id;
        s.next_id += 1;
        s.entries.push(Entry { id, scope, holder });
        Ok(HoldGuard {
            inner: self.inner.clone(),
            id,
        })
    }

    /// An exclusive hold on `db`.
    pub fn try_exclusive(&self, db: &str, holder: Holder) -> Result<HoldGuard, Conflict> {
        self.acquire(Scope::Exclusive(db.to_string()), holder, |o| {
            o.db() == Some(db) || matches!(o, Scope::Lifecycle(_))
        })
    }

    /// A shared (counted) hold on `db`.
    pub fn try_shared(&self, db: &str, holder: Holder) -> Result<HoldGuard, Conflict> {
        self.acquire(Scope::Shared(db.to_string()), holder, |o| {
            matches!(o, Scope::Exclusive(d) if d == db) || matches!(o, Scope::Lifecycle(_))
        })
    }

    /// A TypeDB lifecycle hold; `Down` also waits on every database hold.
    pub fn try_lifecycle(
        &self,
        scope: LifecycleScope,
        holder: Holder,
    ) -> Result<HoldGuard, Conflict> {
        self.acquire(Scope::Lifecycle(scope), holder, |o| {
            matches!(o, Scope::Lifecycle(_)) || (scope == LifecycleScope::Down && o.db().is_some())
        })
    }

    /// A hold conflicting only with the same `name`.
    pub fn try_named(&self, name: &'static str, holder: Holder) -> Result<HoldGuard, Conflict> {
        self.acquire(
            Scope::Named(name),
            holder,
            |o| matches!(o, Scope::Named(n) if *n == name),
        )
    }

    /// The holders on `db`, or every holder when `db` is `None`.
    pub fn holders(&self, db: Option<&str>) -> Vec<Holder> {
        self.state()
            .entries
            .iter()
            .filter(|e| match db {
                None => true,
                Some(d) => e.scope.db() == Some(d),
            })
            .map(|e| e.holder.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use axum::response::IntoResponse;

    use super::*;
    use crate::error::ApiErrorCode;

    fn req(k: HoldKind) -> Holder {
        Holder::request(k)
    }

    #[test]
    fn exclusive_refuses_everything_on_its_db() {
        let l = DbLocks::default();
        let _g = l.try_exclusive("a", req(HoldKind::SyncOkf)).unwrap();
        assert!(l.try_exclusive("a", req(HoldKind::SchemaInit)).is_err());
        assert!(l.try_shared("a", req(HoldKind::MemoryWrite)).is_err());
    }

    #[test]
    fn exclusive_leaves_other_dbs_alone() {
        let l = DbLocks::default();
        let _g = l.try_exclusive("a", req(HoldKind::SyncOkf)).unwrap();
        assert!(l.try_exclusive("b", req(HoldKind::SyncOkf)).is_ok());
        assert!(l.try_shared("b", req(HoldKind::Recall)).is_ok());
    }

    #[test]
    fn shared_holds_coexist() {
        let l = DbLocks::default();
        let _a = l.try_shared("a", req(HoldKind::PlaybookRun)).unwrap();
        let _b = l.try_shared("a", req(HoldKind::MemoryWrite)).unwrap();
        assert_eq!(l.holders(Some("a")).len(), 2);
    }

    #[test]
    fn shared_refuses_exclusive_and_lists_every_holder() {
        let l = DbLocks::default();
        let _a = l.try_shared("a", req(HoldKind::PlaybookRun)).unwrap();
        let _b = l
            .try_shared("a", Holder::job(HoldKind::PlaybookRun, "j2".into()))
            .unwrap();
        let c = l.try_exclusive("a", req(HoldKind::SyncOkf)).unwrap_err();
        assert_eq!(c.holders.len(), 2);
        assert!(c.holders.iter().any(|h| h.job_id.as_deref() == Some("j2")));
    }

    #[test]
    fn down_refuses_any_db_hold_and_vice_versa() {
        let l = DbLocks::default();
        let g = l.try_shared("a", req(HoldKind::Recall)).unwrap();
        assert!(
            l.try_lifecycle(LifecycleScope::Down, req(HoldKind::TypedbDown))
                .is_err()
        );
        drop(g);
        let _d = l
            .try_lifecycle(LifecycleScope::Down, req(HoldKind::TypedbDown))
            .unwrap();
        assert!(l.try_shared("a", req(HoldKind::Recall)).is_err());
        assert!(l.try_exclusive("b", req(HoldKind::SyncOkf)).is_err());
    }

    #[test]
    fn up_coexists_with_db_holds_but_blocks_new_ones() {
        let l = DbLocks::default();
        let _w = l.try_exclusive("a", req(HoldKind::SyncOkf)).unwrap();
        let _u = l
            .try_lifecycle(LifecycleScope::Up, req(HoldKind::TypedbUp))
            .unwrap();
        assert!(l.try_shared("b", req(HoldKind::Recall)).is_err());
        assert!(l.try_exclusive("b", req(HoldKind::SyncOkf)).is_err());
    }

    #[test]
    fn lifecycle_holds_exclude_each_other() {
        let l = DbLocks::default();
        let _u = l
            .try_lifecycle(LifecycleScope::Up, req(HoldKind::TypedbUp))
            .unwrap();
        assert!(
            l.try_lifecycle(LifecycleScope::Up, req(HoldKind::TypedbUp))
                .is_err()
        );
        assert!(
            l.try_lifecycle(LifecycleScope::Down, req(HoldKind::TypedbDown))
                .is_err()
        );
    }

    #[test]
    fn named_holds_conflict_only_by_name() {
        let l = DbLocks::default();
        let _m = l.try_named("model", req(HoldKind::ModelFetch)).unwrap();
        assert!(l.try_named("model", req(HoldKind::ModelFetch)).is_err());
        assert!(l.try_named("other", req(HoldKind::ModelFetch)).is_ok());
        let _g = l.try_exclusive("a", req(HoldKind::SyncOkf)).unwrap();
        assert!(
            l.try_lifecycle(LifecycleScope::Up, req(HoldKind::TypedbUp))
                .is_ok()
        );
    }

    #[test]
    fn dropping_the_guard_releases() {
        let l = DbLocks::default();
        let g = l.try_exclusive("a", req(HoldKind::SyncOkf)).unwrap();
        assert_eq!(l.holders(None).len(), 1);
        drop(g);
        assert!(l.holders(None).is_empty());
        assert!(l.try_exclusive("a", req(HoldKind::SyncOkf)).is_ok());
    }

    #[test]
    fn conflict_details_omit_job_id_for_requests() {
        let l = DbLocks::default();
        let _g = l.try_exclusive("a", req(HoldKind::SchemaInit)).unwrap();
        let e: ApiError = l.try_shared("a", req(HoldKind::Recall)).unwrap_err().into();
        let h = &e.details.unwrap()["holders"][0];
        assert_eq!(h["kind"], "schema_init");
        assert!(h.get("job_id").is_none());
    }

    #[test]
    fn conflict_is_409_with_holders() {
        let l = DbLocks::default();
        let _g = l
            .try_exclusive("a", Holder::job(HoldKind::SyncStix, "j1".into()))
            .unwrap();
        let e: ApiError = l
            .try_exclusive("a", req(HoldKind::DropDatabase))
            .unwrap_err()
            .into();
        assert_eq!(e.code, ApiErrorCode::Server(ServerErrorCode::Conflict));
        assert!(
            e.message.contains(HoldKind::SyncStix.as_str()),
            "{}",
            e.message
        );
        assert_eq!(e.details.as_ref().unwrap()["holders"][0]["job_id"], "j1");
        assert_eq!(e.into_response().status(), 409);
    }

    #[test]
    fn as_str_is_the_wire_name() {
        use HoldKind::*;
        for kind in [
            SyncOkf,
            SyncStix,
            SyncSensors,
            PlaybookRun,
            TypedbUp,
            TypedbDown,
            ModelFetch,
            SchemaInit,
            DropDatabase,
            MemoryWrite,
            CyberWrite,
            Recall,
        ] {
            assert_eq!(serde_json::to_value(kind).unwrap(), kind.as_str());
        }
    }
}
