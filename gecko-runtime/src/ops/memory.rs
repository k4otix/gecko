//! A [`MemSession`]'s direct memory writes: `remember`, `derive`, `supersede`,
//! `contest`, `retract` and `rests_on`, validated by the sandbox's own rules
//! (`gecko_engine::sandbox::mem_host`) and stamped with the caller's source.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use gecko_engine::db::RouterGraphStore;
use gecko_engine::sandbox::mem_host::{
    ContestRequest, DeriveRequest, RememberRequest, RestsOnRequest, RetractRequest,
    SupersedeRequest, execute_contest, execute_derive, execute_remember, execute_rests_on,
    execute_supersede,
};
use gecko_extension_api::{
    ActorId, DerivationMethod, Entrenchment, EpistemicError, GraphStore, MemId, ProvenanceSource,
    SupersedeMode,
};
use mem_gecko::{MemWriter, RetractReport};
use serde::{Deserialize, Serialize};

use crate::error::RuntimeError;
use crate::ops::session::MemSession;
use crate::ops::{Reconcile, RunIndex, build_epistemic_writer};

/// An episode to remember.
#[derive(Debug, Clone)]
pub struct RememberOpts {
    /// What happened. Must not be blank.
    pub text: String,
    /// When it happened; the call's time when absent.
    pub event_time: Option<DateTime<Utc>>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// A belief to derive.
#[derive(Debug, Clone)]
pub struct DeriveOpts {
    /// The belief. Must not be blank.
    pub text: String,
    /// The memory ids it is derived from, each named once.
    pub evidence: Vec<String>,
    /// How it was derived; it sets the belief's entrenchment.
    pub method: DerivationMethod,
    /// How sure the deriver is, in `[0, 1]`.
    pub confidence: Option<f64>,
    /// When it starts to hold; the call's time when absent.
    pub valid_from: Option<DateTime<Utc>>,
    /// When it stops holding.
    pub valid_to: Option<DateTime<Utc>>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// A belief that replaces another.
#[derive(Debug, Clone)]
pub struct SupersedeOpts {
    /// The belief replaced.
    pub old: String,
    /// The new belief. Must not be blank.
    pub text: String,
    /// Why it is replaced.
    pub reason: Option<String>,
    /// How sure the writer is, in `[0, 1]`.
    pub confidence: Option<f64>,
    /// When the new belief starts to hold.
    pub valid_from: Option<DateTime<Utc>>,
    /// When it stops holding.
    pub valid_to: Option<DateTime<Utc>>,
    /// A change in the world, or a correction of the old belief.
    pub mode: SupersedeMode,
    /// The new belief's tier; the old belief's when `None`. A tier below the old
    /// one is refused (invariant 7).
    pub entrenchment: Option<Entrenchment>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// Claims to contest.
#[derive(Debug, Clone)]
pub struct ContestOpts {
    /// At least two distinct belief ids.
    pub claims: Vec<String>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// A belief to retract.
#[derive(Debug, Clone)]
pub struct RetractOpts {
    /// The belief withdrawn.
    pub id: String,
    /// Why.
    pub reason: Option<String>,
    /// The most entrenched tier the caller may retract. A belief above it, or one
    /// whose tier the actor cannot read, is refused with nothing written.
    pub max_entrenchment: Option<Entrenchment>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// Assumptions a belief rests on.
#[derive(Debug, Clone)]
pub struct RestsOnOpts {
    /// The belief that rests.
    pub resting: String,
    /// What it rests on: at least one distinct id, none of them `resting`.
    pub assumptions: Vec<String>,
    /// Where the write comes from.
    pub source: ProvenanceSource,
}

/// What a `remember` wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RememberOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The new episode.
    pub id: String,
}

/// What a `derive` wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeriveOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The new belief.
    pub id: String,
}

/// What a `supersede` wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SupersedeOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The new belief.
    pub id: String,
    /// The mode applied: `world-change` or `correction`.
    pub mode: SupersedeMode,
}

/// What a `contest` wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContestOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The anomaly opened over the claims.
    pub anomaly: String,
}

/// What a `retract` did. The retraction committed whenever this is returned.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetractOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The belief retracted.
    pub id: String,
    /// The visible current beliefs resting on it, or `null` when they could not be
    /// read after the retraction committed.
    pub blast_radius: Option<Vec<String>>,
    /// Why the blast radius could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blast_radius_error: Option<String>,
}

/// What a `rests_on` wrote.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RestsOnOutcome {
    /// The database written.
    pub database: String,
    /// The actor the write ran as.
    pub actor: String,
    /// The run the write is stamped with.
    pub run_id: String,
    /// The belief that rests.
    pub resting: String,
    /// What it rests on.
    pub assumptions: Vec<String>,
}

/// Refuses blank `text` in `field`.
fn non_blank(field: &str, text: &str) -> Result<(), RuntimeError> {
    if text.trim().is_empty() {
        return Err(RuntimeError::InvalidInput {
            field: field.to_string(),
            message: format!("{field} must not be blank"),
        });
    }
    Ok(())
}

/// Refuses an empty id in `field`.
fn non_empty_ids<'a>(
    field: &str,
    ids: impl IntoIterator<Item = &'a String>,
) -> Result<(), RuntimeError> {
    if ids.into_iter().any(|id| id.is_empty()) {
        return Err(RuntimeError::InvalidInput {
            field: field.to_string(),
            message: format!("{field} must not hold an empty id"),
        });
    }
    Ok(())
}

fn mem_ids(ids: Vec<String>) -> Vec<MemId> {
    ids.into_iter().map(MemId::new).collect()
}

/// The retract cap's verdict on the tier `read` returned for belief `id`: within
/// `cap` is allowed; above it, or a tier the actor cannot read, is an invariant-7
/// refusal; a failed read is returned as it is.
pub(crate) fn cap_verdict(
    id: &MemId,
    read: Result<Option<Entrenchment>, EpistemicError>,
    cap: Entrenchment,
) -> Result<(), EpistemicError> {
    match read? {
        None => Err(EpistemicError::EntrenchmentViolation(format!(
            "cannot retract {}: its entrenchment is not readable as this actor",
            id.0
        ))),
        Some(tier) if tier.strength() > cap.strength() => {
            Err(EpistemicError::EntrenchmentViolation(format!(
                "cannot retract {}: it is '{}', above '{}'",
                id.0,
                tier.as_str(),
                cap.as_str()
            )))
        }
        Some(_) => Ok(()),
    }
}

/// The outcome of a committed retraction; a failed radius read is reported beside
/// it, never as an error.
pub(crate) fn retract_outcome(
    (database, actor, run_id): (String, String, String),
    id: MemId,
    report: RetractReport,
) -> RetractOutcome {
    let (blast_radius, blast_radius_error) = match report.radius {
        Ok(radius) => (Some(radius.into_iter().map(|m| m.0).collect()), None),
        Err(e) => (None, Some(e.to_string())),
    };
    RetractOutcome {
        database,
        actor,
        run_id,
        id: id.0,
        blast_radius,
        blast_radius_error,
    }
}

impl MemSession {
    /// The database, actor and run every outcome names.
    pub(super) fn stamp(&self) -> (String, String, String) {
        let db = self.database();
        (
            db.name.clone(),
            db.actor.as_str().to_string(),
            self.run_id().to_string(),
        )
    }

    /// The database's graph store.
    pub(super) async fn store(&self, doing: &str) -> Result<Arc<dyn GraphStore>, RuntimeError> {
        let db = self.database();
        let handle = db
            .inner
            .router(&db.name)
            .graph_handle()
            .await
            .map_err(|e| db.inner.db_error(e, Some(doing)))?;
        Ok(Arc::new(RouterGraphStore::from_handle(handle)))
    }

    /// A writer that updates the semantic index after it commits, without
    /// reconciling it first.
    async fn indexed_writer(
        &self,
        doing: &str,
    ) -> Result<(Arc<MemWriter>, Option<RunIndex>), RuntimeError> {
        let db = self.database();
        build_epistemic_writer(
            self.store(doing).await?,
            &db.inner,
            mem_gecko::BeliefEdgeRegistry::default(),
            &db.name,
            Reconcile::Skip,
        )
        .await
    }

    /// The database's graph store and a belief-edge writer bound to cyber-gecko's
    /// declared edges, updating the semantic index after it commits without
    /// reconciling it first.
    #[cfg(feature = "cyber")]
    pub(super) async fn cyber_writer(
        &self,
        doing: &str,
    ) -> Result<
        (
            Arc<dyn GraphStore>,
            Arc<dyn gecko_extension_api::BeliefEdgeWriter>,
            Option<RunIndex>,
        ),
        RuntimeError,
    > {
        let db = self.database();
        // A bad extension declaration fails here, before anything connects.
        let belief_edges = db.inner.belief_edges()?;
        let store = self.store(doing).await?;
        let (writer, run_index) = build_epistemic_writer(
            Arc::clone(&store),
            &db.inner,
            belief_edges,
            &db.name,
            Reconcile::Skip,
        )
        .await?;
        let edges = crate::ops::cyber_bridge_handles(&writer)?;
        Ok((store, edges, run_index))
    }

    /// Reports an index change the write could not save.
    pub(super) fn report(&self, run_index: &Option<RunIndex>) {
        if let Some(run_index) = run_index {
            let db = self.database();
            run_index.report(db.observer.as_ref(), &db.name);
        }
    }

    fn epistemic(&self, e: EpistemicError, doing: &str) -> RuntimeError {
        self.database().inner.epistemic_error(e, Some(doing))
    }

    /// Records an episode.
    pub async fn remember(&self, opts: RememberOpts) -> Result<RememberOutcome, RuntimeError> {
        non_blank("text", &opts.text)?;
        let req = RememberRequest::new(opts.text, opts.event_time)?;
        let (writer, run_index) = self.indexed_writer("remembering").await?;
        let ctx = self.context(opts.source);
        let result = execute_remember(writer.as_ref(), &ctx, req).await;
        self.report(&run_index);
        let reply = result.map_err(|e| self.epistemic(e, "remembering"))?;
        let (database, actor, run_id) = self.stamp();
        Ok(RememberOutcome {
            database,
            actor,
            run_id,
            id: reply.id.0,
        })
    }

    /// Derives a belief from evidence.
    pub async fn derive(&self, opts: DeriveOpts) -> Result<DeriveOutcome, RuntimeError> {
        non_blank("text", &opts.text)?;
        non_empty_ids("evidence", &opts.evidence)?;
        let req = DeriveRequest::new(
            opts.text,
            mem_ids(opts.evidence),
            opts.method,
            opts.confidence,
            opts.valid_from,
            opts.valid_to,
        )?;
        let (writer, run_index) = self.indexed_writer("deriving").await?;
        let ctx = self.context(opts.source);
        let result = execute_derive(writer.as_ref(), &ctx, req).await;
        self.report(&run_index);
        let reply = result.map_err(|e| self.epistemic(e, "deriving"))?;
        let (database, actor, run_id) = self.stamp();
        Ok(DeriveOutcome {
            database,
            actor,
            run_id,
            id: reply.id.0,
        })
    }

    /// Replaces a belief with a new one.
    pub async fn supersede(&self, opts: SupersedeOpts) -> Result<SupersedeOutcome, RuntimeError> {
        non_empty_ids("old", [&opts.old])?;
        non_blank("text", &opts.text)?;
        let req = SupersedeRequest::new(
            MemId::new(opts.old),
            opts.text,
            opts.reason,
            opts.confidence,
            opts.valid_from,
            opts.valid_to,
            opts.mode,
            opts.entrenchment,
        )?;
        let (writer, run_index) = self.indexed_writer("superseding").await?;
        let ctx = self.context(opts.source);
        let result = execute_supersede(writer.as_ref(), &ctx, req).await;
        self.report(&run_index);
        let reply = result.map_err(|e| self.epistemic(e, "superseding"))?;
        let (database, actor, run_id) = self.stamp();
        Ok(SupersedeOutcome {
            database,
            actor,
            run_id,
            id: reply.id.0,
            mode: reply.mode,
        })
    }

    /// Opens an anomaly over claims that cannot all hold.
    pub async fn contest(&self, opts: ContestOpts) -> Result<ContestOutcome, RuntimeError> {
        non_empty_ids("claims", &opts.claims)?;
        let req = ContestRequest::new(mem_ids(opts.claims))?;
        let writer = MemWriter::without_index(self.store("contesting").await?);
        let ctx = self.context(opts.source);
        let reply = execute_contest(&writer, &ctx, req)
            .await
            .map_err(|e| self.epistemic(e, "contesting"))?;
        let (database, actor, run_id) = self.stamp();
        Ok(ContestOutcome {
            database,
            actor,
            run_id,
            anomaly: reply.anomaly.0,
        })
    }

    /// Withdraws a belief, within `max_entrenchment` when it is set.
    pub async fn retract(&self, opts: RetractOpts) -> Result<RetractOutcome, RuntimeError> {
        non_empty_ids("id", [&opts.id])?;
        let req = RetractRequest::new(MemId::new(opts.id), opts.reason)?;
        let (writer, run_index) = self.indexed_writer("retracting").await?;
        if let Some(cap) = opts.max_entrenchment {
            let actor = ActorId::new(self.database().actor.as_str());
            let read = writer.entrenchment_of(req.id(), &actor).await;
            cap_verdict(req.id(), read, cap).map_err(|e| self.epistemic(e, "retracting"))?;
        }
        let ctx = self.context(opts.source);
        let result = writer
            .retract_committed(&ctx, req.id().clone(), req.reason())
            .await;
        self.report(&run_index);
        let report = result.map_err(|e| self.epistemic(e, "retracting"))?;
        Ok(retract_outcome(self.stamp(), req.id().clone(), report))
    }

    /// Records that a belief rests on assumptions.
    pub async fn rests_on(&self, opts: RestsOnOpts) -> Result<RestsOnOutcome, RuntimeError> {
        non_empty_ids("resting", [&opts.resting])?;
        non_empty_ids("assumptions", &opts.assumptions)?;
        let req = RestsOnRequest::new(MemId::new(opts.resting), mem_ids(opts.assumptions))?;
        let writer = MemWriter::without_index(self.store("recording rests_on").await?);
        let ctx = self.context(opts.source);
        let reply = execute_rests_on(&writer, &ctx, req)
            .await
            .map_err(|e| self.epistemic(e, "recording rests_on"))?;
        let (database, actor, run_id) = self.stamp();
        Ok(RestsOnOutcome {
            database,
            actor,
            run_id,
            resting: reply.resting.0,
            assumptions: reply.assumptions.into_iter().map(|m| m.0).collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::GeckoConfig;
    use crate::tests::runtime_at;

    fn id() -> MemId {
        MemId::new("mem/bel/x")
    }

    #[test]
    fn cap_verdict_passes_a_failed_read_through() {
        let read = Err(EpistemicError::Unreachable("down".into()));
        match cap_verdict(&id(), read, Entrenchment::ToolDerived) {
            Err(EpistemicError::Unreachable(_)) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cap_verdict_refuses_an_unreadable_tier() {
        match cap_verdict(&id(), Ok(None), Entrenchment::ToolDerived) {
            Err(EpistemicError::EntrenchmentViolation(m)) => {
                assert!(
                    m.contains("its entrenchment is not readable as this actor"),
                    "{m}"
                )
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn cap_verdict_refuses_above_and_allows_within() {
        let cap = Entrenchment::ToolDerived;
        for above in [Entrenchment::UserStated, Entrenchment::Axiom] {
            assert!(matches!(
                cap_verdict(&id(), Ok(Some(above)), cap),
                Err(EpistemicError::EntrenchmentViolation(_))
            ));
        }
        for within in [
            Entrenchment::ToolDerived,
            Entrenchment::Inferred,
            Entrenchment::Llm,
        ] {
            assert!(
                cap_verdict(&id(), Ok(Some(within)), cap).is_ok(),
                "{within:?}"
            );
        }
    }

    fn stamp() -> (String, String, String) {
        ("d".into(), "system".into(), "r".into())
    }

    #[test]
    fn retract_outcome_keeps_a_failed_radius() {
        let report = RetractReport {
            radius: Err(EpistemicError::Storage("lost".into())),
        };
        let out = retract_outcome(stamp(), id(), report);
        assert_eq!(out.blast_radius, None);
        assert!(out.blast_radius_error.unwrap().contains("lost"));
    }

    #[test]
    fn retract_outcome_serializes_a_null_radius_and_skips_no_error() {
        let failed = retract_outcome(
            stamp(),
            id(),
            RetractReport {
                radius: Err(EpistemicError::Storage("lost".into())),
            },
        );
        let json = serde_json::to_value(&failed).unwrap();
        assert!(json["blast_radius"].is_null() && json.get("blast_radius").is_some());
        assert!(json["blast_radius_error"].is_string());

        let read = retract_outcome(
            stamp(),
            id(),
            RetractReport {
                radius: Ok(vec![MemId::new("mem/bel/y")]),
            },
        );
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            serde_json::json!({
                "database": "d",
                "actor": "system",
                "run_id": "r",
                "id": "mem/bel/x",
                "blast_radius": ["mem/bel/y"],
            })
        );
    }

    #[test]
    fn outcomes_serialize_their_fields() {
        let derive = DeriveOutcome {
            database: "d".into(),
            actor: "system".into(),
            run_id: "r".into(),
            id: "mem/bel/x".into(),
        };
        assert_eq!(
            serde_json::to_value(&derive).unwrap(),
            serde_json::json!({"database": "d", "actor": "system", "run_id": "r", "id": "mem/bel/x"})
        );
        let sup = SupersedeOutcome {
            database: "d".into(),
            actor: "system".into(),
            run_id: "r".into(),
            id: "mem/bel/x".into(),
            mode: SupersedeMode::Correction,
        };
        assert_eq!(serde_json::to_value(&sup).unwrap()["mode"], "correction");
    }

    /// An empty `rests_on` id is refused in the runtime's own wording, naming its field.
    #[tokio::test]
    async fn rests_on_empty_ids_use_the_runtime_wording() {
        let s = runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .mem_session();
        for (resting, assumptions, field) in [
            ("", vec!["b".to_string()], "resting"),
            ("a", vec![String::new()], "assumptions"),
        ] {
            let err = s
                .rests_on(RestsOnOpts {
                    resting: resting.into(),
                    assumptions,
                    source: ProvenanceSource::Manual,
                })
                .await
                .unwrap_err();
            match err {
                RuntimeError::InvalidInput { field: f, message } => {
                    assert_eq!(f, field);
                    assert_eq!(message, format!("{field} must not hold an empty id"));
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// Blank text and empty ids are refused before any connection is tried.
    #[tokio::test]
    async fn blank_text_is_refused() {
        let s = runtime_at("127.0.0.1:1", GeckoConfig::default())
            .database("d")
            .mem_session();
        let err = s
            .remember(RememberOpts {
                text: "  ".into(),
                event_time: None,
                source: ProvenanceSource::Manual,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&err, RuntimeError::InvalidInput { field, .. } if field == "text"),
            "{err:?}"
        );
        let err = s
            .retract(RetractOpts {
                id: String::new(),
                reason: None,
                max_entrenchment: None,
                source: ProvenanceSource::Manual,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&err, RuntimeError::InvalidInput { field, .. } if field == "id"),
            "{err:?}"
        );
        let err = s
            .derive(DeriveOpts {
                text: "t".into(),
                evidence: vec!["a".into(), "a".into()],
                method: DerivationMethod::LlmSynthesis,
                confidence: None,
                valid_from: None,
                valid_to: None,
                source: ProvenanceSource::Manual,
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&err, RuntimeError::InvalidInput { field, .. } if field == "evidence"),
            "{err:?}"
        );
    }
}
