//! The read-only belief views: list, card, provenance and blast-radius preview, each
//! answered as the handle's actor from one read transaction.

use std::num::NonZeroUsize;

use chrono::{DateTime, Utc};
use gecko_engine::db::{GraphHandle, TransactionReader};
use gecko_extension_api::ledger::{Audience, Tier};
use gecko_extension_api::{ActorId, BeliefState, EpistemicError, MemId};
use gecko_ledger::reads::{
    self, BeliefCardView, BeliefPage, BeliefQuery, BlastPreviewView, Cited, ProvenanceBounds,
    ProvenanceView, ReadScope,
};
use serde::{Deserialize, Serialize};

use crate::Database;
use crate::config::ActorName;
use crate::error::RuntimeError;
use crate::ops::{at_most, non_blank};

/// The most beliefs one list page may ask for.
pub const MAX_BELIEF_PAGE: usize = 100;
/// The page size when a list does not ask for one.
pub const DEFAULT_BELIEF_PAGE: usize = reads::DEFAULT_PAGE.get();
/// The deepest provenance walk one call may ask for.
pub const MAX_PROVENANCE_DEPTH: usize = 32;
/// The provenance depth when a call does not ask for one.
pub const DEFAULT_PROVENANCE_DEPTH: usize = 8;
/// The most provenance nodes one call may ask for.
pub const MAX_PROVENANCE_NODES: usize = 500;
/// The provenance node count when a call does not ask for one.
pub const DEFAULT_PROVENANCE_NODES: usize = 100;

/// What to list. Every filter is optional and they combine with AND.
#[derive(Debug, Clone, Default)]
pub struct BeliefListOpts {
    /// The computed state, by all that is recorded now.
    pub state: Option<BeliefState>,
    /// `true`: a contradiction over it has another claim the actor can see.
    pub contested: Option<bool>,
    /// Exactly this tier.
    pub entrenchment: Option<Tier>,
    /// This tier or a higher one.
    pub min_tier: Option<Tier>,
    /// Beliefs with an edge of this relation, which an extension defines.
    pub edge_kind: Option<String>,
    /// Beliefs that cite, directly, an item of this kind that the actor can see.
    pub cites: Option<Cited>,
    /// Whether each row has the messages its belief cites.
    pub messages: bool,
    /// Beliefs this actor owns; visibility still applies.
    pub owner: Option<ActorName>,
    pub visibility: Option<Audience>,
    /// World time: beliefs that held then.
    pub as_of: Option<DateTime<Utc>>,
    /// Recorded time: beliefs as the system knew them then.
    pub known_at: Option<DateTime<Utc>>,
    /// The page size; [`DEFAULT_BELIEF_PAGE`] when absent, at most [`MAX_BELIEF_PAGE`].
    pub limit: Option<NonZeroUsize>,
    /// The `next_cursor` of the previous page.
    pub cursor: Option<String>,
}

/// Whose provenance to walk, and how far.
#[derive(Debug, Clone)]
pub struct ProvenanceOpts {
    pub id: String,
    /// Derivation hops; [`DEFAULT_PROVENANCE_DEPTH`] when absent, at most
    /// [`MAX_PROVENANCE_DEPTH`]; 0 is the belief alone.
    pub max_depth: Option<usize>,
    /// Nodes, counting the belief; [`DEFAULT_PROVENANCE_NODES`] when absent, at most
    /// [`MAX_PROVENANCE_NODES`].
    pub max_nodes: Option<NonZeroUsize>,
}

/// One page of the belief list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefListOutcome {
    pub database: String,
    pub actor: String,
    #[serde(flatten)]
    pub page: BeliefPage,
}

/// One belief and everything linked to it the actor can see.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BeliefCard {
    pub database: String,
    pub actor: String,
    #[serde(flatten)]
    pub card: BeliefCardView,
}

/// Why a belief is believed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProvenanceOutcome {
    pub database: String,
    pub actor: String,
    #[serde(flatten)]
    pub provenance: ProvenanceView,
}

/// What ending a belief would undermine.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BlastRadiusPreview {
    pub database: String,
    pub actor: String,
    #[serde(flatten)]
    pub preview: BlastPreviewView,
}

impl Database {
    /// A reader over one read transaction of this database, which must hold a ledger: a
    /// read of one that does not would answer that it is empty.
    pub(crate) async fn snapshot(&self, doing: &str) -> Result<TransactionReader, RuntimeError> {
        let handle = self
            .inner
            .router(&self.name)
            .graph_handle()
            .await
            .map_err(|e| self.inner.db_error(e, Some(doing)))?;
        self.snapshot_on(handle, doing).await
    }

    /// [`snapshot`](Self::snapshot) over `handle`, for a read that needs the handle too.
    pub(crate) async fn snapshot_on(
        &self,
        handle: GraphHandle,
        doing: &str,
    ) -> Result<TransactionReader, RuntimeError> {
        let reader = TransactionReader::open(handle)
            .await
            .map_err(|e| self.inner.db_error(e, Some(doing)))?;
        gecko_ledger::require_head(&reader)
            .await
            .map_err(|e| self.read_error(e, doing))?;
        Ok(reader)
    }

    pub(crate) fn view_error(&self, err: EpistemicError, doing: &str) -> RuntimeError {
        self.inner.view_error(err, &self.name, doing)
    }

    pub(crate) fn read_error(&self, err: EpistemicError, doing: &str) -> RuntimeError {
        self.inner.graph_error(err, &self.name, doing)
    }

    /// The beliefs visible to this handle's actor that match `opts`, newest first.
    pub async fn belief_list(
        &self,
        opts: BeliefListOpts,
    ) -> Result<BeliefListOutcome, RuntimeError> {
        if let Some(cursor) = &opts.cursor {
            non_blank("cursor", cursor)?;
        }
        let limit = opts.limit.unwrap_or(reads::DEFAULT_PAGE);
        at_most("limit", limit.get(), MAX_BELIEF_PAGE)?;
        let doing = "listing beliefs";
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let query = BeliefQuery {
            state: opts.state,
            contested: opts.contested,
            entrenchment: opts.entrenchment,
            min_tier: opts.min_tier,
            edge_kind: opts.edge_kind,
            cites: opts.cites,
            messages: opts.messages,
            owner: opts.owner.map(|o| ActorId::new(o.as_str())),
            visibility: opts.visibility,
            as_of: opts.as_of,
            known_at: opts.known_at,
            limit,
            cursor: opts.cursor,
        };
        let page = reads::belief_list(&scope, &query)
            .await
            .map_err(|e| self.view_error(e, doing))?;
        Ok(BeliefListOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            page,
        })
    }

    /// The card of belief `id`, as this handle's actor sees it.
    pub async fn belief_card(&self, id: &str) -> Result<BeliefCard, RuntimeError> {
        non_blank("id", id)?;
        let doing = "reading a belief";
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope =
            ReadScope::new(&reader, &actor, Utc::now()).with_key_hints(self.inner.key_hints());
        let card = reads::belief_card(&scope, &MemId::new(id))
            .await
            .map_err(|e| self.view_error(e, doing))?;
        Ok(BeliefCard {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            card,
        })
    }

    /// Why belief `id` is believed, as this handle's actor sees it.
    pub async fn provenance(
        &self,
        opts: ProvenanceOpts,
    ) -> Result<ProvenanceOutcome, RuntimeError> {
        non_blank("id", &opts.id)?;
        let max_depth = opts.max_depth.unwrap_or(DEFAULT_PROVENANCE_DEPTH);
        at_most("max_depth", max_depth, MAX_PROVENANCE_DEPTH)?;
        let max_nodes = opts
            .max_nodes
            .map_or(DEFAULT_PROVENANCE_NODES, NonZeroUsize::get);
        at_most("max_nodes", max_nodes, MAX_PROVENANCE_NODES)?;
        let doing = "reading provenance";
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let bounds = ProvenanceBounds {
            max_depth,
            max_nodes,
        };
        let provenance = reads::provenance(&scope, &MemId::new(&opts.id), bounds)
            .await
            .map_err(|e| self.view_error(e, doing))?;
        Ok(ProvenanceOutcome {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            provenance,
        })
    }

    /// The beliefs that depend on belief `id`, directly or through others, and hold now.
    pub async fn blast_radius_preview(&self, id: &str) -> Result<BlastRadiusPreview, RuntimeError> {
        non_blank("id", id)?;
        let doing = "previewing an ending";
        let reader = self.snapshot(doing).await?;
        let actor = ActorId::new(self.actor.as_str());
        let scope = ReadScope::new(&reader, &actor, Utc::now());
        let preview = reads::blast_radius_preview(&scope, &MemId::new(id))
            .await
            .map_err(|e| self.view_error(e, doing))?;
        Ok(BlastRadiusPreview {
            database: self.name.clone(),
            actor: self.actor.as_str().to_string(),
            preview,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use gecko_ledger::reads::{
        BeliefCardView, BeliefListRow, BeliefPage, BeliefRow, BlastPreviewView, BlastTarget,
        DerivationEdge, NodeKind, Origin, OriginLink, ProvNode, ProvenanceView,
    };
    use serde_json::json;

    use super::*;
    use crate::GeckoConfig;
    use crate::tests::runtime_at;
    use gecko_extension_api::ledger::{Method, Undermined};

    fn db() -> crate::Database {
        runtime_at("127.0.0.1:1", GeckoConfig::default()).database("x")
    }

    fn field_of(err: RuntimeError) -> String {
        match err {
            RuntimeError::InvalidInput { field, .. } => field,
            other => panic!("expected invalid input, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn blank_id_is_refused_before_io() {
        let db = db();
        assert_eq!(field_of(db.belief_card(" ").await.unwrap_err()), "id");
        assert_eq!(
            field_of(db.blast_radius_preview("").await.unwrap_err()),
            "id"
        );
        let opts = ProvenanceOpts {
            id: "  ".into(),
            max_depth: None,
            max_nodes: None,
        };
        assert_eq!(field_of(db.provenance(opts).await.unwrap_err()), "id");
    }

    #[tokio::test]
    async fn blank_cursor_is_refused_before_io() {
        let opts = BeliefListOpts {
            cursor: Some(" ".into()),
            ..BeliefListOpts::default()
        };
        assert_eq!(
            field_of(db().belief_list(opts).await.unwrap_err()),
            "cursor"
        );
    }

    #[tokio::test]
    async fn limit_over_the_page_ceiling_is_refused() {
        let opts = BeliefListOpts {
            limit: NonZeroUsize::new(MAX_BELIEF_PAGE + 1),
            ..BeliefListOpts::default()
        };
        assert_eq!(field_of(db().belief_list(opts).await.unwrap_err()), "limit");
    }

    #[tokio::test]
    async fn provenance_bounds_over_their_ceilings_are_refused() {
        let deep = ProvenanceOpts {
            id: "mem/bel/x".into(),
            max_depth: Some(MAX_PROVENANCE_DEPTH + 1),
            max_nodes: None,
        };
        assert_eq!(
            field_of(db().provenance(deep).await.unwrap_err()),
            "max_depth"
        );
        let wide = ProvenanceOpts {
            id: "mem/bel/x".into(),
            max_depth: None,
            max_nodes: NonZeroUsize::new(MAX_PROVENANCE_NODES + 1),
        };
        assert_eq!(
            field_of(db().provenance(wide).await.unwrap_err()),
            "max_nodes"
        );
    }

    fn at() -> chrono::DateTime<chrono::Utc> {
        "2026-01-02T03:04:05Z".parse().unwrap()
    }

    fn row() -> BeliefListRow {
        BeliefListRow {
            row: BeliefRow {
                id: "mem/bel/1".into(),
                text: Some("t".into()),
                method: Method::HumanAssertion,
                entrenchment: Tier::UserStated,
                confidence: Some(0.5),
                visibility: Audience::Team,
                owners: vec!["a".into()],
                recorded_from: Some(at()),
                state: BeliefState::Asserted,
                holds_now: true,
                contested: false,
            },
            supported: None,
            undermined: Some(Undermined::Expired),
            messages: None,
            other_sources: None,
        }
    }

    fn round_trips<
        T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    >(
        value: &T,
    ) -> serde_json::Value {
        let json = serde_json::to_value(value).unwrap();
        assert_eq!(&serde_json::from_value::<T>(json.clone()).unwrap(), value);
        json
    }

    #[test]
    fn outcomes_serialize_kebab_case() {
        let list = round_trips(&BeliefListOutcome {
            database: "d".into(),
            actor: "a".into(),
            page: BeliefPage {
                beliefs: vec![row()],
                has_more: false,
                next_cursor: None,
            },
        });
        assert_eq!(list["database"], json!("d"));
        assert_eq!(list["beliefs"][0]["state"], json!("asserted"));
        assert_eq!(list["beliefs"][0]["entrenchment"], json!("user-stated"));
        assert_eq!(list["beliefs"][0]["undermined"], json!("expired"));
        assert_eq!(list["beliefs"][0]["visibility"], json!("team"));

        let card = round_trips(&BeliefCard {
            database: "d".into(),
            actor: "a".into(),
            card: BeliefCardView {
                row: row().row,
                supported: row().supported,
                undermined: row().undermined,
                retrieval_provenance: None,
                intervals: vec![],
                ending: None,
                replaces: vec![],
                rests_on: vec![],
                contradictions: vec![],
                domain_edges: vec![],
            },
        });
        assert_eq!(card["actor"], json!("a"));
        assert_eq!(card["id"], json!("mem/bel/1"));
        assert_eq!(card["entrenchment"], json!("user-stated"));

        let prov = round_trips(&ProvenanceOutcome {
            database: "d".into(),
            actor: "a".into(),
            provenance: ProvenanceView {
                root: "mem/bel/1".into(),
                nodes: vec![
                    ProvNode {
                        id: "mem/bel/1".into(),
                        kind: NodeKind::Belief,
                        text: None,
                        state: Some(BeliefState::Superseded),
                        holds_now: Some(false),
                        observation: None,
                    },
                    ProvNode {
                        id: "mem/ep/1".into(),
                        kind: NodeKind::Episode,
                        text: None,
                        state: None,
                        holds_now: None,
                        observation: None,
                    },
                ],
                derivations: vec![DerivationEdge {
                    derived: "mem/bel/1".into(),
                    sources: vec!["mem/ep/1".into()],
                    method: Method::LlmSynthesis,
                    confidence: None,
                }],
                origins: vec![
                    OriginLink {
                        memory: "mem/bel/1".into(),
                        origin: Origin::DocRun { run_id: "r".into() },
                        kind: Some("tool".into()),
                    },
                    OriginLink {
                        memory: "mem/bel/1".into(),
                        origin: Origin::ExternalResource {
                            target_url: "u".into(),
                        },
                        kind: None,
                    },
                ],
                retrievals: vec![],
                truncated: false,
            },
        });
        assert_eq!(prov["nodes"][0]["kind"], json!("belief"));
        assert_eq!(prov["nodes"][0]["state"], json!("superseded"));
        assert_eq!(prov["nodes"][1]["kind"], json!("episode"));
        assert_eq!(prov["derivations"][0]["method"], json!("llm-synthesis"));
        assert_eq!(
            prov["origins"][0]["origin"],
            json!({"type": "doc-run", "run_id": "r"})
        );
        assert_eq!(
            prov["origins"][1]["origin"],
            json!({"type": "external-resource", "target_url": "u"})
        );

        let blast = round_trips(&BlastRadiusPreview {
            database: "d".into(),
            actor: "a".into(),
            preview: BlastPreviewView {
                target: BlastTarget {
                    id: "mem/bel/1".into(),
                    method: Method::ExternalTool,
                    state: BeliefState::Retracted,
                    holds_now: false,
                    entrenchment: Tier::ToolDerived,
                },
                dependents: vec![],
                dependents_total: 0,
                truncated: false,
            },
        });
        assert_eq!(blast["target"]["state"], json!("retracted"));
        assert_eq!(blast["target"]["entrenchment"], json!("tool-derived"));
    }

    #[cfg(feature = "cyber")]
    #[test]
    fn key_hints_come_from_code_without_assembly() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use crate::tests::conn_at;

        let calls = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&calls);
        let rt = crate::GeckoRuntimeBuilder::new(GeckoConfig::default(), conn_at("127.0.0.1:1"))
            .with_extension("edge", move || {
                counted.fetch_add(1, Ordering::SeqCst);
                Box::new(crate::config::EdgeExt)
            })
            .build();
        assert_eq!(calls.load(Ordering::SeqCst), 0, "build() calls no factory");

        let hints = rt.inner.key_hints();
        let has = |relation: &str, role: &str, key: &str| {
            hints
                .iter()
                .any(|h| h.relation == relation && h.role == role && h.key == key)
        };
        assert!(has(
            "technique-detection",
            "detected-technique",
            "attack-id"
        ));
        assert!(has("custom-link", "linked-concept", "concept-id"));
        assert!(
            rt.inner.extensions.get().is_none(),
            "no extension assembled"
        );
        rt.inner.key_hints();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "collected once");
    }
}
