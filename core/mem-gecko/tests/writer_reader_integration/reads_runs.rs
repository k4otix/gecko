//! Run pages and the run list: what a run wrote, each section filtered by
//! visibility, and a run the reader cannot see answering as a missing one.

use std::sync::Arc;

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{
    ActorId, ConceptId, ContextBudget, DerivationMethod, EpisodeDraft, EpistemicReader,
    EpistemicWriter, MemId, ProvenanceSource, RecallQuery, RunContext, RunId, Visibility,
};
use mem_gecko::MemWriter;
use mem_gecko::reads::{self, ConceptStatus, ReadScope, RunSchema, RunView};

use super::support::{Fixture, StubEmbedder, StubIndex, belief_vis, ctx_at, dt};

pub(crate) const NOW: &str = "2026-06-01T00:00:00Z";
pub(crate) const AT: &str = "2026-02-01T00:00:00Z";
pub(crate) const FULL: RunSchema = RunSchema {
    facts: true,
    retired_at: true,
};

pub(crate) async fn page_with(
    fx: &Fixture,
    actor: &str,
    run: &str,
    schema: RunSchema,
) -> Option<RunView> {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::run_page(&scope, run, schema).await.unwrap()
}

pub(crate) async fn page_as(fx: &Fixture, actor: &str, ctx: &RunContext) -> Option<RunView> {
    page_with(fx, actor, &ctx.run_id.to_string(), FULL).await
}

pub(crate) async fn assert_in(
    w: &MemWriter,
    ctx: &RunContext,
    text: &str,
    owner: &str,
    vis: Visibility,
) -> MemId {
    w.assert_belief(
        ctx,
        belief_vis(text, owner, 0.8, vis),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .expect("assert commits")
}

pub(crate) async fn observe_in(w: &MemWriter, ctx: &RunContext, text: &str) -> MemId {
    w.observe(
        ctx,
        EpisodeDraft {
            text: text.into(),
            event_time: dt(AT),
            ingest_time: dt(AT),
        },
    )
    .await
    .expect("observe commits")
}

fn ids<T>(items: &[T], id: impl Fn(&T) -> &str) -> Vec<String> {
    items.iter().map(|i| id(i).to_string()).collect()
}

fn desc(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v.reverse();
    v
}

#[tokio::test]
async fn a_run_page_shows_its_beliefs_episodes_and_contradictions() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let run = ctx_at("agent-1", dt(AT));
    let ep = observe_in(&w, &run, "seen").await;
    let b1 = assert_in(&w, &run, "one", "agent-1", Visibility::Team).await;
    let b2 = assert_in(&w, &run, "two", "agent-1", Visibility::Team).await;
    let anomaly = w.contest(&run, &[b1.clone(), b2.clone()]).await.unwrap();
    let recaller = fx
        .writer(
            Some(Arc::new(StubEmbedder)),
            Some(StubIndex::with(vec![(ConceptId(b1.0.clone()), 0.9)])),
        )
        .with_retrieval_provenance(true);
    recaller
        .recall(
            &run,
            RecallQuery::now("one"),
            ContextBudget { max_chunks: 5 },
        )
        .await
        .unwrap();

    let page = page_as(&fx, "agent-1", &run)
        .await
        .expect("the run is visible");
    assert_eq!(page.facts.run_id, run.run_id.to_string());
    assert_eq!(
        page.facts.started_at.map(|t| t.timestamp_millis()),
        Some(i64::try_from(run.run_id.0.timestamp_ms()).unwrap())
    );
    assert_eq!(page.facts.actor.as_deref(), Some("agent-1"));
    assert_eq!(page.facts.kind.as_deref(), Some("manual"));
    assert_eq!(page.concept, None);
    let beliefs = ids(&page.beliefs.items, |b| &b.row.id);
    assert_eq!(beliefs, desc(vec![b1.0.clone(), b2.0.clone()]));
    assert!(page.beliefs.items.iter().all(|b| b.domain_edges.is_empty()));
    assert_eq!(
        ids(&page.episodes.items, |e| &e.id),
        vec![ep.0.clone()],
        "a retrieval-event is not listed as an episode"
    );
    assert_eq!(page.episodes.items[0].title.as_deref(), Some("seen"));
    assert_eq!(page.contradictions.items.len(), 1);
    let c = &page.contradictions.items[0];
    assert_eq!(c.anomaly, anomaly.0);
    assert_eq!(c.claims, {
        let mut v = vec![b1.0.clone(), b2.0.clone()];
        v.sort();
        v
    });
    assert!(c.created_at.is_some());
    assert!(!page.beliefs.has_more);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_fresh_actor_sees_a_run_through_a_team_belief() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let run = ctx_at("agent-1", dt(AT));
    let team = assert_in(&w, &run, "shared fact", "agent-1", Visibility::Team).await;
    observe_in(&w, &run, "private note").await;
    let page = page_as(&fx, "fresh-actor", &run)
        .await
        .expect("a team belief makes the run visible");
    assert_eq!(ids(&page.beliefs.items, |b| &b.row.id), vec![team.0]);
    assert!(
        page.episodes.items.is_empty(),
        "the private episode is hidden"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_contradiction_needs_two_visible_claims() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let seed = ctx_at("agent-1", dt(AT));
    let private = assert_in(&w, &seed, "mine", "agent-1", Visibility::Private).await;
    let t1 = assert_in(&w, &seed, "t1", "agent-1", Visibility::Team).await;
    let t2 = assert_in(&w, &seed, "t2", "agent-1", Visibility::Team).await;

    let one_visible = ctx_at("agent-1", dt(AT));
    w.contest(&one_visible, &[private.clone(), t1.clone()])
        .await
        .unwrap();
    assert!(
        page_as(&fx, "agent-2", &one_visible).await.is_none(),
        "one visible claim shows nothing, and the run had nothing else"
    );
    let own = page_as(&fx, "agent-1", &one_visible).await.unwrap();
    assert_eq!(own.contradictions.items.len(), 1, "its author sees both");

    let two_visible = ctx_at("agent-1", dt(AT));
    w.contest(&two_visible, &[private, t1.clone(), t2.clone()])
        .await
        .unwrap();
    let page = page_as(&fx, "agent-2", &two_visible).await.unwrap();
    let mut want = vec![t1.0, t2.0];
    want.sort();
    assert_eq!(page.contradictions.items[0].claims, want);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_run_with_only_hidden_items_is_none() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let run = ctx_at("agent-1", dt(AT));
    assert_in(&w, &run, "secret", "agent-1", Visibility::Private).await;
    observe_in(&w, &run, "secret episode").await;
    assert!(page_as(&fx, "agent-2", &run).await.is_none());
    assert!(page_as(&fx, "agent-1", &run).await.is_some());
    fx.drop_db().await;
}

#[tokio::test]
async fn an_unknown_run_is_none() {
    let fx = Fixture::new().await;
    assert!(
        page_with(&fx, "agent-1", &RunId::new().to_string(), FULL)
            .await
            .is_none()
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn concept_status_is_live_retired_or_missing() {
    let fx = Fixture::new().await;
    fx.raw_write(
        "insert $l isa concept, has concept-id \"kb/live\", has title \"Live\";
                $r isa concept, has concept-id \"kb/retired\", has retired-at 2026-01-01T00:00:00;",
    )
    .await;
    let w = fx.writer(None, None);
    let run_on = |concept: &str| {
        RunContext::new(
            ActorId::new("agent-1"),
            ProvenanceSource::ExecutableDoc {
                concept_id: ConceptId(concept.into()),
            },
            dt(AT),
        )
    };
    let mut runs = Vec::new();
    for concept in ["kb/live", "kb/retired", "kb/gone"] {
        let run = run_on(concept);
        assert_in(&w, &run, concept, "agent-1", Visibility::Team).await;
        runs.push(run);
    }
    let status = |v: &RunView| v.concept.as_ref().map(|c| c.status);
    let live = page_as(&fx, "agent-1", &runs[0]).await.unwrap();
    assert_eq!(status(&live), Some(ConceptStatus::Live));
    assert_eq!(live.concept.unwrap().title.as_deref(), Some("Live"));
    let retired = page_as(&fx, "agent-1", &runs[1]).await.unwrap();
    assert_eq!(status(&retired), Some(ConceptStatus::Retired));
    assert!(retired.concept.unwrap().retired_at.is_some());
    let gone = page_as(&fx, "agent-1", &runs[2]).await.unwrap();
    assert_eq!(status(&gone), Some(ConceptStatus::Missing));
    let no_retired_at = page_with(
        &fx,
        "agent-1",
        &runs[1].run_id.to_string(),
        RunSchema {
            facts: true,
            retired_at: false,
        },
    )
    .await
    .unwrap();
    let c = no_retired_at.concept.unwrap();
    assert_eq!((c.status, c.retired_at), (ConceptStatus::Live, None));
    fx.drop_db().await;
}

#[tokio::test]
async fn a_section_caps_at_100_with_has_more() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let run = ctx_at("agent-1", dt(AT));
    for i in 0..101 {
        assert_in(&w, &run, &format!("b{i}"), "agent-1", Visibility::Team).await;
    }
    let page = page_as(&fx, "agent-1", &run).await.unwrap();
    assert_eq!(page.beliefs.items.len(), 100);
    assert!(page.beliefs.has_more);
    let listed = ids(&page.beliefs.items, |b| &b.row.id);
    assert_eq!(listed, desc(listed.clone()), "newest id first");
    fx.drop_db().await;
}
