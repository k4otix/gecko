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

/// A recaller whose index surfaces `ids`, recording its retrievals.
fn recaller(fx: &Fixture, ids: &[&MemId]) -> MemWriter {
    let candidates = ids
        .iter()
        .map(|id| (ConceptId(id.0.clone()), 0.9))
        .collect();
    fx.writer(
        Some(Arc::new(StubEmbedder)),
        Some(StubIndex::with(candidates)),
    )
    .with_retrieval_provenance(true)
}

async fn recall_in(w: &MemWriter, ctx: &RunContext) {
    w.recall(ctx, RecallQuery::now("q"), ContextBudget { max_chunks: 5 })
        .await
        .expect("recall commits");
}

#[tokio::test]
async fn retrievals_follow_n22_trimming() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let seed = ctx_at("agent-1", dt(AT));
    let team = assert_in(&w, &seed, "team fact", "agent-1", Visibility::Team).await;
    let private = assert_in(&w, &seed, "private fact", "agent-1", Visibility::Private).await;

    let run = ctx_at("agent-1", dt(AT));
    let r = recaller(&fx, &[&team, &private]);
    recall_in(&r, &run).await;
    let derived = r
        .assert_belief(
            &run,
            belief_vis("derived", "agent-1", 0.7, Visibility::Team),
            std::slice::from_ref(&team),
            DerivationMethod::LlmSynthesis,
        )
        .await
        .unwrap();

    let own = page_as(&fx, "agent-1", &run).await.unwrap();
    assert_eq!(own.retrievals.items.len(), 1);
    let mine = &own.retrievals.items[0];
    assert!(mine.candidate_count.is_some(), "its owner sees the count");
    let mut both = vec![team.0.clone(), private.0.clone()];
    both.sort();
    assert_eq!(ids(&mine.surfaced, |s| &s.id), both);
    assert_eq!(mine.informed, vec![derived.0.clone()]);
    assert_eq!(mine.method.as_deref(), Some("semantic"));

    let other = page_as(&fx, "agent-2", &run).await.unwrap();
    assert_eq!(
        other.retrievals.items.len(),
        1,
        "seen through the derived belief"
    );
    let theirs = &other.retrievals.items[0];
    assert_eq!(theirs.candidate_count, None);
    assert_eq!(ids(&theirs.surfaced, |s| &s.id), vec![team.0.clone()]);
    assert_eq!(theirs.informed, vec![derived.0]);

    let recall_only = ctx_at("agent-1", dt(AT));
    recall_in(&r, &recall_only).await;
    assert!(page_as(&fx, "agent-2", &recall_only).await.is_none());
    assert_eq!(
        page_as(&fx, "agent-1", &recall_only)
            .await
            .unwrap()
            .retrievals
            .items
            .len(),
        1,
        "its owner sees a retrieval that informed nothing"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn retrievals_sharing_an_event_time_come_newest_first() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let seed = ctx_at("agent-1", dt(AT));
    let first = assert_in(&w, &seed, "first", "agent-1", Visibility::Team).await;
    let second = assert_in(&w, &seed, "second", "agent-1", Visibility::Team).await;
    let run = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId("playbooks/p".into()),
        },
        dt(AT),
    );
    recall_in(&recaller(&fx, &[&first]), &run).await;
    tokio::time::sleep(std::time::Duration::from_millis(3)).await;
    recall_in(&recaller(&fx, &[&second]), &run).await;
    let page = page_as(&fx, "agent-1", &run).await.unwrap();
    let surfaced: Vec<String> = page
        .retrievals
        .items
        .iter()
        .map(|r| r.surfaced[0].id.clone())
        .collect();
    assert_eq!(surfaced, vec![second.0, first.0]);
    assert_eq!(
        page.retrievals.items[0].event_time,
        page.retrievals.items[1].event_time
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_supersession_by_a_private_belief_is_hidden_from_others() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let seed = ctx_at("agent-1", dt(AT));
    let old = assert_in(&w, &seed, "old", "agent-1", Visibility::Team).await;
    let old2 = assert_in(&w, &seed, "old2", "agent-1", Visibility::Team).await;

    let hidden = ctx_at("agent-1", dt("2026-02-02T00:00:00Z"));
    let private_new = w
        .supersede(
            &hidden,
            old,
            belief_vis("new", "agent-1", 0.9, Visibility::Private),
            "revised",
            gecko_extension_api::SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    let own = page_as(&fx, "agent-1", &hidden).await.unwrap();
    assert_eq!(own.superseded.items.len(), 1);
    assert_eq!(own.superseded.items[0].superseded_by, private_new.0);
    assert!(page_as(&fx, "agent-3", &hidden).await.is_none());

    let shown = ctx_at("agent-1", dt("2026-02-03T00:00:00Z"));
    let team_new = w
        .supersede(
            &shown,
            old2.clone(),
            belief_vis("new2", "agent-1", 0.9, Visibility::Team),
            "corrected",
            gecko_extension_api::SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    let page = page_as(&fx, "agent-3", &shown).await.unwrap();
    let s = &page.superseded.items[0];
    assert_eq!(s.superseded.id, old2.0);
    assert_eq!(s.superseded_by, team_new.0);
    assert_eq!(s.reason.as_deref(), Some("corrected"));
    fx.drop_db().await;
}

#[tokio::test]
async fn a_retraction_only_run_shows_its_retraction() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let b = assert_in(
        &w,
        &ctx_at("agent-1", dt(AT)),
        "x",
        "agent-1",
        Visibility::Team,
    )
    .await;
    let run = ctx_at("agent-2", dt("2026-02-02T00:00:00Z"));
    w.retract(&run, b.clone(), Some("wrong")).await.unwrap();
    let page = page_as(&fx, "agent-3", &run).await.unwrap();
    assert!(page.beliefs.items.is_empty());
    let r = &page.retracted.items[0];
    assert_eq!(r.belief.id, b.0);
    assert_eq!(r.reason.as_deref(), Some("wrong"));
    assert_eq!(r.retractor.as_deref(), Some("agent-2"));
    assert_eq!(page.facts.kind.as_deref(), Some("manual"));
    fx.drop_db().await;
}

#[tokio::test]
async fn a_retraction_of_a_hidden_belief_is_not_shown() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let b = assert_in(
        &w,
        &ctx_at("agent-1", dt(AT)),
        "x",
        "agent-1",
        Visibility::Team,
    )
    .await;
    let run = ctx_at("agent-2", dt("2026-02-02T00:00:00Z"));
    w.retract(&run, b.clone(), None).await.unwrap();
    fx.raw_write(&format!(
        "match $b isa belief, has concept-id \"{}\";
               $o isa ownership, links (owned: $b), has visibility $v;
         update $o has visibility \"private\";",
        b.0
    ))
    .await;
    assert!(page_as(&fx, "agent-3", &run).await.is_none());
    assert_eq!(
        page_as(&fx, "agent-1", &run)
            .await
            .unwrap()
            .retracted
            .items
            .len(),
        1,
        "the belief's owner still sees it"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_rests_on_with_only_hidden_assumptions_is_not_shown() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let seed = ctx_at("agent-1", dt(AT));
    let private_ep = observe_in(&w, &seed, "private").await;
    let team = assert_in(&w, &seed, "team", "agent-1", Visibility::Team).await;
    let team2 = assert_in(&w, &seed, "team2", "agent-1", Visibility::Team).await;

    let hidden = ctx_at("agent-1", dt(AT));
    w.rests_on(&hidden, team.clone(), std::slice::from_ref(&private_ep))
        .await
        .unwrap();
    assert!(page_as(&fx, "agent-2", &hidden).await.is_none());
    let own = page_as(&fx, "agent-1", &hidden).await.unwrap();
    let row = &own.rests_on.items[0];
    assert_eq!(row.resting, team.0);
    assert_eq!(row.assumptions, vec![private_ep.0.clone()]);
    assert_eq!(row.declarer.as_deref(), Some("agent-1"));

    let mixed = ctx_at("agent-1", dt(AT));
    w.rests_on(&mixed, team.clone(), &[private_ep, team2.clone()])
        .await
        .unwrap();
    let page = page_as(&fx, "agent-2", &mixed).await.unwrap();
    assert_eq!(page.rests_on.items[0].assumptions, vec![team2.0]);
    fx.drop_db().await;
}

async fn list_as(fx: &Fixture, actor: &str, q: &reads::RunQuery) -> reads::RunPage {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::run_list(&scope, q, FULL).await.unwrap()
}

fn query(limit: usize) -> reads::RunQuery {
    reads::RunQuery {
        limit: std::num::NonZeroUsize::new(limit).unwrap(),
        ..reads::RunQuery::default()
    }
}

fn run_ids(page: &reads::RunPage) -> Vec<String> {
    page.runs.iter().map(|r| r.facts.run_id.clone()).collect()
}

/// Every page of `q`, following `next_cursor`.
async fn walk(fx: &Fixture, actor: &str, mut q: reads::RunQuery) -> Vec<String> {
    let mut out = Vec::new();
    loop {
        let page = list_as(fx, actor, &q).await;
        out.extend(run_ids(&page));
        match page.next_cursor {
            Some(c) => q.cursor = Some(c),
            None => {
                assert!(!page.has_more);
                return out;
            }
        }
    }
}

#[tokio::test]
async fn runs_list_newest_first_with_counts() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let mut runs = Vec::new();
    for n in 1..=3 {
        let run = ctx_at("agent-1", dt(AT));
        for i in 0..n {
            assert_in(&w, &run, &format!("r{n}b{i}"), "agent-1", Visibility::Team).await;
        }
        observe_in(&w, &run, "ep").await;
        runs.push(run);
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    let page = list_as(&fx, "agent-2", &query(25)).await;
    let want: Vec<String> = runs.iter().rev().map(|r| r.run_id.to_string()).collect();
    assert_eq!(run_ids(&page), want);
    assert!(!page.has_more);
    assert_eq!(page.next_cursor, None);
    for row in &page.runs {
        let view = page_with(&fx, "agent-2", &row.facts.run_id, FULL)
            .await
            .unwrap();
        assert_eq!(row.counts.beliefs as usize, view.beliefs.items.len());
        assert_eq!(row.counts.episodes, 0, "the episodes are private");
        assert_eq!(row.facts.actor.as_deref(), Some("agent-1"));
        assert!(row.facts.started_at.is_some());
    }
    assert_eq!(page.runs[0].counts.beliefs, 3);
    fx.drop_db().await;
}

#[tokio::test]
async fn filtered_paging_is_complete_and_skips_unrecorded_runs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let mut by_actor: std::collections::HashMap<&str, Vec<String>> = Default::default();
    let mut tools = Vec::new();
    for i in 0..7 {
        let actor = if i % 2 == 0 { "agent-1" } else { "agent-2" };
        let source = if i % 3 == 0 {
            ProvenanceSource::Tool {
                name: "remember".into(),
            }
        } else {
            ProvenanceSource::Manual
        };
        let is_tool = matches!(source, ProvenanceSource::Tool { .. });
        let run = RunContext::new(ActorId::new(actor), source, dt(AT));
        assert_in(&w, &run, &format!("b{i}"), actor, Visibility::Team).await;
        by_actor
            .entry(actor)
            .or_default()
            .push(run.run_id.to_string());
        if is_tool {
            tools.push(run.run_id.to_string());
        }
    }
    // A run as written before the run facts: a tool run with every fact removed.
    let unrecorded = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::Tool {
            name: "remember".into(),
        },
        dt(AT),
    );
    assert_in(&w, &unrecorded, "old run", "agent-1", Visibility::Team).await;
    fx.raw_write(&format!(
        "match $r isa doc-run, has run-id \"{}\", has run-actor $a, has run-kind $k,
                 has run-tool $t;
         delete has $a of $r; has $k of $r; has $t of $r;",
        unrecorded.run_id
    ))
    .await;
    let desc_of = |v: &Vec<String>| desc(v.clone());

    let mut q = query(2);
    q.actor = Some(ActorId::new("agent-1"));
    assert_eq!(walk(&fx, "reader", q).await, desc_of(&by_actor["agent-1"]));
    let mut q = query(2);
    q.kind = Some("tool".into());
    assert_eq!(walk(&fx, "reader", q).await, desc_of(&tools));
    let mut q = query(2);
    q.concept_id = Some("playbooks/none".into());
    assert!(walk(&fx, "reader", q).await.is_empty());

    let all = walk(&fx, "reader", query(3)).await;
    assert_eq!(all.len(), 8, "every run once: {all:?}");
    assert!(all.contains(&unrecorded.run_id.to_string()));
    let page = list_as(&fx, "reader", &query(25)).await;
    let old = page
        .runs
        .iter()
        .find(|r| r.facts.run_id == unrecorded.run_id.to_string())
        .unwrap();
    assert_eq!(
        (old.facts.actor.as_deref(), old.facts.kind.as_deref()),
        (None, None)
    );
    assert!(old.facts.tools.is_empty(), "{:?}", old.facts.tools);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_non_ulid_run_id_lists_first_with_no_started_at() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let b = assert_in(
        &w,
        &ctx_at("agent-1", dt(AT)),
        "x",
        "agent-1",
        Visibility::Team,
    )
    .await;
    fx.raw_write(&format!(
        "match $b isa belief, has concept-id \"{}\";
         insert $r isa doc-run, has run-id \"legacy-run\";
                source-link (memory: $b, origin: $r);",
        b.0
    ))
    .await;
    let page = list_as(&fx, "agent-1", &query(25)).await;
    assert_eq!(page.runs[0].facts.run_id, "legacy-run");
    assert_eq!(page.runs[0].facts.started_at, None);
    assert_eq!(page.runs.len(), 2);
    fx.drop_db().await;
}

#[tokio::test]
async fn hidden_runs_are_not_listed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let run = ctx_at("agent-1", dt(AT));
    assert_in(&w, &run, "secret", "agent-1", Visibility::Private).await;
    assert!(list_as(&fx, "agent-2", &query(25)).await.runs.is_empty());
    assert_eq!(
        run_ids(&list_as(&fx, "agent-1", &query(25)).await),
        vec![run.run_id.to_string()]
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn paging_scans_past_a_batch_of_hidden_runs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let shown = ctx_at("agent-1", dt(AT));
    assert_in(&w, &shown, "team", "agent-1", Visibility::Team).await;
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    for i in 0..101 {
        let hidden = ctx_at("agent-1", dt(AT));
        assert_in(
            &w,
            &hidden,
            &format!("p{i}"),
            "agent-1",
            Visibility::Private,
        )
        .await;
    }
    let page = list_as(&fx, "agent-2", &query(1)).await;
    assert_eq!(run_ids(&page), vec![shown.run_id.to_string()]);
    assert!(!page.has_more);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_scan_stops_after_its_batches_with_a_cursor_past_them() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let shown = ctx_at("agent-1", dt(AT));
    assert_in(&w, &shown, "team", "agent-1", Visibility::Team).await;
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    let mut hidden = Vec::new();
    for i in 0..5 {
        let run = ctx_at("agent-1", dt(AT));
        assert_in(&w, &run, &format!("p{i}"), "agent-1", Visibility::Private).await;
        hidden.push(run.run_id.to_string());
    }
    let hidden = desc(hidden);
    let bounds = reads::ScanBounds {
        batch: 2,
        max_batches: 2,
    };
    let list = |q: reads::RunQuery| {
        let fx = &fx;
        async move {
            let handle = fx.shared.lock().await.graph_handle().await.unwrap();
            let reader = TransactionReader::open(handle).await.unwrap();
            let actor = ActorId::new("agent-2");
            let scope = ReadScope::new(&reader, &actor, dt(NOW));
            reads::run_list_within(&scope, &q, FULL, bounds)
                .await
                .unwrap()
        }
    };

    let first = list(query(1)).await;
    assert!(
        first.runs.is_empty(),
        "four hidden runs scanned, none shown"
    );
    assert!(first.has_more);
    assert_eq!(first.next_cursor.as_deref(), Some(hidden[3].as_str()));
    let mut q = query(1);
    q.cursor = first.next_cursor;
    let second = list(q).await;
    assert_eq!(run_ids(&second), vec![shown.run_id.to_string()]);
    assert!(!second.has_more);
    fx.drop_db().await;
}

#[tokio::test]
async fn a_superseded_item_that_is_not_a_belief_is_not_listed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let seed = ctx_at("agent-1", dt(AT));
    let episode = observe_in(&w, &seed, "an episode").await;
    let run = ctx_at("agent-1", dt(AT));
    let b = assert_in(&w, &run, "replaces an episode", "agent-1", Visibility::Team).await;
    fx.raw_write(&format!(
        "match $n isa belief, has concept-id \"{}\";
               $e isa episode, has concept-id \"{}\";
         insert supersession (superseding: $n, superseded: $e),
                  has created-at 2026-02-02T00:00:00;",
        b.0, episode.0
    ))
    .await;
    let page = page_as(&fx, "agent-1", &run).await.expect("the page opens");
    assert!(page.superseded.items.is_empty(), "{:?}", page.superseded);
    let listed = list_as(&fx, "agent-1", &query(25)).await;
    let row = listed
        .runs
        .iter()
        .find(|r| r.facts.run_id == run.run_id.to_string())
        .unwrap();
    assert_eq!(row.counts.superseded, 0);
    fx.drop_db().await;
}

/// Runs in `pattern` order, oldest first: `V` a run with a team belief, `H` one with
/// only a private belief. Their ids, newest first, each with whether it is visible to
/// another reader.
async fn seed_runs(fx: &Fixture, pattern: &str) -> Vec<(String, bool)> {
    let w = fx.writer(None, None);
    let mut out = Vec::new();
    for (i, c) in pattern.chars().enumerate() {
        let run = ctx_at("agent-1", dt(AT));
        let vis = if c == 'V' {
            Visibility::Team
        } else {
            Visibility::Private
        };
        assert_in(&w, &run, &format!("r{i}"), "agent-1", vis).await;
        out.push((run.run_id.to_string(), c == 'V'));
        // Ids minted in one millisecond do not sort by mint order.
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    out.reverse();
    out
}

/// Every page of a bounded list as `agent-2`, as run ids per page.
async fn bounded_pages(fx: &Fixture, limit: usize, bounds: reads::ScanBounds) -> Vec<Vec<String>> {
    let mut q = query(limit);
    let mut pages = Vec::new();
    loop {
        let handle = fx.shared.lock().await.graph_handle().await.unwrap();
        let reader = TransactionReader::open(handle).await.unwrap();
        let actor = ActorId::new("agent-2");
        let scope = ReadScope::new(&reader, &actor, dt(NOW));
        let page = reads::run_list_within(&scope, &q, FULL, bounds)
            .await
            .unwrap();
        pages.push(run_ids(&page));
        match page.next_cursor {
            Some(c) => q.cursor = Some(c),
            None => {
                assert!(!page.has_more);
                return pages;
            }
        }
    }
}

fn visible(runs: &[(String, bool)]) -> Vec<String> {
    runs.iter()
        .filter(|(_, v)| *v)
        .map(|(id, _)| id.clone())
        .collect()
}

#[tokio::test]
async fn a_page_filled_on_the_last_allowed_batch_resumes_without_a_gap() {
    let fx = Fixture::new().await;
    // Newest first: H H V V V. Batches of two, two per page, two rows a page: the
    // first page fills exactly on its last batch.
    let runs = seed_runs(&fx, "VVVHH").await;
    let bounds = reads::ScanBounds {
        batch: 2,
        max_batches: 2,
    };
    let pages = bounded_pages(&fx, 2, bounds).await;
    let want = visible(&runs);
    assert_eq!(pages[0], want[..2].to_vec(), "{pages:?}");
    assert_eq!(
        pages.concat(),
        want,
        "every visible run once, in order: {pages:?}"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_bound_stop_between_visible_runs_loses_none() {
    let fx = Fixture::new().await;
    // Newest first: V H V H H V. Batches of two, two per page, three rows a page: the
    // first page stops at its bound with visible runs on both sides of the cut.
    let runs = seed_runs(&fx, "VHHVHV").await;
    let bounds = reads::ScanBounds {
        batch: 2,
        max_batches: 2,
    };
    let pages = bounded_pages(&fx, 3, bounds).await;
    let want = visible(&runs);
    assert_eq!(pages[0], want[..2].to_vec(), "{pages:?}");
    assert_eq!(pages.concat(), want, "{pages:?}");
    fx.drop_db().await;
}

#[tokio::test]
async fn a_run_seen_only_through_a_retraction_or_rests_on_is_listed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let seed = ctx_at("agent-1", dt(AT));
    let team = assert_in(&w, &seed, "team", "agent-1", Visibility::Team).await;
    let team2 = assert_in(&w, &seed, "team2", "agent-1", Visibility::Team).await;
    let rests = ctx_at("agent-1", dt(AT));
    w.rests_on(&rests, team.clone(), std::slice::from_ref(&team2))
        .await
        .unwrap();
    let retract = ctx_at("agent-1", dt("2026-02-02T00:00:00Z"));
    w.retract(&retract, team2, None).await.unwrap();
    let page = list_as(&fx, "agent-2", &query(25)).await;
    let counts = |run: &RunContext| {
        page.runs
            .iter()
            .find(|r| r.facts.run_id == run.run_id.to_string())
            .unwrap_or_else(|| panic!("{} listed", run.run_id))
            .counts
            .clone()
    };
    let r = counts(&rests);
    assert_eq!((r.rests_on, r.beliefs, r.retracted), (1, 0, 0));
    let r = counts(&retract);
    assert_eq!((r.retracted, r.beliefs, r.rests_on), (1, 0, 0));
    fx.drop_db().await;
}
