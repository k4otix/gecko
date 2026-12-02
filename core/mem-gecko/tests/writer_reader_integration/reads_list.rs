//! The belief list: visibility for any actor, filters, and keyset paging.

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{
    ActorId, BeliefState, DateTime, DerivationMethod, Entrenchment, EpistemicWriter, MemId,
    SupersedeMode, Visibility,
};
use mem_gecko::reads::{self, BeliefPage, BeliefQuery, ReadScope};
use ulid::Ulid;

use super::support::{Fixture, belief, belief_vis, ctx_at, dt};

const NOW: &str = "2026-06-01T00:00:00Z";

pub(crate) async fn list_as(fx: &Fixture, actor: &str, q: &BeliefQuery) -> BeliefPage {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::belief_list(&scope, q).await.unwrap()
}

pub(crate) fn query(limit: usize) -> BeliefQuery {
    BeliefQuery {
        limit,
        ..BeliefQuery::default()
    }
}

fn ids(page: &BeliefPage) -> Vec<String> {
    page.beliefs.iter().map(|r| r.id.clone()).collect()
}

pub(crate) async fn assert_as(
    w: &mem_gecko::MemWriter,
    owner: &str,
    text: &str,
    vis: Visibility,
) -> MemId {
    let ctx = ctx_at(owner, dt("2026-01-01T00:00:00Z"));
    w.assert_belief(
        &ctx,
        belief_vis(text, owner, 0.5, vis),
        &[],
        DerivationMethod::HumanAssertion,
    )
    .await
    .unwrap()
}

pub(crate) async fn agent_count(fx: &Fixture, actor: &str) -> usize {
    fx.raw_fetch(&format!(
        "match $ag isa agent, has agent-id \"{actor}\"; fetch {{ \"a\": $ag.agent-id }};"
    ))
    .await
    .len()
}

#[tokio::test]
async fn an_owned_team_belief_lists_once() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t = assert_as(&w, "a", "team view", Visibility::Team).await;

    let page = list_as(&fx, "a", &query(10)).await;
    assert_eq!(ids(&page), vec![t.0.clone()]);
    assert!(!page.has_more);

    fx.drop_db().await;
}

#[tokio::test]
async fn a_fresh_actor_lists_team_and_shared_but_not_private() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let _p = assert_as(&w, "a", "private view", Visibility::Private).await;
    let t = assert_as(&w, "a", "team view", Visibility::Team).await;
    let s = assert_as(&w, "a", "shared view", Visibility::Shared).await;

    let mut got = ids(&list_as(&fx, "nobody", &query(10)).await);
    got.sort();
    let mut want = vec![t.0, s.0];
    want.sort();
    assert_eq!(got, want);
    assert_eq!(
        agent_count(&fx, "nobody").await,
        0,
        "a read writes no agent"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn owner_filter_still_enforces_visibility() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let _p = assert_as(&w, "alice", "alice private", Visibility::Private).await;
    let t = assert_as(&w, "alice", "alice team", Visibility::Team).await;
    let _b = assert_as(&w, "bob", "bob team", Visibility::Team).await;

    let q = BeliefQuery {
        owner: Some(ActorId::new("alice")),
        ..query(10)
    };
    assert_eq!(ids(&list_as(&fx, "bob", &q).await), vec![t.0]);

    fx.drop_db().await;
}

#[tokio::test]
async fn filters_state_entrenchment_visibility() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    let old = assert_as(&w, "a", "old", Visibility::Team).await;
    let new = w
        .supersede(
            &ctx,
            old.clone(),
            belief_vis("new", "a", 0.6, Visibility::Team),
            "revised",
            SupersedeMode::WorldChange,
        )
        .await
        .unwrap()
        .id;
    let gone = assert_as(&w, "a", "gone", Visibility::Shared).await;
    w.retract(&ctx, gone.clone(), Some("wrong")).await.unwrap();
    // `assert_belief` takes its tier from the method: an external tool's is `tool-derived`.
    let tool = w
        .assert_belief(
            &ctx,
            belief("tool output", "a", 0.5),
            &[],
            DerivationMethod::ExternalTool,
        )
        .await
        .unwrap();

    let by_state = |state| BeliefQuery {
        state: Some(state),
        ..query(10)
    };
    assert_eq!(
        ids(&list_as(&fx, "a", &by_state(BeliefState::Superseded)).await),
        vec![old.0.clone()]
    );
    assert_eq!(
        ids(&list_as(&fx, "a", &by_state(BeliefState::Retracted)).await),
        vec![gone.0.clone()]
    );
    let mut asserted = ids(&list_as(&fx, "a", &by_state(BeliefState::Asserted)).await);
    asserted.sort();
    let mut want = vec![new.0.clone(), tool.0.clone()];
    want.sort();
    assert_eq!(asserted, want);

    let tools = BeliefQuery {
        entrenchment: Some(Entrenchment::ToolDerived),
        ..query(10)
    };
    assert_eq!(ids(&list_as(&fx, "a", &tools).await), vec![tool.0.clone()]);

    let private = BeliefQuery {
        visibility: Some(Visibility::Private),
        ..query(10)
    };
    assert_eq!(
        ids(&list_as(&fx, "a", &private).await),
        vec![tool.0.clone()]
    );
    let shared = BeliefQuery {
        visibility: Some(Visibility::Shared),
        ..query(10)
    };
    assert_eq!(ids(&list_as(&fx, "a", &shared).await), vec![gone.0.clone()]);

    fx.drop_db().await;
}

#[tokio::test]
async fn paging_is_exact_newest_first() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    for i in 0..7 {
        assert_as(&w, "lister", &format!("team {i}"), Visibility::Team).await;
    }

    let mut seen: Vec<String> = Vec::new();
    let mut sizes = Vec::new();
    let mut more = Vec::new();
    let mut cursor = None;
    loop {
        let q = BeliefQuery {
            cursor: cursor.clone(),
            ..query(3)
        };
        let page = list_as(&fx, "lister", &q).await;
        sizes.push(page.beliefs.len());
        more.push(page.has_more);
        seen.extend(ids(&page));
        if !page.has_more {
            assert_eq!(page.next_cursor, None);
            break;
        }
        assert_eq!(page.next_cursor.as_deref(), seen.last().map(String::as_str));
        cursor = page.next_cursor;
    }
    assert_eq!(sizes, vec![3, 3, 1]);
    assert_eq!(more, vec![true, true, false]);
    let mut desc = seen.clone();
    desc.sort();
    desc.reverse();
    desc.dedup();
    assert_eq!(seen, desc, "strictly newest first, no id twice");

    fx.drop_db().await;
}

#[tokio::test]
async fn a_belief_without_optional_attributes_still_lists() {
    let fx = Fixture::new().await;
    let id = format!("mem/bel/{}", Ulid::generate());
    fx.raw_seed(&format!(
        "insert $ag isa agent, has agent-id \"raw-owner\";
                $b isa belief, has concept-id \"{id}\", has belief-state \"asserted\";
                ownership (owned: $b, owner: $ag), has visibility \"team\";"
    ))
    .await;

    let page = list_as(&fx, "viewer", &query(10)).await;
    assert_eq!(ids(&page), vec![id]);
    let row = &page.beliefs[0];
    assert_eq!(row.text, None);
    assert_eq!(row.confidence, None);
    assert_eq!(row.entrenchment, None);
    assert_eq!(row.visibility, Visibility::Team);
    assert_eq!(row.owners, vec!["raw-owner".to_string()]);

    fx.drop_db().await;
}

#[tokio::test]
async fn recorded_from_is_the_earliest_interval_even_when_closed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    let old = assert_as(&w, "a", "old", Visibility::Team).await;
    w.supersede(
        &ctx,
        old.clone(),
        belief_vis("new", "a", 0.6, Visibility::Team),
        "revised",
        SupersedeMode::WorldChange,
    )
    .await
    .unwrap();

    let rows = fx
        .raw_fetch(&format!(
            "match $b isa belief, has concept-id \"{}\";
                   $v isa belief-validity, links (subject: $b), has recorded-from $rf;
             fetch {{ \"rf\": $rf, \"rt\": $v.recorded-to }};",
            old.0
        ))
        .await;
    assert!(
        rows.iter().all(|r| !r["rt"].is_null()),
        "every interval of the superseded belief is closed: {rows:?}"
    );
    let earliest: DateTime = rows
        .iter()
        .map(|r| {
            let s = r["rf"].as_str().unwrap();
            chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
                .unwrap()
                .and_utc()
        })
        .min()
        .unwrap();

    let q = BeliefQuery {
        state: Some(BeliefState::Superseded),
        ..query(10)
    };
    let page = list_as(&fx, "a", &q).await;
    assert_eq!(page.beliefs[0].recorded_from, earliest);

    fx.drop_db().await;
}
