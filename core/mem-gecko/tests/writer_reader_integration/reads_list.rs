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
        limit: std::num::NonZeroUsize::new(limit).expect("a positive limit"),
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
    assert_eq!(page.beliefs[0].recorded_from, Some(earliest));

    fx.drop_db().await;
}

fn team_window(
    text: &str,
    owner: &str,
    from: &str,
    to: Option<&str>,
) -> gecko_extension_api::BeliefDraft {
    gecko_extension_api::BeliefDraft {
        valid_from: Some(dt(from)),
        valid_to: to.map(dt),
        ..belief_vis(text, owner, 0.5, Visibility::Team)
    }
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

#[tokio::test]
async fn time_filters_follow_recall_routing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    let hm = DerivationMethod::HumanAssertion;
    let x = w
        .assert_belief(
            &ctx,
            team_window("x", "a", "2020-01-01T00:00:00Z", None),
            &[],
            hm,
        )
        .await
        .unwrap();
    let z = w
        .assert_belief(
            &ctx,
            team_window(
                "z",
                "a",
                "2020-01-01T00:00:00Z",
                Some("2021-01-01T00:00:00Z"),
            ),
            &[],
            hm,
        )
        .await
        .unwrap();
    let k1 = chrono::Utc::now();
    let y = w
        .supersede(
            &ctx,
            x.clone(),
            belief_vis("y", "a", 0.6, Visibility::Team),
            "corrected",
            SupersedeMode::Correction,
        )
        .await
        .unwrap()
        .id;

    let at = |as_of: Option<&str>, known_at: Option<DateTime>| BeliefQuery {
        as_of: as_of.map(dt),
        known_at,
        ..query(10)
    };
    assert_eq!(
        sorted(ids(&list_as(&fx, "a", &at(None, None)).await)),
        sorted(vec![x.0.clone(), y.0.clone(), z.0.clone()]),
        "no time: every belief"
    );
    assert_eq!(
        sorted(ids(&list_as(
            &fx,
            "a",
            &at(Some("2020-06-01T00:00:00Z"), None)
        )
        .await)),
        sorted(vec![y.0.clone(), z.0.clone()]),
        "as_of alone: held then, by current knowledge"
    );
    assert_eq!(
        ids(&list_as(&fx, "a", &at(None, Some(k1))).await),
        vec![x.0.clone()],
        "known_at alone: as known then about then"
    );
    assert_eq!(
        sorted(ids(&list_as(
            &fx,
            "a",
            &at(Some("2020-06-01T00:00:00Z"), Some(k1))
        )
        .await)),
        sorted(vec![x.0.clone(), z.0.clone()]),
        "both: as_of as recorded at known_at"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn contested_needs_a_visible_peer() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t1 = assert_as(&w, "a", "t1", Visibility::Team).await;
    let t2 = assert_as(&w, "a", "t2", Visibility::Team).await;
    let t3 = assert_as(&w, "a", "t3", Visibility::Team).await;
    let t4 = assert_as(&w, "a", "t4", Visibility::Team).await;
    let p = assert_as(&w, "b", "b private", Visibility::Private).await;
    let bctx = ctx_at("b", dt("2026-01-01T00:00:00Z"));
    w.contest(&bctx, &[t1.clone(), t2.clone()]).await.unwrap();
    w.contest(&bctx, &[t1.clone(), t4.clone()]).await.unwrap();
    w.contest(&bctx, &[t3.clone(), p.clone()]).await.unwrap();

    let row = |page: &BeliefPage, id: &MemId| {
        page.beliefs
            .iter()
            .find(|r| r.id == id.0)
            .map(|r| r.contested)
            .unwrap()
    };
    let as_a = list_as(&fx, "a", &query(10)).await;
    assert!(row(&as_a, &t1), "a sees t1's peers");
    assert!(!row(&as_a, &t3), "t3's only peer is b's private belief");
    let as_b = list_as(&fx, "b", &query(10)).await;
    assert!(row(&as_b, &t3), "b sees its own peer");

    let contested = BeliefQuery {
        contested: Some(true),
        ..query(10)
    };
    assert_eq!(
        ids(&list_as(&fx, "a", &contested).await).len(),
        3,
        "t1, t2, t4 each once, though t1 is in two contradictions"
    );
    assert_eq!(
        sorted(ids(&list_as(&fx, "a", &contested).await)),
        sorted(vec![t1.0.clone(), t2.0.clone(), t4.0.clone()])
    );
    let quiet = BeliefQuery {
        contested: Some(false),
        ..query(10)
    };
    assert_eq!(ids(&list_as(&fx, "a", &quiet).await), vec![t3.0.clone()]);

    fx.drop_db().await;
}

#[tokio::test]
async fn as_of_contested_ignores_later_contradictions() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t5 = assert_as(&w, "a", "t5", Visibility::Team).await;
    let t6 = assert_as(&w, "a", "t6", Visibility::Team).await;
    let before = chrono::Utc::now();
    let actx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    w.contest(&actx, &[t5.clone(), t6.clone()]).await.unwrap();
    let after = chrono::Utc::now();

    let contested_at = |known_at: Option<DateTime>| BeliefQuery {
        contested: Some(true),
        known_at,
        ..query(10)
    };
    assert_eq!(
        sorted(ids(&list_as(&fx, "a", &contested_at(None)).await)),
        sorted(vec![t5.0.clone(), t6.0.clone()]),
        "present-state counts every contradiction"
    );
    assert_eq!(
        ids(&list_as(&fx, "a", &contested_at(Some(before))).await),
        Vec::<String>::new(),
        "a contradiction recorded later does not count"
    );
    assert_eq!(
        sorted(ids(&list_as(&fx, "a", &contested_at(Some(after))).await)),
        sorted(vec![t5.0.clone(), t6.0.clone()]),
        "a contradiction recorded earlier counts"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn list_without_a_time_includes_retracted_beliefs() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let kept = assert_as(&w, "a", "kept", Visibility::Team).await;
    let gone = assert_as(&w, "a", "gone", Visibility::Team).await;
    let expired = w
        .assert_belief(
            &ctx_at("a", dt("2026-01-01T00:00:00Z")),
            team_window(
                "expired",
                "a",
                "2020-01-01T00:00:00Z",
                Some("2021-01-01T00:00:00Z"),
            ),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.retract(&ctx_at("a", dt("2026-01-02T00:00:00Z")), gone.clone(), None)
        .await
        .unwrap();

    assert_eq!(
        sorted(ids(&list_as(&fx, "a", &query(10)).await)),
        sorted(vec![kept.0.clone(), gone.0.clone(), expired.0.clone()]),
        "no time: retracted and expired beliefs are listed"
    );
    let at_now = BeliefQuery {
        as_of: Some(dt(NOW)),
        ..query(10)
    };
    assert_eq!(
        ids(&list_as(&fx, "a", &at_now).await),
        vec![kept.0.clone()],
        "a time filter drops them"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn list_known_at_with_contested_filters_by_the_recorded_time() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let a = assert_as(&w, "a", "a1", Visibility::Team).await;
    let b = assert_as(&w, "a", "a2", Visibility::Team).await;
    let before = chrono::Utc::now();
    w.contest(
        &ctx_at("a", dt("2026-01-01T00:00:00Z")),
        &[a.clone(), b.clone()],
    )
    .await
    .unwrap();
    let after = chrono::Utc::now();

    let contested_known = |as_of: Option<&str>, known_at: DateTime| BeliefQuery {
        contested: Some(true),
        as_of: as_of.map(dt),
        known_at: Some(known_at),
        ..query(10)
    };
    assert!(
        ids(&list_as(&fx, "a", &contested_known(None, before)).await).is_empty(),
        "a contradiction recorded after known_at does not count"
    );
    assert_eq!(
        sorted(ids(&list_as(&fx, "a", &contested_known(None, after)).await)),
        sorted(vec![a.0.clone(), b.0.clone()]),
        "a contradiction recorded before known_at counts"
    );
    assert_eq!(
        sorted(ids(&list_as(
            &fx,
            "a",
            &contested_known(Some("2026-01-01T00:00:00Z"), after)
        )
        .await)),
        sorted(vec![a.0.clone(), b.0.clone()]),
        "with as_of too"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn a_huge_limit_lists_everything_without_overflow() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t = assert_as(&w, "a", "t", Visibility::Team).await;
    let q = BeliefQuery {
        limit: std::num::NonZeroUsize::MAX,
        ..BeliefQuery::default()
    };
    let page = list_as(&fx, "a", &q).await;
    assert_eq!(ids(&page), vec![t.0.clone()]);
    assert!(!page.has_more);
    assert_eq!(page.next_cursor, None);
    fx.drop_db().await;
}

#[tokio::test]
async fn recorded_from_is_the_earliest_of_several_intervals() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let ctx = ctx_at("a", dt("2026-01-01T00:00:00Z"));
    let old = assert_as(&w, "a", "old", Visibility::Team).await;
    let later = gecko_extension_api::BeliefDraft {
        valid_from: Some(dt("2026-03-01T00:00:00Z")),
        ..belief_vis("new", "a", 0.6, Visibility::Team)
    };
    w.supersede(
        &ctx,
        old.clone(),
        later,
        "changed",
        SupersedeMode::WorldChange,
    )
    .await
    .unwrap();

    let rows = fx
        .raw_fetch(&format!(
            "match $b isa belief, has concept-id \"{}\";
                   $v isa belief-validity, links (subject: $b), has recorded-from $rf;
             fetch {{ \"rf\": $rf }};",
            old.0
        ))
        .await;
    let stamps: Vec<DateTime> = rows
        .iter()
        .map(|r| {
            let s = r["rf"].as_str().unwrap();
            chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
                .unwrap()
                .and_utc()
        })
        .collect();
    assert!(stamps.len() > 1, "the truncation added a row: {rows:?}");
    let earliest = *stamps.iter().min().unwrap();
    assert!(
        stamps.iter().any(|s| *s != earliest),
        "the rows differ: {stamps:?}"
    );

    let q = BeliefQuery {
        state: Some(BeliefState::Superseded),
        ..query(10)
    };
    assert_eq!(
        list_as(&fx, "a", &q).await.beliefs[0].recorded_from,
        Some(earliest)
    );
    fx.drop_db().await;
}
