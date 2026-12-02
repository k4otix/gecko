//! Provenance: a DAG walked over derivations, pruned at hidden nodes, bounded, with
//! origins and trimmed retrieval context.

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{ActorId, DerivationMethod, EpistemicWriter, MemId, Visibility};
use mem_gecko::reads::{self, NodeKind, Origin, ProvenanceBounds, ProvenanceView, ReadScope};

use super::reads_card::{concept, episode};
use super::reads_list::{agent_count, assert_as};
use super::support::{Fixture, belief_vis, ctx_at, dt};

const NOW: &str = "2026-06-01T00:00:00Z";

async fn prov_as(
    fx: &Fixture,
    actor: &str,
    id: &str,
    bounds: ProvenanceBounds,
) -> Option<ProvenanceView> {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::provenance(&scope, id, bounds).await.unwrap()
}

fn wide() -> ProvenanceBounds {
    ProvenanceBounds {
        max_depth: 8,
        max_nodes: 100,
    }
}

async fn derive(
    w: &mem_gecko::MemWriter,
    owner: &str,
    text: &str,
    vis: Visibility,
    sources: &[MemId],
) -> MemId {
    w.assert_belief(
        &ctx_at(owner, dt("2026-01-01T00:00:00Z")),
        belief_vis(text, owner, 0.6, vis),
        sources,
        DerivationMethod::LlmSynthesis,
    )
    .await
    .unwrap()
}

fn node_ids(view: &ProvenanceView) -> Vec<String> {
    let mut ids: Vec<_> = view.nodes.iter().map(|n| n.id.clone()).collect();
    ids.sort();
    ids
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

#[tokio::test]
async fn the_walk_stops_at_a_hidden_node() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t = assert_as(&w, "a", "t", Visibility::Team).await;
    let p = derive(&w, "b", "p", Visibility::Private, std::slice::from_ref(&t)).await;
    let b = derive(&w, "b", "b", Visibility::Team, std::slice::from_ref(&p)).await;

    let view = prov_as(&fx, "a", &b.0, wide()).await.unwrap();
    assert_eq!(node_ids(&view), vec![b.0.clone()]);
    assert_eq!(view.derivations.len(), 1);
    assert_eq!(view.derivations[0].derived, b.0);
    assert!(
        view.derivations[0].sources.is_empty(),
        "the hidden source is not named"
    );
    assert!(!view.truncated);

    let as_b = prov_as(&fx, "b", &b.0, wide()).await.unwrap();
    assert_eq!(
        node_ids(&as_b),
        sorted(vec![b.0.clone(), p.0.clone(), t.0.clone()])
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn a_diamond_is_one_node_two_edges() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let e = assert_as(&w, "a", "e", Visibility::Team).await;
    let a = derive(&w, "a", "a", Visibility::Team, std::slice::from_ref(&e)).await;
    let b = derive(&w, "a", "b", Visibility::Team, std::slice::from_ref(&e)).await;
    let c = derive(&w, "a", "c", Visibility::Team, &[a.clone(), b.clone()]).await;

    let view = prov_as(&fx, "a", &c.0, wide()).await.unwrap();
    assert_eq!(
        node_ids(&view),
        sorted(vec![a.0.clone(), b.0.clone(), c.0.clone(), e.0.clone()])
    );
    let into_e = view
        .derivations
        .iter()
        .filter(|d| d.sources.contains(&e.0))
        .count();
    assert_eq!(into_e, 2, "two edges reach e");

    fx.drop_db().await;
}

#[tokio::test]
async fn truncation_is_deterministic_and_honest() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let mut sources = Vec::new();
    for i in 0..5 {
        sources.push(assert_as(&w, "a", &format!("s{i}"), Visibility::Team).await);
    }
    let root = derive(&w, "a", "root", Visibility::Team, &sources).await;
    let small = ProvenanceBounds {
        max_depth: 8,
        max_nodes: 3,
    };
    let first = prov_as(&fx, "a", &root.0, small).await.unwrap();
    let second = prov_as(&fx, "a", &root.0, small).await.unwrap();
    assert_eq!(first.nodes.len(), 3);
    assert_eq!(node_ids(&first), node_ids(&second));
    assert!(first.truncated);

    let z = assert_as(&w, "a", "z", Visibility::Team).await;
    let y = derive(&w, "a", "y", Visibility::Team, std::slice::from_ref(&z)).await;
    let x = derive(&w, "a", "x", Visibility::Team, std::slice::from_ref(&y)).await;
    let exact = ProvenanceBounds {
        max_depth: 2,
        max_nodes: 100,
    };
    let chain = prov_as(&fx, "a", &x.0, exact).await.unwrap();
    assert_eq!(chain.nodes.len(), 3);
    assert!(!chain.truncated, "z is a root; nothing was left out");
    let shallow = ProvenanceBounds {
        max_depth: 1,
        max_nodes: 100,
    };
    assert!(prov_as(&fx, "a", &x.0, shallow).await.unwrap().truncated);
    let zero = ProvenanceBounds {
        max_depth: 0,
        max_nodes: 100,
    };
    let root_only = prov_as(&fx, "a", &x.0, zero).await.unwrap();
    assert_eq!(node_ids(&root_only), vec![x.0.clone()]);
    assert!(root_only.truncated);
    assert!(
        !root_only.origins.is_empty(),
        "the root's own origins still show"
    );

    fx.drop_db().await;
}

#[tokio::test]
async fn anomaly_nodes_have_no_text() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t1 = assert_as(&w, "a", "t1", Visibility::Team).await;
    let t2 = assert_as(&w, "a", "t2", Visibility::Team).await;
    let anomaly = w
        .contest(&ctx_at("a", dt("2026-01-01T00:00:00Z")), &[t1, t2])
        .await
        .unwrap();
    let d = derive(
        &w,
        "a",
        "from the anomaly",
        Visibility::Team,
        &[MemId::new(anomaly.0.clone())],
    )
    .await;

    let view = prov_as(&fx, "a", &d.0, wide()).await.unwrap();
    let node = view.nodes.iter().find(|n| n.id == anomaly.0).unwrap();
    assert_eq!(node.kind, NodeKind::Anomaly);
    assert_eq!(node.text, None);
    assert_eq!(node.state, None);

    fx.drop_db().await;
}

#[tokio::test]
async fn origins_are_typed_and_an_external_resource_shows() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let t = assert_as(&w, "a", "t", Visibility::Team).await;
    concept(&fx, "playbooks/origin").await;
    fx.raw_write(&format!(
        "match $b isa belief, has concept-id \"{}\"; $c isa concept, has concept-id \"playbooks/origin\";
         insert $r isa external-resource, has target-url \"https://example.test/r\";
                source-link (memory: $b, origin: $r, origin: $c), has origin-kind \"citation\";",
        t.0
    ))
    .await;

    let view = prov_as(&fx, "a", &t.0, wide()).await.unwrap();
    let origins: Vec<&Origin> = view.origins.iter().map(|o| &o.origin).collect();
    assert!(origins.iter().any(|o| matches!(o, Origin::DocRun { .. })));
    assert!(
        origins.iter().any(
            |o| matches!(o, Origin::Concept { concept_id } if concept_id == "playbooks/origin")
        )
    );
    assert!(origins.iter().any(
        |o| matches!(o, Origin::ExternalResource { target_url } if target_url == "https://example.test/r")
    ));

    fx.drop_db().await;
}

/// Seeds a retrieval event owned by `owner` that surfaced `surfaced` and informed `belief`.
async fn seed_retrieval(fx: &Fixture, owner: &str, belief: &MemId, surfaced: &[(&MemId, bool)]) {
    let mut matches = String::new();
    let mut inserts = String::new();
    for (i, (id, used)) in surfaced.iter().enumerate() {
        matches.push_str(&format!("$s{i} isa belief, has concept-id \"{}\";\n", id.0));
        inserts.push_str(&format!(
            "surfaced (surfacer: $re, item: $s{i}), has similarity-score 0.8, has was-used {used};\n"
        ));
    }
    fx.raw_seed(&format!(
        "match $b isa belief, has concept-id \"{}\"; $ag isa agent, has agent-id \"{owner}\";
               {matches}
         insert
           $re isa retrieval-event, has concept-id \"mem/ep/{}\",
               has event-time 2026-01-01T00:00:00, has ingest-time 2026-01-01T00:00:00,
               has retrieval-method \"semantic\", has candidate-count 7;
           ownership (owned: $re, owner: $ag);
           informs-synthesis (retrieval: $re, synthesized: $b);
           {inserts}",
        belief.0,
        ulid::Ulid::generate()
    ))
    .await;
}

#[tokio::test]
async fn a_non_owner_sees_trimmed_retrieval_context() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let x = assert_as(&w, "a", "x", Visibility::Team).await;
    let y = assert_as(&w, "a", "y", Visibility::Private).await;
    let d = assert_as(&w, "a", "d", Visibility::Team).await;
    seed_retrieval(&fx, "a", &d, &[(&x, true), (&y, false)]).await;
    let only_private = assert_as(&w, "a", "d2", Visibility::Team).await;
    seed_retrieval(&fx, "a", &only_private, &[(&y, true)]).await;

    let as_b = prov_as(&fx, "b", &d.0, wide()).await.unwrap();
    assert_eq!(as_b.retrievals.len(), 1);
    let r = &as_b.retrievals[0];
    assert_eq!(r.synthesized, d.0);
    assert_eq!(r.method.as_deref(), Some("semantic"));
    assert_eq!(
        r.candidate_count, None,
        "only the recall's owner sees the count"
    );
    let ids: Vec<_> = r.surfaced.iter().map(|s| s.id.clone()).collect();
    assert_eq!(ids, vec![x.0.clone()]);
    assert_eq!(r.surfaced[0].was_used, Some(true));

    let as_a = prov_as(&fx, "a", &d.0, wide()).await.unwrap();
    assert_eq!(as_a.retrievals[0].candidate_count, Some(7));
    assert_eq!(as_a.retrievals[0].surfaced.len(), 2);

    let empty = prov_as(&fx, "b", &only_private.0, wide()).await.unwrap();
    assert_eq!(empty.retrievals.len(), 1, "the recall is still shown");
    assert!(empty.retrievals[0].surfaced.is_empty());

    fx.drop_db().await;
}

#[tokio::test]
async fn missing_hidden_and_non_belief_roots_are_none() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let private = assert_as(&w, "a", "a private", Visibility::Private).await;
    let ep = episode(&w, "a").await;
    concept(&fx, "playbooks/a_concept").await;
    for id in [
        "mem/bel/01NOTHINGHERE0000000000000",
        &private.0,
        &ep.0,
        "playbooks/a_concept",
    ] {
        assert!(prov_as(&fx, "b", id, wide()).await.is_none(), "{id}");
    }
    fx.drop_db().await;
}

#[tokio::test]
async fn a_fresh_actor_walks_team_provenance() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let a = assert_as(&w, "a", "a", Visibility::Team).await;
    let b = derive(&w, "a", "b", Visibility::Team, std::slice::from_ref(&a)).await;

    let view = prov_as(&fx, "nobody", &b.0, wide()).await.unwrap();
    assert_eq!(node_ids(&view), sorted(vec![a.0.clone(), b.0.clone()]));
    assert_eq!(view.derivations.len(), 1);
    assert_eq!(view.derivations[0].sources, vec![a.0.clone()]);
    assert_eq!(agent_count(&fx, "nobody").await, 0);

    fx.drop_db().await;
}

#[tokio::test]
async fn an_edge_back_into_the_graph_at_the_depth_limit_is_kept() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let b = assert_as(&w, "a", "b", Visibility::Team).await;
    let a = derive(&w, "a", "a", Visibility::Team, std::slice::from_ref(&b)).await;
    let c = derive(&w, "a", "c", Visibility::Team, &[a.clone(), b.clone()]).await;

    let one = ProvenanceBounds {
        max_depth: 1,
        max_nodes: 100,
    };
    let view = prov_as(&fx, "a", &c.0, one).await.unwrap();
    assert_eq!(
        node_ids(&view),
        sorted(vec![a.0.clone(), b.0.clone(), c.0.clone()])
    );
    assert!(
        view.derivations
            .iter()
            .any(|d| d.derived == a.0 && d.sources == vec![b.0.clone()]),
        "a's derivation from b, both in the graph, is shown: {:?}",
        view.derivations
    );
    assert!(!view.truncated, "nothing was left out");

    fx.drop_db().await;
}

#[tokio::test]
async fn at_the_depth_limit_the_in_graph_part_of_an_edge_is_kept() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let d = assert_as(&w, "a", "d", Visibility::Team).await;
    let b = assert_as(&w, "a", "b", Visibility::Team).await;
    let a = derive(&w, "a", "a", Visibility::Team, &[b.clone(), d.clone()]).await;
    let c = derive(&w, "a", "c", Visibility::Team, &[a.clone(), b.clone()]).await;

    let one = ProvenanceBounds {
        max_depth: 1,
        max_nodes: 100,
    };
    let view = prov_as(&fx, "a", &c.0, one).await.unwrap();
    assert!(!node_ids(&view).contains(&d.0), "d is past the limit");
    assert!(
        view.derivations
            .iter()
            .any(|e| e.derived == a.0 && e.sources == vec![b.0.clone()]),
        "a's edge to b, in the graph, is kept: {:?}",
        view.derivations
    );
    assert!(view.truncated, "d was left out");

    fx.drop_db().await;
}

#[tokio::test]
async fn a_node_cut_edge_is_not_shown_as_hidden_sources() {
    let fx = Fixture::new().await;
    let w = fx.writer(None, None);
    let a = assert_as(&w, "a", "a", Visibility::Team).await;
    let root = derive(&w, "a", "root", Visibility::Team, std::slice::from_ref(&a)).await;

    let tiny = ProvenanceBounds {
        max_depth: 8,
        max_nodes: 1,
    };
    let view = prov_as(&fx, "a", &root.0, tiny).await.unwrap();
    assert_eq!(node_ids(&view), vec![root.0.clone()]);
    assert!(view.truncated);
    assert!(
        view.derivations.iter().all(|e| !e.sources.is_empty()),
        "no edge claims its sources are hidden when the bound cut them: {:?}",
        view.derivations
    );

    fx.drop_db().await;
}
