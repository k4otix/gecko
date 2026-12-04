//! The beliefs linked to a concept: one entry per belief, beliefs only, visibility
//! for any actor, and the cap.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use gecko_engine::db::TransactionReader;
use gecko_extension_api::{ActorId, MemId, Visibility};
use mem_gecko::reads::{self, LinkedBeliefs, ReadScope};

use super::provenance::SEED_AGENT;
use super::reads_list::{agent_count, assert_as};
use super::support::{Fixture, dt};

const NOW: &str = "2026-06-01T00:00:00Z";
const CONCEPT: &str = "kb/linked";

fn labels(ls: &[&str]) -> BTreeSet<String> {
    ls.iter().map(|l| l.to_string()).collect()
}

async fn linked_as(
    fx: &Fixture,
    actor: &str,
    relations: &BTreeSet<String>,
    cap: usize,
) -> LinkedBeliefs {
    let handle = fx.shared.lock().await.graph_handle().await.unwrap();
    let reader = TransactionReader::open(handle).await.unwrap();
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&reader, &actor, dt(NOW));
    reads::linked_beliefs(
        &scope,
        CONCEPT,
        relations,
        NonZeroUsize::new(cap).expect("a positive cap"),
    )
    .await
    .unwrap()
}

/// The fixture with the concept [`CONCEPT`] inserted.
async fn with_concept() -> Fixture {
    let fx = Fixture::new().await;
    fx.raw_write(&format!(
        "insert $c isa concept, has concept-id \"{CONCEPT}\";"
    ))
    .await;
    fx
}

/// A `source-link` from the memory item `id` to [`CONCEPT`].
async fn source_link(fx: &Fixture, id: &str) {
    fx.raw_write(&format!(
        "match $m isa memory-item, has concept-id \"{id}\";
               $c isa concept, has concept-id \"{CONCEPT}\";
         insert source-link (memory: $m, origin: $c);"
    ))
    .await;
}

fn ids(linked: &LinkedBeliefs) -> Vec<String> {
    linked.beliefs.iter().map(|b| b.belief.id.clone()).collect()
}

#[tokio::test]
async fn a_belief_linked_twice_is_one_entry() {
    let fx = with_concept().await;
    let w = fx.writer(None, None);
    let b = assert_as(&w, "alice", "linked twice", Visibility::Team).await;
    source_link(&fx, &b.0).await;
    source_link(&fx, &b.0).await;

    let linked = linked_as(&fx, "alice", &labels(&["source-link"]), 10).await;
    assert_eq!(ids(&linked), vec![b.0.clone()]);
    assert_eq!(linked.beliefs[0].relations, ["source-link"]);
    assert_eq!(
        linked.beliefs[0].belief.text.as_deref(),
        Some("linked twice")
    );
    assert!(!linked.truncated);

    fx.drop_db().await;
}

#[tokio::test]
async fn a_resolution_linked_two_ways_lists_both_labels() {
    let fx = with_concept().await;
    fx.raw_seed(&format!(
        r#"match $c isa concept, has concept-id "{CONCEPT}";
         insert
           $other isa concept, has concept-id "kb/other";
           $res isa resolution, has concept-id "mem/bel/res", has belief-state "asserted";
           resolves (resolution-belief: $res, record-a: $c, record-b: $other);
           source-link (memory: $res, origin: $c);"#
    ))
    .await;

    let both = linked_as(&fx, SEED_AGENT, &labels(&["resolves", "source-link"]), 10).await;
    assert_eq!(ids(&both), vec!["mem/bel/res".to_string()]);
    assert_eq!(both.beliefs[0].relations, ["resolves", "source-link"]);

    let one = linked_as(&fx, SEED_AGENT, &labels(&["resolves"]), 10).await;
    assert_eq!(ids(&one), vec!["mem/bel/res".to_string()]);
    assert_eq!(one.beliefs[0].relations, ["resolves"]);

    fx.drop_db().await;
}

#[tokio::test]
async fn an_episode_is_not_a_linked_belief() {
    let fx = with_concept().await;
    fx.raw_seed(&format!(
        r#"match $c isa concept, has concept-id "{CONCEPT}";
         insert
           $ep isa episode, has concept-id "mem/ep/linked",
               has event-time 2026-01-01T00:00:00, has ingest-time 2026-01-01T00:00:00;
           source-link (memory: $ep, origin: $c);"#
    ))
    .await;
    assert_eq!(
        fx.raw_fetch(&format!(
            r#"match $c isa concept, has concept-id "{CONCEPT}";
                 $s isa source-link, links (origin: $c, memory: $ep);
                 $ep has concept-id $id; fetch {{ "id": $id }};"#
        ))
        .await
        .len(),
        1,
        "the episode is linked"
    );

    let linked = linked_as(&fx, SEED_AGENT, &labels(&["source-link"]), 10).await;
    assert!(linked.beliefs.is_empty(), "{linked:?}");
    assert!(!linked.truncated);

    fx.drop_db().await;
}

#[tokio::test]
async fn linked_beliefs_follow_visibility() {
    let fx = with_concept().await;
    let w = fx.writer(None, None);
    let private = assert_as(&w, "alice", "alice private", Visibility::Private).await;
    let team = assert_as(&w, "alice", "alice team", Visibility::Team).await;
    let shared = assert_as(&w, "alice", "alice shared", Visibility::Shared).await;
    for id in [&private, &team, &shared] {
        source_link(&fx, &id.0).await;
    }
    let rels = labels(&["source-link"]);

    let mut want = vec![team.0.clone(), shared.0.clone()];
    want.sort();
    want.reverse();
    assert_eq!(ids(&linked_as(&fx, "bob", &rels, 10).await), want);
    assert_eq!(ids(&linked_as(&fx, "carol", &rels, 10).await), want);
    assert_eq!(agent_count(&fx, "carol").await, 0, "a read writes no agent");

    let mut all: Vec<String> = [&private, &team, &shared]
        .iter()
        .map(|m: &&MemId| m.0.clone())
        .collect();
    all.sort();
    all.reverse();
    assert_eq!(ids(&linked_as(&fx, "alice", &rels, 10).await), all);

    fx.drop_db().await;
}

#[tokio::test]
async fn linked_beliefs_stop_at_the_cap() {
    let fx = with_concept().await;
    let w = fx.writer(None, None);
    let rels = labels(&["source-link"]);
    let mut made = Vec::new();
    for i in 0..3 {
        let b = assert_as(&w, "alice", &format!("belief {i}"), Visibility::Team).await;
        source_link(&fx, &b.0).await;
        made.push(b.0);
    }
    made.sort();
    made.reverse();

    let three = linked_as(&fx, "alice", &rels, 3).await;
    assert_eq!(ids(&three), made);
    assert!(!three.truncated);

    let b = assert_as(&w, "alice", "belief 3", Visibility::Team).await;
    source_link(&fx, &b.0).await;
    made.push(b.0);
    made.sort();
    made.reverse();

    let capped = linked_as(&fx, "alice", &rels, 3).await;
    assert_eq!(ids(&capped), made[..3].to_vec());
    assert!(capped.truncated);

    fx.drop_db().await;
}
