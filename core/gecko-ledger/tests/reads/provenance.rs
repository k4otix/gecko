//! Provenance: a DAG walked over derivations, pruned at hidden nodes, bounded, with
//! origins and trimmed retrieval context.

use gecko_extension_api::ledger::{CallOutcome, Method};
use gecko_extension_api::{ActorId, BeliefState, EpistemicError, GraphSnapshots, MemId};
use gecko_ledger::reads::{
    self, DerivationEdge, NodeKind, Origin, ProvenanceBounds, ProvenanceView, ReadScope,
    SurfacedView,
};

use crate::common::seed::{Belief, Row, by, mem};
use crate::common::{Db, RUN_TIME, at, refusal_of, with_ledger};
use crate::views::{History, write};

async fn try_provenance(
    db: &Db,
    actor: &str,
    id: &str,
    bounds: ProvenanceBounds,
) -> Result<ProvenanceView, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&*snapshot, &actor, at(RUN_TIME));
    reads::provenance(&scope, &mem(id), bounds).await
}

async fn provenance(db: &Db, actor: &str, id: &str, bounds: ProvenanceBounds) -> ProvenanceView {
    try_provenance(db, actor, id, bounds)
        .await
        .expect("a provenance")
}

fn bounds(max_depth: usize, max_nodes: usize) -> ProvenanceBounds {
    ProvenanceBounds {
        max_depth,
        max_nodes,
    }
}

fn node_ids(view: &ProvenanceView) -> Vec<&str> {
    view.nodes.iter().map(|n| n.id.as_str()).collect()
}

/// Each derivation as its derived belief and sources.
fn edges(view: &ProvenanceView) -> Vec<(&str, Vec<&str>)> {
    view.derivations
        .iter()
        .map(|d| {
            let sources = d.sources.iter().map(String::as_str).collect();
            (d.derived.as_str(), sources)
        })
        .collect()
}

/// Writes recall `id` of run `seed-owner-human`: it informed `informed` and surfaced
/// `surfaced`, each with its similarity.
pub async fn recall(db: &Db, id: &str, owner: &str, informed: &[&str], surfaced: &[(&str, f64)]) {
    let mut matches = format!(
        "match $run isa doc-run, has run-id \"seed-{owner}-human\";
           $ag isa agent, has agent-id \"{owner}\";\n"
    );
    let mut inserts = String::new();
    for (i, belief) in informed.iter().enumerate() {
        matches.push_str(&format!("$i{i} isa belief, has concept-id \"{belief}\";\n"));
        inserts.push_str(&format!(
            "informs-synthesis (retrieval: $re, synthesized: $i{i});\n"
        ));
    }
    for (i, (belief, similarity)) in surfaced.iter().enumerate() {
        matches.push_str(&format!("$s{i} isa belief, has concept-id \"{belief}\";\n"));
        inserts.push_str(&format!(
            "surfaced (surfacer: $re, item: $s{i}), has similarity-score {similarity};\n"
        ));
    }
    write(
        db,
        &format!(
            "{matches}insert
               $re isa retrieval-event, has concept-id \"{id}\",
                 has created-at 2026-02-01T00:00:00, has event-time 2026-02-01T00:00:00,
                 has retrieval-method \"semantic\", has candidate-count 7;
               source-link (memory: $re, origin: $run);
               ownership (owned: $re, owner: $ag), has visibility \"private\";
               {inserts}"
        ),
    )
    .await;
}

/// catches: a walk that goes on through a hidden belief or names it, an actor without a node
/// refused, and a wrong method or confidence on a derivation.
#[tokio::test]
async fn the_walk_stops_at_a_hidden_node() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.beliefs(&["t"]);
        h.private("p", "b");
        h.by_method("b", Method::LlmSynthesis);
        h.cites("p", &["t"]);
        h.cites("b", &["p"]);
        db.seed(&h.rows).await;
        write(
            db,
            "match $b isa belief, has concept-id \"b\"; insert $b has confidence 0.5;",
        )
        .await;

        let view = provenance(db, "nobody", "b", bounds(8, 100)).await;
        assert_eq!(node_ids(&view), ["b"]);
        assert_eq!(
            view.derivations,
            [DerivationEdge {
                derived: "b".into(),
                sources: vec![],
                method: Method::LlmSynthesis,
                confidence: Some(0.5),
            }]
        );
        assert!(!view.truncated, "a hidden node is not a bound's doing");
        let node = &view.nodes[0];
        assert_eq!(
            (node.kind, node.text.as_deref(), node.state, node.holds_now),
            (
                NodeKind::Belief,
                Some("b"),
                Some(BeliefState::Asserted),
                Some(true)
            )
        );

        let owner = provenance(db, "b", "b", bounds(8, 100)).await;
        assert_eq!(node_ids(&owner), ["b", "p", "t"]);
    })
    .await;
}

/// catches: a bound off by one, a cut source taken for a hidden one, an edge back into the
/// graph dropped, and a node shown or counted twice.
#[tokio::test]
async fn the_bounds_cut_the_walk_and_say_so() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.beliefs(&["x", "y", "z", "c", "a", "b", "d"]);
        // A chain x <- y <- z, and c over a and b, where a is over b and d.
        h.cites("x", &["y"]);
        h.cites("y", &["z"]);
        h.cites("c", &["a", "b"]);
        h.cites("a", &["b", "d"]);
        db.seed(&h.rows).await;

        type Edges<'a> = &'a [(&'a str, &'a [&'a str])];
        let cases: [(&str, ProvenanceBounds, &[&str], Edges, bool); 6] = [
            (
                "x",
                bounds(2, 100),
                &["x", "y", "z"],
                &[("x", &["y"]), ("y", &["z"])],
                false,
            ),
            ("x", bounds(1, 100), &["x", "y"], &[("x", &["y"])], true),
            ("x", bounds(0, 100), &["x"], &[], true),
            ("x", bounds(8, 1), &["x"], &[], true),
            (
                "c",
                bounds(1, 100),
                &["a", "b", "c"],
                &[("a", &["b"]), ("c", &["a", "b"])],
                true,
            ),
            (
                "c",
                bounds(8, 100),
                &["a", "b", "c", "d"],
                &[("a", &["b", "d"]), ("c", &["a", "b"])],
                false,
            ),
        ];
        for (root, bounds, nodes, expected, truncated) in cases {
            let view = provenance(db, "reader", root, bounds).await;
            let case = format!("{root} {bounds:?}");
            assert_eq!(node_ids(&view), nodes, "{case}");
            let expected: Vec<(&str, Vec<&str>)> = expected
                .iter()
                .map(|(derived, sources)| (*derived, sources.to_vec()))
                .collect();
            assert_eq!(edges(&view), expected, "{case}");
            assert_eq!(view.truncated, truncated, "{case}");
            assert!(!view.origins.is_empty(), "{case}: the root's origins show");
        }
    })
    .await;
}

/// catches: an episode shown to another, an observation left out though its citing belief
/// is visible, or an observation or episode given a belief's statuses.
#[tokio::test]
async fn an_observation_is_a_node_and_another_actors_episode_is_not() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.by_method("b", Method::ExternalTool);
        h.rows.push(Row::Episode {
            id: "ep",
            by: by("seeder"),
        });
        h.observation("obs", "seeder", CallOutcome::Ok);
        h.cites("b", &["ep", "obs"]);
        db.seed(&h.rows).await;

        for (actor, expected) in [
            (
                "seeder",
                vec![
                    ("b", NodeKind::Belief, Some("b")),
                    ("ep", NodeKind::Episode, Some("ep")),
                    ("obs", NodeKind::Observation, Some("probe:check")),
                ],
            ),
            (
                "reader",
                vec![
                    ("b", NodeKind::Belief, Some("b")),
                    ("obs", NodeKind::Observation, Some("probe:check")),
                ],
            ),
        ] {
            let view = provenance(db, actor, "b", bounds(8, 100)).await;
            let nodes: Vec<_> = view
                .nodes
                .iter()
                .map(|n| (n.id.as_str(), n.kind, n.text.as_deref()))
                .collect();
            assert_eq!(nodes, expected, "{actor}");
            for node in &view.nodes {
                let belief = node.kind == NodeKind::Belief;
                assert_eq!(node.state.is_some(), belief, "{actor} {}", node.id);
                assert_eq!(node.holds_now.is_some(), belief, "{actor} {}", node.id);
                assert_eq!(
                    node.observation.is_some(),
                    node.kind == NodeKind::Observation
                );
            }
        }
    })
    .await;
}

/// catches: an origin of one kind lost, a hidden belief named or counted through a recall,
/// the candidate count shown to another, and `was_used` told from a belief the reader cannot
/// see.
#[tokio::test]
async fn origins_and_recalls_are_trimmed_to_the_reader() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.belief(Belief {
            id: "d",
            by: by("owner"),
            ..Belief::default()
        });
        h.beliefs(&["x", "w"]);
        h.private("y", "owner");
        h.private("hidden", "owner");
        h.cites("d", &["w"]);
        h.cites("hidden", &["x"]);
        db.seed(&h.rows).await;
        write(
            db,
            "insert $c isa concept, has concept-id \"playbooks/origin\";",
        )
        .await;
        write(
            db,
            "match $b isa belief, has concept-id \"d\";
               $c isa concept, has concept-id \"playbooks/origin\";
             insert $r isa external-resource, has target-url \"https://example.test/r\";
               source-link (memory: $b, origin: $r, origin: $c), has origin-kind \"citation\";",
        )
        .await;
        recall(
            db,
            "ret",
            "owner",
            &["d", "hidden"],
            &[("x", 0.8), ("w", 0.6), ("y", 0.4)],
        )
        .await;

        let view = provenance(db, "reader", "d", bounds(0, 100)).await;
        let origins: Vec<(&str, &Origin)> = view
            .origins
            .iter()
            .map(|o| (o.memory.as_str(), &o.origin))
            .collect();
        assert_eq!(
            origins,
            [
                (
                    "d",
                    &Origin::DocRun {
                        run_id: "seed-owner-human".into()
                    }
                ),
                (
                    "d",
                    &Origin::Concept {
                        concept_id: "playbooks/origin".into()
                    }
                ),
                (
                    "d",
                    &Origin::ExternalResource {
                        target_url: "https://example.test/r".into()
                    }
                ),
            ]
        );
        let surfaced = |id: &str, similarity, was_used| SurfacedView {
            id: id.into(),
            similarity: Some(similarity),
            was_used,
        };
        let [theirs] = view.retrievals.as_slice() else {
            panic!("one recall: {:?}", view.retrievals);
        };
        assert_eq!(theirs.synthesized, "d");
        assert_eq!(theirs.method.as_deref(), Some("semantic"));
        assert_eq!(theirs.candidate_count, None);
        // `x` is cited only by a belief the reader cannot see.
        assert_eq!(
            theirs.surfaced,
            [surfaced("w", 0.6, true), surfaced("x", 0.8, false)]
        );

        let own = provenance(db, "owner", "d", bounds(0, 100)).await;
        assert_eq!(own.retrievals[0].candidate_count, Some(7));
        assert_eq!(
            own.retrievals[0].surfaced,
            [
                surfaced("w", 0.6, true),
                surfaced("x", 0.8, true),
                surfaced("y", 0.4, false)
            ]
        );
    })
    .await;
}

/// catches: a hidden, missing or non-belief root opened, or told apart by the refusal.
#[tokio::test]
async fn a_root_the_reader_cannot_open_is_not_found() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.private("private", "owner");
        h.rows.push(Row::Episode {
            id: "episode",
            by: by("reader"),
        });
        h.observation("observation", "reader", CallOutcome::Ok);
        db.seed(&h.rows).await;
        let refused = async |id: &str| {
            let err = try_provenance(db, "reader", id, bounds(8, 100))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, EpistemicError::NotFound { field: "id", .. }),
                "{id}: {err:?}"
            );
            refusal_of(&err, &MemId::new(id))
        };
        let missing = refused("nothing").await;
        for id in ["private", "episode", "observation"] {
            assert_eq!(refused(id).await, missing, "{id}");
        }
        assert_eq!(
            try_provenance(db, "owner", "private", bounds(8, 100))
                .await
                .unwrap()
                .root,
            "private"
        );
    })
    .await;
}
