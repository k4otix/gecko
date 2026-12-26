//! `contest` and `rests_on` (SPEC 4.8 and 4.9).

use std::collections::HashSet;

use gecko_extension_api::ledger::{ActorClass, Audience, CallOutcome, Method};
use gecko_extension_api::{EdgeId, EpistemicError, MemId, RunContext};
use gecko_ledger::Ledger;
use serde_json::{Value, json};

use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::seed::{Belief, Row, by, mem};
use crate::common::{Db, agent, call, fresh, host, human, refusal_of, with_ledger};

/// catches: an anomaly that others can see the owner of, filed by the wrong run, missing a
/// claim, or refused because a claim is above the filer's cap or no longer holds.
#[tokio::test]
async fn contest_writes_one_private_anomaly_and_one_contradiction() {
    with_ledger(async |db| {
        db.seed_beliefs(&["stated", "ended", "third"]).await;
        db.seed(&[Row::Ending {
            edge: "over",
            by: by("s"),
            ended: "ended",
            successor: None,
            effective_at: None,
            same_claim: false,
        }])
        .await;
        let ctx = fresh(ActorClass::Agent);
        let claims = [mem("stated"), mem("ended"), mem("third")];

        let filed = db.ledger().contest(&ctx, &claims).await.unwrap();

        assert!(filed.anomaly.as_str().starts_with("mem/anom/"), "{filed:?}");
        let docs = db
            .read(
                "match $x isa anomaly, has concept-id $xc, has created-at $xa;
                   $own isa ownership, links (owned: $x, owner: $ag);
                   source-link (memory: $x, origin: $run);
                   $c isa contradiction, links (hub: $x, run: $by), has edge-id $e,
                       has created-at $ca;
                   $run has run-id $r; $by has run-id $br;
                 fetch {
                   \"anomaly\": $xc, \"edge\": $e, \"owner\": $ag.agent-id,
                   \"visibility\": $own.visibility, \"run\": $r, \"filed-by\": $br,
                   \"item\": $xa, \"at\": $ca,
                   \"claims\": [ match $c links (claim: $b); $b has concept-id $bc;
                                 fetch { \"id\": $bc }; ]
                 };",
            )
            .await;
        assert_eq!(docs.len(), 1, "{docs:?}");
        let run = ctx.run_id.to_string();
        for (field, value) in [
            ("anomaly", filed.anomaly.as_str()),
            ("edge", filed.edge.as_str()),
            ("owner", ctx.actor.as_str()),
            ("visibility", "private"),
            ("run", &run),
            ("filed-by", &run),
        ] {
            assert_eq!(docs[0][field], json!(value), "{field}");
        }
        let stored: HashSet<&str> = docs[0]["claims"]
            .as_array()
            .unwrap()
            .iter()
            .map(|claim| claim["id"].as_str().unwrap())
            .collect();
        assert_eq!(stored, HashSet::from(["stated", "ended", "third"]));
        assert_eq!(docs[0]["item"], docs[0]["at"]);
        let head = db.head().await;
        assert_eq!(
            head,
            Some(crate::common::datetime(&docs[0]["at"])),
            "the head moved to the batch"
        );
    })
    .await;
}

/// One of each thing an id can name that a caller of actor `a` cannot use as a belief.
async fn seed_unusable(db: &Db) {
    db.seed_beliefs(&["x", "y"]).await;
    db.seed(&[
        Row::Belief(Belief {
            id: "hidden",
            visibility: Audience::Private,
            ..Belief::default()
        }),
        Row::Episode {
            id: "own-episode",
            by: by("a"),
        },
        Row::Episode {
            id: "hidden-episode",
            by: by("b"),
        },
        Row::Contradiction {
            edge: "c",
            by: by("a"),
            anomaly: "own-anomaly",
            claims: &["x", "y"],
        },
        Row::Retrieval {
            id: "own-retrieval",
            by: by("a"),
            surfaced: &["x"],
        },
    ])
    .await;
}

fn assert_invalid(err: &EpistemicError, word: &str, case: &str) {
    assert!(
        matches!(err, EpistemicError::InvalidInput(m) if m.contains(word)),
        "{case}: {err:?}"
    );
}

/// The text of `err`, which has to be a `NotFound` of `field` naming exactly `ids`, with the
/// type those ids must have.
fn not_found(err: &EpistemicError, field: &str, ids: &[&MemId]) -> String {
    let resource = match field {
        "assumptions" => "memory-item",
        _ => "belief",
    };
    assert!(
        matches!(err, EpistemicError::NotFound { field: f, resource: r, ids: named, .. }
            if *f == field && *r == resource && named.iter().eq(ids.iter().copied())),
        "{field} {ids:?}: {err:?}"
    );
    refusal_of(err, ids[0])
}

/// catches: a contest check that is missing or out of order, one that tells a caller which
/// ids exist, and a refused call that leaves something behind.
#[tokio::test]
async fn a_refused_contest_writes_nothing() {
    with_ledger(async |db| {
        seed_unusable(db).await;
        let ledger = db.ledger();
        let before = db.counts().await;
        let (x, y, missing) = (mem("x"), mem("y"), mem("missing"));
        let contest = async |ctx: &RunContext, claims: &[&MemId]| {
            let claims: Vec<MemId> = claims.iter().copied().cloned().collect();
            ledger.contest(ctx, &claims).await.unwrap_err()
        };

        assert_invalid(&contest(&host("a"), &[&x]).await, "host", "class first");
        for (case, claims, word) in [
            ("none", vec![], "two"),
            ("one", vec![&x], "two"),
            ("a missing one alone", vec![&missing], "two"),
            ("repeated", vec![&missing, &missing], "more than once"),
        ] {
            assert_invalid(&contest(&agent("a"), &claims).await, word, case);
        }

        for ctx in [human("a"), agent("a"), fresh(ActorClass::Agent)] {
            let refusal =
                async |id: &MemId| not_found(&contest(&ctx, &[&x, id]).await, "claims", &[id]);
            let expected = refusal(&missing).await;
            for unusable in [
                "hidden",
                "own-episode",
                "hidden-episode",
                "own-anomaly",
                "own-retrieval",
            ] {
                assert_eq!(refusal(&mem(unusable)).await, expected, "{unusable}");
            }
        }
        let hidden = mem("hidden");
        let err = contest(&agent("a"), &[&missing, &x, &hidden, &y]).await;
        not_found(&err, "claims", &[&missing, &hidden]);

        assert_eq!(db.counts().await, before);
    })
    .await;
}

/// The rests-on edges of `resting` that are in force, as `(assumption, edge)`.
async fn in_force(db: &Db, resting: &MemId) -> Vec<(MemId, EdgeId)> {
    let mut edges: Vec<(MemId, EdgeId)> = db
        .read(&format!(
            "match $r isa belief, has concept-id \"{resting}\";
               $e isa rests-on, links (resting: $r, assumption: $a), has edge-id $i;
               not {{ withdrawal (withdrawn: $e); }};
               $a has concept-id $c;
             fetch {{ \"assumption\": $c, \"edge\": $i }};"
        ))
        .await
        .iter()
        .map(|doc: &Value| {
            (
                mem(doc["assumption"].as_str().unwrap()),
                EdgeId::new(doc["edge"].as_str().unwrap()),
            )
        })
        .collect();
    edges.sort();
    edges
}

fn sorted(mut edges: Vec<(MemId, EdgeId)>) -> Vec<(MemId, EdgeId)> {
    edges.sort();
    edges
}

fn assumptions(edges: &[(MemId, EdgeId)]) -> Vec<&MemId> {
    edges.iter().map(|(assumption, _)| assumption).collect()
}

/// catches: an edge lost, shared between pairs, stored under another run or id than
/// replied, a reply out of order, a cited observation not stored with its edge, and an
/// assumption held to the cap of the resting side.
#[tokio::test]
async fn rests_on_writes_one_edge_for_each_assumption() {
    with_ledger(async |db| {
        db.seed(&[
            Row::Belief(Belief {
                id: "resting",
                method: Method::ExternalTool,
                ..Belief::default()
            }),
            Row::Belief(Belief {
                id: "stated",
                ..Belief::default()
            }),
            Row::Episode {
                id: "episode",
                by: by("a"),
            },
        ])
        .await;
        let ledger = db.ledger();
        let ctx = agent("a");
        let pending = ctx.push_observation(call(CallOutcome::Error));
        let uncited = ctx.push_observation(call(CallOutcome::Ok));
        let resting = mem("resting");
        let named = [pending.clone(), mem("stated"), mem("episode")];

        let declared = ledger.rests_on(&ctx, &resting, &named).await.unwrap();

        assert_eq!(assumptions(&declared), named.iter().collect::<Vec<_>>());
        let ids: HashSet<&EdgeId> = declared.iter().map(|(_, edge)| edge).collect();
        assert_eq!(ids.len(), 3, "an edge of its own each: {declared:?}");
        assert_eq!(in_force(db, &resting).await, sorted(declared));
        let writers = db
            .read(
                "match $e isa rests-on, links (run: $run), has created-at $c;
                   $run has run-id $r, has run-actor $a;
                 fetch { \"run\": $r, \"actor\": $a, \"at\": $c };",
            )
            .await;
        assert_eq!(writers.len(), 3);
        let head = db.head().await.unwrap();
        for writer in writers {
            assert_eq!(writer["run"], json!(ctx.run_id.to_string()));
            assert_eq!(writer["actor"], json!("a"));
            assert_eq!(crate::common::datetime(&writer["at"]), head);
        }
        assert_eq!(db.created(&pending).await, head);
        let held: Vec<MemId> = ctx.observations().into_iter().map(|o| o.id).collect();
        assert_eq!(held, [uncited], "the stored one is held no longer");

        // A cycle is allowed, and a human has no cap.
        let back = ledger
            .rests_on(&human("a"), &mem("stated"), std::slice::from_ref(&resting))
            .await
            .unwrap();
        assert_eq!(in_force(db, &mem("stated")).await, back);
    })
    .await;
}

/// catches: a second edge for a pair in force, a head moved by a call that writes nothing,
/// a mixed call rewriting or skipping pairs, and a withdrawn edge counted as in force.
#[tokio::test]
async fn rests_on_writes_only_the_pairs_not_in_force() {
    with_ledger(async |db| {
        db.seed_beliefs(&["other", "a", "b", "c"]).await;
        db.seed(&[Row::Belief(Belief {
            id: "r",
            method: Method::ExternalTool,
            ..Belief::default()
        })])
        .await;
        db.seed(&[Row::RestsOn {
            edge: "of-other",
            by: by("s"),
            resting: "other",
            assumption: "c",
        }])
        .await;
        let ledger = db.ledger();
        let resting = mem("r");
        let (a, b, c) = (mem("a"), mem("b"), mem("c"));
        let first = ledger
            .rests_on(&agent("a"), &resting, &[a.clone(), b.clone()])
            .await
            .unwrap();

        assert_eq!(assumptions(&first), [&a, &b]);
        let before = db.counts().await;
        let again = ledger
            .rests_on(&human("h"), &resting, &[b.clone(), a.clone()])
            .await
            .unwrap();
        assert_eq!(again, [first[1].clone(), first[0].clone()]);
        assert_eq!(db.counts().await, before);

        let mixed = ledger
            .rests_on(&agent("a"), &resting, &[a.clone(), c.clone(), b.clone()])
            .await
            .unwrap();
        assert_eq!(assumptions(&mixed), [&a, &c, &b]);
        assert_eq!([&mixed[0], &mixed[2]], [&first[0], &first[1]]);
        assert_ne!(mixed[1].1, EdgeId::new("of-other"));
        assert_eq!(in_force(db, &resting).await, sorted(mixed.clone()));
        assert_eq!(db.counts().await.edges, before.edges + 1);

        db.seed(&[Row::Withdrawal {
            edge: first[0].1.as_str(),
            by: by("a"),
        }])
        .await;
        let renewed = ledger
            .rests_on(&agent("a"), &resting, std::slice::from_ref(&a))
            .await
            .unwrap();
        assert_ne!(renewed[0].1, first[0].1);
        assert_eq!(
            in_force(db, &resting).await,
            sorted(vec![renewed[0].clone(), mixed[1].clone(), mixed[2].clone()])
        );
    })
    .await;
}

/// catches: a check that is missing or out of order, one that tells a caller which ids
/// exist, and a refused call that leaves its run, its actor or an observation behind.
#[tokio::test]
async fn a_refused_rests_on_writes_nothing() {
    with_ledger(async |db| {
        seed_unusable(db).await;
        db.seed(&[Row::Belief(Belief {
            id: "tool",
            method: Method::ExternalTool,
            ..Belief::default()
        })])
        .await;
        let ledger = db.ledger();
        let before = db.counts().await;
        let (x, y, tool, missing) = (mem("x"), mem("y"), mem("tool"), mem("missing"));
        let ctx = fresh(ActorClass::Agent);
        let pending = ctx.push_observation(call(CallOutcome::Ok));
        let declare = async |ctx: &RunContext, resting: &MemId, assumptions: &[&MemId]| {
            let assumptions: Vec<MemId> = assumptions.iter().copied().cloned().collect();
            ledger
                .rests_on(ctx, resting, &assumptions)
                .await
                .unwrap_err()
        };

        let err = declare(&host("a"), &missing, &[]).await;
        assert_invalid(&err, "host", "class first");
        for (case, resting, assumptions, word) in [
            ("none", &missing, vec![], "at least one"),
            ("repeated", &tool, vec![&tool, &tool], "more than once"),
            ("itself", &missing, vec![&y, &missing], "itself"),
        ] {
            let err = declare(&ctx, resting, &assumptions).await;
            assert_invalid(&err, word, case);
        }

        // The resting side: a belief the caller sees, refused before any assumption.
        let resting = async |id: &MemId| {
            let err = declare(&ctx, id, &[&pending, &mem("nowhere")]).await;
            not_found(&err, "resting", &[id])
        };
        let expected = resting(&missing).await;
        for unusable in ["hidden", "own-episode", "own-anomaly", "own-retrieval"] {
            assert_eq!(resting(&mem(unusable)).await, expected, "{unusable}");
        }

        let assumption = async |id: &MemId| {
            let err = declare(&ctx, &tool, &[&pending, id]).await;
            not_found(&err, "assumptions", &[id])
        };
        let expected = assumption(&missing).await;
        for unusable in ["hidden", "hidden-episode", "own-anomaly", "own-retrieval"] {
            assert_eq!(assumption(&mem(unusable)).await, expected, "{unusable}");
        }
        let hidden = mem("hidden");
        let err = declare(&ctx, &tool, &[&missing, &y, &hidden]).await;
        not_found(&err, "assumptions", &[&missing, &hidden]);

        // The cap is the last check: `x` is a human's.
        let err = declare(&ctx, &x, &[&missing]).await;
        not_found(&err, "assumptions", &[&missing]);
        let err = declare(&ctx, &x, &[&pending, &y]).await;
        assert!(
            matches!(&err, EpistemicError::EntrenchmentViolation(m) if m.contains("contest")),
            "{err:?}"
        );

        assert_eq!(db.counts().await, before);
        assert_eq!(ctx.observations().len(), 1, "it can still be cited");
    })
    .await;
}

/// catches: the edges in force read apart from the head, so that a pair another writer
/// declared in between is declared a second time.
#[tokio::test]
async fn a_pair_declared_meanwhile_is_not_declared_again() {
    with_ledger(async |db| {
        db.seed_beliefs(&["r", "a"]).await;
        let other = db.other_store();
        let declare = rival(move || {
            let ledger = Ledger::new(other.clone(), None);
            async move {
                ledger
                    .rests_on(&human("h"), &mem("r"), &[mem("a")])
                    .await
                    .expect("the rival declares");
            }
        });
        let store = RivalStore::new(db.other_store(), Moment::BeforeBatch, 1, declare);
        let ledger = Ledger::new(store.clone(), None);

        let declared = ledger
            .rests_on(&human("a"), &mem("r"), &[mem("a")])
            .await
            .unwrap();

        assert_eq!(in_force(db, &mem("r")).await, declared);
        assert_eq!(store.batches(), 1, "the retry found nothing to write");
    })
    .await;
}
