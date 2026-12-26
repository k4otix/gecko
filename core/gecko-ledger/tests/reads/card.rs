//! `belief_card` (SPEC 5.9): the intervals and the edges in force.

use gecko_extension_api::EpistemicError;
use gecko_extension_api::ledger::{ActorClass, Audience, Draft, EndRequest, Method};
use serde_json::{Value, json};

use crate::common::seed::{Belief, By, CREATED, Row, by};
use crate::common::{at, fresh, human, refusal_of, with_ledger};
use crate::views::{History, READER, card, try_card, write};

const FIRST: &str = "2026-05-01T00:00:00Z";
const SECOND: &str = "2026-05-02T00:00:00Z";
const THIRD: &str = "2026-05-03T00:00:00Z";
const FROM: &str = "2026-02-01T00:00:00Z";
const EFFECTIVE: &str = "2026-02-15T00:00:00Z";
const TO: &str = "2026-03-01T00:00:00Z";

fn written(actor: &'static str, created: &str) -> By<'static> {
    by(actor).created(at(created))
}

/// catches: an edge that was withdrawn, or that leads to a hidden item, on the card; one in
/// force missing from it; a field that is wrong, or named otherwise than in the contract; a
/// withdrawn ending that leaves no trace in the intervals.
#[tokio::test]
async fn a_card_shows_the_edges_in_force_that_the_reader_can_follow() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.belief(Belief {
            id: "card",
            from: at(FROM),
            to: Some(at(TO)),
            ..Belief::default()
        });
        h.beliefs(&[
            "old-1", "old-2", "old-3", "next", "base", "dropped", "peer-1", "peer-2",
        ]);
        for id in ["old-hidden", "base-hidden", "peer-hidden"] {
            h.private(id, "stranger");
        }
        h.rows.push(Row::Episode {
            id: "seen",
            by: by(READER),
        });
        h.rows.push(Row::Episode {
            id: "their-seen",
            by: by("stranger"),
        });

        let ending = |h: &mut History, ended, effective, same| {
            h.ending(written("ann", FIRST), ended, Some("card"), effective, same)
        };
        ending(&mut h, "old-2", None, true); // edge-0
        ending(&mut h, "old-1", Some(EFFECTIVE), false); // edge-1
        let withdrawn = ending(&mut h, "old-3", None, false);
        h.withdraw(withdrawn);
        ending(&mut h, "old-hidden", None, false);

        h.rests("card", "seen"); // edge-4
        h.rests("card", "base"); // edge-5
        h.rests("card", "base-hidden");
        h.rests("card", "their-seen");
        let withdrawn = h.rests("card", "dropped");
        h.withdraw(withdrawn);

        // The later one first, so that the order is not that of the rows.
        h.contradict(written("bob", SECOND), &["peer-2", "card", "peer-1"]); // edge-9
        h.contradict(written("bob", FIRST), &["card", "peer-1", "peer-hidden"]); // edge-10
        h.contradict(written("bob", FIRST), &["card", "peer-hidden"]);
        let withdrawn = h.contradict(written("bob", FIRST), &["card", "peer-2"]);
        h.withdraw(withdrawn);

        let undone = h.ending(written("ann", FIRST), "card", None, None, false);
        h.withdraw_by(written("ann", SECOND), undone);
        h.ending(
            written("cat", THIRD),
            "card",
            Some("next"),
            Some(EFFECTIVE),
            false,
        ); // edge-14
        db.seed(&h.rows).await;

        let card = card(db, READER, "card").await;
        let mut json = serde_json::to_value(&card).unwrap();
        let fields = json.as_object_mut().unwrap();
        // The fields of the row are the list's, which has a test of its own.
        for (field, value) in [("id", json!("card")), ("state", json!("superseded"))] {
            assert_eq!(fields[field], value, "{field}");
        }
        assert_eq!(fields["contested"], json!(true));
        let of_card: serde_json::Map<String, Value> = [
            "intervals",
            "ending",
            "replaces",
            "rests_on",
            "contradictions",
            "retrieval_provenance",
            "domain_edges",
        ]
        .into_iter()
        .map(|field| (field.to_owned(), fields.remove(field).unwrap_or_default()))
        .collect();
        assert_eq!(
            Value::Object(of_card),
            json!({
                "intervals": [
                    {"valid_from": FROM, "valid_to": TO,
                     "recorded_from": CREATED, "recorded_to": FIRST},
                    {"valid_from": FROM, "valid_to": TO,
                     "recorded_from": SECOND, "recorded_to": THIRD},
                    {"valid_from": FROM, "valid_to": EFFECTIVE,
                     "recorded_from": THIRD, "recorded_to": null},
                ],
                "ending": {
                    "edge_id": "edge-14", "ender": "cat", "at": THIRD,
                    "run_id": "seed-cat-human", "reason": null, "effective_at": EFFECTIVE,
                    "successor": "next", "same_claim": false,
                },
                "replaces": [
                    {"edge_id": "edge-1", "id": "old-1", "at": FIRST, "reason": null,
                     "effective_at": EFFECTIVE, "same_claim": false},
                    {"edge_id": "edge-0", "id": "old-2", "at": FIRST, "reason": null,
                     "effective_at": null, "same_claim": true},
                ],
                "rests_on": [
                    {"edge_id": "edge-5", "id": "base", "declarer": "seeder",
                     "created_at": CREATED},
                    {"edge_id": "edge-4", "id": "seen", "declarer": "seeder",
                     "created_at": CREATED},
                ],
                "contradictions": [
                    {"anomaly": "anomaly-edge-10", "edge_id": "edge-10", "created_at": FIRST,
                     "peers": ["peer-1"]},
                    {"anomaly": "anomaly-edge-9", "edge_id": "edge-9", "created_at": SECOND,
                     "peers": ["peer-1", "peer-2"]},
                ],
                "retrieval_provenance": "none",
                "domain_edges": [],
            })
        );
    })
    .await;
}

/// catches: a reason or a mark lost between what `end` writes and what the card reads, and a
/// hidden successor named, or not told of at all.
#[tokio::test]
async fn a_card_reads_what_end_wrote() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let ctx = human(READER);
        let stated = |text: &str| Draft {
            text: text.into(),
            method: Some(Method::HumanAssertion),
            ..Draft::default()
        };
        let old = ledger.assert(&ctx, stated("first wording")).await.unwrap();
        let ended = ledger
            .end(
                &ctx,
                EndRequest {
                    id: old.clone(),
                    successor: Some(stated("second wording")),
                    effective_at: None,
                    same_claim: true,
                    reason: Some("clearer".into()),
                    max_tier: None,
                },
            )
            .await
            .unwrap();
        let new = ended.successor.unwrap();

        let ending = card(db, READER, old.as_str()).await.ending.unwrap();
        assert_eq!(ending.edge_id, ended.edge.0);
        assert_eq!(ending.run_id, ctx.run_id.to_string());
        assert_eq!(ending.reason.as_deref(), Some("clearer"));
        assert_eq!(ending.successor.as_deref(), Some(new.as_str()));
        assert!(ending.same_claim);
        let replaced = card(db, READER, new.as_str()).await.replaces.remove(0);
        assert_eq!(replaced.id, old.0);
        assert_eq!(replaced.reason.as_deref(), Some("clearer"));
        assert!(replaced.same_claim);

        let mut h = History::default();
        h.beliefs(&["seen"]);
        h.private("next-hidden", "stranger");
        h.ending(by("stranger"), "seen", Some("next-hidden"), None, false);
        db.seed(&h.rows).await;
        for (actor, successor) in [(READER, None), ("stranger", Some("next-hidden"))] {
            let card = card(db, actor, "seen").await;
            assert_eq!(card.row.row.state.as_str(), "superseded", "for {actor}");
            assert_eq!(card.ending.unwrap().successor.as_deref(), successor);
        }
    })
    .await;
}

/// catches: a recall's method taken from another belief's recall, repeated, or claimed when
/// none was recorded.
#[tokio::test]
async fn a_card_says_how_its_recalls_searched() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.beliefs(&["cold", "one", "two", "unknown"]);
        for id in ["r-semantic", "r-semantic-2", "r-typed", "r-unknown"] {
            h.rows.push(Row::Retrieval {
                id,
                by: by("stranger"),
                surfaced: &[],
            });
        }
        db.seed(&h.rows).await;
        for (id, method) in [
            ("r-semantic", "semantic"),
            ("r-semantic-2", "semantic"),
            ("r-typed", "typed"),
        ] {
            write(
                db,
                &format!(
                    "match $r isa retrieval-event, has concept-id \"{id}\";
                     insert $r has retrieval-method \"{method}\";"
                ),
            )
            .await;
        }
        for (belief, recall) in [
            ("one", "r-semantic"),
            ("one", "r-semantic-2"),
            ("two", "r-typed"),
            ("two", "r-semantic"),
            ("unknown", "r-unknown"),
        ] {
            write(
                db,
                &format!(
                    "match $b isa belief, has concept-id \"{belief}\";
                       $r isa retrieval-event, has concept-id \"{recall}\";
                     insert informs-synthesis (retrieval: $r, synthesized: $b);"
                ),
            )
            .await;
        }
        for (id, expected) in [
            ("cold", Some("none")),
            ("one", Some("semantic")),
            ("two", Some("semantic, typed")),
            ("unknown", None),
        ] {
            let card = card(db, READER, id).await;
            assert_eq!(card.retrieval_provenance.as_deref(), expected, "`{id}`");
        }
    })
    .await;
}

/// catches: a hidden belief told apart from a missing one, and a team belief withheld from
/// an actor the graph has never met.
#[tokio::test]
async fn a_card_the_reader_cannot_open_is_not_found() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.beliefs(&["team"]);
        h.belief(Belief {
            id: "hidden",
            by: by("stranger"),
            visibility: Audience::Private,
            ..Belief::default()
        });
        h.rows.push(Row::Episode {
            id: "episode",
            by: by(READER),
        });
        db.seed(&h.rows).await;

        let mut refusals = Vec::new();
        for id in ["missing", "hidden", "episode"] {
            let answer = try_card(db, READER, id, &[]).await;
            let Err(
                err @ EpistemicError::NotFound {
                    field: "id",
                    resource: "belief",
                    ..
                },
            ) = &answer
            else {
                panic!("`{id}` is not refused as missing: {answer:?}");
            };
            refusals.push(refusal_of(err, &id.into()));
        }
        assert_eq!(refusals[0], refusals[1], "hidden against missing");
        assert_eq!(refusals[0], refusals[2], "an episode against missing");

        let nobody = fresh(ActorClass::Human).actor;
        assert_eq!(card(db, nobody.as_str(), "team").await.row.row.id, "team");
    })
    .await;
}
