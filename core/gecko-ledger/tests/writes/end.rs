//! `end` (SPEC 4.6).

use std::collections::BTreeSet;
use std::sync::Arc;

use gecko_extension_api::ledger::{
    ActorClass, Audience, CallOutcome, Draft, EndRequest, Method, Tier,
};
use gecko_extension_api::{DateTime, EdgeId, EndedBelief, EndedState, EpistemicError, MemId};
use gecko_ledger::Ledger;
use serde_json::{Value, json};

use crate::common::refusal::Refusal;
use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::seed::{Belief, Row, by, mem};
use crate::common::{
    CountingEmbedder, Db, RUN_TIME, agent, at, call, datetime, draft, fresh, host, human,
    refusal_of, with_ledger,
};

/// A relation an extension could declare, and one of its edges on belief `id`.
pub const EXTENSION: &str = "define
  relation probe-link, relates subject @card(1);
  belief plays probe-link:subject;";

pub async fn extend(db: &Db, id: &str) {
    let op = gecko_extension_api::GraphWrite::plain(format!(
        "match $b isa belief, has concept-id \"{id}\"; insert probe-link (subject: $b);"
    ));
    gecko_extension_api::GraphStore::write(&*db.store, &[op.expecting(1)])
        .await
        .expect("write an extension edge");
}

/// The request that retracts `id`.
fn retraction(id: &str) -> EndRequest {
    EndRequest {
        id: mem(id),
        successor: None,
        effective_at: None,
        same_claim: false,
        reason: None,
        max_tier: None,
    }
}

fn replacement(id: &str, successor: Draft) -> EndRequest {
    EndRequest {
        successor: Some(successor),
        ..retraction(id)
    }
}

/// catches: any precondition that is missing, out of order or answered with another kind of
/// error, and a refusal that leaves a trace or pays for an embedding.
#[tokio::test]
async fn an_end_is_refused_by_the_first_check_it_fails() {
    with_ledger(async |db| {
        db.define(EXTENSION).await;
        let belief = |id, method| {
            Row::Belief(Belief {
                id,
                method,
                ..Belief::default()
            })
        };
        let stated = |id| belief(id, Method::HumanAssertion);
        let ending = |edge, ended, successor, effective_at: Option<&str>| Row::Ending {
            edge,
            by: by("b"),
            ended,
            successor,
            effective_at: effective_at.map(at),
            same_claim: false,
        };
        db.seed(&[
            stated("stated"),
            stated("extended"),
            stated("retracted"),
            stated("replaced"),
            stated("replaced-unseen"),
            stated("scheduled"),
            belief("tool", Method::ExternalTool),
            belief("llm", Method::LlmSynthesis),
            Row::Belief(Belief {
                id: "bounded",
                from: at("2026-02-01T00:00:00Z"),
                to: Some(at("2026-03-01T00:00:00Z")),
                ..Belief::default()
            }),
            Row::Belief(Belief {
                id: "hidden",
                visibility: Audience::Private,
                ..Belief::default()
            }),
            Row::Episode {
                id: "own-episode",
                by: by("a"),
            },
            ending("e1", "retracted", None, None),
            ending("e2", "replaced", Some("stated"), None),
            ending("e3", "replaced-unseen", Some("hidden"), None),
            ending("e4", "scheduled", None, Some("2099-01-01T00:00:00Z")),
        ])
        .await;
        extend(db, "extended").await;

        let (human, agent) = (human("a"), agent("a"));
        let good = || draft(&human, "t", &[]);
        let unmethodical = || Draft {
            method: None,
            ..good()
        };
        let llm = || Draft {
            method: Some(Method::LlmSynthesis),
            ..good()
        };
        let unfounded = || draft(&human, "t", &[&mem("missing")]);
        let private = |draft| Draft {
            visibility: Some(Audience::Private),
            ..draft
        };
        let starting = |from, draft| Draft {
            valid_from: Some(at(from)),
            ..draft
        };
        let until = |to, draft| Draft {
            valid_to: Some(at(to)),
            ..draft
        };
        let effective = |when, request| EndRequest {
            effective_at: Some(at(when)),
            ..request
        };
        let same_claim = |request| EndRequest {
            same_claim: true,
            ..request
        };
        let limited = |request| EndRequest {
            max_tier: Some(Tier::Llm),
            ..request
        };
        let ended_at = |id, edge: &str, state, effective_at: Option<&str>| {
            Refusal::Ended(EndedBelief {
                id: mem(id),
                state,
                edge: Some(edge.into()),
                effective_at: effective_at.map(at),
            })
        };
        let ended = |id, edge, state| ended_at(id, edge, state, None);
        let retracted = || ended("retracted", "e1", EndedState::Retracted);
        let superseded = |successor| EndedState::Superseded { successor };
        let (feb10, feb20) = ("2026-02-10T00:00:00Z", "2026-02-20T00:00:00Z");
        let too_early = "2025-12-31T00:00:00Z";
        use Refusal::{Denied, Invalid, NotFound, Refused};

        let host = host("a");
        let cases = [
            ("1", &host, retraction("llm"), Invalid("observations only")),
            (
                "2 alone",
                &human,
                same_claim(retraction("stated")),
                Invalid("same_claim"),
            ),
            (
                "2 with a time, even the start",
                &human,
                same_claim(effective(
                    "2026-01-01T00:00:00Z",
                    replacement("stated", good()),
                )),
                Invalid("same_claim"),
            ),
            (
                "3",
                &human,
                effective(feb10, replacement("stated", starting(feb20, good()))),
                Invalid("effective time"),
            ),
            (
                "4",
                &human,
                replacement("stated", unmethodical()),
                Invalid("name a method"),
            ),
            (
                "4 from the effective time",
                &human,
                effective(feb10, replacement("stated", until(feb10, good()))),
                Invalid("empty"),
            ),
            (
                "4 from the run's time",
                &human,
                replacement("stated", until(RUN_TIME, good())),
                Invalid("empty"),
            ),
            (
                "5 missing",
                &human,
                retraction("missing"),
                NotFound("id", "missing"),
            ),
            (
                "5 hidden",
                &human,
                retraction("hidden"),
                NotFound("id", "hidden"),
            ),
            (
                "5 no belief",
                &human,
                retraction("own-episode"),
                NotFound("id", "own-episode"),
            ),
            (
                "6",
                &agent,
                retraction("stated"),
                Denied("an agent may act"),
            ),
            ("7", &human, limited(retraction("tool")), Denied("limit")),
            ("8 retracted", &human, retraction("retracted"), retracted()),
            (
                "8 replaced",
                &human,
                retraction("replaced"),
                ended("replaced", "e2", superseded(Some(mem("stated")))),
            ),
            (
                "8 replaced by a hidden one",
                &human,
                retraction("replaced-unseen"),
                ended("replaced-unseen", "e3", superseded(None)),
            ),
            (
                "8 scheduled",
                &human,
                retraction("scheduled"),
                ended_at(
                    "scheduled",
                    "e4",
                    EndedState::Retracted,
                    Some("2099-01-01T00:00:00Z"),
                ),
            ),
            (
                "9 before the window",
                &human,
                effective(too_early, retraction("stated")),
                Refused("effective_at", "window"),
            ),
            (
                "9 at the end of the window",
                &human,
                effective("2026-03-01T00:00:00Z", retraction("bounded")),
                Refused("effective_at", "window"),
            ),
            (
                "10 evidence",
                &human,
                replacement("stated", unfounded()),
                NotFound("evidence", "missing"),
            ),
            (
                "10 confidence",
                &human,
                replacement(
                    "llm",
                    Draft {
                        confidence: Some(1.0),
                        ..llm()
                    },
                ),
                Refused("confidence", "confidence"),
            ),
            (
                "11 a human's",
                &human,
                replacement("stated", llm()),
                Denied("replace"),
            ),
            (
                "11 an agent's",
                &agent,
                replacement("tool", draft(&agent, "t", &[])),
                Denied("replace"),
            ),
            (
                "12",
                &human,
                replacement("stated", private(good())),
                Refused("visibility", "team"),
            ),
            (
                "13",
                &human,
                replacement("extended", good()),
                Refused("id", "extension"),
            ),
            // Two at once: the earlier one answers.
            (
                "1 before 2",
                &host,
                same_claim(retraction("llm")),
                Invalid("observations only"),
            ),
            (
                "2 before 3",
                &human,
                same_claim(effective(
                    feb10,
                    replacement("stated", starting(feb20, good())),
                )),
                Invalid("same_claim"),
            ),
            (
                "3 before 4",
                &human,
                effective(
                    feb10,
                    replacement("stated", starting(feb20, unmethodical())),
                ),
                Invalid("effective time"),
            ),
            (
                "4 before 5",
                &human,
                replacement("missing", unmethodical()),
                Invalid("name a method"),
            ),
            (
                "5 before 6",
                &agent,
                retraction("hidden"),
                NotFound("id", "hidden"),
            ),
            (
                "6 before 7",
                &agent,
                limited(retraction("stated")),
                Denied("an agent may act"),
            ),
            (
                "6 before 8",
                &agent,
                retraction("retracted"),
                Denied("an agent may act"),
            ),
            (
                "7 before 8",
                &human,
                limited(retraction("retracted")),
                Denied("limit"),
            ),
            (
                "8 before 9",
                &human,
                effective(too_early, retraction("retracted")),
                retracted(),
            ),
            (
                "8 before 10",
                &human,
                replacement("retracted", unfounded()),
                retracted(),
            ),
            (
                "9 before 10",
                &human,
                effective(too_early, replacement("stated", unfounded())),
                Refused("effective_at", "window"),
            ),
            (
                "10 before 11",
                &human,
                replacement(
                    "stated",
                    Draft {
                        evidence: vec![mem("missing")],
                        ..llm()
                    },
                ),
                NotFound("evidence", "missing"),
            ),
            (
                "11 before 12",
                &human,
                replacement("stated", private(llm())),
                Denied("replace"),
            ),
            (
                "12 before 13",
                &human,
                replacement("extended", private(good())),
                Refused("visibility", "team"),
            ),
        ];
        let embedder = CountingEmbedder::new();
        let ledger = Ledger::new(db.store.clone(), Some(embedder.clone()));
        let before = db.counts().await;
        for (case, ctx, request, expected) in cases {
            match ledger.end(ctx, request).await {
                Err(err) => expected.assert_is(case, &err),
                Ok(ended) => panic!("{case}: expected {expected:?}, got {ended:?}"),
            }
        }
        assert_eq!(db.counts().await, before);
        assert_eq!(embedder.embedded(), 0);

        let refusal = async |id: &str| {
            let err = ledger.end(&human, retraction(id)).await.unwrap_err();
            refusal_of(&err, &mem(id))
        };
        let missing = refusal("missing").await;
        assert_eq!(refusal("hidden").await, missing);
        let err = ledger.end(&human, retraction("replaced-unseen")).await;
        let told = format!("{err:?}");
        assert!(!told.contains("hidden"), "names a hidden successor: {told}");

        // What only a successor may not do, a retraction may, and an agent within its cap.
        ledger.end(&human, retraction("extended")).await.unwrap();
        ledger.end(&agent, retraction("tool")).await.unwrap();
    })
    .await;
}

/// catches: a limit that refuses what lies exactly at it, and a successor's own visibility
/// refused or ignored where it narrows nothing.
#[tokio::test]
async fn an_end_is_allowed_up_to_its_limits() {
    with_ledger(async |db| {
        let private = |id| {
            Row::Belief(Belief {
                id,
                by: by("a"),
                visibility: Audience::Private,
                ..Belief::default()
            })
        };
        db.seed(&[
            Row::Belief(Belief {
                id: "tool",
                method: Method::ExternalTool,
                ..Belief::default()
            }),
            private("kept"),
            private("shared"),
        ])
        .await;
        let ledger = db.ledger();
        let human = human("a");

        let request = EndRequest {
            max_tier: Some(Tier::ToolDerived),
            ..retraction("tool")
        };
        ledger.end(&human, request).await.expect("at the limit");

        for (id, visibility, stored) in [
            ("kept", Audience::Private, "private"),
            ("shared", Audience::Team, "team"),
        ] {
            let successor = Draft {
                visibility: Some(visibility),
                ..draft(&human, "t", &[])
            };
            let ended = ledger.end(&human, replacement(id, successor)).await;
            let successor = ended.expect(id).successor.unwrap();
            assert_eq!(belief(db, &successor).await["visibility"], stored, "{id}");
        }
    })
    .await;
}

/// The one ending of `ended` that is in force.
async fn ending(db: &Db, ended: &MemId) -> Value {
    let mut docs = db
        .read(&format!(
            "match $b isa belief, has concept-id \"{ended}\";
               $e isa ending, links (ended: $b, run: $run), has edge-id $edge, has created-at $at;
               not {{ $w isa withdrawal, links (withdrawn: $e); }};
             fetch {{
               \"edge\": $edge, \"at\": $at, \"run\": $run.run-id, \"reason\": $e.reason,
               \"effective\": $e.effective-at, \"same_claim\": $e.same-claim,
               \"successor\": [ match $e links (successor: $s); fetch {{ \"id\": $s.concept-id }}; ]
             }};"
        ))
        .await;
    assert_eq!(docs.len(), 1, "endings in force of `{ended}`: {docs:?}");
    docs.remove(0)
}

/// Belief `id` as stored, with its owner.
async fn belief(db: &Db, id: &MemId) -> Value {
    let mut docs = db
        .read(&format!(
            "match $b isa belief, has concept-id \"{id}\";
               $own isa ownership, links (owned: $b, owner: $ag);
             fetch {{
               \"text\": $b.title, \"from\": $b.valid-from, \"to\": $b.valid-to,
               \"visibility\": $own.visibility, \"owner\": $ag.agent-id
             }};"
        ))
        .await;
    assert_eq!(docs.len(), 1, "one belief `{id}`");
    docs.remove(0)
}

/// The instant of a field that may be absent.
fn instant(value: &Value) -> Option<DateTime> {
    (!value.is_null()).then(|| datetime(value))
}

/// catches: an ending with the wrong run, stamp, mark or reason, a successor that changes
/// owner or visibility, evidence that is not stored with it, or a belief that still holds.
#[tokio::test]
async fn an_ending_and_its_successor_are_written_in_one_batch() {
    with_ledger(async |db| {
        let private = |id| {
            Row::Belief(Belief {
                id,
                by: by("a"),
                method: Method::LlmSynthesis,
                visibility: Audience::Private,
                ..Belief::default()
            })
        };
        db.seed(&[private("mine"), private("other")]).await;
        db.seed(&[Row::Belief(Belief {
            id: "ours",
            method: Method::LlmSynthesis,
            ..Belief::default()
        })])
        .await;
        let ledger = db.ledger();

        let retracting = agent("a");
        let request = EndRequest {
            reason: Some("a typo".into()),
            ..retraction("other")
        };
        let reply = ledger.end(&retracting, request).await.unwrap();
        assert_eq!(
            (&reply.id, &reply.successor, reply.effective_at),
            (&mem("other"), &None, None)
        );
        let stored = ending(db, &reply.id).await;
        assert_eq!(stored["edge"], json!(reply.edge.as_str()));
        assert_eq!(stored["run"], json!(retracting.run_id.to_string()));
        assert_eq!(stored["reason"], json!("a typo"));
        assert_eq!(stored["successor"], json!([]));
        assert_eq!(Some(datetime(&stored["at"])), db.head().await);

        for (old, visibility) in [("mine", "private"), ("ours", "team")] {
            // Only its owner sees a private belief.
            let ctx = match visibility {
                "private" => agent("a"),
                _ => fresh(ActorClass::Agent),
            };
            let ok = ctx.push_observation(call(CallOutcome::Ok));
            let request = replacement(old, draft(&ctx, "better", &[&ok, &mem(old)]));
            let reply = ledger.end(&ctx, request).await.unwrap();
            let successor = reply.successor.expect("a successor");
            let stored = ending(db, &mem(old)).await;
            assert_eq!(
                stored["successor"],
                json!([{ "id": successor.as_str() }]),
                "{old}"
            );
            assert_eq!(stored["same_claim"], Value::Null, "{old}");
            assert_eq!(stored["reason"], Value::Null, "{old}");
            let written = belief(db, &successor).await;
            assert_eq!(written["text"], json!("better"), "{old}");
            assert_eq!(written["visibility"], json!(visibility), "{old}");
            assert_eq!(written["owner"], json!(ctx.actor.as_str()), "{old}");
            assert_eq!(db.method(&successor).await, Method::ExternalTool, "{old}");
            let stamp = db.head().await.unwrap();
            assert_eq!(datetime(&stored["at"]), stamp, "{old}");
            assert_eq!(db.created(&successor).await, stamp, "{old}");
            assert_eq!(db.created(&ok).await, stamp, "{old}");
            assert!(ctx.observations().is_empty(), "{old}: held no longer");

            let holding = db.believed(at(RUN_TIME), None).await;
            assert!(holding.contains(successor.as_str()), "{old}: {holding:?}");
            assert!(!holding.contains(old), "{old}: {holding:?}");
        }
    })
    .await;
}

/// catches: any row of the window table taken from another one, and an effective time equal
/// to the start stored as if something of the old window were left.
#[tokio::test]
async fn a_successors_window_follows_from_the_bounds_and_the_effective_time() {
    with_ledger(async |db| {
        // Day d of February to April. Every old belief holds from 1 February to 1 March.
        let day = |month: u32, d: u32| at(&format!("2026-{month:02}-{d:02}T00:00:00Z"));
        let (start, end) = (day(2, 1), day(3, 1));
        let run = at(RUN_TIME);
        // (id, valid_from, valid_to, effective_at) and the window and effective time stored.
        type Bound = Option<DateTime>;
        type Case = (&'static str, Bound, Bound, Bound, (DateTime, Bound), Bound);
        let cases: [Case; 9] = [
            ("inherits", None, None, None, (start, Some(end)), None),
            (
                "change",
                None,
                None,
                Some(day(2, 10)),
                (day(2, 10), None),
                Some(day(2, 10)),
            ),
            (
                "change at the start",
                None,
                None,
                Some(start),
                (start, None),
                None,
            ),
            (
                "a start",
                Some(day(1, 15)),
                None,
                None,
                (day(1, 15), None),
                None,
            ),
            (
                "an end",
                None,
                Some(day(4, 1)),
                None,
                (run, Some(day(4, 1))),
                None,
            ),
            (
                "both",
                Some(day(2, 5)),
                Some(day(2, 6)),
                None,
                (day(2, 5), Some(day(2, 6))),
                None,
            ),
            (
                "change with an end",
                None,
                Some(day(2, 20)),
                Some(day(2, 10)),
                (day(2, 10), Some(day(2, 20))),
                Some(day(2, 10)),
            ),
            (
                "change with its start",
                Some(day(2, 10)),
                None,
                Some(day(2, 10)),
                (day(2, 10), None),
                Some(day(2, 10)),
            ),
            (
                "change at the start with an end",
                None,
                Some(day(2, 20)),
                Some(start),
                (start, Some(day(2, 20))),
                None,
            ),
        ];
        let rows: Vec<Row<'_>> = cases
            .iter()
            .map(|(id, ..)| {
                Row::Belief(Belief {
                    id,
                    from: start,
                    to: Some(end),
                    ..Belief::default()
                })
            })
            .collect();
        db.seed(&rows).await;
        let ctx = human("a");
        for (id, valid_from, valid_to, effective_at, window, stored) in cases {
            let successor = Draft {
                valid_from,
                valid_to,
                ..draft(&ctx, "t", &[])
            };
            let request = EndRequest {
                effective_at,
                ..replacement(id, successor)
            };
            let reply = db.ledger().end(&ctx, request).await.unwrap();
            let written = belief(db, &reply.successor.unwrap()).await;
            let got = (datetime(&written["from"]), instant(&written["to"]));
            assert_eq!(got, window, "{id}");
            assert_eq!(reply.effective_at, stored, "{id}");
            let effective = instant(&ending(db, &mem(id)).await["effective"]);
            assert_eq!(effective, stored, "{id}");
        }

        // Without a successor it holds until then.
        db.seed_beliefs(&["until"]).await;
        let request = EndRequest {
            effective_at: Some(day(2, 10)),
            ..retraction("until")
        };
        db.ledger().end(&ctx, request).await.unwrap();
        for (t, holds) in [(day(2, 9), true), (day(2, 10), false)] {
            assert_eq!(db.believed(t, None).await.contains("until"), holds, "{t}");
        }
    })
    .await;
}

/// The assumptions of belief `id` in force, each with its edge and the run that wrote it.
async fn assumptions(db: &Db, id: &MemId) -> Vec<(String, String, String)> {
    let docs = db
        .read(&format!(
            "match $b isa belief, has concept-id \"{id}\";
               $r isa rests-on, links (resting: $b, assumption: $x, run: $run), has edge-id $e;
               not {{ $w isa withdrawal, links (withdrawn: $r); }};
               $x has concept-id $c;
             fetch {{ \"id\": $c, \"edge\": $e, \"run\": $run.run-id }};"
        ))
        .await;
    let text = |doc: &Value, key: &str| doc[key].as_str().unwrap().to_string();
    let mut found: Vec<_> = docs
        .iter()
        .map(|doc| (text(doc, "id"), text(doc, "edge"), text(doc, "run")))
        .collect();
    found.sort();
    found
}

/// catches: a hidden or withdrawn assumption copied, a visible one left behind, copies that
/// share an edge or a declarer, and a copy that nobody asked for.
#[tokio::test]
async fn the_same_claim_takes_over_the_assumptions_the_caller_sees() {
    with_ledger(async |db| {
        db.seed_beliefs(&["old", "plain", "seen", "dropped"]).await;
        let rests_on = |edge, resting, assumption| Row::RestsOn {
            edge,
            by: by("b"),
            resting,
            assumption,
        };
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
            rests_on("r1", "old", "seen"),
            rests_on("r2", "old", "own-episode"),
            rests_on("r3", "old", "hidden"),
            rests_on("r4", "old", "dropped"),
            rests_on("r5", "plain", "seen"),
            Row::Withdrawal {
                edge: "r4",
                by: by("b"),
            },
        ])
        .await;
        let kept = assumptions(db, &mem("old")).await;
        let ctx = human("a");
        let request = EndRequest {
            same_claim: true,
            ..replacement("old", draft(&ctx, "old, restated", &[]))
        };
        let reply = db.ledger().end(&ctx, request).await.unwrap();
        assert_eq!(ending(db, &mem("old")).await["same_claim"], json!(true));

        let copied = assumptions(db, &reply.successor.unwrap()).await;
        let ids: Vec<&str> = copied.iter().map(|(id, ..)| id.as_str()).collect();
        assert_eq!(ids, ["own-episode", "seen"]);
        let edges: BTreeSet<&str> = copied.iter().map(|(_, edge, _)| edge.as_str()).collect();
        assert_eq!(edges.len(), 2, "{copied:?}");
        let run = ctx.run_id.to_string();
        assert!(copied.iter().all(|(.., by)| *by == run), "{copied:?}");
        assert_eq!(assumptions(db, &mem("old")).await, kept);

        let request = replacement("plain", draft(&ctx, "another claim", &[]));
        let reply = db.ledger().end(&ctx, request).await.unwrap();
        assert_eq!(assumptions(db, &reply.successor.unwrap()).await, []);
    })
    .await;
}

/// catches: a belief hidden from a recall at a time it still held, one that a person retracted
/// lost to the warning of who says it again, and any other that never held left for recall to
/// compare.
#[tokio::test]
async fn an_ended_belief_keeps_its_embedding_only_while_one_is_of_use() {
    with_ledger(async |db| {
        let embedder = CountingEmbedder::new();
        let ledger = Ledger::new(db.store.clone(), Some(embedder.clone()));
        let (person, program) = (human("a"), agent("a"));
        let later = "2099-01-01T00:00:00Z";
        let past = "2026-04-01T00:00:00Z";
        // (case, who, start of the belief, effective time, the same claim, whether the pair stays)
        for (case, ctx, from, effective_at, same_claim, stays) in [
            ("retracted", &person, RUN_TIME, None, false, true),
            ("reworded", &person, RUN_TIME, None, true, false),
            ("by an agent", &program, RUN_TIME, None, false, false),
            ("in effect", &program, RUN_TIME, Some(past), false, true),
            ("to come", &program, RUN_TIME, Some(later), false, true),
            (
                "at a start to come",
                &program,
                later,
                Some(later),
                false,
                false,
            ),
        ] {
            let successor = |text| Draft {
                valid_from: effective_at.map(at),
                ..draft(ctx, text, &[])
            };
            let old = Draft {
                valid_from: Some(at(from)),
                ..draft(ctx, case, &[])
            };
            let old = ledger.assert(ctx, old).await.unwrap();
            assert!(db.embedding_model(&old).await.is_some(), "{case}");
            let embedded = embedder.embedded();
            let request = EndRequest {
                effective_at: effective_at.map(at),
                same_claim,
                ..replacement(old.as_str(), successor("the successor"))
            };
            let reply = ledger.end(ctx, request).await.unwrap();
            assert_eq!(embedder.embedded(), embedded + 1, "{case}");
            assert_eq!(db.embedding_model(&old).await.is_some(), stays, "{case}");
            let successor = reply.successor.unwrap();
            assert!(db.embedding_model(&successor).await.is_some(), "{case}");
        }
    })
    .await;
}

/// catches: an ending to come told as if it had happened, one that takes effect at this very
/// instant told as still to come, and a hidden successor named with its time.
#[tokio::test]
async fn a_refusal_says_whether_the_ending_has_taken_effect() {
    with_ledger(async |db| {
        let (past, now, to_come) = (
            "2026-01-15T00:00:00Z",
            RUN_TIME,
            "2099-01-01T00:00:00Z",
        );
        let stated = |id| {
            Row::Belief(Belief {
                id,
                ..Belief::default()
            })
        };
        let hidden = Row::Belief(Belief {
            id: "hidden",
            visibility: Audience::Private,
            ..Belief::default()
        });
        db.seed(&["never", "past", "now", "ends", "replaced", "unseen", "new"].map(stated))
            .await;
        db.seed(&[hidden]).await;
        let ending = |edge, ended, successor, effective_at: Option<&str>| Row::Ending {
            edge,
            by: by("b"),
            ended,
            successor,
            effective_at: effective_at.map(at),
            same_claim: false,
        };
        db.seed(&[
            ending("e1", "never", None, None),
            ending("e2", "past", None, Some(past)),
            ending("e3", "now", None, Some(now)),
            ending("e4", "ends", None, Some(to_come)),
            ending("e5", "replaced", Some("new"), Some(to_come)),
            ending("e6", "unseen", Some("hidden"), Some(to_come)),
        ])
        .await;
        let time = at(to_come).to_rfc3339();
        for (id, says) in [
            ("never", "`never` was retracted, by the ending `e1`".to_string()),
            ("past", "`past` was retracted, by the ending `e2`".to_string()),
            ("now", "`now` was retracted, by the ending `e3`".to_string()),
            (
                "ends",
                format!("`ends` is already set to end at {time}, by the ending `e4`"),
            ),
            (
                "replaced",
                format!(
                    "`replaced` is already set to be superseded by `new` at {time}, by the ending `e5`"
                ),
            ),
            (
                "unseen",
                format!("`unseen` is already set to be superseded at {time}, by the ending `e6`"),
            ),
        ] {
            let err = db.ledger().end(&human("a"), retraction(id)).await.unwrap_err();
            let EpistemicError::Refused { message, .. } = &err else {
                panic!("{id}: {err:?}");
            };
            assert_eq!(*message, format!("{says}; nothing was written"), "{id}");
        }
    })
    .await;
}

/// catches: a precondition read outside the snapshot the head came from: the belief is
/// ended by another process after the checks, and would get a second ending.
#[tokio::test]
async fn an_ending_that_got_there_first_refuses_the_second() {
    with_ledger(async |db| {
        db.seed_beliefs(&["old"]).await;
        let other = Arc::new(Ledger::new(db.other_store(), None));
        let competing = rival(move || {
            let other = Arc::clone(&other);
            async move {
                other.end(&human("rival"), retraction("old")).await.unwrap();
            }
        });
        let store = RivalStore::new(db.other_store(), Moment::BeforeBatch, 1, competing);
        let ctx = human("a");
        let before = db.counts().await;
        let err = Ledger::new(store.clone(), None)
            .end(&ctx, replacement("old", draft(&ctx, "mine", &[])))
            .await
            .unwrap_err();
        let first = ending(db, &mem("old")).await;
        Refusal::Ended(EndedBelief {
            id: mem("old"),
            state: EndedState::Retracted,
            edge: Some(EdgeId::new(first["edge"].as_str().unwrap())),
            effective_at: None,
        })
        .assert_is("the second", &err);
        assert_eq!(
            store.batches(),
            1,
            "the refusal comes before a second batch"
        );
        let after = db.counts().await;
        assert_eq!((after.items, after.edges), (before.items, before.edges + 1));
    })
    .await;
}

/// catches: two endings of one belief in force at once, from two processes whose own gates
/// and stamps know nothing of each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_processes_that_end_one_belief_leave_one_ending() {
    with_ledger(async |db| {
        let ids: Vec<String> = (0..20).map(|round| format!("b{round}")).collect();
        let refs: Vec<&str> = ids.iter().map(String::as_str).collect();
        db.seed_beliefs(&refs).await;
        let ledgers =
            [db.other_store(), db.other_store()].map(|store| Arc::new(Ledger::new(store, None)));
        for id in ids {
            let [one, two] = ["one", "two"].map(|actor| {
                let ledger = Arc::clone(&ledgers[usize::from(actor == "two")]);
                let ctx = human(actor);
                let request = replacement(&id, draft(&ctx, actor, &[]));
                tokio::spawn(async move { ledger.end(&ctx, request).await })
            });
            let (won, lost) = match (one.await.unwrap(), two.await.unwrap()) {
                (Ok(won), Err(lost)) | (Err(lost), Ok(won)) => (won, lost),
                both => panic!("{id}: {both:?}"),
            };
            assert!(
                matches!(&lost, EpistemicError::Refused { field: "id", ended: Some(ended), .. }
                    if ended.edge.as_ref() == Some(&won.edge)),
                "{id}: {lost:?}"
            );
            ending(db, &mem(&id)).await;
        }
        assert_eq!(db.counts().await.edges, 20);
    })
    .await;
}
