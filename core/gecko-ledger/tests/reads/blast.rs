//! `blast_radius` (SPEC 5.4).

use chrono::TimeDelta;
use gecko_extension_api::ledger::{Audience, LedgerReader};
use gecko_extension_api::{EpistemicError, GraphStore, GraphWrite, MemId};

use crate::common::seed::{Belief, By, Row, by, mem};
use crate::common::{RUN_TIME, at, human, refusal_of, with_ledger};

/// A team belief that holds at every instant from the seed's on.
fn belief(id: &str) -> Row<'_> {
    Row::Belief(Belief {
        id,
        ..Belief::default()
    })
}

fn cites<'a>(derived: &'a str, sources: &'a [&'a str]) -> Row<'a> {
    Row::Derivation { derived, sources }
}

fn rests<'a>(edge: &'a str, resting: &'a str, assumption: &'a str) -> Row<'a> {
    Row::RestsOn {
        edge,
        by: By::default(),
        resting,
        assumption,
    }
}

/// `old` never held, and `new` restates its claim.
fn restated<'a>(edge: &'a str, old: &'a str, new: &'a str) -> Row<'a> {
    ending(edge, old, new, true)
}

/// `old` never held, and `new` says something else.
fn replaced<'a>(edge: &'a str, old: &'a str, new: &'a str) -> Row<'a> {
    ending(edge, old, new, false)
}

fn ending<'a>(edge: &'a str, old: &'a str, new: &'a str, same_claim: bool) -> Row<'a> {
    Row::Ending {
        edge,
        by: By::default(),
        ended: old,
        successor: Some(new),
        effective_at: None,
        same_claim,
    }
}

fn withdraw(edge: &str) -> Row<'_> {
    Row::Withdrawal {
        edge,
        by: By::default(),
    }
}

/// catches: a dependent of an earlier version missed, a dependent's own later version
/// missed, a step along a withdrawn edge or to a different claim, a version of the root
/// taken for a dependent, and a path that stops at a belief which is hidden or over.
#[tokio::test]
async fn blast_radius_crosses_versions_and_skips_withdrawn_edges() {
    with_ledger(async |db| {
        let now = at(RUN_TIME);
        let moment = TimeDelta::microseconds(1);
        let mut rows: Vec<Row<'_>> = [
            "direct",
            "cites",
            "rests",
            "rests-no-more",
            "both",
            "sibling",
            "disputes",
            "informed",
            // Three versions of one claim, then a different one.
            "v1",
            "v2",
            "v3",
            "other-claim",
            "on-v1",
            "on-v2",
            "on-v3",
            "on-other",
            // An ending withdrawn between two versions.
            "w1",
            "w2",
            "on-w1",
            "on-w2",
            // What `w2` and `other-claim` cite: no version step leads back from those two.
            "under-w2",
            "under-other",
            // A dependent with two later versions, then a different claim.
            "base",
            "d1",
            "d2",
            "d3",
            "d-other",
            "on-d3",
            "on-d-other",
            // A dependent whose restatement was withdrawn.
            "u1",
            "u2",
            "on-base-2",
            // A dependent that restates an earlier belief.
            "e1",
            "e2",
            "on-e1",
            // Paths and windows.
            "path",
            "past-hidden",
            "past-over",
            "past-unstarted",
            "scheduled",
        ]
        .into_iter()
        .map(belief)
        .collect();
        let window = |id, from, to| {
            Row::Belief(Belief {
                id,
                from,
                to,
                ..Belief::default()
            })
        };
        let start = Belief::default().from;
        rows.extend([
            Row::Belief(Belief {
                id: "hidden",
                by: by("stranger"),
                visibility: Audience::Private,
                ..Belief::default()
            }),
            window("over", start, Some(now)),
            window("last-moment", start, Some(now + moment)),
            window("starts-now", now, None),
            window("unstarted", now + moment, None),
            window("ends-now", start, None),
        ]);
        rows.extend([
            cites("cites", &["direct", "path"]),
            rests("r-1", "rests", "direct"),
            rests("r-2", "rests-no-more", "direct"),
            withdraw("r-2"),
            // Two edges to one source, and two paths: still one row.
            cites("both", &["direct", "cites"]),
            rests("r-3", "both", "direct"),
            Row::Retrieval {
                id: "recall",
                by: By::default(),
                surfaced: &["direct"],
            },
            // It shares a source with `cites`, which makes neither depend on the other.
            cites("sibling", &["path"]),
            Row::Contradiction {
                edge: "c-1",
                by: By::default(),
                anomaly: "anomaly",
                claims: &["direct", "disputes"],
            },
            // `v1` and `v2` still hold, so only the rule keeps them out of an answer.
            Row::Ending {
                edge: "v-1",
                by: By::default(),
                ended: "v1",
                successor: Some("v2"),
                effective_at: Some(now + moment),
                same_claim: true,
            },
            Row::Ending {
                edge: "v-2",
                by: By::default(),
                ended: "v2",
                successor: Some("v3"),
                effective_at: Some(now + moment),
                same_claim: true,
            },
            replaced("v-3", "v3", "other-claim"),
            cites("on-v1", &["v1"]),
            rests("v-4", "on-v2", "v2"),
            cites("on-v3", &["v3"]),
            cites("on-other", &["other-claim"]),
            restated("w-1", "w1", "w2"),
            withdraw("w-1"),
            cites("on-w1", &["w1"]),
            cites("on-w2", &["w2"]),
            cites("w2", &["under-w2"]),
            cites("other-claim", &["under-other"]),
            cites("d1", &["base"]),
            restated("d-1", "d1", "d2"),
            restated("d-2", "d2", "d3"),
            replaced("d-3", "d3", "d-other"),
            cites("on-d3", &["d3"]),
            cites("on-d-other", &["d-other"]),
            cites("u1", &["on-base-2"]),
            restated("u-1", "u1", "u2"),
            withdraw("u-1"),
            cites("e2", &["on-e1"]),
        ]);
        rows.extend([
            restated("e-1", "e1", "e2"),
            cites("hidden", &["path"]),
            cites("past-hidden", &["hidden"]),
            cites("over", &["path"]),
            cites("past-over", &["over"]),
            cites("unstarted", &["path"]),
            cites("past-unstarted", &["unstarted"]),
            rests("p-1", "last-moment", "past-hidden"),
            rests("p-2", "starts-now", "past-hidden"),
            rests("p-3", "ends-now", "past-hidden"),
            rests("p-4", "scheduled", "past-hidden"),
            Row::Ending {
                edge: "p-5",
                by: By::default(),
                ended: "ends-now",
                successor: None,
                effective_at: Some(now),
                same_claim: false,
            },
            Row::Ending {
                edge: "p-6",
                by: By::default(),
                ended: "scheduled",
                successor: None,
                effective_at: Some(now + moment),
                same_claim: false,
            },
            rests("e-2", "on-w2", "e1"),
        ]);
        db.seed(&rows).await;
        let informs = GraphWrite::plain(
            "match $r isa retrieval-event, has concept-id \"recall\";
               $b isa belief, has concept-id \"informed\";
             insert informs-synthesis (retrieval: $r, synthesized: $b);",
        );
        db.store
            .write(&[informs.expecting(1)])
            .await
            .expect("link the recall to a belief");

        let ledger = db.ledger();
        let reader: &dyn LedgerReader = &ledger;
        let ctx = human("reader");
        for (root, dependents) in [
            ("sibling", &[][..]),
            ("cites", &["both"]),
            // Not `informed`: a recall that returned `direct` makes nothing depend on it.
            ("direct", &["both", "cites", "rests"]),
            // Dependents of every version up to the root, and neither the versions nor
            // the dependents of a later one.
            ("v1", &["on-v1"]),
            ("v2", &["on-v1", "on-v2"]),
            ("v3", &["on-v1", "on-v2", "on-v3"]),
            ("other-claim", &["on-other"]),
            ("w1", &["on-w1"]),
            ("w2", &["on-w2"]),
            ("under-w2", &["on-w2", "w2"]),
            ("under-other", &["on-other", "other-claim"]),
            // `d1` to `d3` have ended, which does not stop the walk.
            ("base", &["on-d3"]),
            ("on-base-2", &["u1"]),
            // `on-w2` rests on `e1`, whose claim the dependent `e2` restates.
            ("on-e1", &["e2", "on-w2"]),
            (
                "path",
                &[
                    "both",
                    "cites",
                    "last-moment",
                    "past-hidden",
                    "past-over",
                    "past-unstarted",
                    "scheduled",
                    "sibling",
                    "starts-now",
                ],
            ),
        ] {
            assert_eq!(
                reader.blast_radius(&ctx, &mem(root)).await.unwrap(),
                dependents.iter().map(|id| mem(id)).collect::<Vec<_>>(),
                "blast radius of `{root}`"
            );
        }
    })
    .await;
}

/// The links of each long path below.
const DEPTH: usize = 160;

/// Beliefs `{prefix}000` to `{prefix}{count - 1}`.
fn numbered(prefix: &str, count: usize) -> Vec<String> {
    (0..count).map(|i| format!("{prefix}{i:03}")).collect()
}

/// catches: a recursion that nests one level per edge, which overflows the server's stack
/// some 36 levels down, and one that does not end, or answers its own root, on a cycle.
#[tokio::test]
async fn blast_radius_of_a_deep_chain_and_a_cycle() {
    with_ledger(async |db| {
        // Each belief rests on the one before it.
        let chain = numbered("chain", DEPTH + 1);
        // Each belief restates the one before it.
        let versions = numbered("version", DEPTH + 1);
        // Each belief rests on the one before it, and the first restates the last.
        let cycle = numbered("cycle", 40);
        let edges: Vec<String> = numbered("edge", 2 * DEPTH + cycle.len());
        let mut edge = edges.iter();
        let mut rows: Vec<Row<'_>> = [&chain, &versions, &cycle]
            .into_iter()
            .flatten()
            .map(|id| belief(id))
            .collect();
        rows.extend([belief("on-the-first"), belief("under-the-first")]);
        for path in [&chain, &cycle] {
            for pair in path.windows(2) {
                rows.push(rests(edge.next().unwrap(), &pair[1], &pair[0]));
            }
        }
        for pair in versions.windows(2) {
            rows.push(restated(edge.next().unwrap(), &pair[0], &pair[1]));
        }
        rows.push(restated(
            edge.next().unwrap(),
            cycle.last().unwrap(),
            &cycle[0],
        ));
        let sources = [versions[0].as_str()];
        rows.push(cites("on-the-first", &sources));
        rows.push(cites(&versions[0], &["under-the-first"]));
        db.seed(&rows).await;

        let ledger = db.ledger();
        let ctx = human("reader");
        let ids = |ids: &[String]| ids.iter().map(|id| mem(id)).collect::<Vec<MemId>>();
        for (root, dependents) in [
            (&chain[0], ids(&chain[1..])),
            // Back over every version to what depends on the first.
            (&versions[DEPTH], vec![mem("on-the-first")]),
            // Forward over every version of a dependent, of which only the last holds.
            (
                &"under-the-first".to_string(),
                vec![mem("on-the-first"), mem(&versions[DEPTH])],
            ),
            // The last belief of the cycle has ended, and the root is not its own dependent.
            (&cycle[0], ids(&cycle[1..cycle.len() - 1])),
            (
                &cycle[20],
                ids(&[&cycle[..20], &cycle[21..cycle.len() - 1]].concat()),
            ),
        ] {
            assert_eq!(
                ledger.blast_radius(&ctx, &mem(root)).await.unwrap(),
                dependents,
                "blast radius of `{root}`"
            );
        }
    })
    .await;
}

/// catches: a hidden belief told apart from a missing one, or answered as one on which
/// nothing depends.
#[tokio::test]
async fn a_hidden_target_is_not_found() {
    with_ledger(async |db| {
        let private = |id, owner| {
            Row::Belief(Belief {
                id,
                by: by(owner),
                visibility: Audience::Private,
                ..Belief::default()
            })
        };
        db.seed(&[
            private("hidden", "stranger"),
            private("own", "reader"),
            belief("dependent"),
            cites("dependent", &["hidden", "own"]),
            // Its owner sees it, but it is no belief.
            Row::Episode {
                id: "episode",
                by: by("reader"),
            },
        ])
        .await;

        let ledger = db.ledger();
        let ctx = human("reader");
        let mut refusals = Vec::new();
        for id in ["missing", "hidden", "episode"].map(mem) {
            let answer = ledger.blast_radius(&ctx, &id).await;
            let Err(
                err @ EpistemicError::NotFound {
                    field,
                    resource,
                    ids,
                    ..
                },
            ) = &answer
            else {
                panic!("`{id}` is not refused as missing: {answer:?}");
            };
            assert_eq!((*field, *resource), ("id", "belief"), "`{id}`");
            assert_eq!(ids.iter().collect::<Vec<_>>(), [&id]);
            refusals.push(refusal_of(err, &id));
        }
        assert_eq!(refusals[0], refusals[1], "hidden against missing");
        assert_eq!(refusals[0], refusals[2], "an episode against missing");
        assert_eq!(
            ledger.blast_radius(&ctx, &mem("own")).await.unwrap(),
            [mem("dependent")],
            "its owner sees it"
        );
    })
    .await;
}
