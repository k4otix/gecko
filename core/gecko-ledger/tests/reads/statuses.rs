//! `supported`, `undermined` and `contested` (SPEC 5.5 to 5.7), as the list and the card
//! show them. The expected answers are written by hand from the definitions.

use gecko_extension_api::ledger::Undermined::{self, Expired, Refuted};
use gecko_extension_api::ledger::{CallOutcome, Method};
use gecko_extension_api::{GraphStore, GraphWrite};
use gecko_ledger::reads::BeliefQuery;

use crate::common::seed::{Belief, CREATED, Row, by};
use crate::common::{RUN_TIME, at, with_ledger};
use crate::views::{History, READER, by_id, card, whole_page};

// Around the time every read below is asked at.
const PAST: &str = "2026-02-01T00:00:00Z";
const NOW: &str = RUN_TIME;
const SOON: &str = "2026-03-20T00:00:00Z";
const LATER: &str = "2026-04-01T00:00:00Z";

/// What a belief is whose only support is the one named, for [`READER`].
const SUPPORTS: &[(&str, Option<Undermined>)] = &[
    ("holds", None),
    ("retracted", Some(Refuted)),
    ("corrected", Some(Refuted)),
    ("world-changed", Some(Expired)),
    ("over", Some(Expired)),
    ("over-now", Some(Expired)),
    ("over-soon", None),
    ("ended-at-past", Some(Expired)),
    ("ended-at-now", Some(Expired)),
    ("ended-at-soon", None),
    // Judged at the start of its window, which is still to come.
    ("unstarted", None),
    ("unstarted-ends-later", None),
    ("unstarted-retracted", Some(Refuted)),
    // An ending that was withdrawn does not count, also beside one that does.
    ("restored", None),
    ("restored-then-ended", Some(Expired)),
    // The claim goes on in its last version, whatever became of the versions before it.
    ("restated", None),
    ("restated-twice", None),
    ("restated-retracted", Some(Refuted)),
    ("restated-over", Some(Expired)),
    ("restated-unstarted", None),
    ("restated-world-changed", Some(Expired)),
    // Its restatement was withdrawn, so it is its own last version again.
    ("restated-withdrawn", None),
    ("restated-withdrawn-retracted", Some(Refuted)),
    ("restated-once-of-twice", None),
    // Only the support itself has to be visible.
    ("restated-hidden", None),
    ("restated-hidden-retracted", Some(Refuted)),
    ("own-retracted", Some(Refuted)),
    ("hidden-retracted", None),
    ("receipt", None),
    // It holds, though what it cites does not: direct supports only.
    ("on-retracted", None),
];

fn supports(h: &mut History) {
    h.beliefs(&[
        "holds",
        "retracted",
        "corrected",
        "world-changed",
        "ended-at-past",
        "ended-at-now",
        "ended-at-soon",
        "restored",
        "restored-then-ended",
        "restated",
        "restated-twice",
        "restated-retracted",
        "restated-over",
        "restated-unstarted",
        "restated-world-changed",
        "restated-withdrawn",
        "restated-withdrawn-retracted",
        "restated-once-of-twice",
        "v-kept",
        "restated-hidden",
        "restated-hidden-retracted",
        "v-live",
        "v-middle",
        "v-last",
        "v-retracted",
        "v-world-changed",
        "v-withdrawn",
    ]);
    h.end("retracted", None);
    h.ending(Default::default(), "corrected", Some("holds"), None, false);
    // Another claim, whose own fate says nothing of the one it replaced.
    let successor = Some("retracted");
    h.ending(
        Default::default(),
        "world-changed",
        successor,
        Some(PAST),
        false,
    );
    h.windowed("over", CREATED, Some(PAST));
    h.windowed("over-now", CREATED, Some(NOW));
    h.windowed("over-soon", CREATED, Some(SOON));
    h.end("ended-at-past", Some(PAST));
    h.end("ended-at-now", Some(NOW));
    h.end("ended-at-soon", Some(SOON));
    h.windowed("unstarted", SOON, None);
    h.windowed("unstarted-ends-later", SOON, None);
    h.end("unstarted-ends-later", Some(LATER));
    h.windowed("unstarted-retracted", SOON, None);
    h.end("unstarted-retracted", None);
    for id in ["restored", "restored-then-ended"] {
        let ending = h.end(id, None);
        h.withdraw(ending);
    }
    h.end("restored-then-ended", Some(PAST));

    h.restate("restated", "v-live");
    h.restate("restated-twice", "v-middle");
    h.restate("v-middle", "v-last");
    h.restate("restated-retracted", "v-retracted");
    h.end("v-retracted", None);
    h.windowed("v-over", CREATED, Some(PAST));
    h.restate("restated-over", "v-over");
    h.windowed("v-unstarted", SOON, None);
    h.restate("restated-unstarted", "v-unstarted");
    h.restate("restated-world-changed", "v-world-changed");
    h.ending(
        Default::default(),
        "v-world-changed",
        successor,
        Some(PAST),
        false,
    );
    let restatement = h.restate("restated-withdrawn", "v-withdrawn");
    h.withdraw(restatement);
    h.end("v-withdrawn", None);
    let restatement = h.restate("restated-withdrawn-retracted", "v-live");
    h.withdraw(restatement);
    h.end("restated-withdrawn-retracted", None);
    h.restate("restated-once-of-twice", "v-kept");
    let restatement = h.restate("v-kept", "v-retracted");
    h.withdraw(restatement);
    h.private("v-hidden", "stranger");
    h.restate("restated-hidden", "v-hidden");
    h.private("v-hidden-retracted", "stranger");
    h.restate("restated-hidden-retracted", "v-hidden-retracted");
    h.end("v-hidden-retracted", None);

    h.private("own-retracted", READER);
    h.end("own-retracted", None);
    h.private("hidden-retracted", "stranger");
    h.end("hidden-retracted", None);
    h.observation("receipt", READER, CallOutcome::Ok);
    h.beliefs(&["on-retracted"]);
    h.cites("on-retracted", &["retracted"]);
}

/// A team belief of `dependent`, by whom the tests below list.
fn dependent(h: &mut History, id: &'static str) {
    h.belief(Belief {
        id,
        by: by("dependent"),
        ..Belief::default()
    });
}

fn dependents() -> BeliefQuery {
    BeliefQuery {
        owner: Some("dependent".into()),
        ..whole_page()
    }
}

/// catches: a support judged by a version that is not its last, at the wrong instant, or by
/// an ending or a rests-on that was withdrawn; a refuted support told as expired; a hidden
/// support disclosed.
#[tokio::test]
async fn undermined_follows_the_direct_supports() {
    with_ledger(async |db| {
        let mut h = History::default();
        supports(&mut h);
        for (support, _) in SUPPORTS {
            let cites: &'static str = format!("cites {support}").leak();
            let rests: &'static str = format!("rests on {support}").leak();
            dependent(&mut h, cites);
            dependent(&mut h, rests);
            h.cites(cites, std::slice::from_ref(support));
            h.rests(rests, support);
        }
        for id in ["none", "withdrew", "mixed", "expired and intact"] {
            dependent(&mut h, id);
        }
        let withdrawn = h.rests("withdrew", "retracted");
        h.withdraw(withdrawn);
        h.cites("mixed", &["over", "retracted", "ended-at-past"]);
        h.rests("mixed", "holds");
        h.cites("expired and intact", &["holds", "over"]);
        db.seed(&h.rows).await;

        let rows = by_id(db, READER, &dependents()).await;
        assert_eq!(rows.len(), 2 * SUPPORTS.len() + 4);
        for (support, expected) in SUPPORTS {
            for id in [format!("cites {support}"), format!("rests on {support}")] {
                assert_eq!(rows[&id].undermined, *expected, "`{id}`");
            }
        }
        for (id, expected) in [
            ("none", None),
            ("withdrew", None),
            ("mixed", Some(Refuted)),
            ("expired and intact", Some(Expired)),
        ] {
            assert_eq!(rows[id].undermined, expected, "`{id}`");
        }

        // The owner of the hidden support is told, on the card as in the list.
        let as_stranger = by_id(db, "stranger", &dependents()).await;
        let id = "rests on hidden-retracted";
        assert_eq!(as_stranger[id].undermined, Some(Refuted));
        for (actor, listed) in [("stranger", &as_stranger[id]), (READER, &rows[id])] {
            let card = card(db, actor, id).await;
            let shown = (&card.row, card.supported, card.undermined);
            assert_eq!(shown, (&listed.row, listed.supported, listed.undermined));
        }
    })
    .await;
}

/// catches: a belief told as undermined by what a recall it drew on returned, which it neither
/// cites nor rests on.
#[tokio::test]
async fn what_a_recall_returned_undermines_nothing() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.beliefs(&["retracted"]);
        h.end("retracted", None);
        dependent(&mut h, "drew on a recall");
        h.rows.push(Row::Retrieval {
            id: "recall",
            by: by("dependent"),
            surfaced: &["retracted"],
        });
        db.seed(&h.rows).await;
        let link = GraphWrite::plain(
            "match $b isa belief, has concept-id \"drew on a recall\";
               $r isa retrieval-event, has concept-id \"recall\";
             insert informs-synthesis (synthesized: $b, retrieval: $r);",
        );
        db.store
            .write(&[link.expecting(1)])
            .await
            .expect("link the belief to the recall");

        // Only its owner can see the recall.
        for actor in [READER, "dependent"] {
            let rows = by_id(db, actor, &dependents()).await;
            assert_eq!(rows["drew on a recall"].undermined, None, "{actor}");
        }
    })
    .await;
}

/// catches: a recursion that nests one level per version, which overflows the server's
/// stack, or that does not end where an import left a claim restating itself.
#[tokio::test]
async fn undermined_follows_a_long_chain_of_versions() {
    with_ledger(async |db| {
        let versions: Vec<&'static str> = (0..=160)
            .map(|i| &*format!("version-{i:03}").leak())
            .collect();
        let mut h = History::default();
        h.beliefs(&versions);
        for pair in versions.windows(2) {
            h.restate(pair[0], pair[1]);
        }
        h.end(versions[160], None);
        h.beliefs(&["loop-0", "loop-1", "loop-2"]);
        h.restate("loop-0", "loop-1");
        h.restate("loop-1", "loop-2");
        h.restate("loop-2", "loop-0");
        for (id, support) in [
            ("on the first", versions[0]),
            ("on the last", versions[160]),
            ("on the loop", "loop-0"),
        ] {
            dependent(&mut h, id);
            h.rests(id, support);
        }
        db.seed(&h.rows).await;

        let rows = by_id(db, READER, &dependents()).await;
        assert_eq!(rows["on the first"].undermined, Some(Refuted));
        assert_eq!(rows["on the last"].undermined, Some(Refuted));
        // A claim with no last version has none to judge.
        assert_eq!(rows["on the loop"].undermined, None);
    })
    .await;
}

/// catches: a receipt counted that failed, that is reached through another belief or is only
/// assumed; a method that claims none given a value; another actor's receipt overlooked.
#[tokio::test]
async fn supported_needs_a_cited_receipt_of_success() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.observation("ok", READER, CallOutcome::Ok);
        h.observation("their-ok", "stranger", CallOutcome::Ok);
        h.observation("error", READER, CallOutcome::Error);
        let table: [(&str, Method, &'static [&'static str], Option<bool>); 8] = [
            ("tool", Method::ExternalTool, &["ok"], Some(true)),
            (
                "tool-theirs",
                Method::ExternalTool,
                &["their-ok"],
                Some(true),
            ),
            (
                "tool-both",
                Method::ExternalTool,
                &["error", "ok"],
                Some(true),
            ),
            ("tool-error", Method::ExternalTool, &["error"], Some(false)),
            (
                "tool-indirect",
                Method::ExternalTool,
                &["tool"],
                Some(false),
            ),
            ("tool-bare", Method::ExternalTool, &[], Some(false)),
            ("human", Method::HumanAssertion, &["ok"], None),
            ("llm", Method::LlmSynthesis, &["ok"], None),
        ];
        for (id, method, sources, _) in table {
            h.by_method(id, method);
            if !sources.is_empty() {
                h.cites(id, sources);
            }
        }
        h.rests("tool-bare", "ok");
        db.seed(&h.rows).await;

        let rows = by_id(db, READER, &whole_page()).await;
        assert_eq!(rows.len(), table.len());
        for (id, _, _, expected) in table {
            assert_eq!(rows[id].supported, expected, "`{id}`");
        }
    })
    .await;
}

/// catches: a hidden claim disclosed by the status of the one beside it; a contradiction
/// that was withdrawn, or not yet written, still counting; one that stops counting because a
/// claim ended.
#[tokio::test]
async fn contested_needs_another_visible_claim() {
    const WRITTEN: &str = "2026-05-01T00:00:00Z";
    const BETWEEN: &str = "2026-05-02T00:00:00Z";
    const WITHDRAWN: &str = "2026-05-03T00:00:00Z";
    with_ledger(async |db| {
        let mut h = History::default();
        h.beliefs(&["a1", "a2", "b1", "c1", "c2", "d1", "d2", "e1", "e2", "f"]);
        for id in ["b-hidden", "e-hidden"] {
            h.private(id, "stranger");
        }
        let later = |s| by("filer").created(at(s));
        h.contradict(later(WRITTEN), &["a1", "a2"]);
        h.contradict(later(WRITTEN), &["b1", "b-hidden"]);
        let withdrawn = h.contradict(later(WRITTEN), &["c1", "c2"]);
        h.withdraw_by(later(WITHDRAWN), withdrawn);
        h.contradict(later(WRITTEN), &["d1", "d2"]);
        h.end("d1", None);
        h.contradict(later(WRITTEN), &["e1", "e2", "e-hidden"]);
        db.seed(&h.rows).await;

        let standing: &[&str] = &["a1", "a2", "d1", "d2", "e1", "e2"];
        let with_c: &[&str] = &["a1", "a2", "c1", "c2", "d2", "e1", "e2"];
        let with_b: &[&str] = &[
            "a1", "a2", "b-hidden", "b1", "d1", "d2", "e-hidden", "e1", "e2",
        ];
        for (reader, known_at, expected) in [
            (READER, None, standing),
            ("stranger", None, with_b),
            // A list as recorded then leaves out `d1`, which had ended.
            (READER, Some(WITHDRAWN), &["a1", "a2", "d2", "e1", "e2"]),
            (READER, Some(BETWEEN), with_c),
            (READER, Some(WRITTEN), with_c),
            (READER, Some("2026-04-30T00:00:00Z"), &[]),
        ] {
            let query = BeliefQuery {
                as_of: known_at.map(|_| at(CREATED)),
                known_at: known_at.map(at),
                ..whole_page()
            };
            let rows = by_id(db, reader, &query).await;
            let contested: Vec<&str> = rows
                .values()
                .filter(|b| b.row.contested)
                .map(|b| b.row.id.as_str())
                .collect();
            assert_eq!(
                contested, expected,
                "for {reader} as recorded at {known_at:?}"
            );

            // The filter splits the same rows in two.
            for wanted in [true, false] {
                let query = BeliefQuery {
                    contested: Some(wanted),
                    ..query.clone()
                };
                let found = by_id(db, reader, &query).await;
                let split: Vec<&String> = rows
                    .iter()
                    .filter(|(_, b)| b.row.contested == wanted)
                    .map(|(id, _)| id)
                    .collect();
                assert_eq!(
                    found.keys().collect::<Vec<_>>(),
                    split,
                    "contested={wanted} for {reader} as recorded at {known_at:?}"
                );
            }
        }
    })
    .await;
}
