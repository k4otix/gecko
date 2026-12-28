//! `belief_list`: its filters, order, pages and cost.

use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use async_trait::async_trait;
use gecko_extension_api::ledger::{ActorClass, Audience, CallOutcome, Method, Tier};
use gecko_extension_api::{BeliefState, EpistemicError, GraphReader, GraphSnapshots, GraphValue};
use gecko_ledger::reads::{BeliefQuery, Cited, MAX_PAGE, ReadScope, belief_list};
use serde_json::{Value, json};

use crate::common::seed::{Belief, By, CREATED, Row, by};
use crate::common::{RUN_TIME, at, fresh, with_ledger};
use crate::views::{History, READER, ids, list, try_list, whole_page, write};

const PAST: &str = "2026-02-01T00:00:00Z";
const SOON: &str = "2026-03-20T00:00:00Z";

/// An extension's relations from a belief to an episode; `probe-link` also to a concept.
const EDGES: &str = r#"define
  relation probe-link @doc("A test edge."),
      relates claim @card(1) @doc("The belief."),
      relates about @card(0..1) @doc("A concept."),
      relates seen @card(0..1) @doc("An episode.");
  relation probe-other @doc("Another test edge."),
      relates claim @card(1) @doc("The belief."),
      relates seen @card(1) @doc("An episode.");
  belief plays probe-link:claim, plays probe-other:claim;
  concept plays probe-link:about;
  episode plays probe-link:seen, plays probe-other:seen;
"#;

fn query(set: impl FnOnce(&mut BeliefQuery)) -> BeliefQuery {
    let mut query = whole_page();
    set(&mut query);
    query
}

/// catches: a filter that reads another value than the row shows, takes an ending that was
/// withdrawn, lists one belief twice, or discloses a hidden belief or a hidden item.
#[tokio::test]
async fn each_filter_keeps_its_rows() {
    // Recorded times, all after every world time but the open ends.
    const WRITTEN: &str = "2026-05-01T00:00:00Z";
    const ENDED: &str = "2026-05-02T00:00:00Z";
    with_ledger(async |db| {
        db.define(EDGES).await;
        let mut h = History::default();
        let team = |id, owner, method| Belief {
            id,
            by: by(owner),
            method,
            ..Belief::default()
        };
        h.belief(team("a-human", "alice", Method::HumanAssertion));
        h.belief(team("b-tool", "alice", Method::ExternalTool));
        h.belief(team("c-llm", "bob", Method::LlmSynthesis));
        h.private("d-private", READER);
        h.private("e-hidden", "alice");
        let written = By::default().created(at(WRITTEN));
        for id in ["f-retracted", "g-scheduled", "h-replaced", "i-restored"] {
            h.belief(Belief {
                id,
                by: written,
                ..Belief::default()
            });
        }
        let ended = By::default().created(at(ENDED));
        h.ending(ended, "f-retracted", None, None, false);
        h.ending(ended, "g-scheduled", None, Some(SOON), false);
        // The reader cannot see the successor, and is still told that there is one.
        h.ending(ended, "h-replaced", Some("e-hidden"), Some(PAST), false);
        let withdrawn = h.end("i-restored", None);
        h.withdraw(withdrawn);
        for (id, owner) in [("mine", READER), ("theirs", "alice")] {
            h.rows.push(Row::Episode { id, by: by(owner) });
        }
        db.seed(&h.rows).await;
        for (belief, relation, episode) in [
            ("a-human", "probe-link", "mine"),
            ("b-tool", "probe-link", "theirs"),
            ("c-llm", "probe-other", "mine"),
            ("d-private", "probe-link", "mine"),
            ("d-private", "probe-link", "mine"),
            ("e-hidden", "probe-link", "mine"),
        ] {
            write(
                db,
                &format!(
                    "match $b isa belief, has concept-id \"{belief}\";
                       $e isa episode, has concept-id \"{episode}\";
                     insert {relation} (claim: $b, seen: $e);"
                ),
            )
            .await;
        }

        let all: &[&str] = &["i", "h", "g", "f", "d", "c", "b", "a"];
        let cases: [(&str, BeliefQuery, &[&str]); 26] = [
            ("none", query(|_| {}), all),
            (
                "asserted",
                query(|q| q.state = Some(BeliefState::Asserted)),
                &["i", "d", "c", "b", "a"],
            ),
            (
                "retracted",
                query(|q| q.state = Some(BeliefState::Retracted)),
                &["g", "f"],
            ),
            (
                "superseded",
                query(|q| q.state = Some(BeliefState::Superseded)),
                &["h"],
            ),
            (
                "user-stated",
                query(|q| q.entrenchment = Some(Tier::UserStated)),
                &["i", "h", "g", "f", "d", "a"],
            ),
            (
                "tool-derived",
                query(|q| q.entrenchment = Some(Tier::ToolDerived)),
                &["b"],
            ),
            ("llm", query(|q| q.entrenchment = Some(Tier::Llm)), &["c"]),
            ("from llm", query(|q| q.min_tier = Some(Tier::Llm)), all),
            (
                "from tool-derived",
                query(|q| q.min_tier = Some(Tier::ToolDerived)),
                &["i", "h", "g", "f", "d", "b", "a"],
            ),
            (
                "from user-stated",
                query(|q| q.min_tier = Some(Tier::UserStated)),
                &["i", "h", "g", "f", "d", "a"],
            ),
            (
                "tool-derived, from llm",
                query(|q| {
                    q.entrenchment = Some(Tier::ToolDerived);
                    q.min_tier = Some(Tier::Llm);
                }),
                &["b"],
            ),
            (
                "llm, from tool-derived",
                query(|q| {
                    q.entrenchment = Some(Tier::Llm);
                    q.min_tier = Some(Tier::ToolDerived);
                }),
                &[],
            ),
            (
                "of alice",
                query(|q| q.owner = Some("alice".into())),
                &["b", "a"],
            ),
            (
                "of the reader",
                query(|q| q.owner = Some(READER.into())),
                &["d"],
            ),
            (
                "team",
                query(|q| q.visibility = Some(Audience::Team)),
                &["i", "h", "g", "f", "c", "b", "a"],
            ),
            (
                "private",
                query(|q| q.visibility = Some(Audience::Private)),
                &["d"],
            ),
            (
                "with an edge",
                query(|q| q.edge_kind = Some("probe-link".into())),
                &["d", "a"],
            ),
            (
                "with another edge",
                query(|q| q.edge_kind = Some("probe-other".into())),
                &["c"],
            ),
            // By all that is recorded now.
            (
                "holding on day one",
                query(|q| q.as_of = Some(at(CREATED))),
                &["i", "h", "g", "d", "c", "b", "a"],
            ),
            (
                "holding since the replacement",
                query(|q| q.as_of = Some(at(PAST))),
                &["i", "g", "d", "c", "b", "a"],
            ),
            (
                "holding since the scheduled end",
                query(|q| q.as_of = Some(at(SOON))),
                &["i", "d", "c", "b", "a"],
            ),
            // As recorded then.
            (
                "known before four were written",
                query(|q| q.known_at = Some(at("2026-04-30T00:00:00Z"))),
                &["d", "c", "b", "a"],
            ),
            (
                "known before they ended",
                query(|q| q.known_at = Some(at(WRITTEN))),
                all,
            ),
            (
                "known once they had ended",
                query(|q| q.known_at = Some(at(ENDED))),
                &["i", "d", "c", "b", "a"],
            ),
            (
                "known once they had ended, of day one",
                query(|q| {
                    q.known_at = Some(at(ENDED));
                    q.as_of = Some(at(CREATED));
                }),
                &["i", "h", "g", "d", "c", "b", "a"],
            ),
            (
                "several at once",
                query(|q| {
                    q.state = Some(BeliefState::Asserted);
                    q.owner = Some("alice".into());
                    q.min_tier = Some(Tier::UserStated);
                    q.visibility = Some(Audience::Team);
                    q.contested = Some(false);
                    q.edge_kind = Some("probe-link".into());
                    q.known_at = Some(at(ENDED));
                }),
                &["a"],
            ),
        ];
        for (case, query, expected) in cases {
            let page = list(db, READER, &query).await;
            // Each id starts with a letter of its own.
            let found: Vec<&str> = ids(&page).into_iter().map(|id| &id[..1]).collect();
            assert_eq!(found, expected, "{case}");
        }

        // An actor the graph has never met sees the team's, and is not written down.
        let before = db.counts().await;
        let stranger = fresh(ActorClass::Human).actor;
        let page = list(db, stranger.as_str(), &whole_page()).await;
        assert_eq!(page.beliefs.len(), 7);
        assert_eq!(db.counts().await, before);
    })
    .await;
}

/// Beliefs by what they cite. Every source is dated against the order of its id.
fn citing() -> History {
    let mut h = History::default();
    h.beliefs(&["a-source", "b-nothing", "c-several", "d-shared"]);
    h.beliefs(&["e-hidden", "f-mixed", "g-receipt", "h-indirect"]);
    h.private("z-hidden", "alice");
    for (id, owner, visibility, said) in [
        ("m-1", READER, Audience::Private, "2026-01-03T00:00:00Z"),
        ("m-2", READER, Audience::Private, "2026-01-02T00:00:00Z"),
        ("m-3", "alice", Audience::Team, "2026-01-01T00:00:00Z"),
        ("m-4", "alice", Audience::Private, "2026-01-01T00:00:00Z"),
        ("m-5", READER, Audience::Private, "2026-01-02T00:00:00Z"),
    ] {
        h.rows.push(Row::Message {
            id,
            by: by(owner),
            visibility,
            said: at(said),
        });
    }
    h.observation("o-mine", READER, CallOutcome::Ok);
    h.observation("o-theirs", "alice", CallOutcome::Error);
    h.cites("a-source", &["m-1"]);
    h.cites("c-several", &["m-1", "m-2", "m-3", "m-5"]);
    h.cites("d-shared", &["m-3"]);
    h.cites("e-hidden", &["m-4"]);
    h.cites(
        "f-mixed",
        &["m-2", "m-4", "o-mine", "o-theirs", "a-source", "z-hidden"],
    );
    h.cites("g-receipt", &["o-mine"]);
    h.cites("h-indirect", &["a-source"]);
    h
}

/// catches: only the reader's own messages counted; a hidden one disclosed; a receipt, or a
/// message behind a belief it cites, taken for one; a row repeated, which cuts the page short.
#[tokio::test]
async fn the_list_keeps_the_beliefs_that_cite_a_message_the_reader_can_see() {
    with_ledger(async |db| {
        db.seed(&citing().rows).await;
        let mut cites = query(|q| q.cites = Some(Cited::Episode));
        let page = list(db, READER, &cites).await;
        assert_eq!(ids(&page), ["f-mixed", "d-shared", "c-several", "a-source"]);

        cites.limit = NonZeroUsize::new(3).unwrap();
        let page = list(db, READER, &cites).await;
        assert_eq!(ids(&page), ["f-mixed", "d-shared", "c-several"]);
        assert!(page.has_more);
    })
    .await;
}

/// catches: messages in the order of their ids; a hidden source shown or counted; one that the
/// reader sees twice over counted twice; the message of a cited belief taken for its own.
#[tokio::test]
async fn a_row_has_the_messages_its_belief_cites() {
    with_ledger(async |db| {
        db.seed(&citing().rows).await;
        let page = list(db, READER, &query(|q| q.messages = true)).await;
        let shown: Vec<_> = page
            .beliefs
            .iter()
            .map(|b| {
                let messages = b.messages.as_ref().expect("the list asked for messages");
                let messages: Vec<_> = messages.iter().map(|m| (&*m.text, m.event_time)).collect();
                (b.row.id.as_str(), messages, b.other_sources)
            })
            .collect();
        let [one, two, three] = [
            "2026-01-01T00:00:00Z",
            "2026-01-02T00:00:00Z",
            "2026-01-03T00:00:00Z",
        ]
        .map(at);
        assert_eq!(
            shown,
            [
                ("h-indirect", vec![], Some(1)),
                ("g-receipt", vec![], Some(1)),
                // Two receipts, one the reader's own, and a belief.
                ("f-mixed", vec![("m-2", two)], Some(3)),
                ("e-hidden", vec![], Some(0)),
                ("d-shared", vec![("m-3", one)], Some(0)),
                (
                    "c-several",
                    vec![("m-3", one), ("m-2", two), ("m-5", two), ("m-1", three)],
                    Some(0)
                ),
                ("b-nothing", vec![], Some(0)),
                ("a-source", vec![("m-1", three)], Some(0)),
            ]
        );

        let unasked = list(db, READER, &whole_page()).await;
        assert!(
            unasked
                .beliefs
                .iter()
                .all(|b| b.messages.is_none() && b.other_sources.is_none())
        );
    })
    .await;
}

/// catches: a relation of the ledger's own taken as an edge, which would tell the reader of
/// recalls and contradictions they cannot see, a misspelt one answered with an empty page, and a
/// page beyond the size the statuses are meant for.
#[tokio::test]
async fn a_query_out_of_bounds_is_refused() {
    with_ledger(async |db| {
        for (query, field) in [
            (
                query(|q| q.edge_kind = Some("surfaced".into())),
                "edge_kind",
            ),
            (
                query(|q| q.edge_kind = Some("probe-none".into())),
                "edge_kind",
            ),
            (
                query(|q| q.edge_kind = Some("citation".into())),
                "edge_kind",
            ),
            (
                query(|q| q.limit = NonZeroUsize::new(MAX_PAGE + 1).unwrap()),
                "limit",
            ),
        ] {
            let answer = try_list(db, READER, &query).await;
            let Err(EpistemicError::InvalidInput(message)) = &answer else {
                panic!("{query:?} is not refused: {answer:?}");
            };
            assert!(message.starts_with(field), "{message}");
        }
    })
    .await;
}

/// catches: a wrong or missing field of a row, or one under another name than the contract's.
#[tokio::test]
async fn a_row_has_the_fields_of_the_contract() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.by_method("tool", Method::ExternalTool);
        h.private("own", READER);
        h.windowed("over", CREATED, Some(PAST));
        h.cites("tool", &["over"]);
        h.contradict(By::default(), &["tool", "own"]);
        h.end("tool", Some(SOON));
        db.seed(&h.rows).await;
        write(
            db,
            "match $b isa belief, has concept-id \"tool\"; insert $b has confidence 0.25;",
        )
        .await;

        let page = list(db, READER, &whole_page()).await;
        assert_eq!(
            serde_json::to_value(&page).unwrap(),
            json!({
                "beliefs": [
                    {
                        "id": "tool", "text": "tool", "method": "external-tool",
                        "entrenchment": "tool-derived", "confidence": 0.25, "visibility": "team",
                        "owners": ["seeder"], "recorded_from": CREATED, "state": "retracted",
                        "holds_now": true, "contested": true, "supported": false,
                        "undermined": "expired",
                    },
                    {
                        "id": "own", "text": "own", "method": "human-assertion",
                        "entrenchment": "user-stated", "confidence": null, "visibility": "private",
                        "owners": [READER], "recorded_from": CREATED, "state": "asserted",
                        "holds_now": true, "contested": true, "supported": null,
                        "undermined": null,
                    },
                    {
                        "id": "over", "text": "over", "method": "human-assertion",
                        "entrenchment": "user-stated", "confidence": null, "visibility": "team",
                        "owners": ["seeder"], "recorded_from": CREATED, "state": "asserted",
                        "holds_now": false, "contested": false, "supported": null,
                        "undermined": null,
                    },
                ],
                "has_more": false,
                "next_cursor": null,
            })
        );
    })
    .await;
}

/// A reader that counts the queries it passes on.
struct Counting<'a> {
    inner: Box<dyn GraphReader + 'a>,
    queries: AtomicUsize,
}

#[async_trait]
impl GraphReader for Counting<'_> {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        self.inner.read(query, vars, row).await
    }

    async fn read_rows(
        &self,
        query: &str,
        vars: &[String],
        rows: &[Vec<GraphValue>],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.queries.fetch_add(1, Ordering::SeqCst);
        self.inner.read_rows(query, vars, rows).await
    }
}

/// catches: a page that repeats or skips a row, or tells of a hidden one by `has_more`; a
/// status read once per row.
#[tokio::test]
async fn pages_are_exact_and_cost_the_same_at_any_size() {
    with_ledger(async |db| {
        let visible: Vec<&'static str> = (0..101).map(|i| &*format!("b-{i:03}").leak()).collect();
        let mut h = History::default();
        h.beliefs(&visible);
        // Hidden from the reader: below the last row, between two and above the first.
        for id in ["a-below", "b-050-between", "c-above"] {
            h.private(id, "stranger");
        }
        for pair in visible.windows(2) {
            h.rests(pair[1], pair[0]);
        }
        h.end(visible[0], None);
        // Each cites a message, and one several.
        for id in ["m-1", "m-2", "m-3"] {
            h.rows.push(Row::Episode { id, by: by(READER) });
        }
        h.cites(visible[100], &["m-1", "m-2", "m-3"]);
        for id in &visible[..100] {
            h.cites(id, &["m-1"]);
        }
        db.seed(&h.rows).await;
        let newest_first: Vec<&str> = visible.iter().rev().copied().collect();

        for (size, pages) in [(40, 3), (100, 2), (1, 0)] {
            let mut query = query(|q| q.limit = NonZeroUsize::new(size).unwrap());
            if pages == 0 {
                let page = list(db, READER, &query).await;
                assert_eq!(ids(&page), newest_first[..1]);
                assert!(page.has_more);
                continue;
            }
            for (i, expected) in newest_first.chunks(size).enumerate() {
                let page = list(db, READER, &query).await;
                assert_eq!(ids(&page), expected, "page {i} of {size}");
                assert_eq!(page.has_more, i + 1 < pages, "page {i} of {size}");
                let last = expected.last().map(|&id| id.to_owned());
                assert_eq!(page.next_cursor, last.filter(|_| page.has_more));
                query.cursor = page.next_cursor;
            }
            assert_eq!(query.cursor, None, "{pages} pages of {size}");
        }
        // Exactly a page: no more follow, though a hidden belief does.
        let page = list(
            db,
            READER,
            &query(|q| {
                q.limit = NonZeroUsize::new(3).unwrap();
                q.cursor = Some(visible[3].into());
            }),
        )
        .await;
        assert_eq!(ids(&page), ["b-002", "b-001", "b-000"]);
        assert_eq!((page.has_more, page.next_cursor), (false, None));

        for (cites, messages) in [
            (None, false),
            (Some(Cited::Episode), false),
            (Some(Cited::Episode), true),
        ] {
            let mut queries = Vec::new();
            for size in [1, 100] {
                let counting = Counting {
                    inner: db.store.snapshot().await.unwrap(),
                    queries: AtomicUsize::new(0),
                };
                let actor = READER.into();
                let scope = ReadScope::new(&counting, &actor, at(RUN_TIME));
                let query = query(|q| {
                    q.limit = NonZeroUsize::new(size).unwrap();
                    q.cites = cites;
                    q.messages = messages;
                });
                let page = belief_list(&scope, &query).await.unwrap();
                assert_eq!(page.beliefs.len(), size);
                queries.push(counting.queries.into_inner());
            }
            assert_eq!(
                queries[0], queries[1],
                "queries for 1 row and for 100, {cites:?}, {messages}"
            );
        }
    })
    .await;
}

/// The time a page of 25 takes among 10,000 beliefs, half of which cite a receipt or a hidden
/// message. Runs only with `GECKO_LEDGER_LATENCY` set.
#[tokio::test]
async fn list_latency_on_10k_beliefs() {
    if std::env::var_os("GECKO_LEDGER_LATENCY").is_none() {
        eprintln!("skipping: GECKO_LEDGER_LATENCY is not set");
        return;
    }
    with_ledger(async |db| {
        let mut h = History::default();
        h.observation("o", READER, CallOutcome::Ok);
        for i in 0..500 {
            let owner = if i < 300 { READER } else { "alice" };
            h.rows.push(Row::Episode {
                id: format!("m-{i:03}").leak(),
                by: by(owner),
            });
        }
        db.seed(&h.rows).await;
        for chunk in (0..10_000).collect::<Vec<usize>>().chunks(500) {
            let mut h = History::default();
            for &i in chunk {
                let id: &str = format!("b-{i:05}").leak();
                h.beliefs(&[id]);
                let sources: Vec<&str> = match i {
                    // One in a hundred is drawn from three messages.
                    _ if i % 100 == 0 => (0..3)
                        .map(|k| &*format!("m-{:03}", i / 100 * 3 + k).leak())
                        .collect(),
                    _ if i % 4 == 1 => vec!["o"],
                    _ if i % 4 == 3 => vec![format!("m-{:03}", 300 + i % 200).leak()],
                    _ => continue,
                };
                h.cites(id, sources.leak());
            }
            db.seed(&h.rows).await;
        }
        // The reader without a message of their own is the one with no match.
        for (reader, matches) in [(READER, 25), ("stranger", 0)] {
            for (cites, messages) in [
                (None, false),
                (None, true),
                (Some(Cited::Episode), false),
                (Some(Cited::Episode), true),
            ] {
                let query = query(|q| {
                    q.limit = NonZeroUsize::new(25).unwrap();
                    q.cites = cites;
                    q.messages = messages;
                });
                let mut times = Vec::new();
                for _ in 0..5 {
                    let started = std::time::Instant::now();
                    let page = list(db, reader, &query).await;
                    times.push(started.elapsed());
                    if cites.is_some() {
                        assert_eq!(page.beliefs.len(), matches);
                    }
                }
                println!("{reader}, {cites:?}, messages {messages}: {times:?}");
            }
        }
    })
    .await;
}
