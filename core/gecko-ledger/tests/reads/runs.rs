//! Run pages and the run list: what a run wrote, each section filtered by visibility, and a
//! run the reader cannot see answering as a missing one.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use gecko_extension_api::ledger::{
    ActorClass, Audience, CallOutcome, Draft, EndRequest, WithdrawnKind,
};
use gecko_extension_api::{
    ActorId, ConceptId, EpistemicError, GraphSnapshots, MemId, ProvenanceSource, RunContext, RunId,
};
use gecko_ledger::reads::{
    self, ConceptStatus, MAX_PAGE, RunCounts, RunPage, RunQuery, RunView, ScanBounds, SurfacedView,
};
use gecko_ledger::reads::{ReadScope, RunContradiction, RunRestsOn, RunWithdrawal};

use crate::common::seed::{By, Row, by, mem};
use crate::common::{Db, RUN_TIME, agent, at, call, draft, human, refusal_of, with_ledger};
use crate::provenance::recall;
use crate::views::{History, write};

async fn try_page(db: &Db, actor: &str, run: &str) -> Result<RunView, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    reads::run_page(&ReadScope::new(&*snapshot, &actor, at(RUN_TIME)), run).await
}

async fn page(db: &Db, actor: &str, run: &str) -> RunView {
    try_page(db, actor, run).await.expect("a run page")
}

async fn list(db: &Db, actor: &str, query: &RunQuery, bounds: Option<ScanBounds>) -> RunPage {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&*snapshot, &actor, at(RUN_TIME));
    match bounds {
        Some(bounds) => reads::run_list_within(&scope, query, bounds).await,
        None => reads::run_list(&scope, query).await,
    }
    .expect("a run list")
}

fn query(limit: usize) -> RunQuery {
    RunQuery {
        limit: NonZeroUsize::new(limit).unwrap(),
        ..RunQuery::default()
    }
}

fn run_ids(page: &RunPage) -> Vec<&str> {
    page.runs.iter().map(|r| r.facts.run_id.as_str()).collect()
}

/// The counts in the order beliefs, episodes, observations, contradictions, rests-on,
/// ended, withdrawals, retrievals.
fn counts(of: [u64; 8]) -> RunCounts {
    let [
        beliefs,
        episodes,
        observations,
        contradictions,
        rests_on,
        ended,
        withdrawals,
        retrievals,
    ] = of;
    RunCounts {
        beliefs,
        episodes,
        observations,
        contradictions,
        rests_on,
        ended,
        withdrawals,
        retrievals,
    }
}

/// The number of items each section of `view` holds, in the order of [`counts`].
fn sizes(view: &RunView) -> RunCounts {
    counts(
        [
            view.beliefs.items.len(),
            view.episodes.items.len(),
            view.observations.items.len(),
            view.contradictions.items.len(),
            view.rests_on.items.len(),
            view.ended.items.len(),
            view.withdrawals.items.len(),
            view.retrievals.items.len(),
        ]
        .map(|n| n as u64),
    )
}

fn set<'a>(ids: impl IntoIterator<Item = &'a str>) -> BTreeSet<&'a str> {
    ids.into_iter().collect()
}

/// catches: a section that misses what the run wrote, holds what another run wrote or what
/// the reader cannot see, a list whose counts differ from the page, a withdrawn ending not
/// marked, and an assumption or a contradiction in force marked as withdrawn.
#[tokio::test]
async fn a_run_page_holds_what_the_run_wrote_that_the_reader_may_see() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let team = async |ctx: &RunContext, text: &str, evidence: &[&MemId]| {
            let draft = Draft {
                visibility: Some(Audience::Team),
                ..draft(ctx, text, evidence)
            };
            ledger.assert(ctx, draft).await.unwrap()
        };
        let setup = human("a");
        let t1 = team(&setup, "t1", &[]).await;
        let t2 = team(&setup, "t2", &[]).await;
        let t3 = team(&setup, "t3", &[]).await;
        let p1 = ledger
            .assert(&setup, draft(&setup, "p1", &[]))
            .await
            .unwrap();
        let ep0 = ledger.observe(&setup, "before", None).await.unwrap();

        let run = human("a");
        let ep = ledger.observe(&run, "seen", None).await.unwrap();
        let b1 = team(&run, "b1", &[]).await;
        let b2 = ledger.assert(&run, draft(&run, "b2", &[])).await.unwrap();
        let obs = run.push_observation(call(CallOutcome::Ok));
        let b3 = team(&run, "b3", &[&obs]).await;
        let both = ledger
            .contest(&run, &[t1.clone(), t2.clone()])
            .await
            .unwrap();
        let one = ledger
            .contest(&run, &[p1.clone(), t1.clone()])
            .await
            .unwrap();
        let shown = ledger
            .rests_on(&run, &t1, std::slice::from_ref(&t2))
            .await
            .unwrap();
        ledger
            .rests_on(&run, &t2, std::slice::from_ref(&ep0))
            .await
            .unwrap();
        let end = async |id: &MemId| {
            let request = EndRequest {
                id: id.clone(),
                successor: None,
                effective_at: None,
                same_claim: false,
                reason: Some("wrong".into()),
                max_tier: None,
            };
            ledger.end(&run, request).await.unwrap()
        };
        let of_t3 = end(&t3).await;
        end(&p1).await;
        ledger
            .withdraw(&run, of_t3.edge.as_str(), Some("right after all"))
            .await
            .unwrap();
        // Recalls are written by their own run; this one is moved to the run under test.
        write(
            db,
            &format!(
                "match $r isa doc-run, has run-id \"{}\";
                   $ag isa agent, has agent-id \"a\"; $b isa belief, has concept-id \"{b1}\";
                   $p isa belief, has concept-id \"{p1}\";
                 insert $re isa retrieval-event, has concept-id \"ret\",
                     has created-at 2026-02-01T00:00:00, has event-time 2026-02-01T00:00:00,
                     has retrieval-method \"semantic\", has candidate-count 7;
                   source-link (memory: $re, origin: $r);
                   ownership (owned: $re, owner: $ag), has visibility \"private\";
                   informs-synthesis (retrieval: $re, synthesized: $b);
                   informs-synthesis (retrieval: $re, synthesized: $p);
                   surfaced (surfacer: $re, item: $p), has similarity-score 0.5;",
                run.run_id
            ),
        )
        .await;
        let run_id = run.run_id.to_string();

        for (actor, expected) in [
            ("a", [3, 1, 1, 2, 2, 2, 1, 1]),
            ("reader", [2, 0, 1, 1, 1, 1, 1, 1]),
        ] {
            let view = page(db, actor, &run_id).await;
            assert_eq!(sizes(&view), counts(expected), "{actor}");
            let listed = list(db, actor, &query(MAX_PAGE), None).await;
            let row = listed
                .runs
                .iter()
                .find(|r| r.facts.run_id == run_id)
                .unwrap_or_else(|| panic!("{actor}: the run is listed"));
            assert_eq!(row.counts, counts(expected), "{actor}");
            assert_eq!(row.facts, view.facts);
        }

        let view = page(db, "reader", &run_id).await;
        assert_eq!(view.facts.actor.as_deref(), Some("a"));
        assert_eq!(view.facts.actor_class, Some(ActorClass::Human));
        assert_eq!(view.facts.kind.as_deref(), Some("manual"));
        assert_eq!(view.concept, None);
        assert_eq!(
            set(view.beliefs.items.iter().map(|b| b.row.id.as_str())),
            set([b1.as_str(), b3.as_str()])
        );
        assert_eq!(view.observations.items[0].id, obs.as_str());
        let contradiction = &view.contradictions.items[0];
        let mut claims = vec![t1.to_string(), t2.to_string()];
        claims.sort();
        assert_eq!(
            contradiction,
            &RunContradiction {
                anomaly: both.anomaly.to_string(),
                edge_id: both.edge.to_string(),
                claims,
                created_at: db.created(&mem(both.anomaly.as_str())).await,
                withdrawn: false,
            }
        );
        let rests = &view.rests_on.items[0];
        assert_eq!(
            (rests, rests.created_at > db.created(&b3).await),
            (
                &RunRestsOn {
                    edge_id: shown[0].1.to_string(),
                    resting: t1.to_string(),
                    assumption: t2.to_string(),
                    declarer: Some("a".into()),
                    created_at: rests.created_at,
                    withdrawn: false,
                },
                true
            )
        );
        let ended = &view.ended.items[0];
        assert_eq!(
            (
                ended.edge_id.as_str(),
                ended.belief.id.as_str(),
                ended.successor.as_deref(),
                ended.effective_at,
                ended.reason.as_deref(),
                ended.ender.as_str(),
                ended.withdrawn
            ),
            (
                of_t3.edge.as_str(),
                t3.as_str(),
                None,
                None,
                Some("wrong"),
                "a",
                true
            )
        );
        let withdrawal = &view.withdrawals.items[0];
        assert_eq!(
            withdrawal,
            &RunWithdrawal {
                edge_id: of_t3.edge.to_string(),
                edge_kind: WithdrawnKind::Ending,
                beliefs: vec![t3.to_string()],
                reason: Some("right after all".into()),
                actor: "a".into(),
                created_at: withdrawal.created_at,
            }
        );
        let retrieval = &view.retrievals.items[0];
        assert_eq!(retrieval.candidate_count, None);
        assert_eq!(retrieval.surfaced, [], "it surfaced only a private belief");
        assert_eq!(retrieval.informed, [b1.to_string()], "`p1` is hidden");
        assert_eq!(retrieval.method.as_deref(), Some("semantic"));

        let own = page(db, "a", &run_id).await;
        assert_eq!(
            set(own.beliefs.items.iter().map(|b| b.row.id.as_str())),
            set([b1.as_str(), b2.as_str(), b3.as_str()])
        );
        assert_eq!(own.episodes.items[0].id, ep.as_str());
        assert_eq!(own.episodes.items[0].title.as_deref(), Some("seen"));
        assert_eq!(
            own.episodes.items[0].ingest_time,
            Some(db.created(&ep).await)
        );
        assert_eq!(
            set(own.contradictions.items.iter().map(|c| c.anomaly.as_str())),
            set([both.anomaly.as_str(), one.anomaly.as_str()])
        );
        assert_eq!(
            own.retrievals.items[0].surfaced,
            [SurfacedView {
                id: p1.to_string(),
                similarity: Some(0.5),
                was_used: false,
            }]
        );
        assert_eq!(own.retrievals.items[0].candidate_count, Some(7));
        let mut informed = vec![b1.to_string(), p1.to_string()];
        informed.sort();
        assert_eq!(own.retrievals.items[0].informed, informed);
    })
    .await;
}

/// catches: an edge or a withdrawal shown though an item it touches is hidden, a hidden
/// item named, an anomaly seen through one visible claim, and a withdrawn assumption or
/// contradiction not marked.
#[tokio::test]
async fn an_edge_is_shown_only_with_every_item_it_must_show() {
    with_ledger(async |db| {
        let writer = by("x");
        let mut h = History::default();
        h.beliefs(&["t1", "t2", "t3", "t4"]);
        h.private("p1", "o");
        h.private("p2", "o");
        // Endings: seen, hidden ended belief, hidden successor.
        let seen = h.ending(writer, "t1", Some("t2"), None, false);
        h.ending(writer, "p1", Some("t2"), None, false);
        h.ending(writer, "t3", Some("p2"), None, false);
        for (edge, resting, assumption) in [
            ("r-seen", "t4", "t2"),
            ("r-resting", "p1", "t2"),
            ("r-assumed", "t4", "p1"),
        ] {
            h.rows.push(Row::RestsOn {
                edge,
                by: writer,
                resting,
                assumption,
            });
        }
        let two = h.contradict(writer, &["t1", "t2", "p1"]);
        let one = h.contradict(writer, &["t1", "p1"]);
        for edge in [seen, "r-seen", "r-assumed", two, one] {
            h.withdraw_by(writer, edge);
        }
        db.seed(&h.rows).await;

        let view = page(db, "reader", "seed-x-human").await;
        let ids = |edges: Vec<&str>| {
            edges
                .into_iter()
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
        };
        let ended = view
            .ended
            .items
            .iter()
            .map(|e| e.edge_id.as_str())
            .collect();
        assert_eq!(ids(ended), ids(vec![seen]));
        assert_eq!(view.ended.items[0].successor.as_deref(), Some("t2"));
        let rests = view
            .rests_on
            .items
            .iter()
            .map(|e| e.edge_id.as_str())
            .collect();
        assert_eq!(ids(rests), ids(vec!["r-seen"]));
        assert!(view.rests_on.items[0].withdrawn);
        let [contradiction] = view.contradictions.items.as_slice() else {
            panic!("one contradiction: {:?}", view.contradictions.items);
        };
        assert_eq!(contradiction.claims, ["t1", "t2"]);
        assert!(contradiction.withdrawn);
        let withdrawals: BTreeSet<(&str, &str, Vec<String>)> = view
            .withdrawals
            .items
            .iter()
            .map(|w| (w.edge_id.as_str(), w.edge_kind.as_str(), w.beliefs.clone()))
            .collect();
        let touched = |a: &str, b: &str| vec![a.to_owned(), b.to_owned()];
        assert_eq!(
            withdrawals,
            BTreeSet::from([
                (seen, WithdrawnKind::Ending.as_str(), touched("t1", "t2")),
                (
                    "r-seen",
                    WithdrawnKind::RestsOn.as_str(),
                    touched("t2", "t4")
                ),
                (
                    two,
                    WithdrawnKind::Contradiction.as_str(),
                    touched("t1", "t2")
                ),
            ])
        );

        let owner = page(db, "o", "seed-x-human").await;
        assert_eq!(sizes(&owner), counts([0, 0, 0, 2, 3, 3, 5, 0]));
    })
    .await;
}

/// catches: a run that wrote nothing the reader may see told apart from no run, and a
/// recall shown to someone who neither owns it nor sees what it informed.
#[tokio::test]
async fn a_run_with_nothing_to_show_is_not_found() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.private("p", "o");
        h.rows.push(Row::Episode {
            id: "ep",
            by: by("o"),
        });
        h.observation("obs", "o", CallOutcome::Ok);
        db.seed(&h.rows).await;
        recall(db, "ret", "o", &["p"], &[("p", 0.5)]).await;
        // One that informed nothing, which only its owner may see.
        recall(db, "lone", "o", &[], &[]).await;

        let refused = async |run: &str| {
            let err = try_page(db, "reader", run).await.unwrap_err();
            assert!(
                matches!(
                    &err,
                    EpistemicError::NotFound {
                        field: "run_id",
                        ..
                    }
                ),
                "{err:?}"
            );
            refusal_of(&err, &mem(run))
        };
        let missing = RunId::new().to_string();
        assert_eq!(refused("seed-o-human").await, refused(&missing).await);
        assert_eq!(list(db, "reader", &query(25), None).await.runs, []);
        let own = page(db, "o", "seed-o-human").await;
        assert_eq!(sizes(&own), counts([1, 1, 1, 0, 0, 0, 0, 2]));
    })
    .await;
}

/// catches: a section without its bound, without the flag, or keeping the oldest.
#[tokio::test]
async fn a_section_holds_the_newest_hundred() {
    with_ledger(async |db| {
        let ids: Vec<&str> = (0..101).map(|i| &*format!("b{i:03}").leak()).collect();
        db.seed_beliefs(&ids).await;
        let rows: Vec<Row<'_>> = ids
            .iter()
            .enumerate()
            .map(|(i, id)| Row::Ending {
                // Edge ids run against the stamps, so only the stamps can order them.
                edge: format!("e{:03}", 100 - i).leak(),
                by: By::default()
                    .created(at("2026-02-01T00:00:00Z") + chrono::TimeDelta::seconds(i as i64)),
                ended: id,
                successor: None,
                effective_at: None,
                same_claim: false,
            })
            .collect();
        db.seed(&rows).await;

        let view = page(db, "reader", "seed-seeder-human").await;
        let beliefs: Vec<&str> = view
            .beliefs
            .items
            .iter()
            .map(|b| b.row.id.as_str())
            .collect();
        let newest: Vec<&str> = ids.iter().rev().take(100).copied().collect();
        assert_eq!(beliefs, newest);
        assert!(view.beliefs.has_more);
        let ended: Vec<&str> = view
            .ended
            .items
            .iter()
            .map(|e| e.belief.id.as_str())
            .collect();
        assert_eq!(ended, newest);
        assert!(view.ended.has_more);
        assert!(!view.episodes.has_more);
    })
    .await;
}

/// catches: a filter ignored, a fact lost, and a concept's status read wrongly.
#[tokio::test]
async fn filters_and_facts_follow_what_each_run_recorded() {
    with_ledger(async |db| {
        write(
            db,
            "insert $l isa concept, has concept-id \"kb/live\", has title \"Live\";
               $r isa concept, has concept-id \"kb/retired\", has retired-at 2026-01-01T00:00:00;",
        )
        .await;
        let ledger = db.ledger();
        let wrote = async |ctx: RunContext| {
            let draft = Draft {
                visibility: Some(Audience::Team),
                ..draft(&ctx, "t", &[])
            };
            ledger.assert(&ctx, draft).await.unwrap();
            ctx.run_id.to_string()
        };
        let playbook = |concept: &str| RunContext {
            source: ProvenanceSource::ExecutableDoc {
                concept_id: ConceptId::new(concept),
            },
            ..agent("a")
        };
        let live = wrote(playbook("kb/live")).await;
        let retired = wrote(playbook("kb/retired")).await;
        let gone = wrote(playbook("kb/gone")).await;
        let tool = wrote(RunContext {
            source: ProvenanceSource::Tool {
                name: "remember".into(),
            },
            ..human("b")
        })
        .await;

        for (run, status, title) in [
            (&live, ConceptStatus::Live, Some("Live")),
            (&retired, ConceptStatus::Retired, None),
            (&gone, ConceptStatus::Missing, None),
        ] {
            let view = page(db, "reader", run).await;
            let concept = view.concept.expect("a playbook run has a concept");
            assert_eq!((concept.status, concept.title.as_deref()), (status, title));
            assert_eq!(
                concept.retired_at.is_some(),
                status == ConceptStatus::Retired
            );
            assert_eq!(view.facts.actor_class, Some(ActorClass::Agent));
        }
        let facts = page(db, "reader", &tool).await.facts;
        assert_eq!(facts.tools, ["remember"]);
        assert!(facts.started_at.is_some());

        let all = set([live.as_str(), &retired, &gone, &tool]);
        let cases = [
            (query(25), all.clone()),
            (
                RunQuery {
                    actor: Some(ActorId::new("b")),
                    ..query(25)
                },
                set([tool.as_str()]),
            ),
            (
                RunQuery {
                    kind: Some("executable-doc".into()),
                    ..query(25)
                },
                set([live.as_str(), &retired, &gone]),
            ),
            (
                RunQuery {
                    concept_id: Some("kb/gone".into()),
                    ..query(25)
                },
                set([gone.as_str()]),
            ),
            (
                RunQuery {
                    actor: Some(ActorId::new("b")),
                    kind: Some("executable-doc".into()),
                    ..query(25)
                },
                set([]),
            ),
        ];
        for (query, expected) in cases {
            let listed = list(db, "reader", &query, None).await;
            assert_eq!(set(run_ids(&listed)), expected, "{query:?}");
        }
    })
    .await;
}

/// catches: a page that loses or repeats a run at its limit or at the bound of its scan, a
/// hidden run listed, and a list without a bound.
#[tokio::test]
async fn pages_walk_every_visible_run_once_newest_first() {
    with_ledger(async |db| {
        // By id, newest first: f v, e h, d v, c h, b h, a v.
        let mut h = History::default();
        for (id, actor, visible) in [
            ("in-a", "a", true),
            ("in-b", "b", false),
            ("in-c", "c", false),
            ("in-d", "d", true),
            ("in-e", "e", false),
            ("in-f", "f", true),
        ] {
            if visible {
                h.belief(crate::common::seed::Belief {
                    id,
                    by: by(actor),
                    ..Default::default()
                });
            } else {
                h.private(id, actor);
            }
        }
        db.seed(&h.rows).await;
        let visible = ["seed-f-human", "seed-d-human", "seed-a-human"];

        let walk = async |limit: usize, bounds: Option<ScanBounds>| {
            let mut q = query(limit);
            let mut pages: Vec<Vec<String>> = Vec::new();
            loop {
                let page = list(db, "reader", &q, bounds).await;
                pages.push(run_ids(&page).into_iter().map(str::to_owned).collect());
                assert_eq!(page.has_more, page.next_cursor.is_some());
                match page.next_cursor {
                    Some(cursor) => q.cursor = Some(cursor),
                    None => return pages,
                }
            }
        };
        assert_eq!(walk(25, None).await, [visible.to_vec()]);
        assert_eq!(
            walk(2, None).await,
            [vec!["seed-f-human", "seed-d-human"], vec!["seed-a-human"]]
        );
        let small = ScanBounds {
            batch: 2,
            max_batches: 2,
        };
        // The first scan stops after `c` with one row short of the page.
        assert_eq!(
            walk(3, Some(small)).await,
            [vec!["seed-f-human", "seed-d-human"], vec!["seed-a-human"]]
        );
        assert_eq!(
            walk(1, Some(small)).await,
            [
                vec!["seed-f-human"],
                vec!["seed-d-human"],
                vec!["seed-a-human"]
            ]
        );

        let snapshot = db.store.snapshot().await.expect("a snapshot");
        let actor = ActorId::new("reader");
        let scope = ReadScope::new(&*snapshot, &actor, at(RUN_TIME));
        let err = reads::run_list(&scope, &query(MAX_PAGE + 1))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, EpistemicError::InvalidInput(m) if m.starts_with("limit")),
            "{err:?}"
        );
    })
    .await;
}

/// catches: scopes that are never stored, or lost by a run's later batch, an unsorted page,
/// and a scope shown on a run that had none off.
#[tokio::test]
async fn a_run_page_names_the_scopes_that_were_off() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let playbook = || RunContext {
            source: ProvenanceSource::ExecutableDoc {
                concept_id: ConceptId::new("playbooks/p"),
            },
            ..agent("a")
        };
        let off = playbook().with_revoked_scopes(vec!["mem:observe".into(), "http:web".into()]);
        let none = playbook();
        for (ctx, text) in [(&off, "one"), (&off, "two"), (&none, "three")] {
            ledger.assert(ctx, draft(ctx, text, &[])).await.unwrap();
        }
        let shown = page(db, "a", &off.run_id.to_string()).await;
        assert_eq!(shown.revoked_scopes, ["http:web", "mem:observe"]);
        let shown = page(db, "a", &none.run_id.to_string()).await;
        assert!(shown.revoked_scopes.is_empty(), "{shown:?}");
    })
    .await;
}
