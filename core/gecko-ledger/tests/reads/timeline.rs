//! `timeline` (SPEC 5.12).

use std::num::NonZeroUsize;

use gecko_extension_api::ledger::EndRequest;
use gecko_extension_api::{ActorId, EpistemicError, GraphSnapshots};
use gecko_ledger::reads::{
    self, MAX_PAGE, ReadScope, TimelineEvent, TimelineKey, TimelinePage, TimelineQuery,
};
use serde_json::{Value, json, to_value};

use crate::common::seed::{By, Row, by};
use crate::common::{Db, RUN_TIME, at, draft, human, with_ledger};
use crate::views::{History, READER};

const EARLY: &str = "2026-04-30T00:00:00Z";
const FIRST: &str = "2026-05-01T00:00:00Z";
const SECOND: &str = "2026-05-02T00:00:00Z";
const THIRD: &str = "2026-05-03T00:00:00Z";
const EFFECTIVE: &str = "2026-02-15T00:00:00Z";

fn written(actor: &'static str, created: &str) -> By<'static> {
    by(actor).created(at(created))
}

async fn try_page(
    db: &Db,
    actor: &str,
    limit: usize,
    after: Option<&str>,
) -> Result<TimelinePage, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    let query = TimelineQuery {
        limit: NonZeroUsize::new(limit).unwrap(),
        after: after.map(|cursor| TimelineKey::decode(cursor).expect("a cursor")),
    };
    reads::timeline(&ReadScope::new(&*snapshot, &actor, at(RUN_TIME)), &query).await
}

async fn page(db: &Db, actor: &str, limit: usize, after: Option<&str>) -> TimelinePage {
    try_page(db, actor, limit, after).await.expect("a page")
}

/// The events behind `cursor`, page after page.
async fn rest(db: &Db, limit: usize, mut cursor: Option<String>) -> Vec<TimelineEvent> {
    let mut events = Vec::new();
    while let Some(after) = cursor {
        let next = page(db, READER, limit, Some(&after)).await;
        assert!(!next.events.is_empty(), "a cursor promises an event");
        assert_eq!(next.has_more, next.next_cursor.is_some());
        for event in &next.events {
            assert!(!events.contains(event), "shown twice: {event:?}");
        }
        events.extend(next.events);
        cursor = next.next_cursor;
    }
    events
}

/// catches: an event missing, shown to a reader who cannot see all it takes, or naming a
/// hidden item; a withdrawn ending that disappears; a wrong field, field name or order; a
/// page boundary that skips or repeats an event, also between the kinds or within one
/// stamp, or that moves when events arrive.
#[tokio::test]
async fn the_timeline_shows_each_ending_and_withdrawal_once() {
    with_ledger(async |db| {
        let mut h = History::default();
        h.beliefs(&["a", "b", "c", "d"]);
        h.private("hidden", "stranger");
        for (id, owner) in [("seen", READER), ("their-seen", "stranger")] {
            h.rows.push(Row::Episode { id, by: by(owner) });
        }
        let first = written("ann", FIRST);
        let replaced = h.ending(first, "a", Some("b"), Some(EFFECTIVE), false); // edge-0
        h.ending(first, "c", None, None, false); // edge-1
        let concealed = h.ending(first, "d", Some("hidden"), None, false); // edge-2
        let theirs = h.ending(first, "hidden", None, None, false); // edge-3
        let on_seen = h.rests("b", "seen"); // edge-4
        let on_theirs = h.rests("b", "their-seen"); // edge-5
        let on_belief = h.rests("d", "b"); // edge-6
        let two_seen = h.contradict(first, &["c", "b", "hidden"]); // edge-7
        let one_seen = h.contradict(first, &["b", "hidden"]); // edge-8
        // Two withdrawals come last, so no ending stands in for a withdrawal left unread.
        for edge in [on_belief, on_seen] {
            h.withdraw_by(written("bob", EARLY), edge);
        }
        for edge in [replaced, concealed, theirs, on_theirs] {
            h.withdraw_by(written("bob", SECOND), edge);
        }
        // Written in one batch with withdrawals.
        h.ending(written("bob", SECOND), "a", Some("b"), None, true); // edge-9
        for edge in [two_seen, one_seen] {
            h.withdraw_by(written("bob", THIRD), edge);
        }
        db.seed(&h.rows).await;

        let end =
            |edge: &str, belief: &str, successor: Option<&str>, effective, same, who: &str| {
                let stamp = if who == "ann" { FIRST } else { SECOND };
                json!({
                    "kind": "end", "edge_id": edge, "belief": belief, "successor": successor,
                    "effective_at": effective, "same_claim": same, "reason": null, "actor": who,
                    "run_id": format!("seed-{who}-human"), "created_at": stamp,
                })
            };
        let withdrawal = |edge: &str, kind: &str, items: &[&str], stamp: &str| {
            json!({
                "kind": "withdrawal", "edge_id": edge, "edge_kind": kind, "beliefs": items,
                "reason": null, "actor": "bob", "run_id": "seed-bob-human",
                "created_at": stamp,
            })
        };
        let expected = vec![
            withdrawal("edge-7", "contradiction", &["b", "c"], THIRD),
            end("edge-9", "a", Some("b"), Value::Null, true, "bob"),
            withdrawal("edge-0", "ending", &["a", "b"], SECOND),
            end("edge-1", "c", None, Value::Null, false, "ann"),
            end("edge-0", "a", Some("b"), json!(EFFECTIVE), false, "ann"),
            withdrawal("edge-6", "rests-on", &["b", "d"], EARLY),
            withdrawal("edge-4", "rests-on", &["b", "seen"], EARLY),
        ];
        let whole = page(db, READER, MAX_PAGE, None).await;
        assert_eq!(to_value(&whole.events).unwrap(), json!(expected));
        assert_eq!((whole.has_more, whole.next_cursor), (false, None));

        for limit in 1..=expected.len() {
            let mut first = page(db, READER, limit, None).await;
            assert_eq!(first.has_more, limit < expected.len(), "{limit}");
            first
                .events
                .extend(rest(db, limit, first.next_cursor).await);
            assert_eq!(first.events, whole.events, "{limit} a page");
        }

        let first = page(db, READER, 2, None).await;
        h.rows.clear();
        h.ending(
            written("ann", "2026-05-04T00:00:00Z"),
            "d",
            None,
            None,
            false,
        );
        db.seed(&h.rows).await;
        let behind = rest(db, 2, first.next_cursor).await;
        assert_eq!(behind, whole.events[2..], "after an event arrived");
        let first = page(db, READER, 1, None).await;
        assert_eq!(first.events[0].key().edge_id, "edge-10");

        let refused = try_page(db, READER, MAX_PAGE + 1, None).await;
        assert!(
            matches!(&refused, Err(EpistemicError::InvalidInput(m)) if m.starts_with("limit:")),
            "{refused:?}"
        );
    })
    .await;
}

/// catches: an event that loses the reason, the actor or the run of the operation behind it,
/// and the ending a withdrawal writes on the successor missing.
#[tokio::test]
async fn the_timeline_reads_what_the_operations_wrote() {
    with_ledger(async |db| {
        let ledger = db.ledger();
        let (ender, withdrawer) = (human("ann"), human("ann"));
        let old = (ledger.assert(&ender, draft(&ender, "old", &[])).await).unwrap();
        let ended = ledger
            .end(
                &ender,
                EndRequest {
                    id: old.clone(),
                    successor: Some(draft(&ender, "new", &[])),
                    effective_at: None,
                    same_claim: true,
                    reason: Some("a typo".into()),
                    max_tier: None,
                },
            )
            .await
            .unwrap();
        let withdrawn = ledger
            .withdraw(&withdrawer, ended.edge.as_str(), Some("no typo"))
            .await
            .unwrap();
        let new = ended.successor.expect("a successor");
        let (_, new_ending) = withdrawn.ended_successor.expect("the successor ended");

        let events = page(db, "ann", MAX_PAGE, None).await.events;
        let [successor_end, withdrawal, end] = events.as_slice() else {
            panic!("three events: {events:?}");
        };
        let shown = |event: &TimelineEvent, keys: &[&str]| {
            let event = to_value(event).unwrap();
            Vec::from_iter(keys.iter().map(|key| event[key].clone()))
        };
        let mut both = [old.to_string(), new.to_string()];
        both.sort();
        assert_eq!(
            shown(
                end,
                &[
                    "edge_id",
                    "belief",
                    "successor",
                    "same_claim",
                    "reason",
                    "actor",
                    "run_id"
                ]
            ),
            [
                json!(ended.edge.as_str()),
                json!(old.as_str()),
                json!(new.as_str()),
                json!(true),
                json!("a typo"),
                json!("ann"),
                json!(ender.run_id.to_string()),
            ]
        );
        assert_eq!(
            shown(
                withdrawal,
                &["edge_id", "edge_kind", "beliefs", "reason", "run_id"]
            ),
            [
                json!(ended.edge.as_str()),
                json!("ending"),
                json!(both),
                json!("no typo"),
                json!(withdrawer.run_id.to_string()),
            ]
        );
        assert_eq!(
            shown(
                successor_end,
                &["edge_id", "belief", "successor", "created_at"]
            ),
            [
                json!(new_ending.as_str()),
                json!(new.as_str()),
                Value::Null,
                shown(withdrawal, &["created_at"]).remove(0),
            ]
        );
        // The beliefs are private to ann.
        assert_eq!(page(db, READER, MAX_PAGE, None).await.events, []);
    })
    .await;
}
