//! What the replies of `end` and `withdraw` say of the beliefs left undermined (SPEC 4.6, 4.7).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::ledger::{
    Audience, CallOutcome, EndRequest, Undermined, UnderminedBeliefs,
};
use gecko_extension_api::{
    DateTime, EpistemicError, GraphReader, GraphSnapshots, GraphStore, GraphValue, GraphWrite,
    MemId,
};
use gecko_ledger::Ledger;
use serde_json::Value;

use crate::common::seed::{Belief, Row, by, mem};
use crate::common::{RUN_TIME, at, call, draft, human, with_ledger};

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

fn belief(id: &str) -> Row<'_> {
    Row::Belief(Belief {
        id,
        ..Belief::default()
    })
}

fn hidden(id: &str) -> Row<'_> {
    Row::Belief(Belief {
        id,
        visibility: Audience::Private,
        ..Belief::default()
    })
}

fn cites<'a>(derived: &'a str, sources: &'a [&'a str]) -> Row<'a> {
    Row::Derivation { derived, sources }
}

fn rests<'a>(edge: &'a str, resting: &'a str, assumption: &'a str) -> Row<'a> {
    Row::RestsOn {
        edge,
        by: by("seeder"),
        resting,
        assumption,
    }
}

fn ending<'a>(edge: &'a str, ended: &'a str, successor: &'a str, same_claim: bool) -> Row<'a> {
    Row::Ending {
        edge,
        by: by("seeder"),
        ended,
        successor: Some(successor),
        effective_at: None,
        same_claim,
    }
}

fn withdrawn(edge: &str) -> Row<'_> {
    Row::Withdrawal {
        edge,
        by: by("seeder"),
    }
}

fn list(ids: &[&str], undermined: Undermined) -> Result<UnderminedBeliefs, String> {
    Ok(UnderminedBeliefs {
        beliefs: ids.iter().map(|id| (mem(id), undermined)).collect(),
        more: false,
    })
}

/// catches: a dependent of an earlier version missed, one on a withdrawn edge, reached only
/// through others or hidden from the caller listed, and an end that leaves its dependents
/// intact, by a successor of the same claim or an effective time to come, said to undermine
/// them.
#[tokio::test]
async fn an_end_names_the_beliefs_it_undermined() {
    with_ledger(async |db| {
        // Each group: x, whose claim restates y's and z's, that replaced w, and that
        // v is no longer an earlier version of.
        for group in ["a", "b", "c", "d"] {
            let id = |name: &str| format!("{group}-{name}");
            let [x, y, z, w, v] = ["x", "y", "z", "w", "v"].map(id);
            let [cite, rest, both, unrested, indirect, unseen] =
                ["cite", "rest", "both", "unrested", "indirect", "unseen"].map(id);
            let [of_y, of_z, of_w, of_v] = ["of-y", "of-z", "of-w", "of-v"].map(id);
            let [r1, r2, r3, r4] = ["r1", "r2", "r3", "r4"].map(id);
            let [e1, e2, e3, e4, e5] = ["e1", "e2", "e3", "e4", "e5"].map(id);
            db.seed(&[
                belief(&x),
                belief(&y),
                belief(&z),
                belief(&w),
                belief(&v),
                belief(&cite),
                belief(&rest),
                belief(&both),
                belief(&unrested),
                belief(&indirect),
                hidden(&unseen),
                belief(&of_y),
                belief(&of_z),
                belief(&of_w),
                belief(&of_v),
                cites(&cite, &[&x]),
                cites(&both, &[&x]),
                cites(&indirect, &[&cite]),
                cites(&unseen, &[&x]),
                cites(&of_y, &[&y]),
                cites(&of_w, &[&w]),
                cites(&of_v, &[&v]),
                rests(&r1, &rest, &x),
                rests(&r2, &both, &x),
                rests(&r3, &unrested, &x),
                rests(&r4, &of_z, &z),
                withdrawn(&r3),
                ending(&e1, &z, &y, true),
                ending(&e2, &y, &x, true),
                ending(&e3, &w, &x, false),
                ending(&e4, &v, &x, true),
                withdrawn(&e4),
                ending(&e5, &v, &w, false),
            ])
            .await;
        }
        let ctx = human("a");
        let successor = || Some(draft(&ctx, "the same claim", &[]));
        let (past, future) = (
            Some(at("2026-02-01T00:00:00Z")),
            Some(at("2099-01-01T00:00:00Z")),
        );
        for (request, expected) in [
            (retraction("a-x"), Some(Undermined::Refuted)),
            (
                EndRequest {
                    effective_at: past,
                    ..retraction("b-x")
                },
                Some(Undermined::Expired),
            ),
            (
                EndRequest {
                    effective_at: future,
                    ..retraction("c-x")
                },
                None,
            ),
            (
                EndRequest {
                    successor: successor(),
                    same_claim: true,
                    ..retraction("d-x")
                },
                None,
            ),
        ] {
            let group = request.id.as_str()[..1].to_string();
            let ids =
                ["both", "cite", "of-y", "of-z", "rest"].map(|name| format!("{group}-{name}"));
            let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
            let expected = match expected {
                Some(undermined) => list(&ids, undermined),
                None => Ok(UnderminedBeliefs::default()),
            };
            let ended = db.ledger().end(&ctx, request).await.unwrap();
            assert_eq!(ended.undermined, expected, "{group}");
        }
    })
    .await;
}

/// catches: a list without its bound, a flag for more that is never set, and one set by a
/// belief hidden from the caller or by one that is not undermined.
#[tokio::test]
async fn at_most_a_hundred_undermined_beliefs_are_named() {
    with_ledger(async |db| {
        let ids: Vec<String> = (0..101).map(|i| format!("d-{i:03}")).collect();
        let mut rows = vec![
            belief("many"),
            belief("enough"),
            belief("d-intact"),
            hidden("d-unseen"),
        ];
        rows.extend(ids.iter().map(|id| belief(id)));
        rows.extend(ids[..100].iter().map(|id| cites(id, &["many", "enough"])));
        rows.push(cites(&ids[100], &["many"]));
        rows.push(cites("d-intact", &["d-000"]));
        rows.push(cites("d-unseen", &["enough"]));
        db.seed(&rows).await;
        let ctx = human("a");
        // While "many" holds, "enough" undermines a hundred.
        for (id, more) in [("enough", false), ("many", true)] {
            let ended = db.ledger().end(&ctx, retraction(id)).await.unwrap();
            let undermined = ended.undermined.unwrap();
            assert_eq!(undermined.more, more, "{id}");
            let named: Vec<&str> = undermined
                .beliefs
                .iter()
                .map(|(id, _)| id.as_str())
                .collect();
            assert_eq!(named, ids[..100], "{id}");
        }
    })
    .await;
}

/// catches: a withdrawal silent about what rested on the successor that ended with it, or that
/// names what rests on the belief it brought back.
#[tokio::test]
async fn a_withdrawal_names_what_the_end_of_the_successor_undermined() {
    with_ledger(async |db| {
        db.seed(&[
            belief("old"),
            belief("new"),
            belief("alone"),
            belief("on-old"),
            belief("on-new"),
            cites("on-old", &["old"]),
            cites("on-new", &["new"]),
            ending("e1", "old", "new", true),
            Row::Ending {
                edge: "e2",
                by: by("seeder"),
                ended: "alone",
                successor: None,
                effective_at: None,
                same_claim: false,
            },
        ])
        .await;
        let ctx = human("a");
        for (edge, expected) in [
            ("e1", list(&["on-new"], Undermined::Refuted)),
            ("e2", Ok(UnderminedBeliefs::default())),
        ] {
            let withdrawn = db.ledger().withdraw(&ctx, edge, None).await.unwrap();
            assert_eq!(withdrawn.undermined, expected, "{edge}");
        }
    })
    .await;
}

/// A store that opens no snapshot once a batch has committed.
struct DeafAfterCommit {
    inner: Arc<RouterGraphStore>,
    committed: AtomicBool,
}

#[async_trait]
impl GraphReader for DeafAfterCommit {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<Value>, EpistemicError> {
        self.inner.read(query, vars, row).await
    }
}

#[async_trait]
impl GraphSnapshots for DeafAfterCommit {
    async fn snapshot(&self) -> Result<Box<dyn GraphReader + '_>, EpistemicError> {
        if self.committed.load(Ordering::SeqCst) {
            return Err(EpistemicError::Unreachable("gone".into()));
        }
        self.inner.snapshot().await
    }
}

#[async_trait]
impl GraphStore for DeafAfterCommit {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>, EpistemicError> {
        self.inner.write(ops).await
    }

    async fn write_above(
        &self,
        ops: &[GraphWrite],
        floor: DateTime,
    ) -> Result<DateTime, EpistemicError> {
        let stamp = self.inner.write_above(ops, floor).await?;
        self.committed.store(true, Ordering::SeqCst);
        Ok(stamp)
    }
}

/// catches: a write that committed reported as failed, the read's failure hidden, or an
/// observation that was written left with the run to be written again.
#[tokio::test]
async fn a_failed_read_after_the_commit_is_a_note() {
    with_ledger(async |db| {
        db.seed(&[
            belief("old"),
            belief("replaced"),
            belief("new"),
            ending("e1", "replaced", "new", false),
        ])
        .await;
        let ledger = || {
            Ledger::new(
                Arc::new(DeafAfterCommit {
                    inner: db.store.clone(),
                    committed: AtomicBool::new(false),
                }),
                None,
            )
        };
        let noted = |undermined: Result<UnderminedBeliefs, String>| {
            let note = undermined.unwrap_err();
            assert!(
                note.contains("could not be read") && note.contains("gone"),
                "{note}"
            );
        };

        let ctx = human("a");
        let observed = ctx.push_observation(call(CallOutcome::Ok));
        let request = EndRequest {
            successor: Some(draft(&ctx, "t", &[&observed])),
            ..retraction("old")
        };
        let ended = ledger().end(&ctx, request).await.unwrap();
        noted(ended.undermined);
        assert!(ctx.observations().is_empty());

        noted(
            ledger()
                .withdraw(&ctx, "e1", None)
                .await
                .unwrap()
                .undermined,
        );
        let successor: MemId = ended.successor.unwrap();
        assert_eq!(
            db.believed(at(RUN_TIME), None).await,
            [successor.0, "replaced".into()].into()
        );
    })
    .await;
}
