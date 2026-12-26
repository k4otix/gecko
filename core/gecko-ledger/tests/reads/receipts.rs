//! Who reads which part of an observation (SPEC 3.3), through every view that shows one.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;

use gecko_extension_api::ledger::{Audience, CallOutcome, Draft, ObservationDraft};
use gecko_extension_api::{ActorId, EpistemicError, GraphSnapshots, MemId, RunContext};
use gecko_ledger::reads::{
    self, MAX_PAGE, ObservationPage, ObservationQuery, ObservationSummary, ObservationView,
    ProvenanceBounds, ReadScope,
};
use serde_json::json;

use crate::common::seed::mem;
use crate::common::{Db, RUN_TIME, agent, at, draft, host, refusal_of, with_ledger};

/// What a command printed, which only the owner of its receipt may read.
const SECRET: &str = "password=hunter2";

const WIDE: ProvenanceBounds = ProvenanceBounds {
    max_depth: 8,
    max_nodes: 100,
};

/// The calls of a host run of `owner`: one cited by a team belief and by a private one, one
/// cited by a private belief alone, and one that nothing cites.
struct World {
    host: RunContext,
    team_cited: MemId,
    private_cited: MemId,
    uncited: MemId,
    team_belief: MemId,
    private_belief: MemId,
    /// Private, and cites the call the team belief cites.
    hidden_citer: MemId,
}

fn check(function: &str) -> ObservationDraft {
    ObservationDraft {
        extension: "gecko".into(),
        function: function.into(),
        args_digest: "sha256:a".into(),
        result_digest: "sha256:r".into(),
        result_size: 42,
        outcome: CallOutcome::Ok,
        summary: json!({ "exit_code": 0, "output_tail": SECRET }),
    }
}

async fn world(db: &Db) -> World {
    let ledger = db.ledger();
    let host = host("owner");
    let drafts = vec![check("team"), check("private"), check("uncited")];
    let calls = ledger.host_observe(&host, drafts).await.unwrap();
    let cite = async |text: &str, call: &MemId, visibility| {
        let ctx = agent("owner");
        let draft = Draft {
            visibility: Some(visibility),
            ..draft(&ctx, text, &[call])
        };
        ledger.assert(&ctx, draft).await.unwrap()
    };
    let team_belief = cite("shared", &calls[0], Audience::Team).await;
    let private_belief = cite("mine", &calls[1], Audience::Private).await;
    let hidden_citer = cite("mine too", &calls[0], Audience::Private).await;
    World {
        host,
        team_cited: calls[0].clone(),
        private_cited: calls[1].clone(),
        uncited: calls[2].clone(),
        team_belief,
        private_belief,
        hidden_citer,
    }
}

impl World {
    async fn summary(&self, db: &Db, id: &MemId, function: &str) -> ObservationSummary {
        ObservationSummary {
            id: id.to_string(),
            extension: "gecko".into(),
            function: function.into(),
            outcome: CallOutcome::Ok,
            args_digest: "sha256:a".into(),
            result_digest: "sha256:r".into(),
            result_size: 42,
            summary: json!({ "exit_code": 0 }),
            owner: "owner".into(),
            run_id: self.host.run_id.to_string(),
            created_at: db.created(id).await,
        }
    }
}

async fn try_observation(
    db: &Db,
    actor: &str,
    id: &MemId,
) -> Result<ObservationView, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    reads::observation(&ReadScope::new(&*snapshot, &actor, at(RUN_TIME)), id).await
}

async fn try_list(
    db: &Db,
    actor: &str,
    query: &ObservationQuery,
) -> Result<ObservationPage, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    reads::observation_list(&ReadScope::new(&*snapshot, &actor, at(RUN_TIME)), query).await
}

/// catches: the output tail shown to someone who only sees a citing belief, or withheld
/// from the owner; a receipt shown to someone who sees no citing belief; a refusal that
/// tells a hidden receipt from a missing one.
#[tokio::test]
async fn each_reader_gets_their_part_of_a_receipt() {
    with_ledger(async |db| {
        let w = world(db).await;
        let team = w.summary(db, &w.team_cited, "team").await;
        let private = w.summary(db, &w.private_cited, "private").await;
        let uncited = w.summary(db, &w.uncited, "uncited").await;
        let view =
            |observation: &ObservationSummary, cited_by: &[&MemId], tail: bool| ObservationView {
                observation: observation.clone(),
                cited_by: {
                    let mut ids: Vec<String> = cited_by.iter().map(|id| id.to_string()).collect();
                    ids.sort();
                    ids
                },
                output_tail: tail.then(|| SECRET.to_string()),
            };
        let owners = [
            (
                &w.team_cited,
                view(&team, &[&w.team_belief, &w.hidden_citer], true),
            ),
            (&w.private_cited, view(&private, &[&w.private_belief], true)),
            (&w.uncited, view(&uncited, &[], true)),
        ];
        for (id, expected) in owners {
            assert_eq!(try_observation(db, "owner", id).await.unwrap(), expected);
        }

        let reader = try_observation(db, "reader", &w.team_cited).await.unwrap();
        assert_eq!(reader, view(&team, &[&w.team_belief], false));
        assert!(!serde_json::to_string(&reader).unwrap().contains(SECRET));

        let missing = mem("mem/obs/nothing");
        let refused = try_observation(db, "reader", &missing).await.unwrap_err();
        assert!(
            matches!(&refused, EpistemicError::NotFound { field: "id", .. }),
            "{refused:?}"
        );
        for hidden in [&w.private_cited, &w.uncited, &w.team_belief] {
            let err = try_observation(db, "reader", hidden).await.unwrap_err();
            assert_eq!(refusal_of(&err, hidden), refusal_of(&refused, &missing));
        }
    })
    .await;
}

/// catches: a list that holds another actor's receipts, even ones the reader may open, or a
/// tail; a wrong order, filter or cursor; a page without a bound.
#[tokio::test]
async fn the_list_holds_the_readers_own_receipts() {
    with_ledger(async |db| {
        let w = world(db).await;
        let other_run = host("owner");
        let later = db
            .ledger()
            .host_observe(&other_run, vec![check("later")])
            .await
            .unwrap()
            .remove(0);

        let mut newest = [
            w.team_cited.to_string(),
            w.private_cited.to_string(),
            w.uncited.to_string(),
            later.to_string(),
        ];
        newest.sort();
        newest.reverse();
        let ids = |page: &ObservationPage| {
            let ids = page.observations.iter().map(|o| o.id.clone());
            ids.collect::<Vec<_>>()
        };
        let mut query = ObservationQuery {
            limit: NonZeroUsize::new(3).unwrap(),
            ..ObservationQuery::default()
        };
        let first = try_list(db, "owner", &query).await.unwrap();
        assert_eq!(ids(&first), newest[..3]);
        assert!(first.has_more);
        assert!(!serde_json::to_string(&first).unwrap().contains(SECRET));
        query.cursor = first.next_cursor;
        let second = try_list(db, "owner", &query).await.unwrap();
        assert_eq!(ids(&second), newest[3..]);
        assert_eq!((second.has_more, second.next_cursor), (false, None));

        let of_run = ObservationQuery {
            run_id: Some(w.host.run_id.to_string()),
            ..ObservationQuery::default()
        };
        let page = try_list(db, "owner", &of_run).await.unwrap();
        let found: BTreeSet<String> = ids(&page).into_iter().collect();
        let expected = [&w.team_cited, &w.private_cited, &w.uncited];
        assert_eq!(found, expected.map(MemId::to_string).into());

        let reader = try_list(db, "reader", &ObservationQuery::default())
            .await
            .unwrap();
        assert_eq!(reader.observations, []);

        let too_many = ObservationQuery {
            limit: NonZeroUsize::new(MAX_PAGE + 1).unwrap(),
            ..ObservationQuery::default()
        };
        let err = try_list(db, "owner", &too_many).await.unwrap_err();
        assert!(
            matches!(&err, EpistemicError::InvalidInput(m) if m.starts_with("limit")),
            "{err:?}"
        );
    })
    .await;
}

/// catches: provenance or a run page that reads an observation its own way, and so shows
/// the tail, or a receipt the reader may not read.
#[tokio::test]
async fn provenance_and_the_run_page_show_the_same_part() {
    with_ledger(async |db| {
        let w = world(db).await;
        let team = w.summary(db, &w.team_cited, "team").await;
        for actor in ["owner", "reader"] {
            let snapshot = db.store.snapshot().await.expect("a snapshot");
            let who = ActorId::new(actor);
            let scope = ReadScope::new(&*snapshot, &who, at(RUN_TIME));

            let proof = reads::provenance(&scope, &w.team_belief, WIDE)
                .await
                .unwrap();
            let shown: Vec<&ObservationSummary> = proof
                .nodes
                .iter()
                .filter_map(|n| n.observation.as_ref())
                .collect();
            assert_eq!(shown, [&team], "{actor}");

            let page = reads::run_page(&scope, &w.host.run_id.to_string())
                .await
                .unwrap();
            let mut expected = vec![team.clone()];
            if actor == "owner" {
                expected.push(w.summary(db, &w.private_cited, "private").await);
                expected.push(w.summary(db, &w.uncited, "uncited").await);
            }
            expected.sort_by(|a, b| b.id.cmp(&a.id));
            assert_eq!(page.observations.items, expected, "{actor}");

            for json in [
                serde_json::to_string(&proof).unwrap(),
                serde_json::to_string(&page).unwrap(),
            ] {
                assert!(!json.contains(SECRET), "{actor}: {json}");
            }
        }
    })
    .await;
}
