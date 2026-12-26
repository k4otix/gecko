//! Retract: closing a belief's window, recording who withdrew it and why, its refusals, and the dependents it reports.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use gecko_extension_api::{
    ActorId, ContextBudget, DateTime, DerivationMethod, EndedBelief, EndedState, Entrenchment,
    EpistemicError, EpistemicReader, EpistemicWriter, GraphReader, GraphStore, GraphValue,
    GraphWrite, MemId, RecallQuery, RunContext, SupersedeMode, Visibility, WritePolicy,
};
use mem_gecko::MemWriter;

use super::support::{
    Fixture, agents_named, assert_at, belief, belief_count, belief_state, belief_unscoped,
    belief_vis, closed_at, ctx_at, dt, observe_as, recall_as_of, refusal_msg, retractions_of,
    superseded_shared, validity_rows,
};

// ─────────────────────────────────────────────────────────────────────────────
// retract: withdraws a current, visible belief with no replacement, records who
// withdrew it, in which run and why, and reports the visible current beliefs that
// rested on it.
// ─────────────────────────────────────────────────────────────────────────────

/// The `retraction-reason` values recorded for belief `id`.
async fn retraction_reasons(fx: &Fixture, id: &MemId) -> Vec<String> {
    fx.raw_fetch(&format!(
        r#"match $b isa belief, has concept-id "{}";
             $r isa retraction, links (retracted: $b), has retraction-reason $why;
           fetch {{ "why": $why }};"#,
        id.0
    ))
    .await
    .iter()
    .map(|r| r["why"].as_str().unwrap().to_string())
    .collect()
}

/// A present-state recall by `actor` at `at`.
async fn recall_now(w: &MemWriter, actor: &str, at: DateTime) -> Vec<MemId> {
    w.recall(
        &ctx_at(actor, at),
        RecallQuery {
            text: String::new(),
            as_of: None,
            known_at: None,
        },
        ContextBudget { max_chunks: 20 },
    )
    .await
    .expect("recall")
    .into_iter()
    .map(|c| c.id)
    .collect()
}

#[tokio::test]
async fn retract_flips_state_closes_the_window_and_records_who_and_why() {
    let fx = Fixture::new().await;
    let b = assert_at(
        &fx.writer_stamping_at(dt("2026-01-01T00:00:00Z")).await,
        "agent-1",
        "2026-01-01T00:00:00Z",
        "the host is compromised",
    )
    .await;
    let ctx = ctx_at("agent-1", dt("2026-03-01T00:00:00Z"));
    // The retraction's created-at is its write stamp.
    let radius = fx
        .writer_stamping_at(dt("2026-03-01T00:00:00Z"))
        .await
        .retract(&ctx, b.clone(), Some("wrong host"))
        .await
        .unwrap();
    assert!(radius.is_empty(), "{radius:?}");

    assert_eq!(belief_state(&fx, &b).await, "retracted");
    assert_eq!(closed_at(&fx, &b).await, vec![dt("2026-03-01T00:00:00Z")]);
    let edges = retractions_of(&fx, &b).await;
    assert_eq!(edges.len(), 1, "{edges:?}");
    assert_eq!(edges[0]["aid"], "agent-1");
    assert_eq!(edges[0]["rid"], ctx.run_id.to_string());
    assert!(
        edges[0]["ca"]
            .as_str()
            .unwrap()
            .starts_with("2026-03-01T00:00:00"),
        "{edges:?}"
    );
    assert_eq!(retraction_reasons(&fx, &b).await, vec!["wrong host"]);
    fx.drop_db().await;
}

#[tokio::test]
async fn retract_without_a_reason_writes_no_reason() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "unsure").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        b.clone(),
        None,
    )
    .await
    .unwrap();
    assert_eq!(retractions_of(&fx, &b).await.len(), 1);
    assert!(retraction_reasons(&fx, &b).await.is_empty());
    fx.drop_db().await;
}

#[tokio::test]
async fn a_retracted_belief_leaves_present_state_recall_and_gate() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "withdrawn soon").await;
    let keep = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "still held").await;
    let now = dt("2026-01-03T00:00:00Z");
    assert!(w.gate(&b, &ActorId::new("agent-1"), now).await.unwrap());
    w.retract(
        &ctx_at("agent-1", dt("2026-01-02T00:00:00Z")),
        b.clone(),
        None,
    )
    .await
    .unwrap();
    assert!(!w.gate(&b, &ActorId::new("agent-1"), now).await.unwrap());
    assert!(
        w.is_superseded(&b).await.unwrap(),
        "retracted counts as not current"
    );
    assert_eq!(recall_now(&w, "agent-1", now).await, vec![keep]);
    fx.drop_db().await;
}

/// A retraction says the belief was never true: current knowledge never returns it,
/// and the record of what was believed before the retraction keeps it.
#[tokio::test]
async fn a_retracted_belief_leaves_believed_at_and_stays_in_believed_as_of() {
    let fx = Fixture::new().await;
    let (jan1, feb1, mar1) = (
        dt("2026-01-01T00:00:00Z"),
        dt("2026-02-01T00:00:00Z"),
        dt("2026-03-01T00:00:00Z"),
    );
    let b = assert_at(
        &fx.writer_stamping_at(jan1).await,
        "agent-1",
        "2026-01-01T00:00:00Z",
        "held a while",
    )
    .await;
    fx.writer_stamping_at(mar1)
        .await
        .retract(&ctx_at("agent-1", mar1), b.clone(), None)
        .await
        .unwrap();
    let w = fx.writer(None);
    let run = dt("2026-06-01T00:00:00Z");
    let ctx = ctx_at("agent-1", run);
    for at in [
        "2026-01-01T00:00:00Z",
        "2026-02-01T00:00:00Z",
        "2026-03-01T00:00:00Z",
        "2026-04-01T00:00:00Z",
    ] {
        assert!(
            w.believed_at(&ctx, dt(at)).await.unwrap().is_empty(),
            "as of {at}"
        );
        assert!(
            recall_as_of(&w, "agent-1", run, dt(at), 5).await.is_empty(),
            "as-of recall at {at}"
        );
    }
    assert_eq!(
        w.believed_as_of(&ctx, feb1, feb1).await.unwrap(),
        vec![b.clone()],
        "as recorded on Feb 1, it held on Feb 1"
    );
    assert_eq!(
        w.believed_as_of(&ctx, feb1, dt("2026-02-28T23:59:59Z"))
            .await
            .unwrap(),
        vec![b.clone()],
        "as recorded just before the retraction"
    );
    assert!(
        w.believed_as_of(&ctx, feb1, mar1).await.unwrap().is_empty(),
        "as recorded at the retraction"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn a_same_instant_retract_is_returned_by_no_as_of_read() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let t = "2026-01-01T00:00:00Z";
    let b = assert_at(&w, "agent-1", t, "asserted and withdrawn in one run").await;
    w.retract(&ctx_at("agent-1", dt(t)), b.clone(), None)
        .await
        .unwrap();
    let ctx = ctx_at("agent-1", dt("2026-06-01T00:00:00Z"));
    assert!(w.believed_at(&ctx, dt(t)).await.unwrap().is_empty());
    assert!(
        recall_as_of(&w, "agent-1", dt("2026-06-01T00:00:00Z"), dt(t), 5)
            .await
            .is_empty(),
        "as-of recall at the retraction instant does not return it"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_another_agents_private_belief_is_refused_and_commits_nothing() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    observe_as(&w, "agent-b", at).await;
    let private = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's private belief", 0.5, Visibility::Private),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let hidden = refusal_msg(
        w.retract(&ctx_at("agent-b", at), private.clone(), Some("r"))
            .await
            .expect_err("another agent's private belief cannot be retracted"),
    );
    for want in [
        private.0.as_str(),
        "not a current belief visible to the caller",
        "nothing was committed",
    ] {
        assert!(hidden.contains(want), "{want}: {hidden}");
    }
    assert_eq!(belief_state(&fx, &private).await, "asserted");
    assert!(retractions_of(&fx, &private).await.is_empty());
    assert!(closed_at(&fx, &private).await.is_empty());

    let missing = MemId::new("mem/bel/NOPE");
    let absent = refusal_msg(
        w.retract(&ctx_at("agent-b", at), missing.clone(), Some("r"))
            .await
            .expect_err("a missing belief cannot be retracted"),
    );
    assert_eq!(
        hidden.replace(&private.0, "<id>"),
        absent.replace(&missing.0, "<id>"),
        "a refusal does not reveal whether the belief exists"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_a_team_belief_of_another_agent_is_allowed() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    let team = w
        .assert_belief(
            &ctx_at("agent-a", at),
            belief_vis("a's team belief", 0.5, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    w.retract(
        &ctx_at("agent-b", dt("2026-01-02T00:00:00Z")),
        team.clone(),
        None,
    )
    .await
    .expect("a team belief is visible to agent-b");
    assert_eq!(belief_state(&fx, &team).await, "retracted");
    let edges = retractions_of(&fx, &team).await;
    assert_eq!(edges.len(), 1);
    assert_eq!(edges[0]["aid"], "agent-b", "the retractor is the caller");
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_a_superseded_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let old = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "first view").await;
    w.supersede(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        old.clone(),
        belief("second view", 0.8),
        "revised",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let msg = refusal_msg(
        w.retract(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            old.clone(),
            None,
        )
        .await
        .expect_err("a superseded belief cannot be retracted"),
    );
    assert!(
        msg.contains("it was superseded, and its latest visible successor is"),
        "{msg}"
    );
    assert_eq!(belief_state(&fx, &old).await, "superseded");
    assert!(retractions_of(&fx, &old).await.is_empty());
    fx.drop_db().await;
}

/// A fresh actor's refused retract of a superseded shared belief names the successor
/// it can see, and writes no `agent` node.
#[tokio::test]
async fn fresh_actor_retract_of_a_superseded_shared_belief_names_its_successor() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let (old, successor) = superseded_shared(&w, "agent-a").await;
    let msg = refusal_msg(
        w.retract(
            &ctx_at("agent-fresh", dt("2026-03-01T00:00:00Z")),
            old.clone(),
            None,
        )
        .await
        .expect_err("a superseded belief cannot be retracted"),
    );
    assert!(
        msg.contains(&format!("its latest visible successor is {}", successor.0)),
        "{msg}"
    );
    assert!(retractions_of(&fx, &old).await.is_empty());
    let agents = agents_named(&fx, "agent-fresh").await;
    assert!(
        agents.is_empty(),
        "a refused retract writes nothing: {agents:?}"
    );
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_twice_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let b = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "once only").await;
    w.retract(
        &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
        b.clone(),
        None,
    )
    .await
    .unwrap();
    let rows = validity_rows(&fx, &b).await;
    let err = w
        .retract(
            &ctx_at("agent-1", dt("2026-03-01T00:00:00Z")),
            b.clone(),
            None,
        )
        .await
        .expect_err("an already retracted belief cannot be retracted again");
    let EpistemicError::Refused {
        field: "id",
        ended: Some(ended),
        message,
    } = err
    else {
        panic!("expected a refusal on `id`, got {err:?}");
    };
    assert_eq!(
        ended,
        EndedBelief {
            id: b.clone(),
            state: EndedState::Retracted,
            edge: None,
        }
    );
    assert!(message.contains("it was retracted"), "{message}");
    assert_eq!(retractions_of(&fx, &b).await.len(), 1);
    assert_eq!(validity_rows(&fx, &b).await, rows, "the first close stands");
    fx.drop_db().await;
}

#[tokio::test]
async fn retracting_a_missing_belief_is_refused() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let msg = refusal_msg(
        w.retract(
            &ctx_at("agent-1", dt("2026-01-01T00:00:00Z")),
            MemId::new("mem/bel/NOPE"),
            None,
        )
        .await
        .expect_err("a missing belief cannot be retracted"),
    );
    assert!(msg.contains("mem/bel/NOPE"), "{msg}");
    assert!(msg.contains("nothing was committed"), "{msg}");
    fx.drop_db().await;
}

#[tokio::test]
async fn retract_reports_the_visible_current_beliefs_that_rested_on_it() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    let me = ctx_at("agent-1", at);
    let derive = |text: &'static str, from: MemId, ctx: RunContext| {
        let w = &w;
        async move {
            w.assert_belief(&ctx, belief(text, 0.6), &[from], DerivationMethod::TypeJoin)
                .await
                .unwrap()
        }
    };
    let root = w
        .assert_belief(
            &me,
            belief_vis("root", 0.8, Visibility::Team),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .unwrap();
    let d1 = derive("d1", root.clone(), me.clone()).await;
    let d2 = derive("d2", d1.clone(), me.clone()).await;
    let a = assert_at(&w, "agent-1", "2026-01-01T00:00:00Z", "assumes root").await;
    w.rests_on(&me, a.clone(), std::slice::from_ref(&root))
        .await
        .unwrap();
    let p = derive("p", root.clone(), ctx_at("agent-2", at)).await;
    let s = derive("s", root.clone(), me.clone()).await;
    w.supersede(
        &me,
        s.clone(),
        belief("s2", 0.6),
        "revised",
        SupersedeMode::WorldChange,
    )
    .await
    .map(|s| s.id)
    .unwrap();
    let x = derive("x", root.clone(), me.clone()).await;
    w.retract(&me, x.clone(), None).await.unwrap();
    w.rests_on(&me, root.clone(), std::slice::from_ref(&d1))
        .await
        .unwrap();

    let radius = w
        .retract(
            &ctx_at("agent-1", dt("2026-02-01T00:00:00Z")),
            root.clone(),
            None,
        )
        .await
        .unwrap();
    let mut want = vec![a, d1, d2];
    want.sort_by(|l, r| l.0.cmp(&r.0));
    assert_eq!(radius, want);
    for gone in [&root, &p, &s, &x] {
        assert!(!radius.contains(gone), "{gone:?} in {radius:?}");
    }
    fx.drop_db().await;
}

/// A graph store that delegates to a real one and fails every read once armed.
struct FailingReads {
    inner: Arc<dyn GraphStore>,
    fail_reads: AtomicBool,
}

#[async_trait::async_trait]
impl GraphReader for FailingReads {
    async fn read(
        &self,
        query: &str,
        vars: &[String],
        row: &[GraphValue],
    ) -> Result<Vec<serde_json::Value>, EpistemicError> {
        if self.fail_reads.load(Ordering::SeqCst) {
            return Err(EpistemicError::Unreachable("reads are failing".into()));
        }
        self.inner.read(query, vars, row).await
    }
}

#[async_trait::async_trait]
impl GraphStore for FailingReads {
    async fn write(&self, ops: &[GraphWrite]) -> Result<Option<DateTime>, EpistemicError> {
        self.inner.write(ops).await
    }
}

/// A retraction that commits and then cannot read its blast radius is reported as
/// committed, with the read's error beside it; the trait's `retract` keeps its
/// error naming the commit.
#[tokio::test]
async fn retract_committed_reports_a_failed_radius_read() {
    let fx = Fixture::new().await;
    let store = Arc::new(FailingReads {
        inner: Arc::new(gecko_engine::db::RouterGraphStore::new(fx.shared.clone())),
        fail_reads: AtomicBool::new(false),
    });
    let w = MemWriter::without_embedder(store.clone());
    let at = "2026-01-01T00:00:00Z";
    let a = assert_at(&w, "agent-1", at, "first").await;
    let b = assert_at(&w, "agent-1", at, "second").await;

    store.fail_reads.store(true, Ordering::SeqCst);
    let report = w
        .retract_committed(&ctx_at("agent-1", dt(at)), a.clone(), Some("wrong"), None)
        .await
        .expect("the retraction committed");
    assert!(report.radius.is_err(), "{:?}", report.radius);

    let err = w
        .retract(&ctx_at("agent-1", dt(at)), b.clone(), Some("wrong"))
        .await
        .expect_err("the trait reports the failed read");
    assert!(
        err.to_string()
            .contains("committed; reading its blast radius failed"),
        "{err}"
    );
    store.fail_reads.store(false, Ordering::SeqCst);
    assert_eq!(belief_state(&fx, &a).await, "retracted");
    assert_eq!(belief_state(&fx, &b).await, "retracted");
    fx.drop_db().await;
}

/// `entrenchment_of` reads a visible belief's tier, and nothing for a belief the
/// actor cannot see.
#[tokio::test]
async fn entrenchment_of_reads_the_tier() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = "2026-01-01T00:00:00Z";
    let held = assert_at(&w, "agent-1", at, "a human said so").await;
    observe_as(&w, "agent-2", dt(at)).await;

    assert_eq!(
        w.entrenchment_of(&held, &ActorId::new("agent-1"))
            .await
            .unwrap(),
        Some(Entrenchment::UserStated)
    );
    assert_eq!(
        w.entrenchment_of(&held, &ActorId::new("agent-2"))
            .await
            .unwrap(),
        None
    );
    fx.drop_db().await;
}

/// Under a tier cap a belief the actor cannot see is not found, one it can see without
/// a readable tier is refused by the cap, and the cap is checked before whether the
/// belief ended.
///
/// catches: the cap failing open, or a missing belief reported as a tier refusal.
#[tokio::test]
async fn the_cap_tells_absent_from_untiered() {
    let fx = Fixture::new().await;
    let w = fx.writer(None);
    let at = dt("2026-01-01T00:00:00Z");
    let me = ctx_at("agent-b", at);
    let hidden = assert_at(&w, "agent-a", "2026-01-01T00:00:00Z", "a's own").await;
    let missing = MemId::new("mem/bel/NOPE");
    let untiered = assert_at(&w, "agent-b", "2026-01-01T00:00:00Z", "no tier").await;
    fx.raw_write(&format!(
        r#"match $b isa belief, has concept-id "{}", has entrenchment $e; delete has $e of $b;"#,
        untiered.0
    ))
    .await;
    let ended = assert_at(&w, "agent-b", "2026-01-01T00:00:00Z", "a human said so").await;
    w.retract(&me, ended.clone(), None).await.unwrap();
    let count = belief_count(&fx).await;

    let agent = fx.writer(None).with_write_policy(WritePolicy::Agent);
    let refusals = async |id: &MemId| {
        let retract = agent.retract(&me, id.clone(), None).await.unwrap_err();
        let supersede = agent
            .supersede(
                &me,
                id.clone(),
                belief_unscoped("an agent's revision", 0.5),
                "r",
                SupersedeMode::Correction,
            )
            .await
            .unwrap_err();
        [retract, supersede]
    };
    let mut told = Vec::new();
    for id in [&hidden, &missing] {
        let words = refusals(id).await.map(|err| match err {
            EpistemicError::NotFound { ids, message, .. } => {
                assert_eq!(ids.iter().collect::<Vec<_>>(), [id]);
                message.replace(&id.0, "<id>")
            }
            other => panic!("{}: expected NotFound, got {other:?}", id.0),
        });
        told.push(words);
    }
    assert_eq!(
        told[0], told[1],
        "a refusal does not reveal a hidden belief"
    );
    for id in [&untiered, &ended] {
        for err in refusals(id).await {
            assert!(
                matches!(err, EpistemicError::EntrenchmentViolation(_)),
                "{}: {err:?}",
                id.0
            );
        }
    }
    assert_eq!(belief_count(&fx).await, count, "no revision was committed");
    for id in [&hidden, &untiered] {
        assert_eq!(belief_state(&fx, id).await, "asserted");
    }
    fx.drop_db().await;
}
