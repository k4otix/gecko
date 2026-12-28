//! Hand-built traces, replayed through the model. Those named as a witness of
//! `verification/ledger/ledger_model.py` are that trace; the rest pin what SPEC.md says
//! and the Python form leaves out.

use gecko_extension_api::ledger::{
    Audience, CallOutcome, Contested, Draft, EndRequest, Ended, Method, Tier, UnderminedBeliefs,
    Withdrawn, WithdrawnKind,
};
use gecko_extension_api::{EdgeId, MemId};

use crate::model::{HowEnded, Ingest, Kind, Model, Op, Refusal, Reply, Rule, Run, Step, T, UNIT};
use crate::ops::{HOST, MISSING, RUNS, at};

const H: Run = RUNS[0];
/// The human's own playbook, which runs as an agent.
const PLAYBOOK: Run = RUNS[1];
const A: Run = RUNS[2];
const A_AGAIN: Run = RUNS[3];
const OTHER_AGENT: Run = RUNS[4];

type Shape = (&'static str, Option<&'static str>);
const INVALID: Shape = ("InvalidInput", None);
const AUTHORITY: Shape = ("EntrenchmentViolation", None);

fn not_found(field: &'static str) -> Shape {
    ("NotFound", Some(field))
}

fn refused(field: &'static str) -> Shape {
    ("Refused", Some(field))
}

/// A model driven at one unit of recorded time per batch, from `at(1)`.
#[derive(Clone, Default)]
struct World {
    model: Model,
    /// Seconds: the own time of the runs that call.
    time: i64,
}

impl World {
    fn call(&mut self, run: Run, op: Op) -> Result<Reply, Refusal> {
        let stamp = self.model.head.map_or(at(1), |h| h + (at(1) - at(0)));
        self.model.apply(&Step {
            run,
            time: at(self.time),
            stamp,
            op,
        })
    }

    #[track_caller]
    fn accept(&mut self, run: Run, op: Op) -> Reply {
        let outcome = self.call(run, op.clone());
        assert!(outcome.is_ok(), "{op:?} was refused: {outcome:?}");
        outcome.unwrap()
    }

    #[track_caller]
    fn refuse(&mut self, run: Run, op: Op, rule: Rule, shape: Shape) -> Kind {
        let before = self.model.clone();
        let refusal = self.call(run, op.clone()).err();
        let seen = refusal.as_ref().map(|r| (r.rule, r.shape()));
        assert_eq!(seen, Some((rule, shape)), "{op:?}");
        assert_eq!(self.model, before, "a refused {op:?} wrote something");
        refusal.unwrap().kind
    }

    #[track_caller]
    fn assert(&mut self, run: Run, draft: Draft) -> MemId {
        match self.accept(run, Op::Assert(draft)) {
            Reply::Asserted(id) => id,
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    fn end(&mut self, run: Run, request: EndRequest) -> Ended {
        match self.accept(run, Op::End(request)) {
            Reply::Ended(ended) => ended,
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    fn withdraw(&mut self, run: Run, id: &str) -> Withdrawn {
        match self.accept(run, Op::Withdraw(id.into())) {
            Reply::Withdrawn(withdrawn) => withdrawn,
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    fn contest(&mut self, run: Run, claims: &[&MemId]) -> Contested {
        match self.accept(run, contest(claims)) {
            Reply::Contested(contested) => contested,
            other => panic!("{other:?}"),
        }
    }

    /// The edge of each pair, in the order named.
    #[track_caller]
    fn rests_on(&mut self, run: Run, resting: &MemId, assumptions: &[&MemId]) -> Vec<EdgeId> {
        match self.accept(run, rests_on(resting, assumptions)) {
            Reply::RestsOn(pairs) => {
                let named: Vec<&MemId> = pairs.iter().map(|(a, _)| a).collect();
                assert_eq!(named, assumptions, "the reply keeps the order");
                pairs.into_iter().map(|(_, edge)| edge).collect()
            }
            other => panic!("{other:?}"),
        }
    }

    #[track_caller]
    fn observed(&mut self, run: Run, op: Op) -> MemId {
        match self.accept(run, op) {
            Reply::Observed(id) => id,
            other => panic!("{other:?}"),
        }
    }

    /// Whether each belief holds at `at(t)`.
    fn holding<const N: usize>(&self, beliefs: [&MemId; N], t: i64) -> [bool; N] {
        beliefs.map(|b| self.model.holds(b, at(t)))
    }

    fn method(&self, b: &MemId) -> Method {
        self.model.beliefs[b].method
    }

    fn window(&self, b: &MemId) -> (T, Option<T>) {
        let belief = &self.model.beliefs[b];
        (belief.valid_from, belief.valid_to)
    }
}

fn ingest(visibility: Option<Audience>) -> Op {
    Op::Ingest(Ingest {
        text: "drawn".into(),
        messages: 1,
        confidence: None,
        visibility,
    })
}

fn contest(claims: &[&MemId]) -> Op {
    Op::Contest(claims.iter().copied().cloned().collect())
}

fn rests_on(resting: &MemId, assumptions: &[&MemId]) -> Op {
    Op::RestsOn {
        resting: resting.clone(),
        assumptions: assumptions.iter().copied().cloned().collect(),
    }
}

fn withdraw(edge: &EdgeId) -> Op {
    Op::Withdraw(edge.to_string())
}

/// A human's draft, with the visibility left to its default.
fn stated() -> Draft {
    Draft {
        text: "stated".into(),
        method: Some(Method::HumanAssertion),
        ..Draft::default()
    }
}

fn human_team() -> Draft {
    team(stated())
}

/// An agent's draft, private by default.
fn concluded() -> Draft {
    Draft {
        text: "concluded".into(),
        ..Draft::default()
    }
}

fn agent_team() -> Draft {
    team(concluded())
}

fn team(draft: Draft) -> Draft {
    Draft {
        visibility: Some(Audience::Team),
        ..draft
    }
}

fn citing(evidence: &[&MemId], draft: Draft) -> Draft {
    Draft {
        evidence: evidence.iter().copied().cloned().collect(),
        ..draft
    }
}

fn windowed(from: Option<i64>, to: Option<i64>, draft: Draft) -> Draft {
    Draft {
        valid_from: from.map(at),
        valid_to: to.map(at),
        ..draft
    }
}

fn retract(id: &MemId) -> EndRequest {
    EndRequest {
        id: id.clone(),
        successor: None,
        effective_at: None,
        same_claim: false,
        reason: None,
        max_tier: None,
    }
}

fn replace(id: &MemId, successor: Draft) -> EndRequest {
    EndRequest {
        successor: Some(successor),
        ..retract(id)
    }
}

fn effective(t: i64, request: EndRequest) -> EndRequest {
    EndRequest {
        effective_at: Some(at(t)),
        ..request
    }
}

fn same_claim(request: EndRequest) -> EndRequest {
    EndRequest {
        same_claim: true,
        ..request
    }
}

fn capped(max_tier: Tier, request: EndRequest) -> EndRequest {
    EndRequest {
        max_tier: Some(max_tier),
        ..request
    }
}

// ── endings and withdrawals ──────────────────────────────────────────────────

/// `amend_scheduled_end`, with the edges of every half-open interval.
/// catches: an ending counting at `t = effective`, a withdrawal erasing what was recorded
/// before it, or a scheduled ending not counting as one.
#[test]
fn a_scheduled_end_is_amended_by_withdrawing_it() {
    let mut w = World::default();
    let b = w.assert(H, human_team());
    let first = w.end(H, effective(5, retract(&b)));
    assert_eq!(first.effective_at, Some(at(5)));
    let again = Op::End(effective(7, retract(&b)));
    let kind = w.refuse(H, again, Rule::OneEndingInForce, refused("id"));
    let ended = HowEnded {
        edge: first.edge.clone(),
        superseded: false,
        successor: None,
        effective: Some(at(5)),
    };
    let expected = Kind::Refused {
        field: "id",
        ended: Some(ended),
    };
    assert_eq!(kind, expected);
    let withdrawn = w.withdraw(H, first.edge.as_str());
    let expected = Withdrawn {
        edge: first.edge,
        kind: WithdrawnKind::Ending,
        restored: Some(b.clone()),
        ended_successor: None,
        undermined: Ok(UnderminedBeliefs::default()),
    };
    assert_eq!(withdrawn, expected);
    w.end(H, effective(7, retract(&b)));

    assert!(w.model.holds(&b, at(7) - UNIT) && !w.model.holds(&b, at(7)));
    // Recorded: written at 1, ended at 2, withdrawn at 3, ended again at 4.
    let held = |t, c| w.model.held(&b, t, c);
    assert!(!held(at(0), at(1) - UNIT) && held(at(0), at(1)), "created");
    assert!(held(at(6), at(2) - UNIT) && !held(at(6), at(2)), "ended");
    assert!(
        !held(at(6), at(3) - UNIT) && held(at(6), at(3)),
        "withdrawn"
    );
    assert!(held(at(7), at(4) - UNIT) && !held(at(7), at(4)), "amended");
}

/// `withdraw_with_successor_requires_ending_it` and
/// `withdrawing_both_endings_leaves_old_and_successor_holding`.
/// catches: a withdrawal that restores the old belief beside its successor, or splits
/// the two into batches a reader can see between.
#[test]
fn withdrawing_a_replacement_ends_the_successor() {
    let mut w = World::default();
    let old = w.assert(H, human_team());
    let replaced = w.end(H, replace(&old, stated()));
    let new = replaced.successor.clone().expect("a successor");
    let withdrawn = w.withdraw(H, replaced.edge.as_str());
    assert_eq!(withdrawn.restored.as_ref(), Some(&old));
    let (ended, second) = withdrawn.ended_successor.expect("the successor ended");
    assert_eq!(ended, new);
    assert_eq!(w.holding([&old, &new], 0), [true, false]);
    let held = |c| [&old, &new].map(|b| w.model.held(b, at(0), c));
    assert_eq!(held(at(3) - UNIT), [false, true]);
    assert_eq!(held(at(3)), [true, false], "one batch, one stamp");

    w.withdraw(H, second.as_str());
    assert_eq!(w.holding([&old, &new], 0), [true, true]);
}

/// `future_successor_not_resurrected_beside_old`.
/// catches: a successor left standing because it had not started when it was withdrawn.
#[test]
fn a_successor_that_has_not_started_is_ended_too() {
    let mut w = World::default();
    let old = w.assert(H, human_team());
    let replaced = w.end(H, effective(9, replace(&old, stated())));
    let new = replaced.successor.expect("a successor");
    assert_eq!(w.holding([&old, &new], 5), [true, false]);
    assert_eq!(w.holding([&old, &new], 9), [false, true]);
    w.withdraw(H, replaced.edge.as_str());
    assert_eq!(w.holding([&old, &new], 9), [true, false]);
}

/// `withdraw_refused_along_a_chain`.
/// catches: a successor given a second ending in force, and a withdrawal repeated.
#[test]
fn a_chain_is_withdrawn_from_its_end() {
    let mut w = World::default();
    let first = w.assert(H, human_team());
    let one = w.end(H, replace(&first, stated()));
    let two = w.end(H, replace(&one.successor.unwrap(), stated()));
    let early = withdraw(&one.edge);
    w.refuse(H, early.clone(), Rule::SuccessorHasEnding, refused("id"));
    w.withdraw(H, two.edge.as_str());
    let last = withdraw(&two.edge);
    w.refuse(H, last, Rule::AlreadyWithdrawn, refused("id"));
    w.accept(H, early);
    assert_eq!(w.holding([&first], 0), [true]);
}

/// `agent_cannot_withdraw_human_ending`, `…_within_its_cap` and
/// `agent_withdraws_an_agents_ending_within_its_cap`.
/// catches: authority over an ending judged by tier alone, or by the ending's owner.
#[test]
fn a_humans_ending_stands_against_an_agent() {
    let mut w = World::default();
    let high = w.assert(H, human_team());
    let low = w.assert(A, agent_team());
    for b in [&high, &low] {
        let ending = w.end(H, retract(b)).edge;
        w.refuse(A, withdraw(&ending), Rule::HumansEdge, AUTHORITY);
        w.withdraw(H, ending.as_str());
        assert_eq!(w.holding([b], 0), [true]);
    }
    let ending = w.end(OTHER_AGENT, retract(&low)).edge;
    w.withdraw(A, ending.as_str());
    assert_eq!(w.holding([&low], 0), [true]);
}

/// `agent_cannot_withdraw_a_rests_on_a_human_run_declared`,
/// `agent_cannot_withdraw_a_contradiction_a_human_run_filed` and
/// `agent_withdraws_only_its_own_links`.
/// catches: a link's author compared by actor where the class decides, or the reverse.
#[test]
fn an_agent_withdraws_only_links_its_actor_wrote_as_an_agent() {
    let linked = |by: Run| {
        let mut w = World::default();
        let low = w.assert(A, agent_team());
        let high = w.assert(H, human_team());
        let link = w.rests_on(by, &low, &[&high]).remove(0);
        let filed = w.contest(by, &[&low, &high]);
        (w, low, [link.to_string(), filed.anomaly.to_string()])
    };
    let (mut w, low, ids) = linked(H);
    for id in &ids {
        for run in [A, PLAYBOOK] {
            w.refuse(run, Op::Withdraw(id.clone()), Rule::HumansEdge, AUTHORITY);
        }
        w.withdraw(H, id);
    }
    assert!(w.model.assumptions(&low).is_empty());

    let (w, _, ids) = linked(A);
    for (id, rule) in ids.iter().zip([Rule::DeclarerOrHuman, Rule::FilerOrHuman]) {
        let op = Op::Withdraw(id.clone());
        w.clone().refuse(OTHER_AGENT, op, rule, AUTHORITY);
        for run in [A_AGAIN, H] {
            w.clone().withdraw(run, id);
        }
    }
}

/// `agent_cannot_withdraw_an_imported_edge_above_its_cap`.
/// catches: an agent restoring or changing a belief above its cap through an edge that
/// no operation, only an import, can have written.
#[test]
fn an_agents_edge_on_a_belief_above_the_cap_is_out_of_its_reach() {
    let mut w = World::default();
    let high = w.assert(H, human_team());
    let low = w.assert(A, agent_team());
    let ending = w.end(H, retract(&high)).edge;
    let replaced = w.end(H, replace(&low, stated())).edge;
    let link = w.rests_on(H, &high, &[&low]).remove(0);
    for edge in &mut w.model.edges {
        (edge.actor, edge.class) = (A.actor, A.class);
    }
    for edge in [ending, replaced, link] {
        w.refuse(A, withdraw(&edge), Rule::AboveAgentCap, AUTHORITY);
    }
}

/// `agent_dismisses_own_contradiction_on_human_belief`, by the edge id, and an anomaly id
/// naming the same contradiction.
/// catches: a contradiction or its withdrawal changing what holds.
#[test]
fn a_contradiction_decides_nothing() {
    let mut w = World::default();
    let high = w.assert(H, human_team());
    let low = w.assert(A, agent_team());
    let filed = w.contest(A, &[&high, &low]);
    assert_eq!(w.holding([&high, &low], 0), [true, true]);
    let withdrawn = w.withdraw(A, filed.edge.as_str());
    let expected = Withdrawn {
        edge: filed.edge,
        kind: WithdrawnKind::Contradiction,
        restored: None,
        ended_successor: None,
        undermined: Ok(UnderminedBeliefs::default()),
    };
    assert_eq!(withdrawn, expected);
    assert_eq!(w.holding([&high, &low], 0), [true, true]);
    let again = Op::Withdraw(filed.anomaly.to_string());
    w.refuse(A, again, Rule::AlreadyWithdrawn, refused("id"));
}

/// catches: a hidden third claim keeping an anomaly in a human's queue, or an anomaly
/// shown to someone who sees one claim of it.
#[test]
fn two_visible_claims_are_enough_to_withdraw_a_contradiction() {
    let mut w = World::default();
    let shared = [w.assert(H, human_team()), w.assert(A, agent_team())];
    let hidden = [w.assert(A, concluded()), w.assert(A, concluded())];
    let one = w.contest(A, &[&shared[0], &hidden[0], &hidden[1]]);
    let two = w.contest(A, &[&shared[0], &shared[1], &hidden[0]]);
    let id = Op::Withdraw(one.anomaly.to_string());
    w.refuse(H, id, Rule::IdNotFound, not_found("id"));
    w.withdraw(H, two.anomaly.as_str());
}

// ── authority and the method ─────────────────────────────────────────────────

/// `error_observation_does_not_promote`, `citation_through_a_belief_does_not_promote` and
/// `a_reported_episode_does_not_promote`.
/// catches: an agent reaching `tool-derived` without a receipt of a call that succeeded.
#[test]
fn only_a_direct_ok_observation_promotes_an_agent() {
    let mut w = World::default();
    let error = w.observed(A, Op::HostCall(CallOutcome::Error));
    let ok = w.observed(A, Op::HostCall(CallOutcome::Ok));
    let episode = w.observed(A, Op::Observe);
    let direct = w.assert(A, citing(&[&error, &ok], agent_team()));
    assert_eq!(w.method(&direct), Method::ExternalTool);
    for evidence in [&error, &episode, &direct] {
        let b = w.assert(A, citing(&[evidence], agent_team()));
        assert_eq!(w.method(&b), Method::LlmSynthesis, "citing {evidence}");
    }
}

/// `a_team_episode_can_be_cited_and_does_not_promote` and
/// `a_private_episode_is_refused_like_a_missing_one`.
/// catches: a shared message that raises a belief above `llm`, and a private one that another
/// actor can cite or tell from a missing one.
#[test]
fn a_message_is_cited_by_those_it_is_shared_with() {
    let mut w = World::default();
    let message = |w: &mut World, visibility| match w.accept(H, ingest(visibility)) {
        Reply::Ingested { belief, episodes } => {
            assert_eq!(w.method(&belief), Method::LlmSynthesis);
            episodes[0].clone()
        }
        other => panic!("{other:?}"),
    };
    let shared = message(&mut w, Some(Audience::Team));
    let citing_it = w.assert(A, citing(&[&shared], agent_team()));
    assert_eq!(w.method(&citing_it), Method::LlmSynthesis);
    let private = message(&mut w, None);
    for id in [private, MemId::new(MISSING)] {
        let op = Op::Assert(citing(&[&id], agent_team()));
        w.refuse(A, op, Rule::EvidenceNotFound, not_found("evidence"));
    }
}

/// catches: a pending observation citable outside its run, not stored by the batch that
/// cites it, or stored by one that was refused.
#[test]
fn a_pending_observation_belongs_to_its_run_until_a_belief_cites_it() {
    let mut w = World::default();
    let seen = w.observed(A, Op::HostCall(CallOutcome::Ok));
    let cite = Op::Assert(citing(&[&seen], agent_team()));
    let unseen = |w: &mut World, run| {
        w.refuse(
            run,
            cite.clone(),
            Rule::EvidenceNotFound,
            not_found("evidence"),
        );
    };
    unseen(&mut w, A_AGAIN);
    let certain = Draft {
        confidence: Some(1.0),
        ..citing(&[&seen], concluded())
    };
    // An `ok` citation makes the method `external-tool`, so full confidence is allowed.
    w.assert(A, certain);
    w.accept(A_AGAIN, cite.clone());
    unseen(&mut w, OTHER_AGENT);

    let assumed = w.observed(A, Op::HostCall(CallOutcome::Error));
    let b = w.assert(A, agent_team());
    w.rests_on(A, &b, &[&assumed]);
    w.assert(A_AGAIN, citing(&[&assumed], concluded()));
}

/// `only_the_host_observes`, for the operations a caller can reach.
/// catches: a host run that writes anything but observations.
#[test]
fn the_host_writes_observations_only() {
    let mut w = World::default();
    let low = w.assert(A, agent_team());
    let high = w.assert(H, human_team());
    let link = w.rests_on(A, &low, &[&high]).remove(0);
    for op in [
        Op::Observe,
        ingest(Some(Audience::Team)),
        Op::Assert(agent_team()),
        Op::End(retract(&low)),
        withdraw(&link),
        contest(&[&low, &high]),
        rests_on(&low, &[&high]),
    ] {
        w.refuse(HOST, op, Rule::HostWritesObservationsOnly, INVALID);
    }
}

/// `only_a_human_names_a_method`, for a new belief and a successor.
/// catches: a caller-named method giving an agent a tier.
#[test]
fn only_a_human_names_a_method() {
    let mut w = World::default();
    let low = w.assert(A, agent_team());
    for (run, draft, rule) in [
        (A, human_team(), Rule::AgentNamesNoMethod),
        (H, agent_team(), Rule::HumanNamesAMethod),
    ] {
        w.refuse(run, Op::Assert(draft.clone()), rule, INVALID);
        w.refuse(run, Op::End(replace(&low, draft)), rule, INVALID);
    }
}

/// `a_caller_may_cap_the_tier_it_ends`, and the agent's own cap.
/// catches: a cap compared with `<` where `<=` is meant, or skipped.
#[test]
fn a_belief_above_a_cap_is_not_ended() {
    let mut w = World::default();
    let stated = w.assert(H, human_team());
    let end = Op::End(retract(&stated));
    w.refuse(A, end, Rule::AboveAgentCap, AUTHORITY);
    let end = |cap| Op::End(capped(cap, retract(&stated)));
    let rule = Rule::AboveCallersCap;
    w.refuse(H, end(Tier::ToolDerived), rule, AUTHORITY);
    w.accept(H, end(Tier::UserStated));

    let tool = Draft {
        method: Some(Method::ExternalTool),
        ..human_team()
    };
    let tool = w.assert(H, tool);
    w.accept(A, Op::End(retract(&tool)));
}

/// catches: a successor weaker than what it replaces, whoever writes it, or a shared
/// belief replaced by one its readers cannot see.
#[test]
fn a_successor_keeps_the_tier_and_the_audience() {
    let mut w = World::default();
    let shared = w.assert(H, human_team());
    let weaker = Draft {
        method: Some(Method::ExternalTool),
        ..stated()
    };
    let op = Op::End(replace(&shared, weaker));
    w.refuse(H, op, Rule::TierNeverFalls, AUTHORITY);
    let narrower = Draft {
        visibility: Some(Audience::Private),
        ..stated()
    };
    let op = Op::End(replace(&shared, narrower));
    w.refuse(H, op, Rule::VisibilityNeverNarrows, refused("visibility"));

    let new = w.end(H, replace(&shared, stated())).successor.unwrap();
    assert!(w.model.sees_belief("nobody", &new), "it inherits `team`");
    let private = w.assert(H, stated());
    assert!(!w.model.sees_belief("nobody", &private));
    let widened = w.end(H, replace(&private, human_team())).successor;
    assert!(w.model.sees_belief("nobody", &widened.unwrap()));
}

// ── windows ──────────────────────────────────────────────────────────────────

/// `effective_at_equal_start_is_stored_without_effective_time`,
/// `successor_window_starts_at_the_effective_time` and `a_window_may_give_one_bound`:
/// every row of the successor's window.
/// catches: a bound inherited where it must not be, or not inherited where it must.
#[test]
fn a_successors_window_follows_its_bounds_and_the_effective_time() {
    // The old window is [3, 8), the run's time 4.
    for (from, to, effective_at, window, stored) in [
        (None, None, None, (3, Some(8)), None),
        (None, None, Some(5), (5, None), Some(5)),
        (None, None, Some(3), (3, None), None),
        (None, Some(9), None, (4, Some(9)), None),
        (Some(2), None, None, (2, None), None),
        (None, Some(9), Some(5), (5, Some(9)), Some(5)),
        (Some(5), None, Some(5), (5, None), Some(5)),
    ] {
        let mut w = World {
            time: 4,
            ..World::default()
        };
        let old = w.assert(H, windowed(Some(3), Some(8), human_team()));
        let request = EndRequest {
            effective_at: effective_at.map(at),
            ..replace(&old, windowed(from, to, stated()))
        };
        let ended = w.end(H, request);
        let case = format!("bounds {from:?} {to:?}, effective at {effective_at:?}");
        assert_eq!(ended.effective_at, stored.map(at), "{case}");
        let new = ended.successor.expect("a successor");
        let (start, end) = window;
        assert_eq!(w.window(&new), (at(start), end.map(at)), "{case}");
        let before = w.model.holds(&old, at(4));
        assert_eq!(before, stored.is_some(), "{case}");
    }
}

/// `effective_time_outside_the_window_is_refused` and the refusals of
/// `successor_window_starts_at_the_effective_time`.
/// catches: a closed end or an open start of the window.
#[test]
fn an_effective_time_lies_in_the_window() {
    let mut w = World::default();
    let b = w.assert(H, windowed(Some(2), Some(4), human_team()));
    let rule = Rule::EffectiveTimeInsideWindow;
    for t in [1, 4] {
        let op = Op::End(effective(t, retract(&b)));
        w.refuse(H, op, rule, refused("effective_at"));
    }
    for start in [2, 4] {
        let draft = windowed(Some(start), Some(9), stated());
        let op = Op::End(effective(3, replace(&b, draft)));
        w.refuse(H, op, Rule::SuccessorStartsAtEffectiveTime, INVALID);
    }
    let draft = windowed(None, Some(3), stated());
    let op = Op::End(effective(3, replace(&b, draft)));
    w.refuse(H, op, Rule::EmptyWindow, INVALID);
    w.end(H, effective(2, retract(&b)));
    assert_eq!(w.holding([&b], 2), [false]);
}

/// `own_writes_visible_when_run_time_is_behind_stamp`.
/// catches: `holds` testing the write stamp, or `held` not testing it.
#[test]
fn a_run_behind_the_clock_sees_its_own_write() {
    let mut w = World {
        time: -5,
        ..World::default()
    };
    let b = w.assert(A, concluded());
    let now = at(-5);
    assert_eq!(w.model.believed_at("a", now), [b.clone()].into());
    assert!(w.model.believed_as_of("a", now, now).is_empty());
    assert_eq!(w.model.believed_as_of("a", now, at(1)), [b].into());
    assert!(w.model.believed_at("h", now).is_empty(), "it is private");
}

// ── requests ─────────────────────────────────────────────────────────────────

/// `malformed_requests_are_refused`, `llm_confidence_stays_below_one` and
/// `same_claim_needs_a_successor_and_no_effective_time`.
/// catches: a request adjusted instead of refused.
#[test]
fn malformed_requests_are_refused() {
    let mut w = World::default();
    let b = w.assert(H, human_team());
    let c = w.assert(H, human_team());
    let confident = |confidence, draft| {
        Op::Assert(Draft {
            confidence: Some(confidence),
            ..draft
        })
    };
    let end = |request| Op::End(same_claim(request));
    use Rule::*;
    for (run, op, rule) in [
        (
            H,
            Op::Assert(windowed(Some(1), Some(1), stated())),
            EmptyWindow,
        ),
        (
            H,
            Op::Assert(windowed(None, Some(0), stated())),
            EmptyWindow,
        ),
        (H, confident(-0.01, stated()), ConfidenceInRange),
        (H, confident(1.01, stated()), ConfidenceInRange),
        (H, confident(f64::NAN, stated()), ConfidenceInRange),
        (H, Op::Assert(citing(&[&b, &b], stated())), DistinctEvidence),
        (H, contest(&[&b]), TwoDistinctClaims),
        (H, contest(&[&b, &b]), TwoDistinctClaims),
        (H, rests_on(&b, &[&c, &b]), RestsOnItself),
        (H, rests_on(&b, &[]), DistinctAssumptions),
        (H, rests_on(&b, &[&c, &c]), DistinctAssumptions),
        (H, end(retract(&b)), SameClaim),
        (H, end(effective(0, replace(&b, stated()))), SameClaim),
    ] {
        w.refuse(run, op, rule, INVALID);
    }
    w.refuse(
        A,
        confident(1.0, concluded()),
        LlmConfidenceBelowOne,
        refused("confidence"),
    );
    w.accept(H, confident(1.0, stated()));
}

/// `hidden_and_missing_are_refused_alike`, with ids of the wrong type and an anomaly its
/// own filer names.
/// catches: a hidden id told apart from a missing one, an anomaly taken as an item, or a
/// wrong field.
#[test]
fn an_unusable_id_is_not_found() {
    let mut w = World::default();
    let hidden = w.assert(H, stated());
    let mine = w.assert(A, agent_team());
    let other = w.assert(A, agent_team());
    let theirs = w.observed(H, Op::HostCall(CallOutcome::Ok));
    let episode = w.observed(A, Op::Observe);
    let filed = w.contest(A, &[&mine, &other]);
    let anomaly = MemId::new(filed.anomaly.as_str());
    let missing = MemId::new(MISSING);
    use Rule::*;

    for id in [&hidden, &theirs, &anomaly, &missing] {
        for (op, rule, field) in [
            (
                Op::Assert(citing(&[&mine, id], concluded())),
                EvidenceNotFound,
                "evidence",
            ),
            (
                Op::End(replace(&mine, citing(&[id], concluded()))),
                EvidenceNotFound,
                "evidence",
            ),
            (
                rests_on(&mine, &[&other, id]),
                AssumptionsNotFound,
                "assumptions",
            ),
        ] {
            let kind = w.refuse(A, op, rule, not_found(field));
            let ids = vec![id.clone()];
            assert_eq!(kind, Kind::NotFound { field, ids });
        }
    }
    for id in [&hidden, &episode, &anomaly, &missing] {
        for (op, rule, field) in [
            (Op::End(retract(id)), IdNotFound, "id"),
            (contest(&[&mine, id]), ClaimsNotFound, "claims"),
            (rests_on(id, &[&mine]), RestingNotFound, "resting"),
        ] {
            w.refuse(A, op, rule, not_found(field));
        }
        let root = w.model.blast_radius("a", id, at(0));
        assert_eq!(root.map_err(|r| r.shape()), Err(not_found("id")), "{id}");
    }
    let hidden_edge = w.end(H, retract(&hidden)).edge;
    for id in [hidden_edge.as_str(), mine.as_str(), MISSING] {
        w.refuse(A, Op::Withdraw(id.into()), IdNotFound, not_found("id"));
    }
}

/// catches: checks made in another order than SPEC's, which changes the refusal a caller
/// gets for a request with two mistakes.
#[test]
fn the_first_failed_precondition_gives_the_refusal() {
    let mut w = World::default();
    let missing = MemId::new(MISSING);
    let private = w.assert(H, stated());
    let high = w.assert(H, windowed(Some(0), Some(9), human_team()));
    let low = w.assert(A, agent_team());
    let bad = |draft| Draft {
        confidence: Some(2.0),
        ..windowed(Some(1), Some(1), citing(&[&missing, &missing], draft))
    };
    let weak = Draft {
        method: Some(Method::LlmSynthesis),
        visibility: Some(Audience::Private),
        ..stated()
    };
    use Rule::*;
    let end = Op::End;
    let cases = [
        (A, Op::Assert(bad(stated())), AgentNamesNoMethod, INVALID),
        (A, Op::Assert(bad(concluded())), DistinctEvidence, INVALID),
        (
            A,
            end(same_claim(effective(1, replace(&missing, bad(stated()))))),
            SameClaim,
            INVALID,
        ),
        (
            A,
            end(replace(&missing, bad(concluded()))),
            DistinctEvidence,
            INVALID,
        ),
        (
            A,
            end(capped(Tier::Llm, effective(9, retract(&high)))),
            AboveAgentCap,
            AUTHORITY,
        ),
        (
            H,
            end(capped(Tier::Llm, effective(9, retract(&high)))),
            AboveCallersCap,
            AUTHORITY,
        ),
        (
            H,
            end(effective(9, replace(&high, citing(&[&missing], stated())))),
            EffectiveTimeInsideWindow,
            refused("effective_at"),
        ),
        (
            H,
            end(replace(&high, citing(&[&missing], weak.clone()))),
            EvidenceNotFound,
            not_found("evidence"),
        ),
        (H, end(replace(&high, weak)), TierNeverFalls, AUTHORITY),
        (
            A,
            rests_on(&missing, &[&private]),
            RestingNotFound,
            not_found("resting"),
        ),
        (
            A,
            rests_on(&high, &[&private]),
            AssumptionsNotFound,
            not_found("assumptions"),
        ),
        (A, rests_on(&high, &[&low]), AboveAgentCap, AUTHORITY),
    ];
    for (run, op, rule, shape) in cases {
        w.refuse(run, op, rule, shape);
    }
    let edge = w.end(H, retract(&low)).edge;
    let op = end(effective(-1, replace(&low, citing(&[&missing], stated()))));
    w.refuse(H, op, OneEndingInForce, refused("id"));
    w.withdraw(H, edge.as_str());
    w.refuse(A, withdraw(&edge), HumansEdge, AUTHORITY);
}

/// catches: a refusal that leaks a successor its reader cannot see.
#[test]
fn a_refused_end_hides_a_private_successor() {
    let mut w = World::default();
    let old = w.assert(A, agent_team());
    let ended = w.end(A, replace(&old, concluded()));
    let new = ended.successor.unwrap();
    // No operation writes a private successor of a team belief; an import may.
    w.model.beliefs.get_mut(&new).unwrap().visibility = Audience::Private;
    for (run, successor) in [(A, Some(new)), (H, None)] {
        let op = Op::End(retract(&old));
        let kind = w.refuse(run, op, Rule::OneEndingInForce, refused("id"));
        let ended = Some(HowEnded {
            edge: ended.edge.clone(),
            superseded: true,
            successor,
            effective: None,
        });
        assert_eq!(kind, Kind::Refused { field: "id", ended });
    }
}

// ── assumptions and dependents ───────────────────────────────────────────────

/// `declaring_a_pair_again_writes_nothing`.
/// catches: a second edge for a pair, or a head moved by a call that wrote nothing.
#[test]
fn declaring_a_pair_again_writes_nothing() {
    let mut w = World::default();
    let [x, y] = [w.assert(H, human_team()), w.assert(H, human_team())];
    let b = w.assert(A, agent_team());
    let first = w.rests_on(A, &b, &[&x]);
    let before = w.model.clone();
    assert_eq!(w.rests_on(H, &b, &[&x]), first);
    assert_eq!(w.model, before, "no edge, no stamp, no head movement");
    let both = w.rests_on(A, &b, &[&y, &x]);
    assert_eq!(both[1], first[0]);
    assert_eq!(w.model.edges.len(), 2, "only the missing pair is written");
    w.withdraw(A, first[0].as_str());
    assert_ne!(w.rests_on(A, &b, &[&x]), first, "the pair is a new edge");
}

/// `same_claim_copies_assumptions`, and a plain replacement, which copies none.
/// catches: a withdrawn or hidden assumption copied, or the old belief losing its own.
#[test]
fn a_same_claim_successor_takes_over_the_visible_assumptions() {
    let mut w = World::default();
    let [x, y] = [w.assert(H, human_team()), w.assert(H, human_team())];
    let hidden = w.assert(A, concluded());
    let b = w.assert(A, agent_team());
    let links = w.rests_on(A, &b, &[&x, &y, &hidden]);
    w.withdraw(A, links[1].as_str());
    let mut plain = w.clone();
    let new = plain.end(H, replace(&b, stated())).successor.unwrap();
    assert!(plain.model.assumptions(&new).is_empty());

    let new = w.end(H, same_claim(replace(&b, stated())));
    let new = new.successor.unwrap();
    assert_eq!(w.model.assumptions(&new), [x.clone()].into());
    assert_eq!(w.model.assumptions(&b), [x, hidden].into());
}

/// `blast_radius_follows_edges_in_force`, through the read a caller gets.
/// catches: a dependent lost behind a restated claim, a withdrawn edge followed, a cycle
/// that does not end, or the root listed among its own dependents.
#[test]
fn the_blast_radius_follows_edges_in_force() {
    let mut w = World::default();
    let old = w.assert(H, human_team());
    let b = w.assert(A, agent_team());
    let link = w.rests_on(A, &b, &[&old]).remove(0);
    let radius = |w: &World, root| w.model.blast_radius("a", root, at(0)).unwrap();

    let mut plain = w.clone();
    let new = plain.end(H, replace(&old, stated())).successor.unwrap();
    assert!(radius(&plain, &new).is_empty(), "another claim");

    let ended = w.end(H, same_claim(replace(&old, stated())));
    let new = ended.successor.unwrap();
    assert_eq!(radius(&w, &new), [b.clone()].into());
    let mut without = w.clone();
    without.withdraw(H, link.as_str());
    assert!(radius(&without, &new).is_empty());

    w.rests_on(H, &old, &[&b]);
    assert_eq!(radius(&w, &old), [b.clone(), new.clone()].into());
    assert_eq!(radius(&w, &b), [new.clone()].into(), "`old` has ended");
    w.withdraw(H, ended.edge.as_str());
    assert_eq!(
        radius(&w, &b),
        [old].into(),
        "the mark went with the ending"
    );
}

/// catches: a hidden or ended belief shown, or one that stops the walk at itself.
#[test]
fn the_blast_radius_passes_through_what_it_does_not_show() {
    let mut w = World::default();
    let root = w.assert(H, human_team());
    let hidden = w.assert(A, citing(&[&root], concluded()));
    let ended = w.assert(A, citing(&[&hidden], agent_team()));
    let last = w.assert(A, windowed(None, Some(5), citing(&[&ended], agent_team())));
    w.end(A, retract(&ended));
    let radius = |reader, t| w.model.blast_radius(reader, &root, at(t)).unwrap();
    assert_eq!(radius("a", 0), [hidden.clone(), last.clone()].into());
    assert_eq!(radius("h", 0), [last].into());
    assert_eq!(radius("a", 5), [hidden].into(), "`last` is over by then");
}

/// catches: a kind of boundary never probed, so a store wrong only there passes.
#[test]
fn every_boundary_is_probed_on_both_sides() {
    let mut w = World::default();
    let b = w.assert(H, windowed(Some(20), Some(40), human_team()));
    let ending = w.end(H, effective(30, retract(&b))).edge;
    w.withdraw(H, ending.as_str());
    let around = |s: &[i64]| {
        let near = |s: &i64| [at(*s) - UNIT, at(*s), at(*s) + UNIT];
        s.iter()
            .flat_map(near)
            .collect::<std::collections::BTreeSet<_>>()
    };
    let found = w.model.boundaries();
    assert_eq!(found.world, around(&[20, 30, 40]));
    assert_eq!(found.recorded, around(&[1, 2, 3]));
    assert_eq!(found.all(), around(&[1, 2, 3, 20, 30, 40]));
}
