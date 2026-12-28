//! `MemSession`'s direct memory operations against live TypeDB (`localhost:1729`): what each
//! writes and answers, recall → assertion linking within a session, and whose authority each
//! surface has.

mod common;

use std::future::{pending, ready};
use std::path::Path;
use std::sync::Arc;

use common::*;
use gecko_extension_api::{Embedder, EpistemicError};
use gecko_runtime::{
    AssertOpts, AssertOutcome, Audience, BeliefDraft, BeliefListOpts, BeliefState, CallOutcome,
    CandidateResult, CheckExit, CheckReport, Database, EndOpts, ErrorCode, GeckoConfig,
    GeckoRuntime, IngestOpts, MemSession, Method, ObservationListOpts, ProvenanceOpts, RecallOpts,
    Surface, Tier, Undermined, WithdrawnKind,
};
use gecko_semantic_index::StubEmbedder;

fn recall_opts(text: &str) -> RecallOpts {
    RecallOpts {
        text: Some(text.into()),
        as_of: None,
        known_at: None,
        max_chunks: None,
        min_tier: None,
        edge_kind: None,
        exclude_contested: false,
        source: tool("recall"),
    }
}

async fn informs(db: &Database, id: &str) -> usize {
    rows(
        db,
        &format!(
            r#"match $b isa belief, has concept-id "{id}";
               $i isa informs-synthesis, links (synthesized: $b);"#
        ),
    )
    .await
}

/// What a write may add: the items, the edges and the runs of a database.
async fn stored(db: &Database) -> Vec<usize> {
    let mut counts = Vec::new();
    for kind in ["memory-item", "agent", "doc-run", "ending", "withdrawal"] {
        counts.push(rows(db, &format!("match $x isa {kind};")).await);
    }
    counts
}

/// The method and tier belief `id` has, as its owner reads it.
async fn method_of(s: &MemSession, id: &str) -> (Method, Tier) {
    let row = s
        .database()
        .belief_card(id)
        .await
        .expect("card")
        .card
        .row
        .row;
    (row.method, row.entrenchment)
}

#[tokio::test(flavor = "multi_thread")]
async fn each_write_round_trips() {
    let rt = runtime(None);
    let (db, _cleanup) = fresh(&rt, "gecko_mem_round").await;
    let s = db.mem_session(Surface::Http);
    let run_id = s.run_id().to_string();
    let llm = Some(Method::LlmSynthesis);

    let ep = observe(&s, "saw a beacon").await;
    let a = match s
        .assert(assert_opts(draft("host a is compromised", &[&ep], llm)))
        .await
        .unwrap()
    {
        AssertOutcome::Written {
            database,
            run_id: run,
            id,
            replaced,
            ..
        } => {
            assert_eq!((database.as_str(), &run), (db.name(), &run_id));
            assert_eq!(replaced, None);
            id
        }
        other => panic!("{other:?}"),
    };
    let b = assert_by(&s, "host b is clean", &[], llm).await;

    // A correction: the successor replaces a belief that never held.
    let ended = s
        .end(EndOpts {
            successor: Some(draft("host a was compromised", &[], llm)),
            ..end_opts(&a)
        })
        .await
        .unwrap();
    assert_eq!((&ended.id, &ended.run_id), (&a, &run_id));
    assert_eq!(ended.effective_at, None);
    let successor = ended.successor.expect("a successor");
    assert!(!holds(&s, &a).await && holds(&s, &successor).await);

    let c = contest(&s, &successor, &b).await;
    assert!(!c.anomaly.is_empty() && !c.edge_id.is_empty(), "{c:?}");
    let r = rests_on(&s, &b, &successor).await;
    assert_eq!(r.resting, b);
    assert_eq!(r.edges.len(), 1);
    assert_eq!(r.edges[0].assumption, successor);

    let gone = end(&s, &successor).await;
    let undermined = gone.undermined.undermined.expect("they were read");
    let undermined: Vec<_> = undermined.iter().map(|u| (&u.id, u.undermined)).collect();
    assert_eq!(undermined, vec![(&b, Undermined::Refuted)]);
    assert!(!holds(&s, &successor).await);

    // Withdrawing that ending restores it; the edges are withdrawn by their own ids.
    let restored = s.withdraw(withdraw_opts(&gone.edge_id)).await.unwrap();
    assert_eq!(restored.kind, WithdrawnKind::Ending);
    assert_eq!(restored.restored.as_deref(), Some(successor.as_str()));
    assert!(holds(&s, &successor).await);
    let edge = s
        .withdraw(withdraw_opts(&r.edges[0].edge_id))
        .await
        .unwrap();
    assert_eq!(edge.kind, WithdrawnKind::RestsOn);
    let by_anomaly = s.withdraw(withdraw_opts(&c.anomaly)).await.unwrap();
    assert_eq!(by_anomaly.kind, WithdrawnKind::Contradiction);
    assert_eq!(by_anomaly.edge_id, c.edge_id);
}

/// catches: a withdrawn replacement that leaves its successor standing beside the belief it
/// replaced, or does not say what became of it.
#[tokio::test(flavor = "multi_thread")]
async fn withdrawing_a_replacement_ends_the_successor() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_unreplace").await;
    let s = db.mem_session(Surface::Http);
    let old = assert(&s, "the gateway is patched", &[]).await;
    let ended = s
        .end(EndOpts {
            successor: Some(draft("it is not", &[], Some(Method::HumanAssertion))),
            ..end_opts(&old)
        })
        .await
        .unwrap();
    let successor = ended.successor.unwrap();
    let back = s.withdraw(withdraw_opts(&ended.edge_id)).await.unwrap();
    assert_eq!(back.restored.as_deref(), Some(old.as_str()));
    let also = back.ended_successor.expect("the successor's ending");
    assert_eq!(also.id, successor);
    assert!(holds(&s, &old).await && !holds(&s, &successor).await);

    // One ending counts once.
    let again = s.withdraw(withdraw_opts(&ended.edge_id)).await.unwrap_err();
    assert_eq!(refused_field(again), "id");
    // A belief that ended cannot be ended again: the refusal names the ending.
    let gone = end(&s, &old).await;
    let env = s.end(end_opts(&old)).await.unwrap_err().to_envelope();
    assert_eq!(
        (env.code, env.field.as_deref()),
        (ErrorCode::InvalidInput, Some("id"))
    );
    assert_eq!(env.details.unwrap()["edge_id"], gone.edge_id.as_str());
}

/// The stub, taken at its word: the same text is as similar as can be to itself.
struct Meaning(StubEmbedder);

impl Embedder for Meaning {
    fn model_id(&self) -> &str {
        "meaning"
    }

    fn dim(&self) -> usize {
        self.0.dim()
    }

    fn embed_query(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.0.embed_query(text)
    }

    fn embed_document(&self, text: &str) -> Result<Vec<f32>, EpistemicError> {
        self.0.embed_document(text)
    }
}

/// catches: a near duplicate written silently, or reported without the belief it repeats.
#[tokio::test(flavor = "multi_thread")]
async fn a_near_duplicate_is_answered_with_its_twin() {
    let rt = runtime(Some("stub"));
    assert!(rt.set_embedder(Arc::new(Meaning(StubEmbedder::new(1024)))));
    let (db, _cleanup) = fresh(&rt, "gecko_mem_near").await;
    let s = db.mem_session(Surface::Http);
    let text = "port 4444 is open on host a";
    let opts = || assert_opts(draft(text, &[], Some(Method::HumanAssertion)));
    let first = written(s.assert(opts()).await.unwrap());

    let AssertOutcome::NearDuplicate {
        near_duplicates,
        near_duplicates_more,
        ..
    } = s.assert(opts()).await.unwrap()
    else {
        panic!("the same text was written twice");
    };
    assert!(!near_duplicates_more);
    assert_eq!(near_duplicates.len(), 1);
    let twin = &near_duplicates[0];
    assert_eq!(
        (&twin.belief.id, twin.belief.text.as_deref()),
        (&first, Some(text))
    );
    assert!(twin.similarity > 0.99, "{}", twin.similarity);
    assert_eq!(rows(&db, "match $b isa belief;").await, 1);

    let proceeding = AssertOpts {
        proceed: true,
        ..opts()
    };
    let second = written(s.assert(proceeding).await.unwrap());
    let replacing = AssertOpts {
        replaces: Some(second.clone()),
        ..opts()
    };
    let AssertOutcome::Written { id, replaced, .. } = s.assert(replacing).await.unwrap() else {
        panic!("a replacement was taken for a duplicate");
    };
    assert_eq!(replaced.expect("it replaced one").id, second);
    assert!(!holds(&s, &second).await && holds(&s, &id).await);

    // The belief to replace is named by the field that named it.
    let missing = AssertOpts {
        replaces: Some("mem/bel/NOPE".into()),
        ..opts()
    };
    let env = s.assert(missing).await.unwrap_err().to_envelope();
    assert_eq!(
        (env.code, env.field.as_deref()),
        (ErrorCode::NotFound, Some("replaces"))
    );
}

/// A recall and a later assertion in one session link the belief to the recall that
/// surfaced its evidence.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_links_recall_to_an_assertion() {
    let (db, _cleanup) = fresh(&runtime(Some("stub")), "gecko_mem_link").await;
    let s = db.mem_session(Surface::Mcp);
    let ep = observe(&s, "port 4444 open").await;
    let b = assert(&s, "a listener runs on 4444", &[&ep]).await;

    let recalled = s.recall(recall_opts("listener 4444")).await.unwrap();
    assert!(recalled.chunks.iter().any(|c| c.id == b), "{recalled:?}");
    let synth = assert(&s, "the host runs a backdoor", &[&b]).await;
    assert_eq!(informs(&db, &synth).await, 1);
}

/// A belief of another session does not link to this session's recall.
#[tokio::test(flavor = "multi_thread")]
async fn two_sessions_do_not_link() {
    let (db, _cleanup) = fresh(&runtime(Some("stub")), "gecko_mem_nolink").await;
    let a = db.mem_session(Surface::Mcp);
    let b = assert(&a, "a listener runs on 4444", &[]).await;
    a.recall(recall_opts("listener 4444")).await.unwrap();
    let other = db.mem_session(Surface::Mcp);
    let synth = assert(&other, "the host runs a backdoor", &[&b]).await;
    assert_eq!(informs(&db, &synth).await, 0);
}

/// catches: a write with no text to embed that needs the model all the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_write_without_a_new_text_builds_no_embedder() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_noindex").await;
    let s = db.mem_session(Surface::Http);
    let a = assert(&s, "one", &[]).await;
    let b = assert(&s, "two", &[]).await;

    // An embedder that cannot be built: any op that built one would fail.
    let broken = runtime(Some("no-such-embedder"));
    let broken = broken.database(db.name()).mem_session(Surface::Http);
    observe(&broken, "an episode").await;
    contest(&broken, &a, &b).await;
    rests_on(&broken, &a, &b).await;
    end(&broken, &b).await;
    let opts = assert_opts(draft("three", &[], Some(Method::HumanAssertion)));
    let err = broken.assert(opts).await.unwrap_err();
    assert_eq!(err.to_envelope().code, ErrorCode::ConfigError, "{err}");
}

/// catches: a surface with another's authority. What a person says is user-stated; a model
/// can neither say that nor end it, with a cap, with none, or by replacing it.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_cannot_end_what_a_person_said() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_authority").await;
    for surface in [Surface::Cli, Surface::Http] {
        let s = db.mem_session(surface);
        let held = assert_team(&s, &format!("a person said so: {surface:?}")).await;
        let user_stated = (Method::HumanAssertion, Tier::UserStated);
        assert_eq!(method_of(&s, &held).await, user_stated);

        let agent = agent(&db, "agent:fresh");
        let before = stored(&db).await;
        for max_entrenchment in [None, Some(Tier::UserStated), Some(Tier::Llm)] {
            for successor in [None, Some(draft("no", &[], None))] {
                let opts = EndOpts {
                    max_entrenchment,
                    successor,
                    ..end_opts(&held)
                };
                let err = agent.end(opts).await.unwrap_err();
                let code = err.to_envelope().code;
                assert_eq!(code, ErrorCode::EntrenchmentViolation, "{err}");
            }
        }
        let replacing = AssertOpts {
            replaces: Some(held.clone()),
            ..assert_opts(draft("no", &[], None))
        };
        let err = agent.assert(replacing).await.unwrap_err();
        let code = err.to_envelope().code;
        assert_eq!(code, ErrorCode::EntrenchmentViolation, "{err}");
        // A refused write leaves nothing, not even the actor's `agent` node.
        assert_eq!(stored(&db).await, before);
        assert!(holds(&s, &held).await);
        end(&s, &held).await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cap_holds_a_person_and_tightens_an_agent() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_cap").await;
    let s = db.mem_session(Surface::Http);
    let capped = |id: &str, cap: Tier| EndOpts {
        max_entrenchment: Some(cap),
        ..end_opts(id)
    };
    let violation = |e: gecko_runtime::RuntimeError| {
        assert_eq!(
            e.to_envelope().code,
            ErrorCode::EntrenchmentViolation,
            "{e}"
        );
    };
    let held = assert(&s, "a person said so", &[]).await;
    violation(s.end(capped(&held, Tier::ToolDerived)).await.unwrap_err());
    assert!(holds(&s, &held).await);

    let agent = db.mem_session(Surface::Mcp);
    for method in [Method::ExternalTool, Method::LlmSynthesis] {
        let id = assert_by(&s, method.as_str(), &[], Some(method)).await;
        if method == Method::ExternalTool {
            violation(agent.end(capped(&id, Tier::Llm)).await.unwrap_err());
            assert!(holds(&s, &id).await);
        }
        agent
            .end(end_opts(&id))
            .await
            .expect("within an agent's cap");
        assert!(!holds(&s, &id).await);
    }
}

/// catches: a reply that loses what a candidate is like, or what a person said when they
/// retracted a belief like it.
#[tokio::test(flavor = "multi_thread")]
async fn an_ingest_tells_what_each_candidate_is_like() {
    let rt = runtime(Some("stub"));
    assert!(rt.set_embedder(Arc::new(Meaning(StubEmbedder::new(1024)))));
    let (db, _cleanup) = fresh(&rt, "gecko_mem_similar").await;
    let owner = person(&db, "human:owner");
    let ice = assert_team(&owner, "the road is icy").await;
    let retracting = EndOpts {
        reason: Some("it was salt".into()),
        ..end_opts(&ice)
    };
    let edge = owner.end(retracting).await.unwrap().edge_id;
    let fog = assert_team(&owner, "there is fog").await;

    let s = agent(&db, "agent:reader");
    let drawn = |text: &str| ingest_opts(text, None).candidates.remove(0);
    let opts = IngestOpts {
        candidates: vec![
            drawn("the road is icy"),
            drawn("there is fog"),
            drawn("it is late"),
        ],
        ..ingest_opts("", None)
    };
    let results = s.ingest(opts).await.unwrap().results;
    let [
        CandidateResult::Similar {
            near_duplicates: rejected,
            ..
        },
        CandidateResult::Similar {
            near_duplicates: known,
            near_duplicates_more: false,
        },
        CandidateResult::Written {
            related: Some(related),
            ..
        },
    ] = &results[..]
    else {
        panic!("{results:?}");
    };
    let [rejected] = &rejected[..] else {
        panic!("{rejected:?}");
    };
    let retraction = rejected.retracted.as_ref().expect("a person retracted it");
    assert_eq!(
        (&rejected.id, &rejected.text[..]),
        (&ice, "the road is icy")
    );
    assert_eq!(
        (
            &retraction.edge_id,
            &retraction.ender[..],
            retraction.reason.as_deref()
        ),
        (&edge, "human:owner", Some("it was salt"))
    );
    assert_eq!((&known[0].id, &known[0].retracted), (&fog, &None));
    assert_eq!(
        (&related[0].id, &related[0].text[..]),
        (&fog, "there is fog")
    );
    assert_eq!((known.len(), related.len()), (1, 1));
    assert!(known[0].similarity > 0.99 && related[0].similarity < 0.9);
}

/// catches: an agent's shared belief whose message the person who reviews it cannot read, and a
/// message shown to others that the agent did not say to share.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_reads_the_messages_behind_an_agents_team_candidate() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_ingest").await;
    let reviewer = as_actor(&db, "human:reviewer");
    for (visibility, shown) in [
        (Some(Audience::Team), true),
        (Some(Audience::Private), false),
        (None, false),
    ] {
        let s = agent(&db, "agent:reader");
        let ingested = s.ingest(ingest_opts("it rains", visibility)).await.unwrap();
        let [CandidateResult::Written { id, sources, .. }] = &ingested.results[..] else {
            panic!("{ingested:?}");
        };
        let explained = reviewer.provenance(ProvenanceOpts {
            id: id.clone(),
            max_depth: None,
            max_nodes: None,
        });
        let explained = explained.await.map(|p| serde_json::to_string(&p).unwrap());
        let run = reviewer.run_detail(&ingested.run_id).await;
        let run = run.map(|r| serde_json::to_string(&r).unwrap());
        if shown {
            for page in [explained.unwrap(), run.unwrap()] {
                assert!(page.contains("the message of it rains"), "{page}");
                assert!(page.contains(&sources[0]), "{page}");
            }
        } else {
            for page in [explained, run] {
                let refused = page.unwrap_err().to_envelope();
                assert_eq!(
                    refused.code,
                    ErrorCode::NotFound,
                    "{visibility:?}: {refused:?}"
                );
            }
        }
    }
}

/// catches: a hidden belief told apart from one that never was, by a refusal's code, field,
/// text or details.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_belief_is_refused_as_a_missing_one() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_hidden").await;
    let s = db.mem_session(Surface::Http);
    let mine = assert(&s, "private", &[]).await;
    let ended = end(&s, &assert(&s, "private too", &[]).await).await.edge_id;
    for stranger in [agent(&db, "agent:stranger"), person(&db, "human:stranger")] {
        let own = assert(&stranger, "the stranger's own", &[]).await;
        let refusals = async |id: &str, edge: &str| {
            let evidence = assert_opts(draft("t", &[id], own_method(&stranger)));
            let replaces = AssertOpts {
                replaces: Some(id.into()),
                ..assert_opts(draft("t", &[], own_method(&stranger)))
            };
            let contest = gecko_runtime::ContestOpts {
                claims: vec![own.clone(), id.into()],
                source: tool("contest"),
            };
            let rests_on = gecko_runtime::RestsOnOpts {
                resting: own.clone(),
                assumptions: vec![id.into()],
                source: tool("rests_on"),
            };
            [
                (stranger.end(end_opts(id)).await.unwrap_err(), "id", id),
                (
                    stranger.withdraw(withdraw_opts(edge)).await.unwrap_err(),
                    "id",
                    edge,
                ),
                (stranger.assert(evidence).await.unwrap_err(), "evidence", id),
                (stranger.assert(replaces).await.unwrap_err(), "replaces", id),
                (stranger.contest(contest).await.unwrap_err(), "claims", id),
                (
                    stranger.rests_on(rests_on).await.unwrap_err(),
                    "assumptions",
                    id,
                ),
            ]
            .map(|(err, field, id)| {
                let env = err.to_envelope();
                assert_eq!(env.code, ErrorCode::NotFound, "{env:?}");
                assert_eq!(env.field.as_deref(), Some(field), "{env:?}");
                shape(env, id)
            })
        };
        let hidden = refusals(&mine, &ended).await;
        let missing = refusals("mem/bel/NOPE", "mem/edge/NOPE").await;
        assert_eq!(hidden, missing);
    }
    assert!(holds(&s, &mine).await);
}

fn own_method(s: &MemSession) -> Option<Method> {
    (s.class() == gecko_runtime::ActorClass::Human).then_some(Method::HumanAssertion)
}

/// An actor whose first action in the database is the ending can end a team belief within
/// its cap.
#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_actor_can_end_a_team_belief() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_capfresh").await;
    let owner = person(&db, "human:owner");
    let shared = written(
        owner
            .assert(assert_opts(BeliefDraft {
                visibility: Some(Audience::Team),
                ..draft("port 22 open", &[], Some(Method::ExternalTool))
            }))
            .await
            .unwrap(),
    );
    end(&agent(&db, "agent:fresh"), &shared).await;
    assert!(!holds(&owner, &shared).await);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_successor_below_the_old_tier_is_refused() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_lower").await;
    let s = db.mem_session(Surface::Http);
    let held = assert(&s, "a person said so", &[]).await;
    let weaker = EndOpts {
        successor: Some(draft(
            "a model thinks otherwise",
            &[],
            Some(Method::LlmSynthesis),
        )),
        ..end_opts(&held)
    };
    let err = s.end(weaker).await.unwrap_err();
    assert_eq!(
        err.to_envelope().code,
        ErrorCode::EntrenchmentViolation,
        "{err}"
    );
    assert!(holds(&s, &held).await);
}

/// The ids of the current team beliefs `db`'s actor can list.
async fn team_ids(db: &Database) -> Vec<String> {
    let page = db
        .belief_list(BeliefListOpts {
            visibility: Some(Audience::Team),
            state: Some(BeliefState::Asserted),
            ..Default::default()
        })
        .await
        .expect("list");
    page.page.beliefs.into_iter().map(|b| b.row.id).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_successor_inherits_visibility_and_may_not_narrow_it() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_visibility").await;
    let s = db.mem_session(Surface::Http);
    let other = as_actor(&db, "another-actor");
    let private = assert(&s, "nobody else sees this", &[]).await;
    assert!(other.belief_card(&private).await.is_err());
    let shared = assert_team(&s, "the gateway is patched").await;
    assert_eq!(team_ids(&other).await, vec![shared.clone()]);

    let human = Some(Method::HumanAssertion);
    let successor = s
        .end(EndOpts {
            successor: Some(draft("it is patched and rebooted", &[], human)),
            ..end_opts(&shared)
        })
        .await
        .unwrap()
        .successor
        .unwrap();
    assert_eq!(team_ids(&other).await, vec![successor.clone()]);

    let narrowed = || BeliefDraft {
        visibility: Some(Audience::Private),
        ..draft("kept to myself", &[], human)
    };
    let end = EndOpts {
        successor: Some(narrowed()),
        ..end_opts(&successor)
    };
    let err = s.end(end).await.expect_err("narrowing is refused");
    assert_eq!(refused_field(err), "successor.visibility");
    let replace = AssertOpts {
        replaces: Some(successor.clone()),
        ..assert_opts(narrowed())
    };
    let err = s.assert(replace).await.expect_err("narrowing is refused");
    assert_eq!(refused_field(err), "visibility");
    assert_eq!(team_ids(&other).await, vec![successor]);
}

/// catches: a window refused on no field, or on a name the call has no field by, when only
/// the start it takes by default shows that it is empty.
#[tokio::test(flavor = "multi_thread")]
async fn an_empty_window_without_a_start_is_refused_on_its_end() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_mem_window").await;
    let s = db.mem_session(Surface::Http);
    let held = assert(&s, "it holds", &[]).await;
    let ended_long_ago = || BeliefDraft {
        valid_to: Some("2020-01-01T00:00:00Z".parse().unwrap()),
        ..draft("it was so", &[], Some(Method::HumanAssertion))
    };

    let plain = s.assert(assert_opts(ended_long_ago())).await;
    assert_eq!(refused_field(plain.unwrap_err()), "valid_to");
    let replace = AssertOpts {
        replaces: Some(held.clone()),
        ..assert_opts(ended_long_ago())
    };
    let replaced = s.assert(replace).await;
    assert_eq!(refused_field(replaced.unwrap_err()), "valid_to");
    for effective_at in [None, Some(chrono::Utc::now())] {
        let end = EndOpts {
            successor: Some(ended_long_ago()),
            effective_at,
            ..end_opts(&held)
        };
        let ended = s.end(end).await;
        assert_eq!(refused_field(ended.unwrap_err()), "successor.valid_to");
    }
    assert!(holds(&s, &held).await);
}

/// A runtime with the checks `passes`, `fails`, `missing`, a program that is not there,
/// `broken`, one that cannot be started, and `waits`, which takes a minute.
#[cfg(unix)]
fn checking(cwd: &Path) -> GeckoRuntime {
    use std::os::unix::fs::PermissionsExt;
    let program = cwd.join("broken");
    std::fs::write(&program, "#!/gecko/no/such/interpreter\n").unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    let mut toml = String::new();
    for (name, command) in [
        ("passes", r#"["echo", "a-secret-of-the-owner"]"#),
        ("fails", r#"["test", "-e", "nothing-here"]"#),
        ("missing", r#"["/gecko/no/such/program"]"#),
        ("broken", r#"["./broken"]"#),
        ("waits", r#"["sleep", "60"]"#),
    ] {
        toml += &format!("[check.{name}]\ncommand = {command}\ncwd = {cwd:?}\nenv = [\"PATH\"]\n");
    }
    let cfg = GeckoConfig::parse(&toml, "gecko.toml".as_ref()).expect("a config");
    runtime_of(cfg)
}

#[cfg(unix)]
async fn check(s: &MemSession, name: &str) -> CheckReport {
    match s
        .check(name, tool("check"), pending())
        .await
        .expect("check")
    {
        CheckExit::Completed(report) => *report,
        CheckExit::Cancelled => panic!("nobody cancelled `{name}`"),
    }
}

/// catches: a receipt that carries the asker's own authority or name of its class, one that
/// others can read, and a passed check that does not raise the belief that cites it.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_check_is_recorded_by_the_host_for_the_actor_who_asked() {
    let cwd = tempfile::tempdir().unwrap();
    let (db, _cleanup) = fresh(&checking(cwd.path()), "gecko_mem_check").await;
    let s = agent(&db, "agent:asker");
    let passed = check(&s, "passes").await;
    assert_eq!(passed.outcome.outcome, CallOutcome::Ok);
    assert_eq!(
        (passed.outcome.exit_code, passed.outcome.timed_out),
        (Some(0), false)
    );
    assert_eq!(passed.outcome.actor, "agent:asker");
    assert_eq!(passed.output_tail, "a-secret-of-the-owner\n");
    let public = serde_json::to_string(&passed.outcome).unwrap();
    assert!(!public.contains("a-secret"), "{public}");
    let failed = check(&s, "fails").await;
    assert_eq!(failed.outcome.outcome, CallOutcome::Error);
    assert_eq!(failed.outcome.exit_code, Some(1));

    // The host's own run, with the asker as its actor.
    assert_ne!(passed.outcome.run_id, s.run_id().to_string());
    let run = as_actor(&db, "agent:asker")
        .run_detail(&passed.outcome.run_id)
        .await;
    let facts = serde_json::to_value(run.expect("the host's run")).unwrap();
    assert_eq!(facts["run"]["actor_class"], "host", "{facts}");

    // Both are the session's receipts, and only the first supports a belief.
    let listed: Vec<_> = s
        .observations()
        .into_iter()
        .map(|o| (o.id.0, o.outcome))
        .collect();
    let (passed, failed) = (passed.outcome.observation, failed.outcome.observation);
    let receipts = vec![
        (passed.clone(), CallOutcome::Ok),
        (failed.clone(), CallOutcome::Error),
    ];
    assert_eq!(listed, receipts);
    let backed = assert(&s, "the tests pass", &[&passed]).await;
    assert_eq!(
        method_of(&s, &backed).await,
        (Method::ExternalTool, Tier::ToolDerived)
    );
    let unbacked = assert(&s, "the tests also pass", &[&failed]).await;
    assert_eq!(
        method_of(&s, &unbacked).await,
        (Method::LlmSynthesis, Tier::Llm)
    );

    // They are the asker's alone.
    let own = as_actor(&db, "agent:asker");
    let page = own
        .observation_list(ObservationListOpts::default())
        .await
        .unwrap();
    assert_eq!(page.page.observations.len(), 2);
    let one = own.observation(&passed).await.unwrap();
    assert_eq!(
        one.view.output_tail.as_deref(),
        Some("a-secret-of-the-owner\n")
    );
    let other = as_actor(&db, "agent:other");
    let page = other
        .observation_list(ObservationListOpts::default())
        .await
        .unwrap();
    assert!(page.page.observations.is_empty());
    let hidden = other.observation(&passed).await.unwrap_err().to_envelope();
    let missing = other
        .observation("mem/obs/NOPE")
        .await
        .unwrap_err()
        .to_envelope();
    assert_eq!(shape(hidden, &passed), shape(missing, "mem/obs/NOPE"));
}

/// catches: a check that nobody waited for recorded as if it had failed.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_check_writes_nothing() {
    let cwd = tempfile::tempdir().unwrap();
    let (db, _cleanup) = fresh(&checking(cwd.path()), "gecko_mem_uncheck").await;
    let s = db.mem_session(Surface::Http);
    let before = stored(&db).await;
    let exit = s.check("waits", tool("check"), ready(())).await.unwrap();
    assert_eq!(exit, CheckExit::Cancelled);
    assert_eq!(stored(&db).await, before);
    assert!(s.observations().is_empty());

    let unknown = s
        .check("rm -rf", tool("check"), pending())
        .await
        .unwrap_err();
    let env = unknown.to_envelope();
    assert_eq!(
        (env.code, env.field.as_deref()),
        (ErrorCode::NotFound, Some("name"))
    );
    for (name, code) in [
        ("missing", ErrorCode::ConfigError),
        ("broken", ErrorCode::OrchestratorError),
    ] {
        let unstarted = s.check(name, tool("check"), pending()).await.unwrap_err();
        assert_eq!(unstarted.to_envelope().code, code, "{unstarted}");
    }
    assert_eq!(stored(&db).await, before);
}

/// catches: a write, a recall or a check that succeeds, or a check said to be ready, on a
/// database without a ledger, where nothing reads what it left.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn a_database_without_a_ledger_takes_no_memory() {
    let cwd = tempfile::tempdir().unwrap();
    let rt = checking(cwd.path());
    let (earlier, _cleanup) = earlier_memory("gecko_mem_earlier").await;
    let empty = unique("gecko_mem_empty");
    let _cleanup_empty = Cleanup(empty.clone());
    shared().router(&empty).ensure_database().await.unwrap();
    for name in [&earlier, &empty] {
        let db = rt.database(name);
        let s = db.mem_session(Surface::Http);
        let human = Some(Method::HumanAssertion);
        let contest = gecko_runtime::ContestOpts {
            claims: vec!["a".into(), "b".into()],
            source: tool("contest"),
        };
        let refusals = [
            s.observe(observe_opts("t")).await.err(),
            s.assert(assert_opts(draft("t", &[], human))).await.err(),
            s.end(end_opts("mem/bel/x")).await.err(),
            s.withdraw(withdraw_opts("mem/edge/x")).await.err(),
            s.contest(contest).await.err(),
            s.recall(recall_opts("t")).await.err(),
            s.check("passes", tool("check"), pending()).await.err(),
            s.check_ready("passes").await.err(),
            db.belief_list(Default::default()).await.err(),
            db.run_list(Default::default()).await.err(),
            db.observation_list(Default::default()).await.err(),
            db.watermark().await.err(),
        ];
        for (i, refusal) in refusals.into_iter().enumerate() {
            let env = refusal
                .unwrap_or_else(|| panic!("op {i} on {name}"))
                .to_envelope();
            assert_eq!(env.code, ErrorCode::SchemaMissing, "op {i}: {env:?}");
            for way in ["gecko schema-init", "gecko-ledger-import"] {
                assert!(env.message.contains(way), "op {i}: {}", env.message);
            }
        }
    }
    for kind in ["memory-item", "doc-run", "agent"] {
        let left = rows(&rt.database(&earlier), &format!("match $x isa {kind};")).await;
        assert_eq!(left, 0, "{kind}");
    }
}

/// catches: a retraction by a person that an agent's session is not told of, or one told
/// without who ended the belief and why.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_that_repeats_a_retracted_belief_is_told() {
    let rt = runtime(Some("stub"));
    assert!(rt.set_embedder(Arc::new(Meaning(StubEmbedder::new(1024)))));
    let (db, _cleanup) = fresh(&rt, "gecko_mem_retracted").await;
    let person = db.mem_session(Surface::Http);
    let text = "port 4444 is open on host a";
    let id = written(
        person
            .assert(assert_opts(draft(text, &[], Some(Method::HumanAssertion))))
            .await
            .unwrap(),
    );
    let retract = EndOpts {
        reason: Some("a scan of the wrong host".into()),
        ..end_opts(&id)
    };
    let ended = person.end(retract).await.unwrap();

    let agent = db.mem_session(Surface::Mcp);
    let repeated = agent.assert(assert_opts(draft(text, &[], None))).await;
    let AssertOutcome::NearDuplicate {
        near_duplicates, ..
    } = repeated.unwrap()
    else {
        panic!("the agent was not told");
    };
    let [told] = near_duplicates.as_slice() else {
        panic!("one belief: {near_duplicates:?}");
    };
    assert_eq!((&told.belief.id, told.belief.holds_now), (&id, false));
    let retraction = told.retracted.as_ref().expect("a retraction");
    assert_eq!(
        (
            &retraction.edge_id,
            &retraction.ender,
            retraction.reason.as_deref()
        ),
        (
            &ended.edge_id,
            &ended.actor,
            Some("a scan of the wrong host")
        )
    );
}
