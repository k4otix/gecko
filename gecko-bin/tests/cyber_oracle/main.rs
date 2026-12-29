//! A live-TypeDB parity oracle for cyber detection: random whole detection graphs and
//! bitemporal claims are written to TypeDB, and a pure-Rust reference evaluator
//! predicts `claim-platforms`, `undetected-techniques`, `claim_platform_statuses`,
//! `coverage_gaps`, `blinded`, `recommend_sources` and the beliefs in the workbench reads.
//!
//! One throwaway database on `localhost:1729` (admin/password) holds every case; it is
//! wiped before each one and dropped when the binary's tests end. The real `gecko`
//! database is never touched.

#![cfg(feature = "cyber")]

mod check;
#[path = "../common/cyber_ledger.rs"]
mod common;
mod coverage;
mod graph;
mod harness;
mod model;
mod plan_check;
mod workbench;

use chrono::{DateTime, TimeZone, Utc};
use gecko_extension_api::ledger::{ActorClass, Draft, Method};
use gecko_extension_api::{GraphStore, GraphValue, ProvenanceSource, RunContext};
use proptest::test_runner::{Config, RngSeed};

use harness::Db;

/// The seed every oracle run uses, so a failure reproduces byte for byte.
const ORACLE_SEED: u64 = 0x6e33_3862_6379_6265;

/// The number of cases a run without `PROPTEST_CASES` checks.
pub const DEFAULT_CASES: u32 = 64;

/// The oracle's proptest config: a fixed seed, no regression files, and
/// `default_cases` unless `PROPTEST_CASES` is set, with shrinking bounded so a failure
/// against live TypeDB stays short.
pub fn oracle_config(default_cases: u32) -> Config {
    let mut cfg = Config {
        rng_seed: RngSeed::Fixed(ORACLE_SEED),
        failure_persistence: None,
        max_shrink_iters: 64,
        max_shrink_time: 120_000,
        ..Config::default()
    };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        cfg.cases = default_cases;
    }
    cfg
}

/// The world time every read is evaluated at: fixed, and in the past, so a read that
/// falls back to the wall clock disagrees with future and world-change claims.
pub fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
}

#[test]
fn the_reset_leaves_no_instances() {
    let db = Db::create();
    let rt = db.rt.clone();
    rt.block_on(async {
        db.store()
            .write(&[gecko_extension_api::GraphWrite::single(
                "given $id: string; insert $k isa concept, has concept-id == $id;",
                vec!["id".into()],
                vec![GraphValue::from("oracle/logic/0")],
            )])
            .await
            .expect("a concept");
        db.init().await.expect("the head");
        let (ledger, _) = db.claim_writer_at(now()).await.expect("a writer");
        let ctx = RunContext::new(
            gecko_extension_api::ActorId::new("oracle-w0"),
            ProvenanceSource::Manual,
            now(),
        )
        .with_class(ActorClass::Human);
        let draft = Draft {
            text: "a belief".into(),
            method: Some(Method::HumanAssertion),
            ..Draft::default()
        };
        ledger.assert(&ctx, draft).await.expect("assert");
        let (entities, relations) = db.counts().await.expect("counts");
        assert!(entities > 0 && relations > 0, "the write left instances");
        db.reset().await.expect("reset");
        assert_eq!(db.counts().await.expect("counts"), (0, 0));
    });
}

#[test]
fn the_guard_drops_the_database_after_a_panic() {
    let name = std::sync::Mutex::new(String::new());
    let outcome = std::panic::catch_unwind(|| {
        let db = Db::create();
        *name.lock().unwrap() = db.name.clone();
        panic!("a failing case");
    });
    assert!(outcome.is_err());
    let name = name.into_inner().unwrap();
    assert!(!name.is_empty());
    let db = Db::create();
    let rt = db.rt.clone();
    let names = rt.block_on(async { db.router.lock().await.list_databases().await.unwrap() });
    assert!(!names.contains(&name), "{name} was left behind");
}

/// A small graph holding one claim in every state, on a live technique and on one
/// retired after the claims, and one verdict in every state, resting on them.
pub fn hand_graph() -> graph::GenGraph {
    use cyber_gecko::detect::DetectionVerdict;
    use gecko_extension_api::ledger::Audience as A;
    use graph::*;
    let states = [
        ClaimState::Holding { bounded: false },
        ClaimState::Holding { bounded: true },
        ClaimState::Future,
        ClaimState::Expired,
        ClaimState::Retracted,
        ClaimState::Corrected,
        ClaimState::WorldChangePast,
        ClaimState::WorldChangeFuture,
        ClaimState::RetractionWithdrawn,
        ClaimState::CorrectionWithdrawn,
        ClaimState::WorldChangeWithdrawn,
    ];
    let verdicts = [
        VerdictState::Holding,
        VerdictState::Old,
        VerdictState::Future,
        VerdictState::Retracted,
        VerdictState::RetractionWithdrawn,
    ];
    let technique = |lifecycle| GenTechnique {
        lifecycle,
        parent: None,
        revoked_by: None,
        tactics: vec![0],
    };
    GenGraph {
        techniques: vec![
            technique(Lifecycle::Live {
                has_attack_id: true,
            }),
            technique(Lifecycle::RetireAfterClaims {
                flag: DeadFlag::Revoked,
            }),
        ],
        tactics: vec![GenTactic {
            liveness: Liveness::Live,
            has_title: true,
        }],
        components: vec![GenComponent {
            liveness: Liveness::Live,
            has_key: true,
        }],
        strategies: vec![GenStrategy {
            liveness: Liveness::Live,
            detects: vec![0, 1],
        }],
        analytics: vec![GenAnalytic {
            liveness: Liveness::Live,
            has_attack_id: true,
            strategies: vec![0],
            platforms: vec![0, 1],
            requirements: vec![GenRequirement {
                component: 0,
                key: 0,
                spelling: 1,
                channels: vec![0, 2],
            }],
        }],
        sensors: vec![GenSensor {
            liveness: Liveness::Live,
            platforms: vec![0],
            keys: vec![(0, 0)],
            fallbacks: vec![Fallback::Stale(0)],
        }],
        environments: vec![GenEnvironment {
            liveness: Liveness::Live,
            platforms: vec![0, 1],
        }],
        logics: 2,
        claims: states
            .iter()
            .enumerate()
            .map(|(i, &state)| GenClaim {
                writer: i % 2,
                logic: i % 2,
                technique: i % 2,
                procedure: None,
                visibility: [A::Private, A::Team, A::Team][i % 3],
                state,
            })
            .collect(),
        // Claims 0 and 1 are the writers' own, and claim 2 a team's.
        verdicts: verdicts
            .iter()
            .enumerate()
            .map(|(i, &state)| GenVerdict {
                writer: i % 2,
                logic: 0,
                visibility: A::Team,
                verdict: DetectionVerdict::ALL[i % 3],
                state,
                assumptions: vec![
                    GenAssumption {
                        claim: i % 2,
                        withdrawn: false,
                    },
                    GenAssumption {
                        claim: 2,
                        withdrawn: true,
                    },
                ],
            })
            .collect(),
        motif: Motif::StaleFallback,
        explicit_false: true,
        malware: 0,
    }
}

/// A fetched datetime, as TypeDB writes it.
fn parse_time(v: &serde_json::Value) -> Option<DateTime<Utc>> {
    let s = v.as_str()?;
    chrono::NaiveDateTime::parse_from_str(s.trim_end_matches('Z'), "%Y-%m-%dT%H:%M:%S%.f")
        .ok()
        .map(|n| n.and_utc())
}

#[test]
fn an_inserted_graph_reads_back() {
    use gecko_extension_api::GraphReader;
    let db = Db::create();
    let rt = db.rt.clone();
    let g = hand_graph();
    rt.block_on(async {
        db.init().await.expect("the head");
        db.insert_structure(&g).await.expect("structure");
        let claims = db.write_claims(&g).await.expect("claims");
        let verdicts = db.write_verdicts(&g, &claims).await.expect("verdicts");
        db.retire_after_claims(&g).await.expect("retire");
        let store = db.store();
        let read = |q: &'static str| {
            let store = &store;
            async move { store.read(q, &[], &[]).await.expect(q) }
        };
        for (kind, n) in [
            ("attack-pattern", 2),
            ("tactic", 1),
            ("data-component", 1),
            ("detection-strategy", 1),
            ("analytic", 1),
            ("sensor", 1),
            ("monitored-environment", 1),
            ("analytic-requirement", 1),
            ("strategy-detects", 2),
            ("strategy-analytic", 1),
            ("technique-tactic", 2),
            ("technique-detection", 11),
            ("alert-disposition", 5),
            ("rests-on", 10),
        ] {
            let q = format!("match $t label {kind}; $x isa $t; fetch {{ \"t\": $t }};");
            let rows = store.read(&q, &[], &[]).await.expect("count");
            assert_eq!(rows.len(), n, "{kind}");
        }
        let retired = read(
            "match $t isa attack-pattern, has concept-id \"oracle/technique/1\"; \
             fetch { \"aid\": $t.attack-id, \"rid\": $t.retired-attack-id, \"rev\": $t.revoked };",
        )
        .await;
        assert_eq!(
            retired,
            vec![serde_json::json!({ "aid": null, "rid": "T0001", "rev": true })]
        );
        let claims = g
            .claims
            .iter()
            .enumerate()
            .map(|(i, c)| model::BeliefModel::claim(i, c.state))
            .zip(&claims);
        let verdicts = g
            .verdicts
            .iter()
            .enumerate()
            .map(|(i, v)| model::BeliefModel::verdict(i, v.state))
            .zip(&verdicts);
        for (want, written) in claims.chain(verdicts) {
            let rows = store
                .read(
                    "given $id: string; \
                     match $b isa belief, has concept-id $bc; $bc == $id; \
                     fetch { \"stamp\": $b.created-at, \"vf\": $b.valid-from, \"vt\": $b.valid-to, \
                       \"endings\": [ match $e isa ending, links (ended: $b); \
                         fetch { \"at\": $e.created-at, \"eff\": $e.effective-at, \
                           \"withdrawn\": [ match $w isa withdrawal, links (withdrawn: $e); \
                             fetch { \"at\": $w.created-at }; ] }; ] };",
                    &["id".into()],
                    &[GraphValue::from(written.id.0.as_str())],
                )
                .await
                .expect("a belief");
            let [got] = rows.as_slice() else {
                panic!("one belief: {rows:?}")
            };
            assert_eq!(parse_time(&got["stamp"]), Some(want.stamp), "{want:?}");
            assert_eq!(parse_time(&got["vf"]), Some(want.valid_from), "{want:?}");
            assert_eq!(parse_time(&got["vt"]), want.valid_to, "{want:?}");
            let endings: Vec<_> = got["endings"]
                .as_array()
                .expect("endings")
                .iter()
                .map(|e| {
                    (
                        parse_time(&e["at"]),
                        parse_time(&e["eff"]),
                        parse_time(&e["withdrawn"][0]["at"]),
                    )
                })
                .collect();
            let ending = want.ending.map(|e| {
                let eff = match e.how {
                    model::FollowUp::WorldChange { eff } => Some(eff),
                    _ => None,
                };
                (Some(e.at), eff, e.withdrawn_at)
            });
            assert_eq!(endings, Vec::from_iter(ending), "{want:?}");
        }
    });
}

/// The cyber reads agree with the reference evaluator on random detection graphs. The
/// first infrastructure fault a case meets stops the run: every later case passes at
/// once, and the test then fails naming the fault.
#[test]
fn cyber_matches_the_reference_evaluator() {
    let db = Db::create();
    let fault = std::sync::OnceLock::new();
    let cov = coverage::Coverage::default();
    let mut runner = proptest::test_runner::TestRunner::new(oracle_config(DEFAULT_CASES));
    let result = runner.run(&graph::case(), |g| {
        db.rt.block_on(check::run_case(&db, &g, &fault, &cov))
    });
    match (fault.get(), result) {
        (Some(fault), Err(e)) => {
            panic!("TypeDB failed while shrinking a failing case: {fault}\nthe failing case: {e}")
        }
        (Some(fault), Ok(())) => panic!("TypeDB failed during the run: {fault}"),
        (None, Err(e)) => panic!("{e}"),
        (None, Ok(())) => {}
    }
    if std::env::var_os("PROPTEST_CASES").is_none() {
        let thin: Vec<_> = cov.counts().into_iter().filter(|(_, n)| *n < 3).collect();
        assert!(
            thin.is_empty(),
            "the default run reached these fewer than 3 times: {thin:?}"
        );
    }
}

/// The default profile's graphs, drawn as the live run draws them and counted without
/// TypeDB, reach every trigger at least three times: weights are tuned here before any
/// live run.
#[test]
fn serviceless_counters_reach_every_trigger() {
    // Always the default profile, whatever `PROPTEST_CASES` asks of the live run.
    let mut cfg = oracle_config(DEFAULT_CASES);
    cfg.cases = DEFAULT_CASES;
    let mut runner = proptest::test_runner::TestRunner::new(cfg);
    let cov = coverage::Coverage::default();
    runner
        .run(&graph::case(), |g| {
            coverage::count(&g, &cov);
            Ok(())
        })
        .expect("counting never fails");
    let thin: Vec<_> = cov.counts().into_iter().filter(|(_, n)| *n < 3).collect();
    assert!(thin.is_empty(), "reached fewer than 3 times: {thin:?}");
}

#[test]
fn a_coverage_counter_names_its_own_rule() {
    use coverage::Trigger;
    use graph::*;
    let mut g = hand_graph();
    // Only the windows sensor's fallback covers the requirement now.
    g.sensors[0].keys.clear();
    g.sensors[0].fallbacks = vec![Fallback::Component {
        component: 0,
        case: NameCase::Lower,
    }];
    let cov = coverage::Coverage::default();
    coverage::count(&g, &cov);
    let counts = cov.counts();
    assert_eq!(counts[&Trigger::FallbackOnly], 1);
    assert_eq!(counts[&Trigger::ClaimHolding], 1);
    assert_eq!(counts[&Trigger::StaleComponent], 0);
}

#[test]
fn a_hand_graph_matches_the_evaluator() {
    let db = Db::create();
    let fault = std::sync::OnceLock::new();
    let cov = coverage::Coverage::default();
    let digest = db
        .rt
        .block_on(check::run_case_digest(&db, &hand_graph(), &fault, &cov))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(fault.get().is_none(), "{:?}", fault.get());
    assert!(!digest.is_empty());
}

#[test]
fn a_graph_reads_the_same_twice() {
    use proptest::strategy::{Strategy, ValueTree};
    let db = Db::create();
    let mut runner = proptest::test_runner::TestRunner::new(oracle_config(1));
    let g = graph::case()
        .new_tree(&mut runner)
        .expect("a graph")
        .current();
    let fault = std::sync::OnceLock::new();
    let cov = coverage::Coverage::default();
    let once = db
        .rt
        .block_on(check::run_case_digest(&db, &g, &fault, &cov))
        .unwrap_or_else(|e| panic!("{e}"));
    let twice = db
        .rt
        .block_on(check::run_case_digest(&db, &g, &fault, &cov))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(fault.get().is_none(), "{:?}", fault.get());
    assert_eq!(once, twice);
}

#[test]
fn an_infrastructure_fault_stops_the_run() {
    use gecko_extension_api::EpistemicError;
    use harness::CaseError;
    let fault = std::sync::OnceLock::new();
    let down = check::settle(
        Err(CaseError::Db(EpistemicError::Unreachable("down".into()))),
        &fault,
    );
    assert!(down.expect("a fault is not a failure").is_empty());
    assert_eq!(fault.get().map(String::as_str), Some("down"));
    let fault = std::sync::OnceLock::new();
    let storage = check::settle(
        Err(CaseError::Db(EpistemicError::Storage("boom".into()))),
        &fault,
    );
    assert!(storage.is_err());
    assert!(fault.get().is_none());
}

/// Once a fault is recorded, a case returns at once: it neither checks nor counts the
/// graph. The graph here breaks the schema, so a case that ran would fail.
#[test]
fn a_case_after_a_fault_returns_at_once() {
    let db = dead_db();
    let fault = std::sync::OnceLock::new();
    fault.set("down".to_string()).expect("unset");
    let cov = coverage::Coverage::default();
    let mut g = hand_graph();
    g.claims[0].technique = 99;
    let digest = db
        .rt
        .block_on(check::run_case_digest(&db, &g, &fault, &cov))
        .expect("returns at once");
    assert!(digest.is_empty());
    assert!(
        cov.counts().values().all(|&n| n == 0),
        "the case was counted"
    );
}

/// A `Db` whose server is not there.
fn dead_db() -> Db {
    Db {
        rt: harness::runtime(),
        router: std::sync::Arc::new(tokio::sync::Mutex::new(harness::router(
            "127.0.0.1:1",
            "cyberoracle_unreachable",
        ))),
        name: "cyberoracle_unreachable".to_string(),
    }
}

/// A case against a server that is not there records the fault and returns, rather
/// than failing and shrinking.
#[test]
fn a_dead_server_stops_the_case_without_failing() {
    let db = dead_db();
    let fault = std::sync::OnceLock::new();
    let cov = coverage::Coverage::default();
    let digest = db
        .rt
        .block_on(check::run_case_digest(&db, &hand_graph(), &fault, &cov))
        .expect("a fault is not a failure");
    assert!(digest.is_empty());
    assert!(fault.get().is_some());
}

/// A detect read that cannot reach TypeDB is an infrastructure fault, not a failure.
#[test]
fn a_detect_unreachable_is_an_infrastructure_fault() {
    use cyber_gecko::detect::DetectError;
    use gecko_extension_api::{ActorId, EpistemicError};
    use harness::CaseError;
    assert!(matches!(
        CaseError::from(DetectError::Epistemic(EpistemicError::Unreachable(
            "x".into()
        ))),
        CaseError::Db(EpistemicError::Unreachable(_))
    ));
    assert!(matches!(
        CaseError::from(DetectError::Malformed("x".into())),
        CaseError::Fail(_)
    ));
    let db = dead_db();
    let err = db
        .rt
        .block_on(cyber_gecko::detect::coverage_gaps(
            &db.store(),
            &ActorId::new("oracle-w0"),
            now(),
        ))
        .expect_err("no server");
    assert!(
        matches!(
            CaseError::from(err),
            CaseError::Db(EpistemicError::Unreachable(_))
        ),
        "a closed port reads as unreachable"
    );
}

/// An id a function returns that the graph does not hold, or holds as another kind,
/// is a mismatch; so is a technique `undetected-techniques` returns twice.
#[test]
fn unknown_and_repeated_ids_are_mismatches() {
    let g = hand_graph();
    let ids = check::IdMap::new(&g);
    assert_eq!(ids.parse("technique", "oracle/technique/1"), Ok(1));
    assert!(ids.parse("technique", "oracle/technique/7").is_err());
    assert!(ids.parse("logic", "oracle/technique/0").is_err());
    assert!(ids.parse("technique", "oracle/logic/0").is_err());
    let row = |id: &str| serde_json::json!({ "id": id });
    assert!(check::undetected_ids(&ids, &[row("oracle/technique/0")]).is_ok());
    assert!(
        check::undetected_ids(
            &ids,
            &[row("oracle/technique/0"), row("oracle/technique/0")]
        )
        .is_err()
    );
    assert!(check::undetected_ids(&ids, &[row("oracle/analytic/0")]).is_err());
}
