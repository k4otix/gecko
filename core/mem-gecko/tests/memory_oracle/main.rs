//! A live-TypeDB differential oracle for epistemic memory: random multi-actor write
//! sequences run through the real `MemWriter`, and a pure-Rust reference model
//! predicts every outcome and every read (design:
//! `docs/superpowers/specs/2026-12-08-n38a-mem-differential-oracle-design.md`).
//!
//! One throwaway database on `localhost:1729` (admin/password) holds every case; it is
//! wiped before each one and dropped when the binary's tests end. The real `gecko`
//! database is never touched.

mod check;
mod coverage;
mod harness;
mod model;
mod ops;
#[path = "../common/provenance.rs"]
mod provenance;
mod reads;
mod recall;

use std::sync::Arc;

use gecko_engine::db::RouterGraphStore;
use gecko_extension_api::{
    ActorId, BeliefDraft, DerivationMethod, EpistemicWriter, ProvenanceSource, RunContext,
    Visibility,
};
use mem_gecko::MemWriter;
use proptest::test_runner::{Config, RngSeed};

use harness::Db;

/// The seed every oracle run uses, so a failure reproduces byte for byte.
const ORACLE_SEED: u64 = 0x6e33_375f_6765_636b;

/// The oracle's proptest config: a fixed seed, no regression files, and
/// `default_cases` unless `PROPTEST_CASES` is set (the rule of mem-gecko's
/// `src/prop.rs`, which a test binary cannot reach), with shrinking bounded so a
/// failure against live TypeDB stays short.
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

#[test]
fn the_reset_leaves_no_instances() {
    let db = Db::create();
    let rt = db.rt.clone();
    rt.block_on(async {
        let w = MemWriter::new(
            Arc::new(RouterGraphStore::new(db.router.clone())),
            None,
            None,
        );
        let ctx = RunContext::new(
            ActorId::new("oracle-w0"),
            ProvenanceSource::Manual,
            chrono::Utc::now(),
        );
        w.assert_belief(
            &ctx,
            BeliefDraft {
                text: "a belief".into(),
                visibility: Visibility::Private,
                confidence: Some(0.5),
                entrenchment: None,
                valid_from: None,
                valid_to: None,
            },
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("assert");
        let (entities, relations) = db.counts().await.expect("counts");
        assert!(entities > 0 && relations > 0, "the write left instances");
        db.reset().await.expect("reset");
        assert_eq!(db.counts().await.expect("counts"), (0, 0));
        db.seed_concepts().await.expect("concepts");
        assert_eq!(
            db.counts().await.expect("counts"),
            (harness::CONCEPTS.len(), 0)
        );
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

#[test]
fn degenerate_steps_resolve_deterministically() {
    use ops::{ClockStep, Target, resolve_stamp, resolve_target};
    let empty = model::Model::default();
    assert_eq!(resolve_target(&Target::Live(3), &empty), None);
    assert_eq!(resolve_stamp(&ClockStep::SameStamp, None), ops::start());
    assert_eq!(resolve_stamp(&ClockStep::StepBack(10), None), ops::start());
    assert_eq!(
        resolve_stamp(&ClockStep::StepBack(10), Some(ops::start())),
        ops::start()
    );
}

#[test]
fn an_infrastructure_fault_stops_the_run() {
    use check::{Classified, classify};
    use gecko_extension_api::EpistemicError;
    let ids = harness::IdMap::default();
    assert!(matches!(
        classify(&EpistemicError::Unreachable("x".into()), &ids),
        Classified::Infrastructure(m) if m.contains('x')
    ));
    assert!(matches!(
        classify(&EpistemicError::Storage("boom".into()), &ids),
        Classified::Unclassified(m) if m.contains("boom")
    ));
}

/// Random write sequences agree with the reference model at every step. The first
/// infrastructure fault a case meets stops the run: every later case passes at once
/// and the test fails naming it.
#[test]
fn memory_matches_the_reference_model() {
    let db = Db::create();
    let fault = std::sync::OnceLock::new();
    let cov = coverage::Coverage::default();
    let mut runner = proptest::test_runner::TestRunner::new(oracle_config(48));
    let result = runner.run(&ops::sequence(4..=16), |steps| {
        db.rt.block_on(check::run_case(&db, &steps, &fault, &cov))
    });
    if let Some(fault) = fault.get() {
        panic!("TypeDB failed during the run: {fault}");
    }
    if let Err(e) = result {
        panic!("{e}");
    }
    eprintln!("oracle coverage: {:?}", cov.counts());
    if std::env::var_os("PROPTEST_CASES").is_none() {
        let unreached = cov.unreached();
        assert!(
            unreached.is_empty(),
            "the default run never reached {unreached:?}"
        );
    }
}

/// One generated sequence, run twice on a reset database, reads the same: the reset
/// leaves nothing behind that changes a later case. Every digest entry was already
/// checked against the model, so wall-clock reads are caught by the past base date
/// (`model::base`), not here.
#[test]
fn a_sequence_reads_the_same_twice() {
    use proptest::strategy::{Strategy, ValueTree};
    let db = Db::create();
    let mut gen_runner = proptest::test_runner::TestRunner::deterministic();
    let steps = ops::sequence(16..=16)
        .new_tree(&mut gen_runner)
        .expect("a sequence")
        .current();
    let fault = std::sync::OnceLock::new();
    let cov = coverage::Coverage::default();
    let first = db
        .rt
        .block_on(check::run_case_digest(&db, &steps, &fault, &cov))
        .expect("first run");
    let second = db
        .rt
        .block_on(check::run_case_digest(&db, &steps, &fault, &cov))
        .expect("second run");
    assert!(fault.get().is_none(), "{:?}", fault.get());
    assert!(!first.is_empty());
    assert_eq!(first, second);
}

/// Once a fault is recorded, a case returns at once without touching the database.
#[test]
fn a_case_after_a_fault_returns_at_once() {
    use proptest::strategy::{Strategy, ValueTree};
    let db = Db::create();
    let mut gen_runner = proptest::test_runner::TestRunner::deterministic();
    let steps = ops::sequence(4..=4)
        .new_tree(&mut gen_runner)
        .expect("a sequence")
        .current();
    let fault = std::sync::OnceLock::new();
    fault.set("down".to_string()).expect("unset");
    let cov = coverage::Coverage::default();
    db.rt.block_on(async {
        db.seed_concepts().await.expect("concepts");
        let digest = check::run_case_digest(&db, &steps, &fault, &cov)
            .await
            .expect("no failure");
        assert!(digest.is_empty());
        assert_eq!(
            db.counts().await.expect("counts"),
            (harness::CONCEPTS.len(), 0),
            "the case reset nothing and wrote nothing"
        );
    });
}

#[test]
fn a_dead_server_in_reset_is_an_infrastructure_fault() {
    use gecko_engine::db::router::DbError;
    use gecko_extension_api::EpistemicError;
    assert!(matches!(
        harness::db_error(DbError::Unreachable("down".into())),
        EpistemicError::Unreachable(m) if m.contains("down")
    ));
}

#[test]
fn only_a_committed_step_excuses_a_probe() {
    use check::{Later, excusal};
    let s = model::at(10);
    let refused = Later {
        t: model::at(5),
        committed: false,
    };
    assert_eq!(excusal(&[refused], s), (false, false));
    let committed = Later {
        committed: true,
        ..refused
    };
    assert_eq!(excusal(&[committed], s), (true, true));
    let after = Later {
        t: model::at(11),
        ..committed
    };
    assert_eq!(excusal(&[after], s), (false, false));
    // The same stamp excuses without stepping back.
    let same = Later { t: s, ..committed };
    assert_eq!(excusal(&[same], s), (true, false));
}

#[test]
fn an_unknown_live_belief_fails_the_step() {
    let empty = harness::Snapshot::default();
    let mut extra = harness::Snapshot::default();
    extra.beliefs.insert(
        "mem/bel/stray".into(),
        harness::StoredBelief {
            state: "asserted".into(),
            entrenchment: "llm".into(),
            confidence: None,
            salience: None,
            base_activation: None,
            last_access: None,
            owners: Vec::new(),
        },
    );
    let ids = harness::IdMap::default();
    let m = model::Model::default();
    assert!(check::per_step(&m, &ids, &empty, &empty).is_ok());
    assert!(check::per_step(&m, &ids, &empty, &extra).is_err());
    // Rows on a belief the snapshot could not list are an unknown belief too.
    let mut stray_rows = harness::Snapshot::default();
    stray_rows.rows.insert("mem/bel/stray".into(), Vec::new());
    assert!(check::per_step(&m, &ids, &empty, &stray_rows).is_err());
}

#[test]
fn a_coverage_counter_names_its_own_rule() {
    use model::{DerivationMethod, Entrenchment, ResolvedOp, Visibility, WritePolicy};
    let m = model::Model::default();
    let assert = |method, tier, confidence, policy| ResolvedOp::Assert {
        actor: "oracle-w0".into(),
        visibility: Visibility::Team,
        method,
        tier,
        confidence,
        valid_from: None,
        valid_to: None,
        evidence: vec![],
        policy,
    };
    let t = model::at(1);
    // An agent's ceiling refusal also happens without the policy.
    let ceiling = assert(
        DerivationMethod::LlmSynthesis,
        Some(Entrenchment::Axiom),
        None,
        WritePolicy::Agent,
    );
    assert!(!check::refused_by_policy(&m, &ceiling, t));
    let method = assert(
        DerivationMethod::HumanAssertion,
        None,
        None,
        WritePolicy::Agent,
    );
    assert!(check::refused_by_policy(&m, &method, t));
    // A full-confidence refusal of an empty window is not the confidence rule.
    let mut empty_window = assert(
        DerivationMethod::ExternalTool,
        None,
        Some(1.0),
        WritePolicy::Unrestricted,
    );
    if let ResolvedOp::Assert {
        valid_from,
        valid_to,
        ..
    } = &mut empty_window
    {
        *valid_from = Some(model::at(5));
        *valid_to = Some(model::at(5));
    }
    assert!(!check::refused_by_full_confidence(&m, &empty_window, t));
    let llm = assert(
        DerivationMethod::LlmSynthesis,
        None,
        Some(1.0),
        WritePolicy::Unrestricted,
    );
    assert!(check::refused_by_full_confidence(&m, &llm, t));
}

/// A case against a server that is not there records the fault and returns, rather
/// than failing and shrinking.
#[test]
fn a_dead_server_stops_the_case_without_failing() {
    use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
    use proptest::strategy::{Strategy, ValueTree};
    let rt = std::sync::Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime"),
    );
    let db = Db {
        rt: rt.clone(),
        router: std::sync::Arc::new(tokio::sync::Mutex::new(TypeDbRouter::new(DbConfig {
            address: "127.0.0.1:1".to_string(),
            database: "memoracle_unreachable".to_string(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        }))),
        name: "memoracle_unreachable".to_string(),
    };
    let mut gen_runner = proptest::test_runner::TestRunner::deterministic();
    let steps = ops::sequence(4..=4)
        .new_tree(&mut gen_runner)
        .expect("a sequence")
        .current();
    let fault = std::sync::OnceLock::new();
    let cov = coverage::Coverage::default();
    let digest = rt
        .block_on(check::run_case_digest(&db, &steps, &fault, &cov))
        .expect("a fault is not a failure");
    assert!(digest.is_empty());
    assert!(fault.get().is_some());
}

/// An id a read returns that the model does not hold, or holds as another kind, is a
/// mismatch; so is a recall returning one belief twice.
#[test]
fn unknown_and_repeated_ids_are_mismatches() {
    use gecko_extension_api::{Chunk, MemId};
    let mut ids = harness::IdMap::default();
    ids.beliefs.push(MemId("mem/bel/a".into()));
    ids.episodes.push(MemId("mem/ep/e".into()));
    assert!(reads::bix_str(&ids, "mem/bel/a").is_ok());
    assert!(reads::bix_str(&ids, "mem/ep/e").is_err());
    assert!(reads::bix_str(&ids, "oracle/k0").is_err());
    let chunk = |id: &str| Chunk {
        id: MemId(id.into()),
        text: String::new(),
        score: 0.5,
    };
    assert!(recall::chunk_ids(&ids, &[chunk("mem/bel/a")], "recall").is_ok());
    assert!(recall::chunk_ids(&ids, &[chunk("mem/bel/a"), chunk("mem/bel/a")], "recall").is_err());
    assert!(recall::chunk_ids(&ids, &[chunk("mem/ep/e")], "recall").is_err());
}
