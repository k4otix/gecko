//! A live-TypeDB parity oracle for cyber detection: random whole detection graphs and
//! bitemporal claims are written to TypeDB, and a pure-Rust reference evaluator
//! predicts `claim-platforms`, `undetected-techniques`, `claim_platform_statuses`,
//! `coverage_gaps`, `blinded` and `recommend_sources` (design:
//! `docs/superpowers/specs/2026-12-08-n38b-cyber-parity-oracle-design.md`).
//!
//! One throwaway database on `localhost:1729` (admin/password) holds every case; it is
//! wiped before each one and dropped when the binary's tests end. The real `gecko`
//! database is never touched.
#![cfg(feature = "cyber")]

mod graph;
mod harness;
mod model;
mod plan_check;

use chrono::{DateTime, TimeZone, Utc};
use gecko_extension_api::{
    BeliefDraft, DerivationMethod, GraphStore, GraphValue, ProvenanceSource, RunContext, Visibility,
};
use proptest::test_runner::{Config, RngSeed};

use harness::Db;

/// The seed every oracle run uses, so a failure reproduces byte for byte.
const ORACLE_SEED: u64 = 0x6e33_3862_6379_6265;

/// The number of cases a run without `PROPTEST_CASES` checks.
pub const DEFAULT_CASES: u32 = 16;

/// The oracle's proptest config: a fixed seed, no regression files, and
/// `default_cases` unless `PROPTEST_CASES` is set (the rule of the memory oracle's
/// `oracle_config` in `core/mem-gecko/tests/memory_oracle/main.rs`), with shrinking
/// bounded so a failure against live TypeDB stays short.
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
        let (_, edges) = db.claim_writer_at(now()).await.expect("a writer");
        let ctx = RunContext::new(
            gecko_extension_api::ActorId::new("oracle-w0"),
            ProvenanceSource::Manual,
            now(),
        );
        edges
            .assert_belief_with_edges(
                &ctx,
                BeliefDraft {
                    text: "a belief".into(),
                    visibility: Visibility::Private,
                    confidence: Some(0.9),
                    entrenchment: None,
                    valid_from: None,
                    valid_to: None,
                },
                &[],
                DerivationMethod::HumanAssertion,
                &[],
            )
            .await
            .expect("assert");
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
