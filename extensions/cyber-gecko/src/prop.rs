//! The property-test config every proptest in this crate runs under.

use proptest::test_runner::{Config, RngSeed};

/// The fixed seed, so a failure reproduces byte-for-byte.
pub(crate) const PROP_SEED: u64 = 0x6e33_375f_6765_636b;

/// A fixed seed, no regression files, and `default_cases` unless `PROPTEST_CASES` is set.
pub(crate) fn prop_config(default_cases: u32) -> Config {
    let mut cfg = Config {
        rng_seed: RngSeed::Fixed(PROP_SEED),
        failure_persistence: None,
        ..Config::default()
    };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        cfg.cases = default_cases;
    }
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_is_fixed_and_writes_no_regression_files() {
        let cfg = prop_config(17);
        assert_eq!(cfg.rng_seed, RngSeed::Fixed(PROP_SEED));
        assert!(cfg.failure_persistence.is_none());
        if std::env::var_os("PROPTEST_CASES").is_none() {
            assert_eq!(cfg.cases, 17);
        }
    }
}
