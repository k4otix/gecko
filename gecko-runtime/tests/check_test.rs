//! A check's receipt as the evidence of a belief, against a live TypeDB on
//! `localhost:1729`.
#![cfg(unix)]

#[path = "../../core/gecko-ledger/tests/common/mod.rs"]
mod common;

use std::future::pending;

use common::{agent, draft, host, with_ledger};
use gecko_extension_api::ledger::Method;
use gecko_runtime::check::run_check;
use gecko_runtime::{CheckConfig, GeckoConfig};
use serde_json::json;

/// The check `probe`, which passes once `cwd` holds a file `fixed`, as `gecko.toml` has it.
fn probe(cwd: &std::path::Path) -> CheckConfig {
    let toml = format!("[check.probe]\ncommand = [\"test\", \"-e\", \"fixed\"]\ncwd = {cwd:?}\n");
    let config = GeckoConfig::parse(&toml, "gecko.toml".as_ref()).expect("a config");
    config.checks["probe"].clone()
}

/// catches: a receipt the ledger does not take, two runs of one check that cannot be told
/// apart or are not seen to be the same call, or a failed check that raises an agent's
/// belief above what it concluded by itself.
#[tokio::test]
async fn only_a_passed_check_supports_an_agents_belief() {
    with_ledger(async |db| {
        let dir = tempfile::tempdir().unwrap();
        let check = probe(dir.path());
        let ledger = db.ledger();

        let failed = run_check("probe", &check, pending()).await.unwrap();
        std::fs::write(dir.path().join("fixed"), "").unwrap();
        let passed = run_check("probe", &check, pending()).await.unwrap();
        let mut ids = Vec::new();
        for run in [failed, passed] {
            let written = ledger.host_observe(&host("a"), vec![run.observation]).await;
            ids.extend(written.unwrap());
        }
        let [failed, passed] = &ids[..] else {
            panic!("two receipts: {ids:?}");
        };

        let mut stored = Vec::new();
        for id in &ids {
            let docs = db
                .read(&format!(
                    "match $o isa observation, has concept-id \"{id}\";
                     fetch {{ \"outcome\": $o.call-outcome, \"args\": $o.args-digest,
                              \"summary\": $o.call-summary }};"
                ))
                .await;
            assert_eq!(docs.len(), 1, "one receipt `{id}`: {docs:?}");
            stored.push(docs[0].clone());
        }
        assert_eq!(stored[0]["outcome"], json!("error"));
        assert_eq!(stored[1]["outcome"], json!("ok"));
        assert_eq!(stored[0]["args"], stored[1]["args"]);
        for (receipt, code) in stored.iter().zip([1, 0]) {
            let summary = receipt["summary"].as_str().expect("text");
            let summary: serde_json::Value = serde_json::from_str(summary).unwrap();
            assert_eq!(summary["exit_code"], json!(code), "{summary}");
            assert_eq!(summary["name"], json!("probe"), "{summary}");
        }

        let ctx = agent("a");
        for (evidence, method) in [
            (failed, Method::LlmSynthesis),
            (passed, Method::ExternalTool),
        ] {
            let belief = ledger
                .assert(&ctx, draft(&ctx, "the probe passes", &[evidence]))
                .await
                .unwrap();
            assert_eq!(db.method(&belief).await, method);
        }
    })
    .await;
}
