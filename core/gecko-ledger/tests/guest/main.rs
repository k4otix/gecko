//! Playbooks that use `mem.*` in the real sandbox, over a real ledger: the guest, the host's
//! two callbacks and the ledger as one run has them.
//!
//! Needs a TypeDB on `localhost:1729` (admin/password).

#[path = "../common/mod.rs"]
mod common;

use std::sync::Arc;

use gecko_engine::sandbox::engine::{ExecutionResult, ExtensionCallback, HostImports};
use gecko_engine::sandbox::mem_host::ledger_extension_callback;
use gecko_engine::sandbox::observe::observing_callback;
use gecko_engine::sandbox::wasm_executor::{SandboxRun, WasmExecutor};
use gecko_extension_api::ledger::{CallOutcome, Method};
use gecko_extension_api::{GeckoExtension, GraphSnapshots, HostImportDef, MemId, RunContext};
use gecko_ledger::reads::{ObservationQuery, ObservationSummary, ReadScope, observation_list};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use common::{Db, agent, human, with_ledger};

const EVERY_SCOPE: [&str; 11] = [
    "mem:observe",
    "mem:assert",
    "mem:end",
    "mem:withdraw",
    "mem:contest",
    "mem:rests_on",
    "mem:recall",
    "mem:observations",
    "mem:ingest",
    "probe:scan",
    "probe:fail",
];

/// An extension with one function that succeeds and one that fails.
struct Probe;

impl GeckoExtension for Probe {
    fn name(&self) -> &str {
        "probe"
    }

    fn schema(&self) -> &str {
        ""
    }

    fn host_imports(&self) -> Vec<HostImportDef> {
        Vec::new()
    }

    fn call_import(&self, name: &str, args: &Value) -> Result<Value, String> {
        match name {
            "scan" => Ok(json!({ "open": [22, 443], "host": args["host"] })),
            _ => Err("no route to host".into()),
        }
    }

    fn observation_summary(
        &self,
        _function: &str,
        result: Result<&Value, &str>,
    ) -> Map<String, Value> {
        let open = result.ok().and_then(|reply| reply["open"].as_array());
        open.map(|ports| Map::from_iter([("open_ports".into(), json!(ports.len()))]))
            .unwrap_or_default()
    }
}

/// Runs `code` as the run `ctx`, granted `scopes`, over the ledger of `db`.
async fn play(db: &Db, ctx: &RunContext, scopes: &[&str], code: &str) -> ExecutionResult {
    let ledger = Arc::new(db.ledger());
    let extensions: Arc<[Box<dyn GeckoExtension>]> = Arc::new([Box::new(Probe)]);
    let base: ExtensionCallback = Arc::new(|_, function, args| Probe.call_import(function, &args));
    let mem = ledger_extension_callback(ctx.clone(), db.name.clone(), ledger.clone(), ledger, base);
    let scopes: Vec<String> = scopes.iter().map(ToString::to_string).collect();
    WasmExecutor::new()
        .expect("the sandbox")
        .evaluate(
            SandboxRun {
                code,
                scopes: &scopes,
                refused: &[],
                timeout_ms: Some(60_000),
                args: None,
                stop: None,
                cancel: None,
                logs: None,
            },
            uuid::Uuid::new_v4(),
            &HostImports::default(),
            Some(observing_callback(ctx.clone(), extensions, mem)),
        )
        .await
}

/// [`play`] with every scope, of a playbook that succeeds.
async fn output(db: &Db, ctx: &RunContext, code: &str) -> Value {
    let result = play(db, ctx, &EVERY_SCOPE, code).await;
    assert!(result.success(), "{:?}\n{code}", result.error());
    result.output
}

fn id(value: &Value) -> MemId {
    MemId::new(value.as_str().unwrap_or_else(|| panic!("an id: {value}")))
}

/// The observations of the actor of `ctx` in the database.
async fn stored(db: &Db, ctx: &RunContext) -> Vec<ObservationSummary> {
    let snapshot = db.store.snapshot().await.unwrap();
    let scope = ReadScope::new(&*snapshot, &ctx.actor, ctx.occurred_at);
    let query = ObservationQuery::default();
    let page = observation_list(&scope, &query).await.unwrap();
    page.observations
}

fn sha256(text: &str) -> String {
    let hex: String = Sha256::digest(text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// catches: a receipt that is not of the call the playbook made, one that makes a belief
/// `external-tool` though the call failed, and a call that is stored though nothing cites it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_belief_cites_the_calls_of_its_run() {
    with_ledger(async |db| {
        let ctx = agent("ada");
        let out = output(
            db,
            &ctx,
            r#"
            const call = (f, args) => gecko.callExtension("probe", f, args);
            const scanned = call("scan", { port: 0.1, host: "é" });
            call("scan", { host: "uncited" });
            try { call("fail", {}); } catch (e) {}
            const [scan, , fail] = mem.observations();
            const by_tool = mem.assert("two ports are open", [scan.id]);
            const by_failure = mem.assert("the host is down", [fail.id]);
            ({ scanned, before: [scan, fail], by_tool, by_failure, after: mem.observations() })
            "#,
        )
        .await;

        assert_eq!(
            db.method(&id(&out["by_tool"]["id"])).await,
            Method::ExternalTool
        );
        assert_eq!(
            db.method(&id(&out["by_failure"]["id"])).await,
            Method::LlmSynthesis
        );
        let after = out["after"].as_array().unwrap();
        let outcomes: Vec<_> = after.iter().map(|call| &call["outcome"]).collect();
        assert_eq!(outcomes, ["ok", "ok", "error"], "stored or not, in order");
        assert_eq!(
            [&after[0], &after[2]],
            [&out["before"][0], &out["before"][1]]
        );

        let mut stored = stored(db, &ctx).await;
        stored.sort_by_key(|call| call.function.clone());
        let [fail, scan] = &stored[..] else {
            panic!("the two calls cited, not {stored:?}");
        };
        let reply = r#"{"host":"é","open":[22,443]}"#;
        assert_eq!(scan.id, after[0]["id"]);
        assert_eq!(scan.run_id, ctx.run_id.to_string());
        assert_eq!(scan.outcome, CallOutcome::Ok);
        assert_eq!(scan.args_digest, sha256(r#"{"host":"é","port":0.1}"#));
        assert_eq!(scan.result_digest, sha256(reply));
        assert_eq!(scan.result_size, reply.len() as u64);
        assert_eq!(scan.summary, json!({ "open_ports": 2 }));
        assert_eq!(fail.outcome, CallOutcome::Error);
        assert_eq!(fail.result_digest, sha256("no route to host"));
        assert_eq!(fail.summary, json!({}));
    })
    .await;
}

/// catches: a run that reads, or cites before it is stored, a call of another run, and a
/// refused call that leaves a receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_run_sees_only_the_calls_it_made() {
    with_ledger(async |db| {
        let first = output(
            db,
            &agent("ada"),
            r#"gecko.callExtension("probe", "scan", {}); mem.observations()"#,
        )
        .await;
        let theirs = first[0]["id"].as_str().unwrap();

        let ctx = agent("ada");
        let code = format!(
            r#"
            let refused;
            try {{ gecko.callExtension("probe", "scan", {{}}); }} catch (e) {{ refused = e.message; }}
            let missing;
            try {{ mem.assert("t", ["{theirs}"]); }} catch (e) {{ missing = e.message; }}
            ({{ refused, missing, calls: mem.observations() }})
            "#
        );
        let result = play(db, &ctx, &["mem:assert", "mem:observations"], &code).await;
        assert!(result.success(), "{:?}", result.error());
        let text = |key: &str| result.output[key].as_str().unwrap();
        assert!(text("refused").contains("not granted"), "{}", text("refused"));
        assert!(text("missing").contains("not found"), "{}", text("missing"));
        assert_eq!(result.output["calls"], json!([]));
    })
    .await;
}

/// catches: a playbook that gives itself a human's authority, and a human's run that lacks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_class_of_the_run_decides_what_a_playbook_may_do() {
    with_ledger(async |db| {
        let stated = output(
            db,
            &human("ada"),
            r#"mem.assert("the owner says so", [], { method: "human-assertion", visibility: "team" })"#,
        )
        .await;
        let stated = id(&stated["id"]);
        assert_eq!(db.method(&stated).await, Method::HumanAssertion);

        let before = db.counts().await;
        for (code, refusal) in [
            (
                r#"mem.assert("t", [], { method: "human-assertion" })"#.to_string(),
                "an agent names no method",
            ),
            (
                r#"gecko.callExtension("mem", "assert", { text: "t", class: "human" })"#.into(),
                "does not accept the field \"class\"",
            ),
            (
                r#"gecko.callExtension("mem", "observe", { text: "t", actor: "bob" })"#.into(),
                "does not accept the field \"actor\"",
            ),
            (format!(r#"mem.end("{stated}")"#), "contest"),
        ] {
            let result = play(db, &agent("ada"), &EVERY_SCOPE, &code).await;
            let error = result.error().unwrap_or_else(|| panic!("{code} succeeded"));
            assert!(error.contains(refusal), "{code}: {error}");
        }
        assert_eq!(db.counts().await, before, "a refused call writes nothing");
    })
    .await;
}

/// catches: an operation whose reply or arguments do not survive the way from a playbook to
/// the ledger and back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_can_use_every_operation() {
    with_ledger(async |db| {
        let ctx = agent("ada");
        let out = output(
            db,
            &ctx,
            r#"
            const seen = mem.observe("the door is open", { eventTime: "2026-03-01T00:00:00Z" });
            const door = mem.assert("the door is open", [seen.id], { validFrom: "2026-03-01T00:00:00Z" });
            const recalled = mem.recall("door", { maxChunks: 5, minTier: "llm", excludeContested: true });
            const risk = mem.assert("someone may enter", recalled.map(c => c.id));
            const rests = mem.restsOn(risk.id, [door.id]);
            const doubt = mem.contest([door.id, risk.id]);
            const settled = mem.withdraw(doubt.anomaly, "both hold");
            const ended = mem.end(door.id, { text: "the door is shut", evidence: [seen.id] },
                                  { effectiveAt: "2026-03-05T00:00:00Z", reason: "shut" });
            const undone = mem.withdraw(ended.edge_id);
            const replaced = mem.assert("the door is ajar", [], { replaces: door.id });
            ({ seen, door, recalled, risk, rests, doubt, settled, ended, undone, replaced })
            "#,
        )
        .await;

        let (door, risk) = (&out["door"]["id"], &out["risk"]["id"]);
        assert_eq!(out["recalled"][0]["id"], *door);
        assert_eq!(out["recalled"].as_array().unwrap().len(), 1);
        assert_eq!(out["rests"]["resting"], *risk);
        assert_eq!(out["rests"]["edges"][0]["assumption"], *door);
        assert_eq!(out["settled"]["edge_id"], out["doubt"]["edge_id"]);
        assert_eq!(out["settled"]["kind"], "contradiction");
        assert_eq!(out["ended"]["id"], *door);
        assert_eq!(out["ended"]["effective_at"], "2026-03-05T00:00:00Z");
        let undermined = json!([{ "id": risk, "undermined": "expired" }]);
        assert_eq!(out["ended"]["undermined"], undermined);
        assert_eq!(out["undone"]["restored"], *door);
        assert_eq!(out["undone"]["ended_successor"]["id"], out["ended"]["successor"]);
        assert_eq!(out["replaced"]["replaced"]["id"], *door);

        let held = db.believed(ctx.occurred_at, None).await;
        let expected = [risk, &out["replaced"]["id"]].map(|id| id.as_str().unwrap().to_string());
        assert_eq!(held, expected.into());
        // The belief that cites what the run recalled is linked to that recall.
        let informed = db
            .read("match $x isa informs-synthesis; fetch { \"n\": 1 };")
            .await;
        assert_eq!(informed.len(), 1);
    })
    .await;
}

/// catches: a candidate that a run raises above `llm`, with a person's authority, with a call
/// that succeeded or by citing the message again; a message stored that no written candidate
/// cites; and a candidate that others see though nobody said so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_playbook_ingests_candidates_that_stay_llm() {
    with_ledger(async |db| {
        for (ctx, method) in [
            (agent("ada"), ""),
            (human("ada"), r#", { method: "llm-synthesis" }"#),
        ] {
            let before = db.counts().await.items;
            let out = output(
                db,
                &ctx,
                &format!(
                    r#"
                    gecko.callExtension("probe", "scan", {{}});
                    const drawn = mem.ingest(
                        [{{ text: "it moved", author: "ben", at: "2026-03-01T00:00:00Z" }}, {{ text: "lunch?" }}],
                        [{{ text: "the database moved", from: [0] }}],
                    );
                    const again = mem.assert("it moved, ben said", drawn.results[0].sources{method});
                    ({{ drawn, again }})
                    "#
                ),
            )
            .await;
            let drawn = &out["drawn"];
            assert_eq!(drawn["uncited_messages"], 1, "{drawn}");
            let result = &drawn["results"][0];
            assert_eq!(result["outcome"], "written", "{drawn}");
            assert_eq!(result["sources"].as_array().unwrap().len(), 1, "{drawn}");
            assert_eq!(db.method(&id(&result["id"])).await, Method::LlmSynthesis);
            if method.is_empty() {
                let again = id(&out["again"]["id"]);
                assert_eq!(db.method(&again).await, Method::LlmSynthesis);
            }
            let items = db.counts().await.items - before;
            assert_eq!(items, 3, "two beliefs, and the one message that is cited");
            let candidate = result["id"].as_str().unwrap();
            for item in [candidate, result["sources"][0].as_str().unwrap()] {
                let hidden = format!(
                    r#"match $x isa memory-item, has concept-id "{item}";
                       $o isa ownership, links (owned: $x), has visibility "private";
                       fetch {{ "n": 1 }};"#
                );
                assert_eq!(db.read(&hidden).await.len(), 1, "{item} is private");
            }
        }
    })
    .await;
}
