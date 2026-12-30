//! The runtime reconciliation rig: every production path that changes the belief
//! tier is reproduced by in-process calls of the ledger.
//!
//! A production database is driven only through the real `gecko` binary. A
//! reference database gets the same setup, then only direct calls of `Ledger` and of its
//! `edge_writer_for("cyber-gecko")`. Each step compares the production database's per-label
//! belief-tier delta against the reference's, so a write the binary makes outside the ledger
//! surfaces as an unaccounted label. Every introspected belief-tier label must be reached by
//! some step, so a label nothing here writes fails too.
//!
//! Requires a live TypeDB service (`localhost:1729`, admin/password). Both
//! databases are throwaway `TestDb`s; the real `gecko` database is untouched.
#![cfg(feature = "cyber")]

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;

use cyber_gecko::stix::{cyber_post_sync, to_okf};
use futures_util::StreamExt;
use gecko_engine::db::router::DbError;
use gecko_engine::db::surface::{
    BeliefTierFingerprint, BeliefTierMeasure, belief_tier_fingerprint, belief_tier_surface,
};
use gecko_engine::db::{CORE_SCHEMA, RouterGraphStore, run_graph_writes};
use gecko_engine::okf::parser::parse_bundle;
use gecko_engine::syncer::bundle::sync_bundle;
use gecko_extension_api::ledger::{
    CallOutcome, Draft, EndRequest, ObservationDraft, RecallRequest,
};
use gecko_extension_api::{
    ActorId, BeliefEdge, ConceptId, GeckoExtension, GraphValue, GraphWrite, MemId,
    ProvenanceSource, RunContext,
};
use gecko_ledger::{BeliefEdgeRegistry, ExtensionFragment, Ledger, TIER_ROOTS, Thresholds};
use gecko_semantic_index::StubEmbedder;
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

mod common;
#[path = "common/provenance.rs"]
mod provenance;
use common::TestDb;

const MEM_PLAYBOOK: &str = "playbooks/rig_mem";
const CYBER_PLAYBOOK: &str = "playbooks/rig_cyber";
const PROCEDURE: &str = "procedures/rig_way";
const HUNT: &str = "hunts/rig_hunt";

/// The episode `rig_mem` observes. Recall returns beliefs only, so it never
/// surfaces this.
const T_EP: &str = "smb lateral movement observed";
/// The query `rig_mem` recalls with.
const T_Q: &str = "lateral movement";
/// The belief that cites the recalled chunks.
const T_B1: &str = "host is compromised via smb";
/// The belief that cites nothing.
const T_B2: &str = "host is not compromised";
/// The successor of [`T_B1`].
const T_S: &str = "host is compromised via smb and rdp";
/// The belief that cites the claim call of `rig_cyber`.
const T_C: &str = "the claim call succeeded";

/// The STIX 2.1 / ATT&CK bundle `cyber_stix_sync_test` syncs.
const STIX_BUNDLE: &str = r#"{
  "type": "bundle",
  "objects": [
    {
      "type": "attack-pattern",
      "id": "attack-pattern--00000000-0000-0000-0000-0000000000a1",
      "name": "Command and Scripting Interpreter",
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "T1059" }
      ],
      "kill_chain_phases": [
        { "kill_chain_name": "mitre-attack", "phase_name": "execution" }
      ],
      "x_mitre_platforms": ["Windows", "Linux"]
    },
    {
      "type": "malware",
      "id": "malware--00000000-0000-0000-0000-0000000000b2",
      "name": "ExampleRAT"
    },
    {
      "type": "indicator",
      "id": "indicator--00000000-0000-0000-0000-0000000000c3",
      "name": "Bad IP",
      "pattern": "[ipv4-addr:value = '1.1.1.1']",
      "valid_until": "2027-01-01T00:00:00Z"
    },
    {
      "type": "ipv4-addr",
      "id": "ipv4-addr--00000000-0000-0000-0000-0000000000d4",
      "value": "1.1.1[.]1"
    },
    {
      "type": "x-mitre-data-source",
      "id": "x-mitre-data-source--00000000-0000-0000-0000-0000000000e5",
      "name": "Command",
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "DS0017" }
      ],
      "x_mitre_platforms": ["Windows"]
    },
    {
      "type": "course-of-action",
      "id": "course-of-action--00000000-0000-0000-0000-0000000000a8",
      "name": "Command and Scripting Interpreter Mitigation",
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "T1059" }
      ],
      "x_mitre_deprecated": true
    },
    {
      "type": "attack-pattern",
      "id": "attack-pattern--00000000-0000-0000-0000-0000000000a9",
      "name": "Revoked Technique",
      "external_references": [
        { "source_name": "mitre-attack", "external_id": "T1059" }
      ],
      "revoked": true
    },
    {
      "type": "x-mitre-detection-strategy",
      "id": "x-mitre-detection-strategy--00000000-0000-0000-0000-0000000000a6",
      "name": "Detect Command and Scripting Interpreter",
      "x_mitre_analytic_refs": ["x-mitre-analytic--00000000-0000-0000-0000-0000000000a7"]
    },
    {
      "type": "x-mitre-analytic",
      "id": "x-mitre-analytic--00000000-0000-0000-0000-0000000000a7",
      "name": "Analytic 0001",
      "x_mitre_platforms": ["Linux"],
      "x_mitre_log_source_references": [
        {
          "x_mitre_data_component_ref": "x-mitre-data-component--00000000-0000-0000-0000-0000000000f6",
          "name": "auditd:SYSCALL",
          "channel": "execve"
        }
      ]
    },
    {
      "type": "x-mitre-data-component",
      "id": "x-mitre-data-component--00000000-0000-0000-0000-0000000000f6",
      "name": "Command Execution",
      "x_mitre_data_source_ref": "x-mitre-data-source--00000000-0000-0000-0000-0000000000e5"
    },
    {
      "type": "relationship",
      "id": "relationship--00000000-0000-0000-0000-000000000104",
      "relationship_type": "detects",
      "source_ref": "x-mitre-detection-strategy--00000000-0000-0000-0000-0000000000a6",
      "target_ref": "attack-pattern--00000000-0000-0000-0000-0000000000a1"
    },
    {
      "type": "relationship",
      "id": "relationship--00000000-0000-0000-0000-000000000101",
      "relationship_type": "indicates",
      "source_ref": "indicator--00000000-0000-0000-0000-0000000000c3",
      "target_ref": "malware--00000000-0000-0000-0000-0000000000b2"
    },
    {
      "type": "relationship",
      "id": "relationship--00000000-0000-0000-0000-000000000102",
      "relationship_type": "uses",
      "source_ref": "malware--00000000-0000-0000-0000-0000000000b2",
      "target_ref": "attack-pattern--00000000-0000-0000-0000-0000000000a1"
    },
    {
      "type": "relationship",
      "id": "relationship--00000000-0000-0000-0000-000000000103",
      "relationship_type": "detects",
      "source_ref": "x-mitre-data-component--00000000-0000-0000-0000-0000000000f6",
      "target_ref": "attack-pattern--00000000-0000-0000-0000-0000000000a1"
    }
  ]
}"#;

/// A JSON (and so JavaScript) string literal for `s`.
fn js(s: &str) -> String {
    serde_json::to_string(s).expect("a string serializes")
}

/// The `rig_mem` playbook: every `mem.*` write a guest can reach, in one run. `b2`
/// is asserted before the recall because recall surfaces beliefs only, so `b1` then
/// cites a recalled belief and is linked to the recall.
fn mem_playbook() -> String {
    format!(
        r#"---
type: playbook
title: Rig mem
engine: quickjs
scopes: [mem:observe, mem:recall, mem:assert, mem:end, mem:contest, mem:rests_on, mem:withdraw]
---

# Rig mem

```javascript
const e = mem.observe({ep});
const b2 = mem.assert({b2}, []);
const chunks = mem.recall({q}, {{ maxChunks: 5 }});
const b1 = mem.assert({b1}, chunks.map(c => c.id), {{ confidence: 0.6 }});
const s = mem.end(b1.id, {{ text: {s} }}, {{ reason: "revised" }}).successor;
const a = mem.contest([s, b2.id]);
mem.restsOn(s, [b2.id]);
mem.withdraw(a.anomaly, "both hold");
const r = mem.end(b2.id, null, {{ reason: "rig retraction" }});
({{ episode: e.id, recalled: chunks.length, b1: b1.id, b2: b2.id, s, anomaly: a.anomaly, ended: r.id }})
```
"#,
        ep = js(T_EP),
        q = js(T_Q),
        b1 = js(T_B1),
        b2 = js(T_B2),
        s = js(T_S),
    )
}

/// The `rig_cyber` playbook: cyber-gecko's three belief-writing detect imports, and a belief
/// that cites the first call, which stores the host's observation of it.
fn cyber_playbook() -> String {
    format!(
        r#"---
type: playbook
title: Rig cyber
engine: quickjs
scopes: [cyber-gecko:claim, cyber-gecko:disposition, cyber-gecko:record_finding, mem:observations, mem:assert]
---

# Rig cyber

```javascript
const c = gecko.callExtension("cyber-gecko", "claim", {{ logic_id: {logic}, technique_id: "T1059", procedure_id: {procedure}, confidence: 0.9 }});
const d = gecko.callExtension("cyber-gecko", "disposition", {{ logic_id: {logic}, verdict: "true-positive" }});
const f = gecko.callExtension("cyber-gecko", "record_finding", {{ procedure_id: {procedure}, hunt_id: {hunt}, platform: "Windows", outcome: "not-observed", from: "2026-11-01", to: "2026-11-30", location: "servers", log_sources: ["WinEventLog:Security"], not_examined: "workstations", confidence: 0.8 }});
const o = mem.assert({cites}, [mem.observations()[0].id]);
({{ claim: c.belief_id, disposition: d.belief_id, finding: f.belief_id, cites: o.id }})
```
"#,
        logic = js(CYBER_PLAYBOOK),
        procedure = js(PROCEDURE),
        hunt = js(HUNT),
        cites = js(T_C),
    )
}

/// The procedure `rig_cyber` claims its technique through.
const PROCEDURE_FILE: &str = "---
type: attack-procedure
title: Rig way
techniques: [T1059]
platforms: [Windows]
visible_in: [WinEventLog:Security]
---
A way to run a script.
";

/// The hunt `rig_cyber` records a finding of.
const HUNT_FILE: &str = "---
type: threat-hunt
title: Rig hunt
hypothesis: Someone runs scripts
procedures: [procedures/rig_way]
---
Where to look.
";

/// The rig's working directory: the config, cache, OKF bundle and STIX bundle the
/// binary is driven with, a copy of the OKF bundle without `rig_cyber`, and a bundle of one
/// procedure and its hunt, which only a database that holds ATT&CK takes.
struct Rig {
    _tmp: tempfile::TempDir,
    config: PathBuf,
    cache: PathBuf,
    okf_dir: PathBuf,
    okf_dir_without_cyber: PathBuf,
    procedures_dir: PathBuf,
    stix: PathBuf,
}

impl Rig {
    fn new() -> Rig {
        let tmp = tempfile::TempDir::new().expect("temp dir");
        let root = tmp.path();
        let config = root.join("gecko.toml");
        std::fs::write(
            &config,
            "[typedb]\nendpoint = \"localhost:1729\"\nmode = \"external\"\n\n\
             [extensions]\nenabled = [\"cyber\"]\n\n\
             [semantic_index]\nenabled = true\nembedder = \"stub\"\n",
        )
        .expect("write gecko.toml");

        let cache = root.join("cache");
        std::fs::create_dir_all(&cache).expect("cache dir");

        let okf_dir = root.join("okf");
        let okf_dir_without_cyber = root.join("okf-without-cyber");
        for dir in [&okf_dir, &okf_dir_without_cyber] {
            std::fs::create_dir_all(dir.join("playbooks")).expect("okf dir");
            std::fs::write(
                dir.join("bundle.json"),
                serde_json::json!({ "name": "rig-playbooks" }).to_string(),
            )
            .expect("write bundle.json");
            std::fs::write(dir.join("playbooks/rig_mem.md"), mem_playbook())
                .expect("write rig_mem");
        }
        std::fs::write(okf_dir.join("playbooks/rig_cyber.md"), cyber_playbook())
            .expect("write rig_cyber");

        let procedures_dir = root.join("procedures-bundle");
        std::fs::create_dir_all(procedures_dir.join("procedures")).expect("procedures dir");
        std::fs::write(
            procedures_dir.join("bundle.json"),
            serde_json::json!({ "name": "rig-procedures" }).to_string(),
        )
        .expect("write bundle.json");
        std::fs::create_dir_all(procedures_dir.join("hunts")).expect("hunts dir");
        for (id, text) in [(PROCEDURE, PROCEDURE_FILE), (HUNT, HUNT_FILE)] {
            std::fs::write(procedures_dir.join(format!("{id}.md")), text).expect("write a file");
        }

        let stix = root.join("stix.json");
        std::fs::write(&stix, STIX_BUNDLE).expect("write stix.json");

        Rig {
            _tmp: tmp,
            config,
            cache,
            okf_dir,
            okf_dir_without_cyber,
            procedures_dir,
            stix,
        }
    }
}

fn path_str(p: &std::path::Path) -> &str {
    p.to_str().expect("utf-8 temp path")
}

/// Runs the `gecko` binary against `db` with the rig's config and cache and
/// returns its output.
async fn gecko_output(rig: &Rig, db: &TestDb, args: &[&str]) -> std::process::Output {
    tokio::process::Command::new(env!("CARGO_BIN_EXE_gecko"))
        .env_remove("GECKO_TYPEDB_PASSWORD")
        .arg("--config")
        .arg(&rig.config)
        .arg("--database")
        .arg(&db.name)
        .args(args)
        .env("GECKO_CACHE_DIR", &rig.cache)
        .output()
        .await
        .expect("spawn gecko")
}

/// Runs the `gecko` binary against `db` with the rig's config and cache; asserts it
/// succeeds and returns its stdout.
async fn gecko(rig: &Rig, db: &TestDb, args: &[&str]) -> String {
    let out = gecko_output(rig, db, args).await;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "gecko {args:?} failed\n--- stdout ---\n{stdout}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    stdout
}

/// Runs the `gecko` binary against `db` like [`gecko`]; asserts it fails and returns
/// its stdout followed by its stderr, since the binary logs a command's error to either.
async fn gecko_expect_failure(rig: &Rig, db: &TestDb, args: &[&str]) -> String {
    let out = gecko_output(rig, db, args).await;
    let output = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "gecko {args:?} succeeded\n{output}");
    output
}

/// Runs a playbook through the binary and returns its JSON output.
async fn run_playbook(rig: &Rig, db: &TestDb, concept_id: &str) -> serde_json::Value {
    let stdout = gecko(rig, db, &["run", concept_id]).await;
    assert!(
        stdout.contains("Execution successful!"),
        "run {concept_id} did not succeed:\n{stdout}"
    );
    let line = stdout
        .lines()
        .find_map(|l| l.strip_prefix("Output: "))
        .unwrap_or_else(|| panic!("run {concept_id} printed no output line:\n{stdout}"));
    serde_json::from_str(line)
        .unwrap_or_else(|e| panic!("run {concept_id} output is not JSON ({e}): {line}"))
}

/// Initializes `db`'s schema and syncs the OKF and STIX bundles into it, through
/// the binary.
async fn setup(rig: &Rig, db: &TestDb) {
    gecko(rig, db, &["schema-init"]).await;
    gecko(rig, db, &["sync", path_str(&rig.okf_dir)]).await;
    gecko(rig, db, &["sync-stix", path_str(&rig.stix)]).await;
    gecko(rig, db, &["sync", path_str(&rig.procedures_dir)]).await;
}

/// The belief-tier fingerprint of `db`, over its live surface.
async fn fingerprint(db: &TestDb) -> BeliefTierFingerprint {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    let surface = belief_tier_surface(&tx, TIER_ROOTS)
        .await
        .expect("belief-tier surface");
    belief_tier_fingerprint(&tx, &surface)
        .await
        .expect("belief-tier fingerprint")
}

/// The non-zero per-label, per-measure count changes between two fingerprints.
type Delta = BTreeMap<(String, BeliefTierMeasure), i64>;

fn delta(before: &BeliefTierFingerprint, after: &BeliefTierFingerprint) -> Delta {
    before
        .changes_to(after)
        .into_iter()
        .filter(|c| c.delta() != 0)
        .map(|c| ((c.label.clone(), c.measure), c.delta()))
        .collect()
}

/// The labels a delta changes.
fn labels(d: &Delta) -> BTreeSet<String> {
    d.keys().map(|(label, _)| label.clone()).collect()
}

/// The labels whose observed change differs from the expected one under any
/// measure; a key missing on one side counts as 0.
fn unaccounted(expected: &Delta, observed: &Delta) -> BTreeSet<String> {
    expected
        .keys()
        .chain(observed.keys())
        .filter(|k| {
            expected.get(*k).copied().unwrap_or(0) != observed.get(*k).copied().unwrap_or(0)
        })
        .map(|(label, _)| label.clone())
        .collect()
}

/// Asserts that `observed` changes exactly what `expected` does, printing both.
fn assert_reconciled(step: &str, expected: &Delta, observed: &Delta) {
    let missing = unaccounted(expected, observed);
    assert!(
        missing.is_empty(),
        "{step}: unaccounted labels {missing:?}\n  reference: {expected:?}\n  production: {observed:?}"
    );
}

/// The concept's stored `retired-at`, rendered as `YYYY-MM-DDTHH:MM:SS`.
async fn retired_at_second(db: &TestDb, id: &str) -> String {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    let mut given = GivenRows::new(vec!["v".to_string()], 1);
    given
        .push_row(vec![GivenRowEntry::Value(Value::String(id.to_string()))])
        .expect("given row");
    let answer = tx
        .query_with_rows(
            "given $v: string; match $c isa concept, has concept-id $id, \
             has retired-at $t; $id == $v; select $t;",
            given,
        )
        .await
        .unwrap_or_else(|e| panic!("retired-at of {id}: {e}"));
    let mut rows = answer.into_rows();
    let mut found = Vec::new();
    while let Some(item) = rows.next().await {
        let row = item.unwrap_or_else(|e| panic!("retired-at of {id}: {e}"));
        let t = row
            .get("t")
            .expect("column t")
            .and_then(|c| c.try_get_datetime())
            .unwrap_or_else(|| panic!("retired-at of {id} is not a bound datetime"));
        found.push(t.to_string());
    }
    assert_eq!(found.len(), 1, "{id} has one retired-at: {found:?}");
    found[0]
        .chars()
        .take(19)
        .collect::<String>()
        .replace(' ', "T")
}

/// Every belief as `belief|valid-from|valid-to`, and every ending as
/// `belief|ending|effective-at|created-at` (`-` for an absent value), sorted.
async fn windows(db: &TestDb) -> Vec<String> {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    let mut out = Vec::new();
    for (query, columns) in [
        (
            "match $b isa belief, has concept-id $id, has valid-from $vf; \
             try { $b has valid-to $vt; }; select $id, $vf, $vt;",
            ["id", "vf", "vt"].as_slice(),
        ),
        (
            "match $e isa ending, links (ended: $b), has edge-id $edge, has created-at $at; \
             $b has concept-id $id; try { $e has effective-at $eff; }; \
             select $id, $edge, $eff, $at;",
            ["id", "edge", "eff", "at"].as_slice(),
        ),
    ] {
        let mut rows = tx.query(query).await.expect("windows query").into_rows();
        while let Some(item) = rows.next().await {
            let row = item.expect("a row");
            let cell = |name: &&str| {
                row.get(name)
                    .unwrap_or_else(|e| panic!("column {name}: {e}"))
                    .map(|c| {
                        c.try_get_datetime()
                            .map(|d| d.to_string())
                            .or_else(|| c.try_get_string().map(str::to_string))
                            .unwrap_or_else(|| panic!("column {name}: neither datetime nor string"))
                    })
                    .unwrap_or_else(|| "-".to_string())
            };
            out.push(columns.iter().map(cell).collect::<Vec<_>>().join("|"));
        }
    }
    out.sort();
    out
}

/// Counts the rows of a read that binds one string parameter `$v`.
async fn count_with(db: &TestDb, query: &str, value: &str) -> i64 {
    let mut router = db.router();
    let tx = router.begin_read().await.expect("read tx");
    let mut given = GivenRows::new(vec!["v".to_string()], 1);
    given
        .push_row(vec![GivenRowEntry::Value(Value::String(value.to_string()))])
        .expect("given row");
    let answer = tx
        .query_with_rows(query, given)
        .await
        .unwrap_or_else(|e| panic!("count {query}: {e}"));
    let mut rows = answer.into_rows();
    let mut counts = Vec::new();
    while let Some(item) = rows.next().await {
        let row = item.unwrap_or_else(|e| panic!("count {query}: {e}"));
        let n = row
            .get("n")
            .expect("column n")
            .and_then(|c| c.try_get_integer())
            .unwrap_or_else(|| panic!("count {query}: column n is not a bound integer"));
        counts.push(n);
    }
    assert_eq!(counts.len(), 1, "count {query}: expected one row");
    counts[0]
}

/// The run context `gecko run` mints for `concept_id`.
fn run_ctx(concept_id: &str) -> RunContext {
    RunContext::new(
        ActorId::new("system"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new(concept_id),
        },
        chrono::Utc::now(),
    )
}

/// The draft a playbook's payload makes.
fn guest_draft(text: &str, confidence: Option<f64>, evidence: &[MemId]) -> Draft {
    Draft {
        text: text.to_string(),
        confidence,
        evidence: evidence.to_vec(),
        ..Draft::default()
    }
}

/// The ledger of `db` as the binary makes it for this rig's config.
fn ledger(db: &TestDb) -> Arc<Ledger> {
    let store = Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
        db.router(),
    ))));
    let registry = BeliefEdgeRegistry::build(
        CORE_SCHEMA,
        &[ExtensionFragment::of(&cyber_gecko::CyberGecko::new())],
    )
    .expect("belief-edge registry");
    let floor = Thresholds::default().with_recall(0.0).expect("a floor");
    let ledger = Ledger::new(store, Some(Arc::new(StubEmbedder::new(1024))))
        .with_thresholds(floor)
        .with_belief_edges(registry);
    Arc::new(ledger)
}

/// Raw belief-tier writes a hostile extension could send: a belief with the
/// ownership and source-link the schema requires, and a `technique-detection` edge
/// from `rig_cyber` to T1059 claimed by `belief_id`.
fn hostile_writes(belief_id: &str) -> Vec<GraphWrite> {
    let writes = vec![
        GraphWrite::single(
            "given $id: string; insert $b isa belief, has concept-id == $id;",
            vec!["id".to_string()],
            vec![GraphValue::from("mem/bel/hostile")],
        )
        .expecting(1),
        GraphWrite::single(
            "given $lid: string, $tid: string, $bid: string; \
             match $lc isa concept, has concept-id == $lid; \
                   $t isa attack-pattern, has attack-id == $tid; \
                   $b isa belief, has concept-id == $bid; \
             insert technique-detection (detecting-logic: $lc, detected-technique: $t, \
                                         detection-claim: $b);",
            vec!["lid".to_string(), "tid".to_string(), "bid".to_string()],
            vec![
                GraphValue::from(CYBER_PLAYBOOK),
                GraphValue::from("T1059"),
                GraphValue::from(belief_id),
            ],
        )
        .expecting(1),
    ];
    [writes, provenance::seed_provenance()].concat()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_ledger_is_the_sole_belief_tier_writer() {
    let rig_prod = TestDb::new("gecko_test_rig_prod");
    let rig_ref = TestDb::new("gecko_test_rig_ref");
    let rig = Rig::new();

    // Step 1: schema-init writes what `Ledger::init` does, the head and the edge scopes.
    gecko(&rig, &rig_prod, &["schema-init"]).await;
    let mut router = rig_ref.router();
    for schema in [
        CORE_SCHEMA,
        gecko_ledger::SCHEMA,
        cyber_gecko::CyberGecko::new().schema(),
    ] {
        router.apply_schema(schema).await.expect("a schema applies");
    }
    drop(router);
    let ref_ledger = ledger(&rig_ref);
    ref_ledger.init().await.expect("ref init");
    let mut prod_fp = fingerprint(&rig_prod).await;
    assert_eq!(prod_fp, fingerprint(&rig_ref).await, "step 1 schema-init");
    let mut reached: BTreeSet<String> = prod_fp
        .counts
        .iter()
        .filter(|(_, n)| **n != 0)
        .map(|((label, _), _)| label.clone())
        .collect();
    let initial = ["ledger-head", "edge-scope"].map(String::from);
    assert_eq!(
        reached,
        initial.into(),
        "step 1: the belief tier is not empty"
    );

    let empty = Delta::new();

    // Steps 2-4: syncs never change the belief tier.
    let steps: [(&str, &[&[&str]]); 3] = [
        ("step 2 sync", &[&["sync", path_str(&rig.okf_dir)]]),
        (
            "step 3 sync-stix",
            &[
                &["sync-stix", path_str(&rig.stix)],
                &["sync", path_str(&rig.procedures_dir)],
            ],
        ),
        (
            "step 4 re-sync",
            &[
                &["sync", path_str(&rig.okf_dir)],
                &["sync-stix", path_str(&rig.stix)],
            ],
        ),
    ];
    for (step, commands) in steps {
        for args in commands {
            gecko(&rig, &rig_prod, args).await;
        }
        let after = fingerprint(&rig_prod).await;
        assert_reconciled(step, &empty, &delta(&prod_fp, &after));
        prod_fp = after;
    }
    for id in [MEM_PLAYBOOK, CYBER_PLAYBOOK] {
        let n = count_with(
            &rig_prod,
            "given $v: string; match $c isa concept, has concept-id $id; $id == $v; \
             reduce $n = count;",
            id,
        )
        .await;
        assert_eq!(n, 1, "step 4: playbook {id} is not synced");
    }
    let techniques = count_with(
        &rig_prod,
        "given $v: string; match $t isa attack-pattern, has attack-id $a; $a == $v; \
         reduce $n = count;",
        "T1059",
    )
    .await;
    assert!(techniques >= 1, "step 4: no attack-pattern T1059");

    // The reference database: the same setup, then in-process calls of the ledger only.
    setup(&rig, &rig_ref).await;
    let mut ref_fp = fingerprint(&rig_ref).await;

    // Step 5: every guest mem write.
    let out = run_playbook(&rig, &rig_prod, MEM_PLAYBOOK).await;
    let recalled = out["recalled"].as_u64().expect("recalled count");
    assert!(recalled >= 1, "step 5: recall surfaced nothing: {out}");
    let after = fingerprint(&rig_prod).await;
    let p5 = delta(&prod_fp, &after);
    prod_fp = after;

    let ctx = run_ctx(MEM_PLAYBOOK);
    ref_ledger
        .observe(&ctx, T_EP, None)
        .await
        .expect("ref observe");
    // Recall surfaces beliefs only, so b2 precedes it, as in `rig_mem`.
    let b2 = ref_ledger
        .assert(&ctx, guest_draft(T_B2, None, &[]))
        .await
        .expect("ref assert b2");
    let query = RecallRequest {
        text: T_Q.to_string(),
        max_chunks: 5,
        ..RecallRequest::default()
    };
    let chunks = ref_ledger.recall(&ctx, query).await.expect("ref recall");
    assert_eq!(
        chunks.len() as u64,
        recalled,
        "step 5: the reference recall surfaced a different number of chunks"
    );
    let recalled_ids: Vec<MemId> = chunks.iter().map(|c| c.id.clone()).collect();
    let b1 = ref_ledger
        .assert(&ctx, guest_draft(T_B1, Some(0.6), &recalled_ids))
        .await
        .expect("ref assert b1");
    let end = |id: MemId, successor: Option<Draft>, reason: &str| EndRequest {
        id,
        successor,
        effective_at: None,
        same_claim: false,
        reason: Some(reason.to_string()),
        max_tier: None,
    };
    let s = ref_ledger
        .end(&ctx, end(b1, Some(guest_draft(T_S, None, &[])), "revised"))
        .await
        .expect("ref end b1")
        .successor
        .expect("a successor");
    let contested = ref_ledger
        .contest(&ctx, &[s.clone(), b2.clone()])
        .await
        .expect("ref contest");
    ref_ledger
        .rests_on(&ctx, &s, std::slice::from_ref(&b2))
        .await
        .expect("ref rests_on");
    ref_ledger
        .withdraw(&ctx, contested.anomaly.as_str(), Some("both hold"))
        .await
        .expect("ref withdraw");
    ref_ledger
        .end(&ctx, end(b2, None, "rig retraction"))
        .await
        .expect("ref end b2");
    let after = fingerprint(&rig_ref).await;
    let r5 = delta(&ref_fp, &after);
    ref_fp = after;
    assert_reconciled("step 5 run rig_mem", &r5, &p5);

    // Step 6: cyber-gecko's belief-edge writes.
    let out = run_playbook(&rig, &rig_prod, CYBER_PLAYBOOK).await;
    assert!(
        out["claim"].is_string() && out["disposition"].is_string() && out["finding"].is_string(),
        "step 6: unexpected output {out}"
    );
    let after = fingerprint(&rig_prod).await;
    let p6 = delta(&prod_fp, &after);
    prod_fp = after;

    let cyber_ctx = run_ctx(CYBER_PLAYBOOK);
    let cyber_edges = ref_ledger
        .edge_writer_for("cyber-gecko")
        .expect("cyber-gecko edge writer");
    let claim = format!(
        "detection '{CYBER_PLAYBOOK}' detects technique 'T1059' through procedure '{PROCEDURE}' (confidence 0.9)"
    );
    cyber_edges
        .assert_with_edges(
            &cyber_ctx,
            guest_draft(&claim, Some(0.9), &[]),
            &[
                BeliefEdge {
                    relation: "technique-detection".into(),
                    players: vec![
                        ("detecting-logic".into(), GraphValue::from(CYBER_PLAYBOOK)),
                        ("detected-technique".into(), GraphValue::from("T1059")),
                    ],
                    attrs: vec![],
                },
                BeliefEdge {
                    relation: "claim-procedure".into(),
                    players: vec![("claimed-procedure".into(), GraphValue::from(PROCEDURE))],
                    attrs: vec![("procedure-hash".into(), GraphValue::from("sha256:way"))],
                },
            ],
        )
        .await
        .expect("ref claim");
    let disposition = format!("disposition of detection '{CYBER_PLAYBOOK}': true-positive");
    cyber_edges
        .assert_with_edges(
            &cyber_ctx,
            guest_draft(&disposition, None, &[]),
            &[BeliefEdge {
                relation: "alert-disposition".into(),
                players: vec![(
                    "dispositioned-logic".into(),
                    GraphValue::from(CYBER_PLAYBOOK),
                )],
                attrs: vec![(
                    "detection-verdict".into(),
                    GraphValue::from("true-positive"),
                )],
            }],
        )
        .await
        .expect("ref disposition");
    let text = |name: &str, value: &str| (name.to_string(), GraphValue::from(value));
    let at = |time: &str| GraphValue::Datetime(time.parse().expect("a time"));
    let edge = |relation: &str, players, attrs| BeliefEdge {
        relation: relation.into(),
        players,
        attrs,
    };
    cyber_edges
        .assert_with_edges(
            &cyber_ctx,
            guest_draft("the rig's finding", Some(0.8), &[]),
            &[
                edge(
                    "procedure-finding",
                    vec![text("examined-procedure", PROCEDURE)],
                    vec![
                        text("finding-outcome", "not-observed"),
                        text("platform", "Windows"),
                        ("searched-from".into(), at("2026-11-01T00:00:00Z")),
                        ("searched-to".into(), at("2026-11-30T23:59:59.999Z")),
                        text("searched-location", "servers"),
                        text("not-examined", "workstations"),
                        text("sensor-check", "no-sensor-file"),
                        text("procedure-hash", "sha256:way"),
                    ],
                ),
                edge(
                    "finding-source",
                    vec![],
                    vec![
                        text("log-source-name", "WinEventLog:Security"),
                        text("log-source-key", "wineventlog:security"),
                    ],
                ),
                edge(
                    "finding-technique",
                    vec![],
                    vec![text("finding-attack-id", "T1059")],
                ),
                edge("finding-hunt", vec![text("searching-hunt", HUNT)], vec![]),
            ],
        )
        .await
        .expect("ref finding");
    let call = cyber_ctx.push_observation(ObservationDraft {
        extension: "cyber-gecko".into(),
        function: "claim".into(),
        args_digest: "sha256:args".into(),
        result_digest: "sha256:result".into(),
        result_size: 1,
        outcome: CallOutcome::Ok,
        summary: serde_json::json!({}),
    });
    ref_ledger
        .assert(&cyber_ctx, guest_draft(T_C, None, &[call]))
        .await
        .expect("ref assert citing the call");
    let after = fingerprint(&rig_ref).await;
    let r6 = delta(&ref_fp, &after);
    assert_reconciled("step 6 run rig_cyber", &r6, &p6);

    // Step 7: status is a read.
    gecko(&rig, &rig_prod, &["status"]).await;
    let after = fingerprint(&rig_prod).await;
    assert_reconciled("step 7 status", &empty, &delta(&prod_fp, &after));

    // Every label of the production surface was written by some step.
    let surface = {
        let mut router = rig_prod.router();
        let tx = router.begin_read().await.expect("read tx");
        belief_tier_surface(&tx, TIER_ROOTS)
            .await
            .expect("production surface")
    };
    reached.extend(labels(&p5));
    reached.extend(labels(&p6));
    let surface: BTreeSet<String> = surface
        .entities
        .union(&surface.relations)
        .cloned()
        .collect();
    assert_eq!(
        reached, surface,
        "a belief-tier label no step of this rig writes, or one off the surface"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hostile_extension_raw_belief_write_is_flagged() {
    let db = TestDb::new("gecko_test_rig_hostile");
    let rig = Rig::new();
    setup(&rig, &db).await;
    let out = run_playbook(&rig, &db, CYBER_PLAYBOOK).await;
    let belief_id = out["claim"].as_str().expect("claim belief id").to_string();
    let disposition_id = out["disposition"]
        .as_str()
        .expect("disposition belief id")
        .to_string();
    let f0 = fingerprint(&db).await;
    let (manifest, rels) = to_okf(STIX_BUNDLE).expect("STIX bundle converts");

    // Raw belief and belief-edge inserts alongside the real extension writes.
    let writes = [cyber_post_sync(&rels), hostile_writes(&belief_id)].concat();
    let refused = match sync_bundle(&mut db.router(), &manifest, &writes, TIER_ROOTS).await {
        Err(DbError::BeliefTierWrite { changes }) => changes,
        other => panic!("raw belief writes: expected BeliefTierWrite, got {other:?}"),
    };
    let guard_labels: BTreeSet<String> = refused.iter().map(|c| c.label.clone()).collect();
    assert_eq!(
        guard_labels,
        [
            "agent",
            "doc-run",
            "memory-item",
            "belief",
            "ownership",
            "source-link",
            "technique-detection",
        ]
        .into_iter()
        .map(String::from)
        .collect::<BTreeSet<_>>(),
        "raw belief writes: refused changes {refused:?}"
    );
    assert_eq!(fingerprint(&db).await, f0, "raw belief writes committed");

    // An attribute added to an existing belief, with no new instance.
    let confidence = GraphWrite::single(
        "given $bid: string, $c: double; \
         match $b isa belief, has concept-id $bc; $bc == $bid; \
               not { $b has confidence $x; }; \
         insert $b has confidence == $c;",
        vec!["bid".to_string(), "c".to_string()],
        vec![GraphValue::from(disposition_id), GraphValue::Double(0.1)],
    )
    .expecting(1);
    let refused = match sync_bundle(
        &mut db.router(),
        &manifest,
        std::slice::from_ref(&confidence),
        TIER_ROOTS,
    )
    .await
    {
        Err(DbError::BeliefTierWrite { changes }) => changes,
        other => panic!("attribute-only write: expected BeliefTierWrite, got {other:?}"),
    };
    let refused: BTreeSet<(String, BeliefTierMeasure)> = refused
        .iter()
        .map(|c| (c.label.clone(), c.measure))
        .collect();
    assert_eq!(
        refused,
        [
            ("memory-item".to_string(), BeliefTierMeasure::Attributes),
            ("belief".to_string(), BeliefTierMeasure::Attributes),
        ]
        .into_iter()
        .collect::<BTreeSet<_>>(),
        "attribute-only write: refused changes"
    );
    assert_eq!(fingerprint(&db).await, f0, "attribute-only write committed");

    // An importer concept typed as a belief-tier entity.
    let mut imported = manifest.clone();
    let mut hostile = imported.concepts[0].clone();
    hostile.concept_id = "hostile/anomaly".to_string();
    hostile.type_hint = Some("anomaly".into());
    hostile.typed_attributes = Vec::new();
    hostile.file_hash = "hostile-anomaly".to_string();
    imported.concepts.push(hostile);
    match sync_bundle(&mut db.router(), &imported, &[], TIER_ROOTS).await {
        Err(DbError::Schema(m)) => assert!(
            m.contains("type_hint \"anomaly\" is not a subtype of `concept`"),
            "importer type_hint: error does not refuse anomaly as a non-concept: {m}"
        ),
        other => panic!("importer type_hint: expected a schema error, got {other:?}"),
    }
    assert_eq!(fingerprint(&db).await, f0, "importer type_hint committed");

    // The same raw writes sent around the guard, reconciled against no expected
    // writes, surface exactly the labels the guard refused.
    {
        let mut router = db.router();
        let tx = router.begin_write().await.expect("write tx");
        run_graph_writes(&tx, &hostile_writes(&belief_id))
            .await
            .expect("raw belief writes outside a sync");
        tx.commit().await.expect("commit raw belief writes");
    }
    assert_eq!(
        unaccounted(&Delta::new(), &delta(&f0, &fingerprint(&db).await)),
        guard_labels,
        "the rig does not report the labels the guard refused"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gc_of_a_concept_a_belief_edge_references_retires_it() {
    let db = TestDb::new("gecko_test_rig_gc");
    let rig = Rig::new();
    setup(&rig, &db).await;
    run_playbook(&rig, &db, CYBER_PLAYBOOK).await;
    let f0 = fingerprint(&db).await;

    let without_cyber = parse_bundle(&rig.okf_dir_without_cyber).expect("parse");
    let result = sync_bundle(&mut db.router(), &without_cyber, &[], TIER_ROOTS)
        .await
        .expect("dropping a referenced concept retires it");
    assert_eq!(result.concepts_retired, 1);
    assert_eq!(
        fingerprint(&db).await,
        f0,
        "the retiring GC changed the belief tier"
    );
    let concept_count = "given $v: string; match $c isa concept, has concept-id $id; $id == $v; \
                         reduce $n = count;";
    assert_eq!(
        count_with(&db, concept_count, CYBER_PLAYBOOK).await,
        1,
        "the retiring GC removed {CYBER_PLAYBOOK}"
    );
    let retired_query = "given $v: string; match $c isa concept, has concept-id $id, \
                         has retired-at $t; $id == $v; reduce $n = count;";
    assert_eq!(
        count_with(&db, retired_query, CYBER_PLAYBOOK).await,
        1,
        "{CYBER_PLAYBOOK} is not stamped retired-at"
    );

    let stored_since = retired_at_second(&db, CYBER_PLAYBOOK).await;
    let refusal = gecko_expect_failure(&rig, &db, &["run", CYBER_PLAYBOOK]).await;
    assert!(
        refusal.contains(&format!("concept `{CYBER_PLAYBOOK}` is retired (since")),
        "gecko run did not refuse the retired concept:\n{refusal}"
    );
    assert!(
        refusal.contains(&stored_since),
        "gecko run's `since` does not carry the stored retired-at {stored_since}:\n{refusal}"
    );
    assert!(
        !refusal.contains("no executable program"),
        "gecko run reports a retired concept as having no program:\n{refusal}"
    );

    let output = gecko(&rig, &db, &["sync", path_str(&rig.okf_dir_without_cyber)]).await;
    assert!(
        output.contains("Concepts retired:  0"),
        "gecko sync output does not report the already-retired concept:\n{output}"
    );
    assert_eq!(
        fingerprint(&db).await,
        f0,
        "the binary's re-sync changed the belief tier"
    );
    assert_eq!(
        count_with(&db, concept_count, CYBER_PLAYBOOK).await,
        1,
        "the binary's re-sync removed {CYBER_PLAYBOOK}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sync_leaves_every_window_unchanged() {
    let db = TestDb::new("gecko_test_rig_intervals");
    let rig = Rig::new();
    setup(&rig, &db).await;
    run_playbook(&rig, &db, MEM_PLAYBOOK).await;
    let before = windows(&db).await;
    // Three beliefs, and the endings of b1 and b2.
    assert_eq!(before.len(), 5, "{before:?}");

    gecko(&rig, &db, &["sync", path_str(&rig.okf_dir)]).await;
    assert_eq!(
        windows(&db).await,
        before,
        "the binary's re-sync changed a window or an ending"
    );

    let bundle = parse_bundle(&rig.okf_dir).expect("parse");
    sync_bundle(&mut db.router(), &bundle, &[], TIER_ROOTS)
        .await
        .expect("in-process re-sync");
    assert_eq!(
        windows(&db).await,
        before,
        "an in-process sync changed a window or an ending"
    );

    let without_cyber = parse_bundle(&rig.okf_dir_without_cyber).expect("parse");
    sync_bundle(&mut db.router(), &without_cyber, &[], TIER_ROOTS)
        .await
        .expect("sync that drops a concept");
    assert_eq!(
        windows(&db).await,
        before,
        "a sync that retires a concept changed a window or an ending"
    );
}
