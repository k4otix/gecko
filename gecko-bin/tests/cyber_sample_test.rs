//! The cyber worked example in `extensions/cyber-gecko/README.md` runs as written.
//!
//! The test reads every `gecko run` command from the README's `## Worked example`
//! section and runs it through the `gecko` binary, against a small STIX fixture
//! holding the walkthrough's real ATT&CK ids, the sample sensor file, and the sample
//! bundle. A README edit that breaks a command breaks this test.

#![cfg(feature = "cyber")]

mod common;
#[path = "common/walkthrough.rs"]
mod walkthrough;

use common::TestDb;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::{GraphReader, GraphValue};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::Arc;
use tokio::sync::Mutex;

const REPO_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/..");
const SENSORS: &str = "extensions/cyber-gecko/sample-sensors.yaml";
const BUNDLE: &str = "extensions/cyber-gecko/sample-bundle";
const PROCEDURES: &str = "extensions/cyber-gecko/sample-procedures";

/// One `gecko run` line from the README.
struct RunCommand {
    concept_id: String,
    as_human: bool,
    args: Option<String>,
}

impl RunCommand {
    /// The command with the id its reader puts in the place of `placeholder`.
    fn naming(&self, placeholder: &str, id: &str) -> Self {
        let args = self.args.as_deref().expect("the command takes args");
        assert!(args.contains(placeholder), "{args}");
        Self {
            concept_id: self.concept_id.clone(),
            as_human: self.as_human,
            args: Some(args.replace(placeholder, id)),
        }
    }
}

/// The `## Worked example` section of the cyber README.
fn walkthrough_section() -> String {
    let readme =
        std::fs::read_to_string(Path::new(REPO_ROOT).join("extensions/cyber-gecko/README.md"))
            .expect("read the cyber README");
    let start = readme
        .find("## Worked example")
        .expect("the README has a worked example");
    let rest = &readme[start..];
    let end = rest[3..].find("\n## ").map_or(rest.len(), |i| i + 3);
    rest[..end].to_string()
}

/// Every `gecko run <concept-id> --database attack [--as-human] [--args '<json>']` line, in order.
/// A line with any other shape (an extra flag, another database, a split line) fails.
fn run_commands(section: &str) -> Vec<RunCommand> {
    section
        .lines()
        .filter_map(|line| line.trim().strip_prefix("gecko run "))
        .map(|rest| {
            let (concept_id, tail) = rest
                .split_once(' ')
                .unwrap_or_else(|| panic!("a walkthrough command names no database: {rest}"));
            let tail = tail.strip_prefix("--database attack").unwrap_or_else(|| {
                panic!("a walkthrough command must be `--database attack`: {rest}")
            });
            let (as_human, tail) = match tail.strip_prefix(" --as-human") {
                Some(tail) => (true, tail),
                None => (false, tail),
            };
            let args = (!tail.is_empty()).then(|| {
                tail.strip_prefix(" --args '")
                    .and_then(|a| a.strip_suffix('\''))
                    .unwrap_or_else(|| {
                        panic!(
                            "expected `--database attack`, an optional `--as-human`, then an \
                             optional single-quoted --args: {rest}"
                        )
                    })
                    .to_string()
            });
            RunCommand {
                concept_id: concept_id.to_string(),
                as_human,
                args,
            }
        })
        .collect()
}

fn text(out: &Output) -> String {
    format!(
        "--- stdout ---\n{}\n--- stderr ---\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The JSON output of a successful `gecko run`: it exited 0 and printed
/// "Execution successful!".
fn run_output(out: &Output) -> Value {
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("Execution successful!"),
        "the run did not succeed\n{}",
        text(out)
    );
    let line = stdout
        .lines()
        .find_map(|l| l.trim_start().strip_prefix("Output: "))
        .unwrap_or_else(|| panic!("no Output line\n{}", text(out)));
    serde_json::from_str(line).unwrap_or_else(|e| panic!("output is not JSON ({e}): {line}"))
}

struct Cli {
    config: PathBuf,
    cache: PathBuf,
    database: String,
}

impl Cli {
    fn new(dir: &Path, database: &str) -> Self {
        let config = dir.join("gecko.toml");
        std::fs::write(
            &config,
            "[typedb]\nendpoint = \"localhost:1729\"\nmode = \"external\"\n\n\
             [extensions]\nenabled = [\"cyber\"]\n\n\
             [semantic_index]\nenabled = true\nembedder = \"stub\"\n",
        )
        .expect("write gecko.toml");
        Self {
            config,
            cache: dir.join("cache"),
            database: database.to_string(),
        }
    }

    async fn gecko(&self, args: &[&str]) -> Output {
        tokio::process::Command::new(env!("CARGO_BIN_EXE_gecko"))
            .env_remove("GECKO_TYPEDB_PASSWORD")
            .current_dir(REPO_ROOT)
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .args(["--database", &self.database])
            .env("GECKO_CACHE_DIR", &self.cache)
            .output()
            .await
            .expect("spawn gecko")
    }

    async fn ok(&self, args: &[&str]) {
        let out = self.gecko(args).await;
        assert!(
            out.status.success(),
            "gecko {args:?} failed\n{}",
            text(&out)
        );
    }

    async fn run(&self, concept_id: &str, run_args: Option<&str>) -> Value {
        let command = RunCommand {
            concept_id: concept_id.to_string(),
            as_human: false,
            args: run_args.map(str::to_string),
        };
        self.start(&command).await
    }

    /// Runs `command` as the README writes it.
    async fn start(&self, command: &RunCommand) -> Value {
        run_output(&self.attempt(command).await)
    }

    /// Runs `command` as the README writes it, whether or not it succeeds.
    async fn attempt(&self, command: &RunCommand) -> Output {
        let mut args = vec!["run", &command.concept_id];
        if command.as_human {
            args.push("--as-human");
        }
        if let Some(run_args) = &command.args {
            args.extend(["--args", run_args]);
        }
        self.gecko(&args).await
    }
}

/// The reasons of the endings of belief `id`, read straight from the graph.
async fn endings(db: &TestDb, id: &str) -> Vec<Value> {
    RouterGraphStore::new(Arc::new(Mutex::new(db.router())))
        .read(
            "given $id: string; \
             match $b isa belief, has concept-id $cid; $cid == $id; \
                   $e isa ending, links (ended: $b); \
             fetch { \"reason\": $e.reason };",
            &["id".to_string()],
            &[GraphValue::from(id)],
        )
        .await
        .expect("read the endings")
}

/// The sorted key names of the reply `value`.
fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap_or_else(|| panic!("an object: {value}"))
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    keys
}

fn ids(report: &Value, field: &str) -> Vec<String> {
    report[field]
        .as_array()
        .unwrap_or_else(|| panic!("{field} is an array: {report}"))
        .iter()
        .map(|v| v.as_str().expect("an id").to_string())
        .collect()
}

fn tactic<'a>(report: &'a Value, attack_id: &str) -> &'a Value {
    report["by_tactic"]
        .as_array()
        .expect("by_tactic")
        .iter()
        .find(|t| t["attack_id"] == attack_id)
        .unwrap_or_else(|| panic!("no tactic {attack_id}: {report}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_readme_walkthrough_runs() {
    let db = TestDb::new("gecko_test_cyber_walkthrough");
    let section = walkthrough_section();
    assert!(
        section.contains("gecko sync-stix enterprise-attack.json --database attack"),
        "the README imports ATT&CK into the attack database"
    );
    assert!(
        section.contains(&format!("gecko sync-sensors {SENSORS} --database attack")),
        "the README syncs {SENSORS}"
    );
    assert!(
        section.contains(&format!("gecko sync {BUNDLE} --database attack")),
        "the README syncs {BUNDLE}"
    );
    assert!(
        section.contains(&format!("gecko sync {PROCEDURES} --database attack")),
        "the README syncs {PROCEDURES}"
    );
    let commands = run_commands(&section);
    let names: Vec<&str> = commands.iter().map(|c| c.concept_id.as_str()).collect();
    assert_eq!(
        names,
        [
            "playbooks/claim_detection",
            "playbooks/claim_detection",
            "playbooks/coverage_report",
            "playbooks/record_verdict",
            "playbooks/detection_precision",
            "playbooks/withdraw_claim",
            "playbooks/withdraw_claim",
            "hunts/scheduled_tasks",
            "hunts/scheduled_tasks",
        ],
        "the walkthrough's gecko run commands"
    );

    let tmp = tempfile::tempdir().expect("tempdir");
    let stix = tmp.path().join("attack.json");
    std::fs::write(&stix, walkthrough::bundle()).expect("write the fixture");
    let cli = Cli::new(tmp.path(), &db.name);
    cli.ok(&["sync-stix", stix.to_str().unwrap()]).await;
    cli.ok(&["sync-sensors", SENSORS]).await;
    cli.ok(&["sync", BUNDLE]).await;
    cli.ok(&["sync", PROCEDURES]).await;

    let report = cli.run("playbooks/coverage_report", None).await;
    assert_eq!(
        ids(&report, "undetected"),
        ["T1053", "T1053.005", "T1059", "T1059.001"],
        "the baseline"
    );

    let powershell = cli.start(&commands[0]).await;
    assert!(powershell["belief_id"].is_string(), "{powershell}");
    assert_eq!(
        keys(&powershell),
        ["belief_id", "logic_id", "procedure", "technique_id"]
    );
    let powershell_belief = powershell["belief_id"].as_str().unwrap().to_string();
    let task = cli.start(&commands[1]).await;
    assert_eq!(
        task["procedure"]["concept_id"], "procedures/schtasks_create",
        "{task}"
    );
    let task_belief = task["belief_id"].as_str().expect("a belief id").to_string();

    let report = cli.start(&commands[2]).await;
    assert_eq!(ids(&report, "undetected"), ["T1053", "T1059"], "{report}");
    assert_eq!(tactic(&report, "TA0002")["live"], 4);
    assert_eq!(tactic(&report, "TA0002")["undetected"], 2);
    assert_eq!(tactic(&report, "TA0003")["live"], 2);
    assert_eq!(tactic(&report, "TA0003")["undetected"], 1);
    assert_eq!(
        ids(&report, "blind"),
        ["detections/scheduled_task_persistence"]
    );
    assert_eq!(ids(&report, "recommended"), ["WinEventLog:Security"]);
    assert_eq!(
        keys(&report),
        ["blind", "by_tactic", "recommended", "undetected"]
    );

    let verdict = cli
        .start(&commands[3].naming("<powershell_belief_id>", &powershell_belief))
        .await;
    assert_eq!(verdict["logic_id"], "detections/encoded_powershell");
    assert_eq!(verdict["verdict"], "true-positive");
    assert_eq!(verdict["assumes"], json!([powershell_belief]));
    assert!(verdict["belief_id"].is_string(), "{verdict}");
    assert_eq!(
        keys(&verdict),
        ["assumes", "belief_id", "logic_id", "verdict"]
    );

    let precision = cli.start(&commands[4]).await;
    assert_eq!(precision["precision"].as_f64(), Some(1.0), "{precision}");
    assert_eq!(precision["true_positives"], 1);
    assert_eq!(precision["false_positives"], 0);
    assert_eq!(
        precision["by_entrenchment"][0]["entrenchment"], "user-stated",
        "the walkthrough's verdict is the analyst's: {precision}"
    );
    assert_eq!(precision["human_verified"]["true_positives"], 1);
    assert_eq!(
        keys(&precision),
        [
            "benign_true",
            "by_entrenchment",
            "false_positives",
            "human_verified",
            "logic_id",
            "not_human_verified",
            "precision",
            "true_positives",
            "window_seconds"
        ]
    );

    let withdrawn = cli
        .start(&commands[5].naming("<scheduled_task_belief_id>", &task_belief))
        .await;
    assert_eq!(withdrawn["id"], json!(task_belief));
    assert_eq!(
        keys(&withdrawn),
        [
            "edge_id",
            "effective_at",
            "id",
            "successor",
            "undermined",
            "undermined_more"
        ]
    );
    assert_eq!(withdrawn["undermined"], json!([]));

    let report = cli.run("playbooks/coverage_report", None).await;
    assert_eq!(
        ids(&report, "undetected"),
        ["T1053", "T1053.005", "T1059"],
        "the withdrawn claim's technique is a gap again"
    );
    assert!(ids(&report, "blind").is_empty(), "{report}");
    assert_eq!(
        endings(&db, &task_belief).await,
        [json!({ "reason": "replaced by a vendor rule" })]
    );

    // Withdrawing the PowerShell claim reports the verdict that rested on it.
    let withdrawn = cli
        .start(&commands[6].naming("<powershell_belief_id>", &powershell_belief))
        .await;
    assert_eq!(withdrawn["id"], json!(powershell_belief));
    assert_eq!(
        withdrawn["undermined"],
        json!([{ "id": verdict["belief_id"], "undermined": "refuted" }])
    );
    let report = cli.run("playbooks/coverage_report", None).await;
    assert_eq!(
        ids(&report, "undetected"),
        ["T1053", "T1053.005", "T1059", "T1059.001"],
        "both claims are withdrawn"
    );

    // No sensor collects the Security log, so a search of it alone shows nothing.
    let refused = cli.attempt(&commands[7]).await;
    assert!(!refused.status.success(), "{}", text(&refused));
    assert!(
        text(&refused).contains("no live sensor there collects WinEventLog:Security"),
        "{}",
        text(&refused)
    );
    let clean = cli.start(&commands[8]).await;
    assert_eq!(keys(&clean), ["belief_id", "sensor_check", "text"]);
    assert_eq!(clean["sensor_check"], "collected", "{clean}");
    let said = clean["text"].as_str().expect("a text");
    let opening = "Not observed: Scheduled task created with schtasks.exe \
                   (procedures/schtasks_create, T1053.005) on Windows, ";
    assert!(said.starts_with(opening), "{said}");
    let gap = "Not searched, though it can show this: WinEventLog:Security.";
    assert!(said.contains(gap), "{said}");
}

/// A synced walkthrough database with one claim on the PowerShell detection.
async fn claimed(db: &TestDb, tmp: &Path) -> Cli {
    let stix = tmp.join("attack.json");
    std::fs::write(&stix, walkthrough::bundle()).expect("write the fixture");
    let cli = Cli::new(tmp, &db.name);
    cli.ok(&["sync-stix", stix.to_str().unwrap()]).await;
    cli.ok(&["sync-sensors", SENSORS]).await;
    cli.ok(&["sync", BUNDLE]).await;
    cli.run(
        "playbooks/claim_detection",
        Some(
            r#"{"logic_id":"detections/encoded_powershell","technique_id":"T1059.001","confidence":0.8}"#,
        ),
    )
    .await;
    cli
}

/// The true positives `detection_precision` counts on the PowerShell detection.
async fn true_positives(cli: &Cli) -> Value {
    cli.run(
        "playbooks/detection_precision",
        Some(r#"{"logic_id":"detections/encoded_powershell","window":86400}"#),
    )
    .await["true_positives"]
        .clone()
}

/// Runs `record_verdict` with `assumes` and returns its raw output.
async fn record_verdict(cli: &Cli, assumes: &str) -> Output {
    let args = format!(
        r#"{{"logic_id":"detections/encoded_powershell","verdict":"true-positive","assumes":{assumes}}}"#
    );
    cli.gecko(&["run", "playbooks/record_verdict", "--args", &args])
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_verdict_refuses_a_bad_assumes_before_recording() {
    let db = TestDb::new("gecko_test_cyber_bad_assumes");
    let tmp = tempfile::tempdir().expect("tempdir");
    let cli = claimed(&db, tmp.path()).await;
    for assumes in [r#"[]"#, r#"["a","a"]"#, r#"[""]"#, r#""x""#, "null", "[1]"] {
        let out = record_verdict(&cli, assumes).await;
        assert!(
            !out.status.success(),
            "assumes {assumes} was accepted\n{}",
            text(&out)
        );
        assert!(
            text(&out).contains("assumes"),
            "assumes {assumes}: the refusal does not name assumes\n{}",
            text(&out)
        );
    }
    assert_eq!(true_positives(&cli).await, 0, "no verdict was recorded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn record_verdict_with_a_missing_assumption_keeps_the_verdict() {
    let db = TestDb::new("gecko_test_cyber_missing_assumption");
    let tmp = tempfile::tempdir().expect("tempdir");
    let cli = claimed(&db, tmp.path()).await;
    let out = record_verdict(&cli, r#"["mem/bel/does-not-exist"]"#).await;
    assert!(!out.status.success(), "{}", text(&out));
    // The failure names the verdict it already recorded, so the caller can act on it.
    let stdout = String::from_utf8_lossy(&out.stdout);
    let recorded = stdout
        .split("verdict ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .filter(|id| id.starts_with("mem/bel/"))
        .unwrap_or_else(|| panic!("the error names no recorded verdict\n{}", text(&out)));
    assert_eq!(
        endings(&db, recorded).await,
        Vec::<Value>::new(),
        "the named id is the verdict that stands"
    );
    assert_eq!(
        true_positives(&cli).await,
        1,
        "the verdict is recorded before mem.restsOn refuses the missing id"
    );
}
