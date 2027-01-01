//! `gecko --json` through the real binary: the single JSON document on stdout.
//!
//! The serviceless tests need no TypeDB server; every one that names a server points
//! it at the unreachable `127.0.0.1:1`, so none can reach a real one. The live tests
//! run against `localhost:1729` in uniquely named throwaway databases that delete
//! themselves; none names the `gecko` database.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use gecko_engine::sandbox::engine::FailureKind;
use gecko_runtime::{
    DatabasesOutcome, DropOutcome, ErrorCode, ErrorEnvelope, InitOutcome, QueryOutcome,
    QueryPayload, RunOutcome, SchemaInitOutcome, StatusOutcome, SyncCheckOutcome, SyncOkfOutcome,
};
use serde_json::Value;

// The shared helpers serve many test binaries; this one uses a few of them.
#[allow(dead_code)]
mod common;
use common::TestDb;
#[cfg(feature = "cyber")]
#[allow(dead_code)]
#[path = "common/attack.rs"]
mod attack;
#[cfg(feature = "cyber")]
#[allow(dead_code)]
#[path = "common/stix_objects.rs"]
mod stix_objects;

/// The address nothing listens on.
const UNREACHABLE: &str = "127.0.0.1:1";

const ORCHESTRATED: &str = "[typedb]\nmode = \"orchestrated\"\n";
const EXTERNAL: &str = "[typedb]\nmode = \"external\"\n";

fn gecko(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gecko"))
        .env_remove("GECKO_TYPEDB_PASSWORD")
        .args(args)
        .output()
        .expect("failed to run gecko binary")
}

fn write_config(dir: &Path, body: &str) -> String {
    let path = dir.join("gecko.toml");
    std::fs::write(&path, body).unwrap();
    path.to_str().unwrap().to_string()
}

/// The envelope of a `{"error": ...}` document on stdout; asserts exit code 1.
fn error_envelope(out: &Output) -> ErrorEnvelope {
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let doc: Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("stdout is not one JSON document ({e}): {out:?}"));
    serde_json::from_value(doc["error"].clone()).expect("an `error` envelope")
}

#[test]
fn cli_json_drop_reserved_database_is_refused_without_a_server() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), ORCHESTRATED);
    let out = gecko(&[
        "--json",
        "--address",
        UNREACHABLE,
        "--config",
        &config,
        "drop",
        "gecko",
    ]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::ReservedDatabase);
    assert_eq!(envelope.field.as_deref(), Some("database"));
    assert!(!envelope.message.contains("gecko up"), "{envelope:?}");
}

#[test]
fn cli_json_unreachable_server_carries_the_up_hint_only_when_orchestrated() {
    let dir = tempfile::tempdir().unwrap();
    for (body, hint) in [(ORCHESTRATED, true), (EXTERNAL, false)] {
        let config = write_config(dir.path(), body);
        let out = gecko(&[
            "--json",
            "--address",
            UNREACHABLE,
            "--config",
            &config,
            "databases",
        ]);
        let envelope = error_envelope(&out);
        assert_eq!(envelope.code, ErrorCode::TypedbUnreachable, "{body}");
        assert_eq!(envelope.message.contains("gecko up"), hint, "{envelope:?}");
    }
}

#[test]
fn cli_json_model_fetch_failure_is_one_error_document_with_no_progress_text() {
    let dir = tempfile::tempdir().unwrap();
    let staged = dir.path().join("staged");
    // Nothing listens on port 1, so the first download fails after the fetch has
    // announced itself.
    let config = write_config(
        dir.path(),
        "[semantic_index]\nmodel_id = \"tiny-model@rev1\"\nmodel_source = \"http://127.0.0.1:1\"\n",
    );
    let out = gecko(&[
        "--json",
        "--config",
        &config,
        "model",
        "fetch",
        "--path",
        staged.to_str().unwrap(),
    ]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::IoError, "{envelope:?}");
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cli_json_init_creates_then_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("gecko.toml");
    let config_arg = config.to_str().unwrap();

    let first = gecko(&["init", "--json", "--config", config_arg]);
    assert!(first.status.success(), "{first:?}");
    let outcome: InitOutcome = serde_json::from_slice(&first.stdout).unwrap();
    assert!(outcome.created);
    assert_eq!(outcome.path, config);

    let second = gecko(&["--json", "--config", config_arg, "init"]);
    assert!(second.status.success(), "{second:?}");
    let outcome: InitOutcome = serde_json::from_slice(&second.stdout).unwrap();
    assert!(!outcome.created);
}

#[test]
fn cli_json_doctor_both_flag_positions_and_quiet_precedence() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), EXTERNAL);

    let positions: [&[&str]; 2] = [
        &["doctor", "--check", "config", "--json"],
        &["--json", "doctor", "--check", "config"],
    ];
    for tail in positions {
        let mut args = vec!["--config", config.as_str()];
        args.extend_from_slice(tail);
        let out = gecko(&args);
        assert!(out.status.success(), "{out:?}");
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["ok"], true, "{tail:?}");
        assert!(report["checks"].is_array(), "{tail:?}");
    }

    let out = gecko(&[
        "--config", &config, "doctor", "--check", "config", "--quiet", "--json",
    ]);
    assert!(out.status.success(), "{out:?}");
    assert!(out.stdout.is_empty(), "--quiet wins over --json");
}

#[test]
fn cli_json_invalid_run_args_emits_error_envelope() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), EXTERNAL);
    let out = gecko(&[
        "--json",
        "--config",
        &config,
        "run",
        "playbooks/x",
        "--args",
        "[]",
    ]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::InvalidInput);
    assert_eq!(envelope.field.as_deref(), Some("args"));
}

/// A zero limit is refused by the argument parser, before any config or server.
#[test]
fn query_refuses_a_zero_limit() {
    let out = gecko(&["query", "match $x isa thing;", "--limit", "0"]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("--limit"), "{stderr}");
    assert!(stderr.contains("non-zero"), "{stderr}");
}

/// `up` and `down` manage no server outside orchestrated mode: each prints one
/// document saying whose job the server is, and reaches for nothing.
#[test]
fn cli_json_up_and_down_outside_orchestrated_mode_report_who_manages_the_server() {
    let dir = tempfile::tempdir().unwrap();
    for mode in ["external", "compose"] {
        let config = write_config(
            dir.path(),
            &format!("[typedb]\nmode = \"{mode}\"\nendpoint = \"{UNREACHABLE}\"\n"),
        );
        for command in ["up", "down"] {
            let out = gecko(&["--json", "--config", &config, command]);
            assert_eq!(out.status.code(), Some(0), "{mode} {command}: {out:?}");
            let doc: Value = serde_json::from_slice(&out.stdout)
                .unwrap_or_else(|e| panic!("{mode} {command}: not one JSON document ({e})"));
            assert_eq!(doc["mode"], mode, "{doc}");
            assert_eq!(doc["address"], UNREACHABLE, "{doc}");
            assert_eq!(doc["outcome"], "external_managed", "{doc}");
            assert!(
                doc["guidance"].as_str().is_some_and(|g| g.contains(mode)),
                "{doc}"
            );
        }
    }
}

/// A model that is already staged is a cache hit: one document, no download.
#[test]
fn cli_json_model_fetch_of_a_staged_model_is_a_cache_hit() {
    let dir = tempfile::tempdir().unwrap();
    let staged = dir.path().join("staged");
    std::fs::create_dir(&staged).unwrap();
    for file in ["config.json", "tokenizer.json", "model.safetensors"] {
        std::fs::write(staged.join(file), b"x").unwrap();
    }
    // Nothing listens on port 1, so a download attempt would fail the command.
    let config = write_config(
        dir.path(),
        "[semantic_index]\nmodel_id = \"tiny-model@rev1\"\nmodel_source = \"http://127.0.0.1:1\"\n",
    );
    let out = gecko(&[
        "--json",
        "--config",
        &config,
        "model",
        "fetch",
        "--path",
        staged.to_str().unwrap(),
    ]);
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let doc: Value = serde_json::from_slice(&out.stdout).expect("one JSON document");
    assert_eq!(doc["outcome"], "cache_hit", "{doc}");
    assert_eq!(doc["model_id"], "tiny-model@rev1", "{doc}");
    assert_eq!(doc["files"], serde_json::json!([]), "{doc}");
    assert!(
        out.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `sync-sensors` has no bundle to name its database, so one without `--database`
/// is refused before the file is read or a server reached.
#[cfg(feature = "cyber")]
#[test]
fn cli_json_sync_sensors_without_a_database_is_invalid_input() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        &format!("[typedb]\nendpoint = \"{UNREACHABLE}\"\n[extensions]\nenabled = [\"cyber\"]\n"),
    );
    let absent = dir.path().join("absent.json");
    let out = gecko(&[
        "--json",
        "--config",
        &config,
        "sync-sensors",
        absent.to_str().unwrap(),
    ]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
    assert_eq!(envelope.field.as_deref(), Some("database"), "{envelope:?}");
}

/// catches: a command that falls back to the database named `gecko`.
#[cfg(feature = "cyber")]
#[test]
fn cli_json_intel_without_a_database_is_invalid_input() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(
        dir.path(),
        &format!("[typedb]\nendpoint = \"{UNREACHABLE}\"\n[extensions]\nenabled = [\"cyber\"]\n"),
    );
    for command in [
        &["sync-intel", "absent.json", "--source", "a"][..],
        &["intel-sources"],
        &["remove-intel", "a"],
    ] {
        let args = [&["--json", "--config", &config], command].concat();
        let envelope = error_envelope(&gecko(&args));
        assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
        assert_eq!(envelope.field.as_deref(), Some("database"), "{envelope:?}");
        assert!(envelope.message.contains(command[0]), "{envelope:?}");
    }
}

#[test]
fn cli_json_blank_actor_in_config_emits_config_error() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path(), "[identity]\nactor = \"   \"\n");
    let out = gecko(&["--json", "--config", &config, "status"]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::ConfigError);
    assert_eq!(envelope.field.as_deref(), Some("identity.actor"));
}

// ---------------------------------------------------------------------------
// Live TypeDB
// ---------------------------------------------------------------------------

/// The sample bundle at the repository root.
const SAMPLE_BUNDLE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../sample-bundle");

/// A playbook whose script throws.
const FAILING_PLAYBOOK: &str = "---\ntype: playbook\ntitle: Always fails\nengine: quickjs\n---\n\n\
     # Always fails\n\n```javascript\nthrow new Error(\"boom\");\n```\n";

/// A working directory for one live test: a config against the live server with the
/// stub-embedder semantic index on, and its own cache.
struct Rig {
    tmp: tempfile::TempDir,
    config: PathBuf,
}

impl Rig {
    /// A rig whose config enables `extensions` (a TOML array).
    fn new(extensions: &str) -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let config = tmp.path().join("gecko.toml");
        std::fs::write(
            &config,
            format!(
                "[typedb]\nendpoint = \"localhost:1729\"\nmode = \"external\"\n\n\
                 [extensions]\nenabled = {extensions}\n\n\
                 [semantic_index]\nenabled = true\nembedder = \"stub\"\n"
            ),
        )
        .unwrap();
        Rig { tmp, config }
    }

    /// Runs the binary against `config` and the rig's cache.
    fn gecko(&self, config: &Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_gecko"))
            .env_remove("GECKO_TYPEDB_PASSWORD")
            .arg("--config")
            .arg(config)
            .args(args)
            .env("GECKO_CACHE_DIR", self.tmp.path().join("cache"))
            .output()
            .expect("failed to run gecko binary")
    }

    /// Runs `gecko --json --database <db> <args>`.
    fn json(&self, db: &str, args: &[&str]) -> Output {
        let mut all = vec!["--json", "--database", db];
        all.extend_from_slice(args);
        self.gecko(&self.config, &all)
    }

    /// Like [`Rig::json`], asserting success and parsing the whole of stdout as the
    /// one document it must be.
    fn ok<T: serde::de::DeserializeOwned>(&self, db: &str, args: &[&str]) -> T {
        let out = self.json(db, args);
        assert!(out.status.success(), "gecko {args:?} failed: {out:?}");
        parse_whole(&out, args)
    }
}

/// Parses the whole of stdout as one JSON value, so any stray text fails.
fn parse_whole<T: serde::de::DeserializeOwned>(out: &Output, what: impl std::fmt::Debug) -> T {
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{what:?}: stdout is not one JSON document ({e}): {out:?}"))
}

/// The number of `---` row terminators in human-mode query output.
fn human_rows(out: &Output) -> usize {
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| *l == "---")
        .count()
}

/// catches: `--check` parsed and then ignored, which syncs; a warning printed twice; a refusal
/// that exits as a success.
#[test]
fn cli_sync_check_tells_and_writes_nothing() {
    let db = TestDb::new("gecko_test_cli_sync_check");
    let rig = Rig::new("[]");
    let name = db.name.as_str();
    let bundle = rig.tmp.path().join("checked");
    std::fs::create_dir_all(&bundle).unwrap();
    let write = |file: &str, text: &str| std::fs::write(bundle.join(file), text).unwrap();
    write("bundle.json", "{\"name\": \"checked\"}");
    write(
        "a.md",
        "---\ntype: Note\ntitle: A\nstale_after: soon\n---\n\nA note.\n",
    );
    let path = bundle.to_str().unwrap();
    let _: SchemaInitOutcome = rig.ok(name, &["schema-init"]);

    for _ in 0..2 {
        let told: SyncCheckOutcome = rig.ok(name, &["sync", path, "--check"]);
        assert_eq!(told.added.len(), 1, "{told:?}");
        assert_eq!(told.added[0].id, "a");
    }
    let args = ["--database", name, "sync", path, "--check"];
    let out = rig.gecko(&rig.config, &args);
    assert!(out.status.success(), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(said.matches("'stale_after'").count(), 1, "{said}");
    assert!(said.contains("  and add 1:\n    a\n"), "{said}");
    assert!(said.ends_with("Nothing was written.\n"), "{said}");

    let _: SyncOkfOutcome = rig.ok(name, &["sync", path]);
    write("bundle.json", "{\"name\": \"another\"}");
    let refused = error_envelope(&rig.json(name, &["sync", path, "--check"]));
    assert_eq!(refused.code, ErrorCode::ConceptIdCollision);
}

/// A run of a deprecated, superseded, stale playbook carries `lifecycle` in its
/// `--json` outcome and warns on stderr in human mode; a stable one carries none.
#[test]
fn cli_json_run_carries_lifecycle() {
    let db = TestDb::new("gecko_test_cli_lifecycle");
    let rig = Rig::new("[]");
    let name = db.name.as_str();
    let bundle = rig.tmp.path().join("life");
    std::fs::create_dir_all(bundle.join("playbooks")).unwrap();
    std::fs::write(bundle.join("bundle.json"), "{\"name\": \"life\"}").unwrap();
    let playbook = |extra: &str| {
        format!(
            "---\ntype: playbook\ntitle: t\nengine: quickjs\n{extra}---\n\n# t\n\n\
             ```javascript\n1\n```\n"
        )
    };
    std::fs::write(
        bundle.join("playbooks/old.md"),
        playbook("status: deprecated\nsuperseded_by: new.md\nstale_after: 2000-01-01T00:00:00Z\n"),
    )
    .unwrap();
    std::fs::write(bundle.join("playbooks/new.md"), playbook("")).unwrap();
    let _: SchemaInitOutcome = rig.ok(name, &["schema-init"]);
    let _: SyncOkfOutcome = rig.ok(name, &["sync", bundle.to_str().unwrap()]);

    let old: Value = rig.ok(name, &["run", "playbooks/old"]);
    assert_eq!(old["lifecycle"]["okf_status"], "deprecated", "{old}");
    assert_eq!(
        old["lifecycle"]["superseded_by"],
        serde_json::json!(["playbooks/new"])
    );
    assert_eq!(old["lifecycle"]["is_stale"], true);
    let parsed: RunOutcome = serde_json::from_value(old).unwrap();
    assert!(parsed.lifecycle.is_some());
    let new: Value = rig.ok(name, &["run", "playbooks/new"]);
    assert!(new.get("lifecycle").is_none(), "{new}");

    let human = rig.gecko(&rig.config, &["--database", name, "run", "playbooks/old"]);
    assert!(human.status.success(), "{human:?}");
    let stderr = String::from_utf8_lossy(&human.stderr);
    assert!(
        stderr.contains("warning: playbooks/old is deprecated; replaced by playbooks/new"),
        "{stderr}"
    );
}

/// Regression test: every `--json` command of a database's lifecycle prints one
/// JSON document of its outcome shape, a playbook that fails prints its full
/// outcome and exits 1, the run's actor is the configured one and is recorded on
/// the `agent` it wrote, bad credentials are `TYPEDB_AUTH_FAILED`, and an unbounded
/// human `query` prints every row.
#[test]
fn cli_json_full_lifecycle_roundtrip() {
    let db = TestDb::new("gecko_test_cli_json");
    let rig = Rig::new("[]");
    let name = db.name.as_str();

    let init: SchemaInitOutcome = rig.ok(name, &["schema-init"]);
    assert_eq!(init.database, name);

    let synced: SyncOkfOutcome = rig.ok(name, &["sync", SAMPLE_BUNDLE]);
    assert_eq!(synced.database, name);
    assert_eq!(synced.bundle_name, "gecko-sample");
    assert!(synced.concepts_found >= 3, "{synced:?}");

    let status: StatusOutcome = rig.ok(name, &["status"]);
    assert_eq!(status.database, name);
    assert!(status.bundles.iter().any(|b| b.name == "gecko-sample"));

    let databases: DatabasesOutcome = rig.ok(name, &["databases"]);
    assert!(
        databases.databases.iter().any(|d| d == name),
        "{databases:?}"
    );

    // Documents, truncated at the limit.
    let docs: QueryOutcome = rig.ok(
        name,
        &[
            "query",
            "match $c isa concept; fetch { \"id\": $c.concept-id };",
            "--limit",
            "1",
        ],
    );
    assert_eq!(docs.database, name);
    assert!(docs.truncated);
    match docs.payload {
        QueryPayload::Documents { documents } => assert_eq!(documents.len(), 1),
        other => panic!("expected documents: {other:?}"),
    }

    // Rows carry structured concepts.
    let rows: Value = rig.ok(
        name,
        &[
            "query",
            "match $c isa concept, has concept-id $id; select $c, $id;",
            "--limit",
            "2",
        ],
    );
    assert_eq!(rows["kind"], "rows", "{rows}");
    assert_eq!(rows["truncated"], true);
    let rows = rows["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row["c"]["kind"], "entity", "{row}");
        assert!(row["c"]["iid"].is_string(), "{row}");
        assert_eq!(row["id"]["kind"], "attribute", "{row}");
        assert_eq!(row["id"]["type"], "concept-id", "{row}");
        assert!(row["id"]["value"].is_string(), "{row}");
    }

    // A playbook run is an outcome, not an error document.
    let hello = rig.json(name, &["run", "playbooks/hello_js"]);
    assert!(hello.status.success(), "{hello:?}");
    let doc: Value = parse_whole(&hello, "run hello_js");
    assert!(doc.get("error").is_none(), "{doc}");
    let outcome: RunOutcome = serde_json::from_value(doc).unwrap();
    assert_eq!(outcome.actor, "system");
    assert_eq!(outcome.database, name);
    assert!(outcome.execution.success(), "{outcome:?}");
    assert!(outcome.execution.failure().is_none());

    // A configured actor is the run's actor and the `agent` it writes.
    let actor_config = rig.tmp.path().join("actor.toml");
    let base = std::fs::read_to_string(&rig.config).unwrap();
    std::fs::write(
        &actor_config,
        format!("{base}\n[identity]\nactor = \"human:eddie\"\n"),
    )
    .unwrap();
    let demo = rig.gecko(
        &actor_config,
        &[
            "--json",
            "--database",
            name,
            "run",
            "playbooks/mem_recall_demo",
        ],
    );
    assert!(demo.status.success(), "{demo:?}");
    let demo: RunOutcome = parse_whole(&demo, "run mem_recall_demo");
    assert_eq!(demo.actor, "human:eddie");
    assert!(demo.execution.success(), "{demo:?}");
    let agents: Value = rig.ok(
        name,
        &["query", "match $a isa agent, has agent-id $id; select $id;"],
    );
    let ids: Vec<&Value> = agents["rows"]
        .as_array()
        .expect("rows")
        .iter()
        .map(|r| &r["id"]["value"])
        .collect();
    assert!(ids.contains(&&Value::from("human:eddie")), "{ids:?}");

    // A playbook that ran and failed prints its full outcome and exits 1.
    let bundle = rig.tmp.path().join("failing");
    std::fs::create_dir_all(bundle.join("playbooks")).unwrap();
    std::fs::write(bundle.join("bundle.json"), "{\"name\": \"failing\"}").unwrap();
    std::fs::write(bundle.join("playbooks/boom.md"), FAILING_PLAYBOOK).unwrap();
    let _: SyncOkfOutcome = rig.ok(name, &["sync", bundle.to_str().unwrap()]);
    let failed = rig.json(name, &["run", "playbooks/boom"]);
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    let doc: Value = parse_whole(&failed, "run boom");
    assert!(doc.get("error").is_none(), "{doc}");
    let outcome: RunOutcome = serde_json::from_value(doc).unwrap();
    assert!(!outcome.execution.success());
    let failure = outcome.execution.failure().expect("a failure");
    assert_eq!(failure.kind, FailureKind::Script);

    // Human mode: an unbounded query prints every row, not just the first.
    let query = "match $c isa concept, has concept-id $id; select $id;";
    let all = human_rows(&rig.gecko(&rig.config, &["--database", name, "query", query]));
    let one = human_rows(&rig.gecko(
        &rig.config,
        &["--database", name, "query", query, "--limit", "1"],
    ));
    assert_eq!(one, 1);
    assert!(all > one, "an unbounded query prints every row: {all}");

    // Bad credentials, read-only: no database is touched.
    let denied = rig.gecko(
        &rig.config,
        &["--json", "--password", "not-the-password", "databases"],
    );
    let envelope = error_envelope(&denied);
    assert_eq!(envelope.code, ErrorCode::TypedbAuthFailed, "{envelope:?}");
    assert!(!envelope.message.contains("gecko up"), "{envelope:?}");

    // The same wrong password, from the environment instead of the flag.
    let with_env_password = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_gecko"))
            .arg("--config")
            .arg(&rig.config)
            .args(args)
            .env("GECKO_CACHE_DIR", rig.tmp.path().join("cache"))
            .env("GECKO_TYPEDB_PASSWORD", "not-the-password")
            .output()
            .expect("failed to run gecko binary")
    };
    let envelope = error_envelope(&with_env_password(&["--json", "databases"]));
    assert_eq!(envelope.code, ErrorCode::TypedbAuthFailed, "{envelope:?}");

    // The flag wins over the environment.
    let listed = with_env_password(&["--json", "--password", "password", "databases"]);
    let databases: DatabasesOutcome = parse_whole(&listed, "databases with the flag");
    assert!(databases.databases.iter().any(|d| d == name));

    let dropped: DropOutcome = rig.ok(name, &["drop", name]);
    assert_eq!(dropped.database, name);
    let databases: DatabasesOutcome = rig.ok(name, &["databases"]);
    assert!(!databases.databases.iter().any(|d| d == name));
}

/// Regression test: `sync-stix` and `sync-sensors` print their outcome under
/// `--json`, and `sync-sensors` against an absent database is `DATABASE_NOT_FOUND`.
#[cfg(feature = "cyber")]
#[test]
fn cli_json_sync_stix_and_sensors_roundtrip() {
    use gecko_runtime::{SyncSensorsOutcome, SyncStixOutcome};

    let db = TestDb::new("gecko_test_cli_json_cyber");
    let absent = TestDb::new("gecko_test_cli_json_absent");
    let rig = Rig::new("[\"cyber\"]");
    let name = db.name.as_str();

    let stix = rig.tmp.path().join("attack.json");
    std::fs::write(&stix, attack::fixture_json()).unwrap();
    let outcome: SyncStixOutcome = rig.ok(name, &["sync-stix", stix.to_str().unwrap()]);
    assert_eq!(outcome.database, name);
    assert!(outcome.concepts_found > 0, "{outcome:?}");

    let sensors = rig.tmp.path().join("sensors.yaml");
    std::fs::write(
        &sensors,
        "platforms: [Windows]\nsensors:\n  - name: edr\n    platforms: [Windows]\n    \
         components: [Process Creation]\n",
    )
    .unwrap();
    let outcome: SyncSensorsOutcome = rig.ok(name, &["sync-sensors", sensors.to_str().unwrap()]);
    assert_eq!(outcome.database, name);
    assert_eq!(outcome.sensors_found, 1);

    let out = rig.json(&absent.name, &["sync-sensors", sensors.to_str().unwrap()]);
    let envelope = error_envelope(&out);
    assert_eq!(envelope.code, ErrorCode::DatabaseNotFound, "{envelope:?}");

    let dropped: DropOutcome = rig.ok(name, &["drop", name]);
    assert_eq!(dropped.database, name);
}

/// catches: an intel command that prints text, or another command's outcome, under `--json`.
#[cfg(feature = "cyber")]
#[test]
fn cli_json_intel_round_trip() {
    use gecko_runtime::{
        IntelSourcesOutcome, RemoveIntelOutcome, SyncIntelOutcome, SyncStixOutcome,
    };

    let db = TestDb::new("gecko_test_cli_json_intel");
    let rig = Rig::new("[\"cyber\"]");
    let name = db.name.as_str();
    let write = |file: &str, text: String| {
        let path = rig.tmp.path().join(file);
        std::fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_string()
    };
    let stix = write("attack.json", attack::fixture_json().to_string());
    let _: SyncStixOutcome = rig.ok(name, &["sync-stix", &stix]);

    let report = "report--99000000-0000-4000-8000-000000000001";
    let object = serde_json::json!({ "type": "report", "id": report, "name": "Winter" });
    let bundle = serde_json::json!({ "type": "bundle", "objects": [object] });
    let file = write("report.json", bundle.to_string());
    let loaded: SyncIntelOutcome = rig.ok(name, &["sync-intel", &file, "--source", "winter"]);
    let counts = (loaded.source.as_str(), loaded.records);
    assert_eq!((loaded.database.as_str(), counts), (name, ("winter", 1)));

    let listed: IntelSourcesOutcome = rig.ok(name, &["intel-sources"]);
    let names: Vec<&str> = listed.sources.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["winter"]);
    let removed: RemoveIntelOutcome = rig.ok(name, &["remove-intel", "winter"]);
    assert_eq!(
        (removed.source.as_str(), removed.retired),
        ("winter", false)
    );
    let listed: IntelSourcesOutcome = rig.ok(name, &["intel-sources"]);
    assert_eq!(listed.sources, []);
}
