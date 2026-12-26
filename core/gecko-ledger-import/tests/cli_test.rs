//! The commands as an operator runs them, from an old database to a compared new one.

use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Output};

use gecko_extension_api::{DerivationMethod, EpisodeDraft, EpistemicWriter};

mod common;
use common::{at, draft, manual, with_databases};

fn run(args: &[&str]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gecko-ledger-import"));
    command.args(args).env_remove("GECKO_TYPEDB_PASSWORD");
    command.output().expect("run the tool")
}

/// Runs the tool, asserts that it exits with `code`, and returns what it printed.
fn exits(code: i32, args: &[&str]) -> String {
    let Output {
        status,
        stdout,
        stderr,
    } = run(args);
    let printed = [stdout, stderr]
        .map(|out| String::from_utf8(out).unwrap())
        .concat();
    assert_eq!(status.code(), Some(code), "{args:?}: {printed}");
    printed
}

/// catches: an export that writes over another or that others can read, and a comparison that
/// finds a difference and exits as if there were none.
#[tokio::test(flavor = "multi_thread")]
async fn export_import_and_verify_from_the_command_line() {
    with_databases(async |old, new| {
        let w = old.old_writer();
        let ann = manual("ann");
        let seen = EpisodeDraft {
            text: "seen".into(),
            event_time: at("2026-01-05T00:00:00Z"),
            ingest_time: at("2026-01-06T00:00:00Z"),
        };
        let evidence = [w.observe(&ann, seen).await.unwrap()];
        let method = DerivationMethod::HumanAssertion;
        w.assert_belief(&ann, draft("first"), &evidence, method)
            .await
            .unwrap();

        let dir = std::env::temp_dir().join(&old.name);
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("memory.jsonl");
        let file = path.to_str().unwrap();
        let (from, to) = (&*old.name, &*new.name);
        let export = ["export", "--from", from, "--file", file];
        assert!(exits(0, &export).contains("belief: 1"));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let written = std::fs::read(&path).unwrap();
        exits(1, &export);
        assert_eq!(
            std::fs::read(&path).unwrap(),
            written,
            "the file is not written over"
        );

        let import = ["import", "--file", file, "--to", to, "--verify-from", from];
        let printed = exits(0, &import);
        for part in [
            "belief: 1 read, 1 written",
            "gecko index rebuild",
            "0 difference(s)",
        ] {
            assert!(printed.contains(part), "{part}: {printed}");
        }
        assert!(exits(1, &import).contains("already holds memory"));
        w.assert_belief(&ann, draft("second"), &evidence, method)
            .await
            .unwrap();
        let printed = exits(1, &["verify", "--from", from, "--to", to]);
        assert!(printed.contains("in the old database alone"), "{printed}");
        std::fs::remove_dir_all(dir).unwrap();
    })
    .await;
}
