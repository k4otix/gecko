//! `gecko doctor`'s `index` check against live TypeDB (`localhost:1729`): a database
//! whose beliefs need `gecko index rebuild`, or that holds the memory of an earlier
//! version, is named, and one without memory is left out. The server may hold
//! other databases, so each test asserts only on its own throwaway database.

mod common;

use common::*;
use gecko_runtime::doctor::{self, CheckResult, DoctorCheck, DoctorOpts, Status};
use gecko_runtime::{BeliefDraft, Method, RebuildOpts, Surface};

async fn index_check() -> CheckResult {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("gecko.toml");
    std::fs::write(
        &path,
        "[semantic_index]\nenabled = true\nembedder = \"stub\"\n",
    )
    .unwrap();
    let report = doctor::run(&DoctorOpts {
        config_path: path,
        conn: conn(LIVE),
        only: Some(DoctorCheck::Index),
    })
    .await;
    report.checks.into_iter().next().expect("the index check")
}

/// The index check's entry for `database`, or `None` when it names none.
fn entry(check: &CheckResult, database: &str) -> Option<String> {
    let prefix = format!("{database}: ");
    check
        .detail
        .split("; ")
        .find(|part| part.starts_with(&prefix))
        .map(str::to_string)
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_guides_a_database_without_embeddings_to_a_rebuild() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_doctor_idx").await;
    let name = db.name();
    let s = db.mem_session(Surface::Cli);
    for text in ["port 22 is open", "the web tier is healthy"] {
        assert(&s, text, &[]).await;
    }
    let check = index_check().await;
    assert_eq!(check.status, Status::Warn, "{}", check.detail);
    let line = entry(&check, name).expect("it is named");
    assert!(line.contains("missing 2"), "{line}");
    assert!(
        line.contains(&format!("gecko index rebuild --database {name}")),
        "{line}"
    );

    let rebuilt = runtime(Some("stub"))
        .database(name)
        .rebuild_embeddings(RebuildOpts::default())
        .await
        .expect("rebuild");
    assert_eq!(rebuilt.status.missing, 2, "{rebuilt:?}");
    let check = index_check().await;
    assert_eq!(entry(&check, name), None, "{}", check.detail);
}

/// catches: a database whose memory nothing reads passed over in silence, or one sent to a
/// rebuild or a schema-init that refuses it.
#[tokio::test(flavor = "multi_thread")]
async fn doctor_sends_a_database_of_the_earlier_memory_to_the_import() {
    let (name, _cleanup) = earlier_memory("gecko_doctor_earlier").await;
    let check = index_check().await;
    assert_eq!(check.status, Status::Warn, "{}", check.detail);
    let line = entry(&check, &name).unwrap_or_else(|| panic!("not named: {}", check.detail));
    assert!(line.contains("gecko-ledger-import"), "{line}");
    assert!(!line.contains("index rebuild"), "{line}");
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_index_skips_a_database_without_the_belief_schema() {
    let name = unique("gecko_doctor_nobelief");
    let _cleanup = Cleanup(name.clone());
    shared()
        .router(&name)
        .ensure_database()
        .await
        .expect("database");
    let check = index_check().await;
    assert_eq!(entry(&check, &name), None, "{}", check.detail);
    assert!(!check.detail.contains(&name), "{}", check.detail);
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_index_only_notes_embeddings_a_rebuild_would_prune() {
    let (db, _cleanup) = fresh(&runtime(Some("stub")), "gecko_doctor_stale").await;
    let name = db.name();
    let at = |s: &str| Some(s.parse().expect("timestamp"));
    let closed = BeliefDraft {
        valid_from: at("2020-01-01T00:00:00Z"),
        valid_to: at("2021-01-01T00:00:00Z"),
        ..draft(
            "a window that has closed",
            &[],
            Some(Method::HumanAssertion),
        )
    };
    let s = db.mem_session(Surface::Cli);
    written(s.assert(assert_opts(closed)).await.expect("assert"));

    let check = index_check().await;
    let line = entry(&check, name).unwrap_or_else(|| {
        panic!(
            "the prunable count is noted: {} {:?}",
            check.detail, check.status
        )
    });
    assert!(line.contains("1 prunable embeddings"), "{line}");
    assert!(!line.contains("missing"), "{line}");
    assert!(
        line.contains(&format!("gecko index rebuild --database {name}")),
        "{line}"
    );
    db.rebuild_embeddings(RebuildOpts::default())
        .await
        .expect("rebuild");
    let check = index_check().await;
    assert_eq!(entry(&check, name), None, "{}", check.detail);
}
