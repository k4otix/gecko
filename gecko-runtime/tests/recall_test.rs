//! `Database::recall` against live TypeDB (`localhost:1729`): present-state and
//! temporal recall, a recall seeing another runtime's write, and the errors a
//! recall gives. Each test uses a throwaway database; the real `gecko` database is
//! never reached.

mod common;

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use common::*;
use gecko_runtime::{Database, ErrorCode, RecallOpts, RecallRanking, RunOpts, Surface, Tier};
use serde_json::{Map, json};

/// An OKF bundle under `dir` with one playbook asserting a belief from `gecko.args.text`.
fn bundle(dir: &Path) -> PathBuf {
    let okf = dir.join("okf");
    std::fs::create_dir_all(okf.join("playbooks")).unwrap();
    std::fs::write(okf.join("bundle.json"), r#"{"name":"recall-rig"}"#).unwrap();
    std::fs::write(
        okf.join("playbooks/assert.md"),
        "---\ntype: playbook\ntitle: assert\nengine: quickjs\nscopes: [mem:assert]\n---\n\n\
         # assert\n\n```javascript\nconst b = mem.assert(gecko.args.text, []); ({ id: b.id })\n```\n",
    )
    .unwrap();
    okf
}

/// Asserts a belief with `text` through the playbook.
async fn believe(db: &Database, text: &str) {
    let mut args = Map::new();
    args.insert("text".into(), json!(text));
    let run = db
        .run_playbook(
            "playbooks/assert",
            RunOpts::cli(false).with_args(Some(args)),
        )
        .await
        .expect("run");
    assert!(run.execution.success(), "{run:?}");
}

fn present(text: &str) -> RecallOpts {
    RecallOpts {
        text: Some(text.to_string()),
        as_of: None,
        known_at: None,
        max_chunks: NonZeroUsize::new(10),
        min_tier: None,
        edge_kind: None,
        exclude_contested: false,
        source: tool("recall"),
    }
}

fn texts(outcome: &gecko_runtime::RecallOutcome) -> Vec<String> {
    outcome.chunks.iter().map(|c| c.text.clone()).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_present_recall_finds_a_belief() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_present");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(Some("stub")).database(&name);
    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    believe(&db, "the sky is blue").await;

    let outcome = db
        .recall(Surface::Http, present("sky"))
        .await
        .expect("recall");
    assert_eq!(texts(&outcome), vec!["the sky is blue".to_string()]);
    assert_eq!(outcome.ranking, RecallRanking::Similarity);
    assert_eq!(outcome.database, name);
}

/// Regression test: a present-state recall assembles no extension, so a bad
/// `[extensions] enabled` does not break it.
#[tokio::test(flavor = "multi_thread")]
async fn a_present_recall_ignores_a_bad_extension_selection() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_badext");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(Some("stub")).database(&name);
    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    believe(&db, "the sky is blue").await;

    let mut cfg = config(Some("stub"));
    cfg.extensions.enabled = vec!["no-such".into()];
    let bad = runtime_of(cfg).database(&name);
    let outcome = bad
        .recall(Surface::Http, present("sky"))
        .await
        .expect("recall");
    assert_eq!(texts(&outcome), vec!["the sky is blue".to_string()]);
}

/// Without semantic recall a present-state recall returns beliefs that share nothing
/// with its text too, and says that it did not rank by similarity.
#[tokio::test(flavor = "multi_thread")]
async fn a_recall_without_semantic_recall_says_it_ranked_by_salience() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_salience");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(None).database(&name);
    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    believe(&db, "the sky is blue").await;

    let outcome = db
        .recall(Surface::Http, present("unrelated words"))
        .await
        .expect("recall");
    assert_eq!(outcome.ranking, RecallRanking::Salience);
    assert_eq!(texts(&outcome), vec!["the sky is blue".to_string()]);
}

/// catches: identifiers read from another text than the ledger matches, lost on the way out, or
/// claimed for a temporal recall, which looks for none.
#[tokio::test(flavor = "multi_thread")]
async fn a_recall_says_which_identifiers_it_looked_for_and_found() {
    for embedder in [Some("stub"), None] {
        let (db, _cleanup) = fresh(&runtime(embedder), "gecko_recall_names").await;
        let s = db.mem_session(Surface::Http);
        assert(&s, "REP44 is blocked", &[]).await;
        let text = "is REP44 or CVE-2031-1234 known";
        let outcome = db
            .recall(Surface::Http, present(text))
            .await
            .expect("recall");
        assert_eq!(outcome.identifiers, ["REP44", "CVE-2031-1234"]);
        assert_eq!(outcome.chunks.len(), 1, "{outcome:?}");
        assert_eq!(outcome.chunks[0].matched_identifiers, ["REP44"]);

        let past = RecallOpts {
            as_of: Some(chrono::Utc::now()),
            ..present(text)
        };
        let outcome = db.recall(Surface::Http, past).await.expect("recall");
        assert_eq!(outcome.chunks.len(), 1, "{outcome:?}");
        assert!(outcome.identifiers.is_empty(), "{outcome:?}");
        assert!(outcome.chunks[0].matched_identifiers.is_empty());
    }
}

/// A recall with only `known_at` is temporal: what was believed then about then.
#[tokio::test(flavor = "multi_thread")]
async fn a_known_at_recall_is_temporal() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_known");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(None).database(&name);
    db.sync_okf(&bundle(tmp.path())).await.expect("sync");
    let before = chrono::Utc::now();
    believe(&db, "the sky is blue").await;

    let opts = |at| RecallOpts {
        text: None,
        known_at: Some(at),
        ..present("")
    };
    let then = db
        .recall(Surface::Http, opts(before))
        .await
        .expect("recall");
    assert_eq!(then.ranking, RecallRanking::Time);
    assert!(then.chunks.is_empty(), "{:?}", texts(&then));
    let now = db
        .recall(Surface::Http, opts(chrono::Utc::now()))
        .await
        .expect("recall");
    assert_eq!(texts(&now), vec!["the sky is blue".to_string()]);
}

/// catches: a look at the past that writes when no session asked for it, or one that a
/// session's later beliefs cannot be linked to, and a run named for a recall it does not hold.
#[tokio::test(flavor = "multi_thread")]
async fn a_temporal_recall_is_recorded_only_in_a_session() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_recall_trace").await;
    let s = db.mem_session(Surface::Http);
    let said = assert(&s, "the sky is blue", &[]).await;
    let past = || RecallOpts {
        text: None,
        as_of: Some(chrono::Utc::now()),
        ..present("")
    };
    let trace = async || {
        let mut trace = Vec::new();
        for label in ["agent", "doc-run", "retrieval-event", "surfaced"] {
            trace.push(rows(&db, &format!("match $x isa {label};")).await);
        }
        trace
    };
    let before = trace().await;
    for surface in [Surface::Cli, Surface::Http] {
        let outcome = db.recall(surface, past()).await.expect("recall");
        assert_eq!(outcome.chunks[0].id, said, "{surface:?}");
        assert_eq!(outcome.run_id, None, "{surface:?}");
    }
    let empty = RecallOpts {
        as_of: Some(chrono::DateTime::UNIX_EPOCH),
        ..past()
    };
    assert_eq!(s.recall(empty).await.expect("recall").run_id, None);
    assert_eq!(trace().await, before);

    let outcome = s.recall(past()).await.expect("recall");
    assert_eq!(outcome.run_id, Some(s.run_id().to_string()));
    let [agents, runs, retrievals, surfaced] = before[..] else {
        panic!("{before:?}");
    };
    let recorded = vec![agents, runs, retrievals + 1, surfaced + 1];
    assert_eq!(trace().await, recorded);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_temporal_recall_builds_no_embedder() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_temporal");
    let _cleanup = Cleanup(name.clone());
    runtime(None)
        .database(&name)
        .sync_okf(&bundle(tmp.path()))
        .await
        .expect("sync");
    believe(&runtime(None).database(&name), "the sea is wide").await;

    let db = runtime(Some("no-such")).database(&name);
    let outcome = db
        .recall(
            Surface::Http,
            RecallOpts {
                text: Some(String::new()),
                as_of: Some(chrono::Utc::now()),
                ..present("")
            },
        )
        .await
        .expect("a temporal recall never builds the embedder");
    assert_eq!(outcome.ranking, RecallRanking::Time);
    assert_eq!(texts(&outcome), vec!["the sea is wide".to_string()]);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unusable_embedder_fails_a_present_recall() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_noemb");
    let _cleanup = Cleanup(name.clone());
    runtime(None)
        .database(&name)
        .sync_okf(&bundle(tmp.path()))
        .await
        .expect("sync");
    let db = runtime(Some("no-such")).database(&name);
    let err = db.recall(Surface::Http, present("sky")).await.unwrap_err();
    assert_eq!(err.to_envelope().code, ErrorCode::ConfigError, "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_database_fails_as_query_does() {
    let name = unique("gecko_recall_missing");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(None).database(&name);
    let recalled = db.recall(Surface::Http, present("sky")).await.unwrap_err();
    let queried = db
        .query("match $x isa entity;", gecko_runtime::QueryOpts::default())
        .await
        .unwrap_err();
    assert_eq!(
        recalled.to_envelope().code,
        queried.to_envelope().code,
        "{recalled:?} / {queried:?}"
    );
}

/// A runtime's recall sees a belief another runtime committed, with no restart.
#[tokio::test(flavor = "multi_thread")]
async fn a_recall_sees_a_write_from_another_runtime() {
    let tmp = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_other");
    let _cleanup = Cleanup(name.clone());
    let holder = runtime(Some("stub")).database(&name);
    holder.sync_okf(&bundle(tmp.path())).await.expect("sync");
    believe(&holder, "the sky is blue").await;
    let first = holder
        .recall(Surface::Http, present("grass"))
        .await
        .expect("recall");
    assert_eq!(texts(&first), vec!["the sky is blue".to_string()]);

    let other = runtime(Some("stub")).database(&name);
    believe(&other, "the grass is green").await;

    let again = holder
        .recall(Surface::Http, present("grass"))
        .await
        .expect("recall");
    assert!(
        texts(&again).contains(&"the grass is green".to_string()),
        "{:?}",
        texts(&again)
    );
}

/// Regression test: a model that was never fetched fails a present-state recall
/// with an error that names the fix, never a fallback. Needs the candle embedder:
/// `cargo nextest run -p gecko-runtime --features real-embedder --test recall_test`.
#[cfg(feature = "real-embedder")]
#[tokio::test(flavor = "multi_thread")]
async fn an_unfetched_model_fails_a_present_recall() {
    let tmp = tempfile::tempdir().unwrap();
    let empty_models = tempfile::tempdir().unwrap();
    let name = unique("gecko_recall_nomodel");
    let _cleanup = Cleanup(name.clone());
    let setup = runtime(None).database(&name);
    setup.sync_okf(&bundle(tmp.path())).await.expect("sync");
    believe(&setup, "the sky is blue").await;

    let mut cfg = config(Some("candle"));
    cfg.semantic_index.model_path = Some(empty_models.path().display().to_string());
    let db = runtime_of(cfg).database(&name);
    let err = db.recall(Surface::Http, present("sky")).await.unwrap_err();
    let env = err.to_envelope();
    assert_eq!(env.code, ErrorCode::StorageError, "{}", env.message);
    assert!(
        env.message.contains("gecko model fetch"),
        "{:?}: {}",
        env.code,
        env.message
    );
}

/// catches: a filter dropped on its way to the ledger, or a ceiling that is not held.
#[tokio::test(flavor = "multi_thread")]
async fn a_recall_filters_and_holds_its_ceiling() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_recall_filters").await;
    let s = db.mem_session(Surface::Http);
    let said = assert(&s, "a person said so", &[]).await;
    let guess = Some(gecko_runtime::Method::LlmSynthesis);
    let guessed = assert_by(&s, "a model thinks so", &[], guess).await;
    let ids = async |opts: RecallOpts| {
        let outcome = s.recall(opts).await.expect("recall");
        let mut ids: Vec<_> = outcome.chunks.into_iter().map(|c| c.id).collect();
        ids.sort();
        ids
    };
    let mut both = vec![said.clone(), guessed.clone()];
    both.sort();
    assert_eq!(ids(present("so")).await, both);
    let stated = RecallOpts {
        min_tier: Some(Tier::ToolDerived),
        ..present("so")
    };
    assert_eq!(ids(stated).await, vec![said.clone()]);
    let other = assert(&s, "nobody said so", &[]).await;
    contest(&s, &said, &other).await;
    let uncontested = RecallOpts {
        exclude_contested: true,
        ..present("so")
    };
    assert_eq!(ids(uncontested).await, vec![guessed]);

    let many = RecallOpts {
        max_chunks: NonZeroUsize::new(gecko_runtime::MAX_RECALL_CHUNKS + 1),
        ..present("so")
    };
    assert_eq!(
        refused_field(s.recall(many).await.unwrap_err()),
        "max_chunks"
    );
    let own = RecallOpts {
        edge_kind: Some("rests-on".into()),
        ..present("so")
    };
    assert_eq!(refused_field(s.recall(own).await.unwrap_err()), "edge_kind");
}
