//! The host's side of a playbook's calls to the extension `files`, whose functions are the
//! names of the folders.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use gecko_engine::sandbox::RunControl;
use gecko_engine::sandbox::observe::digest;
use gecko_engine::sandbox::wasm_executor::MAX_REPLY_LEN;
use gecko_extension_api::ledger::{CallOutcome, ObservationDraft};
use gecko_extension_api::{ExtensionCallback, RunContext};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::info;

use crate::patience::{GaveUp, wait_on_folder};

use super::config::Folder;
use super::request::MAX_PATH_LEN;
use super::tree::{Tree, TreeError};

/// The extension name of the folders, as in the scope `files:notes`.
pub(crate) const FILES: &str = "files";

/// The most calls one run makes, each counted whether it was answered or not. It bounds what
/// one run writes to the log.
const MAX_CALLS: u32 = 10_000;

/// What one run may read, fixed when it starts.
pub(crate) struct FilesRun {
    pub(crate) database: String,
    pub(crate) concept_id: String,
    /// The folders a person approved for this program, by name.
    pub(crate) folders: BTreeMap<String, Folder>,
    pub(crate) control: Arc<RunControl>,
    pub(crate) ctx: RunContext,
}

/// What a program asks of a folder. The path is relative to it, and none is the folder itself.
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Call {
    List {
        #[serde(default)]
        path: String,
    },
    Read {
        path: String,
    },
}

/// A folder of the run, opened at the first call that gets an answer.
struct Opened {
    folder: Folder,
    tree: Mutex<Option<Arc<Tree>>>,
}

/// The callback that services every call to [`FILES`] for `run`, and hands every other to
/// `next`. It belongs outside the callback that records calls: a file read is recorded here,
/// and only when it is a fact that a belief may cite.
///
/// A call blocks its worker, which `block_in_place` hands back meanwhile, so the runtime must
/// be a multi-thread one.
pub(crate) fn files_layer(run: FilesRun, next: ExtensionCallback) -> ExtensionCallback {
    let handle = tokio::runtime::Handle::current();
    let calls = AtomicU32::new(0);
    let FilesRun {
        database,
        concept_id,
        folders,
        control,
        ctx,
    } = run;
    let opened = |folder| Opened {
        folder,
        tree: Mutex::default(),
    };
    let folders: BTreeMap<String, Opened> = folders
        .into_iter()
        .map(|(name, folder)| (name, opened(folder)))
        .collect();
    Arc::new(move |extension, function, args| {
        if extension != FILES {
            return next(extension, function, args);
        }
        // The scope gate runs first, so this is a folder approved for the run.
        let opened = folders
            .get(function)
            .ok_or_else(|| format!("there is no folder `{function}` for this run"))?;
        // No deadline: nothing would end the wait.
        let deadline = control
            .deadline()
            .ok_or("the run has no deadline, and a folder needs one")?;
        if calls.fetch_add(1, Ordering::Relaxed) >= MAX_CALLS {
            return Err(format!("a run makes at most {MAX_CALLS} calls for files"));
        }
        let call = Call::deserialize(&args).map_err(|e| format!("not a call for files: {e}"))?;
        let started = Instant::now();
        let answer =
            tokio::task::block_in_place(|| handle.block_on(ask(opened, &call, deadline, &control)));
        let (op, path) = match &call {
            Call::List { path } => ("list", path),
            Call::Read { path } => ("read", path),
        };
        // Neither the path nor the text: this is read by whoever looks after the machine.
        info!(
            database,
            concept_id,
            actor = %ctx.actor,
            run_id = %ctx.run_id,
            folder = function,
            op,
            bytes = answer.as_ref().ok().map(|(_, text)| text.len()),
            outcome = match &answer {
                Ok(_) => "answered",
                Err(NoAnswer::Refused(_)) => "refused",
                Err(NoAnswer::GaveUp(_)) => "no answer",
            },
            duration_ms = started.elapsed().as_millis() as u64,
            "files.call"
        );
        let (reply, text) = answer.map_err(|e| {
            // One that is too long says nothing more by being repeated.
            let path = if path.len() > MAX_PATH_LEN {
                "…"
            } else {
                path
            };
            format!("`{path}` in the folder `{function}`: {e}")
        })?;
        if opened.folder.evidence && matches!(call, Call::Read { .. }) {
            ctx.push_observation(ObservationDraft {
                extension: FILES.to_string(),
                function: function.to_string(),
                args_digest: digest(&args.to_string()),
                result_digest: digest(&text),
                result_size: text.len() as u64,
                outcome: CallOutcome::Ok,
                summary: json!({ "folder": function, "path": path }),
            });
        }
        Ok(reply)
    })
}

/// Why a call has no answer, in words for the program.
#[derive(Debug, thiserror::Error)]
enum NoAnswer {
    #[error(transparent)]
    Refused(#[from] TreeError),
    #[error("no answer: {0}")]
    GaveUp(String),
}

/// Asks `call` of the folder, and waits for the answer, the run's deadline or its cancel,
/// whichever is first. The answer comes with its text.
async fn ask(
    opened: &Opened,
    call: &Call,
    deadline: Instant,
    control: &RunControl,
) -> Result<(Value, String), NoAnswer> {
    let held = || opened.tree.lock().unwrap_or_else(|e| e.into_inner());
    let tree = held().clone();
    let folder = opened.folder.clone();
    let (is_list, path) = match call {
        Call::List { path } => (true, path.clone()),
        Call::Read { path } => (false, path.clone()),
    };
    let work = move || {
        let tree = match tree {
            Some(tree) => tree,
            None => Arc::new(Tree::open(&folder).map_err(|_| TreeError::Unopened)?),
        };
        let reply = if is_list {
            tree.list(&path).map(|level| json!(level))
        } else {
            tree.read(&path).map(|file| json!(file))
        };
        Ok::<_, TreeError>((tree, reply))
    };
    let asked = wait_on_folder(&opened.folder.configured, control, deadline, work).await;
    let (tree, reply) = asked.map_err(|e| {
        NoAnswer::GaveUp(match e {
            GaveUp::NotStarted(why) => why,
            GaveUp::OutOfTime => "the run is out of time".to_string(),
            GaveUp::Cancelled => "the run was cancelled".to_string(),
            GaveUp::Died => "the call ended without one".to_string(),
        })
    })??;
    *held() = Some(tree);
    let reply = reply?;
    let text = reply.to_string();
    // Known here, before it is recorded: the sandbox would refuse it later.
    if text.len() > MAX_REPLY_LEN {
        return Err(TreeError::TooLong("the answer is over 16 MiB once written as JSON").into());
    }
    Ok((reply, text))
}

#[cfg(all(test, unix))]
mod tests {
    use std::fs;
    use std::path::Path;
    use std::time::Duration;

    use gecko_engine::sandbox::engine::FailureKind;

    use super::*;
    use crate::http::layer::tests::{Ran, run_layer};
    use crate::patience::held::Hold;

    /// Runs `code` in the sandbox with the folder `f` at `path`.
    async fn run(
        path: &Path,
        evidence: bool,
        code: &str,
        timeout_ms: u64,
        control: Arc<RunControl>,
    ) -> Ran {
        let folder = Folder {
            name: "f".to_string(),
            description: None,
            configured: path.to_path_buf(),
            path: path.canonicalize().unwrap().to_str().unwrap().to_string(),
            evidence,
            off_limits: vec![],
        };
        let layer = |control, ctx, next| {
            let run = FilesRun {
                database: "db".to_string(),
                concept_id: "p".to_string(),
                folders: BTreeMap::from([("f".to_string(), folder)]),
                control,
                ctx,
            };
            files_layer(run, next)
        };
        run_layer(layer, code, timeout_ms, control).await
    }

    /// `args` sent to the folder `f`: its answer, or the error as text.
    fn call(args: Value) -> String {
        format!(
            "(() => {{ try {{ return gecko.callExtension(\"files\", \"f\", {args}) }} \
             catch (e) {{ return String(e) }} }})()"
        )
    }

    /// catches: a receipt for what the program never got, or that does not say which file; a
    /// file of anybody's words as a tool's fact.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_a_read_of_evidence_is_recorded() {
        let tmp = tempfile::tempdir().unwrap();
        fs::create_dir(tmp.path().join("a")).unwrap();
        fs::write(tmp.path().join("a/x"), "text").unwrap();
        // Each is six bytes of JSON.
        fs::write(tmp.path().join("grows"), "\u{1}".repeat(3 << 20)).unwrap();
        let read = |path: &str| json!({ "op": "read", "path": path });
        for (evidence, args, said, recorded) in [
            (true, read("a/x"), "\"text\":\"text\"", true),
            (false, read("a/x"), "\"text\":\"text\"", false),
            (
                true,
                json!({ "op": "list", "path": "a" }),
                "\"name\":\"x\"",
                false,
            ),
            (true, json!({ "op": "list" }), "\"name\":\"grows\"", false),
            (
                true,
                read("a/none"),
                "`a/none` in the folder `f`: not found",
                false,
            ),
            (true, read("grows"), "too long", false),
        ] {
            let ran = run(
                tmp.path(),
                evidence,
                &call(args.clone()),
                30_000,
                Arc::default(),
            )
            .await;
            let output = ran.result.output.to_string();
            assert!(output.contains(said), "{args}: {:.300}", output);
            let kept = ran.ctx.observations().into_iter().map(|o| o.draft);
            let kept: Vec<Value> = kept
                .inspect(|o| {
                    assert_eq!((o.extension.as_str(), o.function.as_str()), ("files", "f"))
                })
                .map(|o| o.summary)
                .collect();
            let want = json!({ "folder": "f", "path": "a/x" });
            assert_eq!(kept, if recorded { vec![want] } else { vec![] }, "{args}");
        }
    }

    /// catches: a call of another extension kept from it, and one of a folder that the run does
    /// not have passed on to it; a mistake in the arguments that is read as another call.
    #[tokio::test(flavor = "multi_thread")]
    async fn only_files_is_answered_here() {
        let tmp = tempfile::tempdir().unwrap();
        let other = call(json!({ "op": "list" })).replace("\"f\"", "\"g\"");
        let code = format!(
            "[gecko.callExtension(\"x\", \"f\", {{}}), {other}, {}, {}]",
            call(json!({ "op": "write", "path": "x" })),
            call(json!({ "op": "list", "deep": true })),
        );
        let ran = run(tmp.path(), false, &code, 30_000, Arc::default()).await;
        let said = |i: usize| ran.result.output[i].to_string();
        assert_eq!(said(0), "\"next\"", "{:?}", ran.result);
        assert!(said(1).contains("no folder `g`"), "{}", said(1));
        assert!(said(2).contains("write"), "{}", said(2));
        assert!(said(3).contains("deep"), "{}", said(3));
        assert_eq!(ran.passed_on, ["x.f"]);
    }

    /// catches: a drive that is gone holding a run past its timeout or its cancel; one more
    /// thread left behind by the next run.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_folder_that_does_not_answer_holds_no_run() {
        for cancelled in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let hold = Arc::new(Hold::on(tmp.path()));
            let code = call(json!({ "op": "list" }));
            let control = Arc::new(RunControl::default());
            let started = Instant::now();
            // On a task of its own: the run blocks the one it is on.
            let canceller = cancelled.then(|| {
                let (hold, control) = (Arc::clone(&hold), Arc::clone(&control));
                tokio::spawn(async move {
                    while hold.begun() == 0 {
                        assert!(started.elapsed() < Duration::from_secs(20), "never asked");
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    control.request();
                })
            });
            let timeout = if cancelled { 40_000 } else { 1_000 };
            let ran = run(tmp.path(), false, &code, timeout, Arc::clone(&control)).await;
            if let Some(canceller) = canceller {
                canceller.await.unwrap();
            }
            assert!(started.elapsed() < Duration::from_secs(20));
            if cancelled {
                assert!(control.stopped());
            } else {
                assert_eq!(ran.result.failure_kind(), Some(FailureKind::Timeout));
            }
            assert_eq!(hold.begun(), 1);

            let next = run(tmp.path(), false, &code, 30_000, Arc::default()).await;
            let said = next.result.output.to_string();
            assert!(said.contains("has not answered an earlier call"), "{said}");
            assert_eq!(hold.begun(), 1, "not asked again");
        }
    }

    /// catches: a program told that its file is not there, when the folder is what is gone.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_folder_that_cannot_be_opened_is_said_to_be() {
        let tmp = tempfile::tempdir().unwrap();
        let replaced = tmp.path().join("f");
        fs::write(&replaced, "").unwrap();
        let code = call(json!({ "op": "read", "path": "x" }));
        let ran = run(&replaced, false, &code, 30_000, Arc::default()).await;
        let said = ran.result.output.to_string();
        assert!(said.contains("the folder cannot be opened"), "{said}");
    }

    /// catches: a log without a bound, by calls that fail too.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_run_makes_a_limited_number_of_calls() {
        let tmp = tempfile::tempdir().unwrap();
        let code = r#"let n = 0, said = "";
            while (!said.includes("at most")) {
                try { gecko.callExtension("files", "f", { op: "read", path: n % 2 ? "none" : ".." }) }
                catch (e) { said = String(e) }
                if (++n > 10001) break;
            }
            [n, said]"#;
        let ran = run(tmp.path(), false, code, 50_000, Arc::default()).await;
        assert_eq!(ran.result.output[0], MAX_CALLS + 1, "{:?}", ran.result);
        let said = ran.result.output[1].as_str().unwrap();
        assert!(said.contains("at most 10000"), "{said}");
    }
}
