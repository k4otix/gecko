//! What a run did, on the record: an observation of each call an extension serviced.

use std::borrow::Cow;
use std::sync::Arc;

use gecko_extension_api::ledger::{CallOutcome, ObservationDraft};
use gecko_extension_api::{GeckoExtension, RunContext};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tracing::warn;

use super::engine::ExtensionCallback;
use super::mem_host::MEM;

/// The longest summary of a call that is kept, in bytes of JSON. A run holds the summaries
/// of up to [`MAX_RUN_OBSERVATIONS`](gecko_extension_api::MAX_RUN_OBSERVATIONS) calls.
pub const MAX_SUMMARY_LEN: usize = 4096;

/// `inner`, holding an observation of each call it serviced in the scratch of the run `ctx`,
/// for a belief of the run to cite. It belongs outside every other callback of the run, so
/// that no extension's own bridge goes unrecorded.
///
/// A call that returned an error is recorded like one that succeeded. One the sandbox refused
/// for its scope never gets here, and a call to [`MEM`] is not recorded: what it did is in the
/// ledger. The digests are of the arguments and the result as JSON text, or of an error's
/// text, as the guest exchanged them with the host; that text itself is not kept. The summary
/// is the extension's own, from [`GeckoExtension::observation_summary`].
pub fn observing_callback(
    ctx: RunContext,
    extensions: Arc<[Box<dyn GeckoExtension>]>,
    inner: ExtensionCallback,
) -> ExtensionCallback {
    Arc::new(move |extension, function, args| {
        if extension == MEM {
            return inner(extension, function, args);
        }
        let args_digest = digest(&args.to_string());
        let result = inner(extension, function, args);
        let (outcome, text) = match &result {
            Ok(reply) => (CallOutcome::Ok, Cow::Owned(reply.to_string())),
            Err(error) => (CallOutcome::Error, Cow::Borrowed(error.as_str())),
        };
        let summary = extensions
            .iter()
            .find(|known| known.name() == extension)
            .map(|known| known.observation_summary(function, result.as_ref().map_err(|e| &**e)))
            .unwrap_or_default();
        ctx.push_observation(ObservationDraft {
            extension: extension.to_string(),
            function: function.to_string(),
            args_digest,
            result_digest: digest(&text),
            result_size: text.len() as u64,
            outcome,
            summary: small(extension, function, summary),
        });
        result
    })
}

/// `summary`, or an empty one in place of one over [`MAX_SUMMARY_LEN`].
fn small(extension: &str, function: &str, summary: Map<String, Value>) -> Value {
    let summary = Value::Object(summary);
    let len = summary.to_string().len();
    if len <= MAX_SUMMARY_LEN {
        return summary;
    }
    warn!(
        extension,
        function, len, "the summary of a call is over {MAX_SUMMARY_LEN} bytes and is left out"
    );
    Value::Object(Map::new())
}

/// `sha256:` and the digest of `text` in hexadecimal.
pub fn digest(text: &str) -> String {
    let hex: String = Sha256::digest(text)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("sha256:{hex}")
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use gecko_extension_api::{ActorId, HostImportDef, ProvenanceSource};
    use serde_json::json;

    use super::*;

    /// An extension that summarizes `sized` with as many bytes as its result says, `counted`
    /// with the result itself, and nothing else.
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
        fn observation_summary(
            &self,
            function: &str,
            result: Result<&Value, &str>,
        ) -> Map<String, Value> {
            let fact = match (function, result) {
                ("sized", Ok(len)) => json!("x".repeat(len.as_u64().unwrap() as usize)),
                ("counted", Ok(reply)) => reply.clone(),
                ("counted", Err(error)) => json!(error),
                _ => return Map::new(),
            };
            Map::from_iter([("n".to_string(), fact)])
        }
    }

    fn ctx() -> RunContext {
        RunContext::new(
            ActorId::new("ada"),
            ProvenanceSource::Manual,
            chrono::Utc::now(),
        )
    }

    /// A callback for `ctx` over an extension that returns `result`.
    fn observed(ctx: &RunContext, result: Result<Value, String>) -> ExtensionCallback {
        let inner: ExtensionCallback = Arc::new(move |_, _, _| result.clone());
        observing_callback(ctx.clone(), Arc::new([Box::new(Probe)]), inner)
    }

    /// catches: a digest of something other than the text exchanged, an error passed off as a
    /// success, an unrecorded failure, or a wrapper that alters the result.
    #[test]
    fn a_call_is_recorded_as_it_was_exchanged() {
        let args = json!({ "b": [1, 2.5], "a": "é" });
        let cases = [
            (
                "probe",
                "counted",
                Ok(json!(7)),
                (CallOutcome::Ok, "7", json!({ "n": 7 })),
            ),
            (
                "probe",
                "counted",
                Err("bé".to_string()),
                (CallOutcome::Error, "bé", json!({ "n": "bé" })),
            ),
            (
                "probe",
                "other",
                Ok(json!({ "k": null })),
                (CallOutcome::Ok, r#"{"k":null}"#, json!({})),
            ),
            (
                "unknown",
                "counted",
                Err("no such extension".to_string()),
                (CallOutcome::Error, "no such extension", json!({})),
            ),
        ];
        for (extension, function, result, (outcome, text, summary)) in cases {
            let ctx = ctx();
            let returned = observed(&ctx, result.clone())(extension, function, args.clone());
            assert_eq!(returned, result, "{extension}.{function}");
            let drafts: Vec<_> = ctx.observations().into_iter().map(|o| o.draft).collect();
            assert_eq!(
                drafts,
                [ObservationDraft {
                    extension: extension.into(),
                    function: function.into(),
                    args_digest: digest(r#"{"a":"é","b":[1,2.5]}"#),
                    result_digest: digest(text),
                    result_size: text.len() as u64,
                    outcome,
                    summary,
                }]
            );
        }
    }

    /// catches: a digest in another form than the one a reader computes with `shasum -a 256`.
    #[test]
    fn a_digest_is_sha256_in_hexadecimal() {
        assert_eq!(
            digest("abc"),
            "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    /// catches: a memory call offered as evidence for a belief, or one kept from the bridge.
    #[test]
    fn a_memory_call_is_not_recorded() {
        let ctx = ctx();
        let served = Arc::new(Mutex::new(Vec::new()));
        let seen = served.clone();
        let inner: ExtensionCallback = Arc::new(move |extension, _, _| {
            seen.lock().unwrap().push(extension.to_string());
            Ok(json!({}))
        });
        let call = observing_callback(ctx.clone(), Arc::new([]), inner);
        call(MEM, "observe", json!({})).unwrap();
        call("x", "f", json!({})).unwrap();
        assert_eq!(*served.lock().unwrap(), [MEM, "x"]);
        let recorded: Vec<_> = ctx
            .observed_calls()
            .into_iter()
            .map(|c| c.extension)
            .collect();
        assert_eq!(recorded, ["x"]);
    }

    /// catches: an extension that fills a run's memory, or a stored summary, with its result.
    #[test]
    fn an_oversized_summary_is_left_out() {
        let overhead = json!({ "n": "" }).to_string().len();
        for (len, kept) in [(MAX_SUMMARY_LEN, true), (MAX_SUMMARY_LEN + 1, false)] {
            let ctx = ctx();
            observed(&ctx, Ok(json!(len - overhead)))("probe", "sized", json!({})).unwrap();
            let summary = &ctx.observations()[0].draft.summary;
            assert_eq!(summary.get("n").is_some(), kept, "{len}: {summary}");
        }
    }
}
