//! The guest's stdout bytes through the result-envelope decoder the run uses. A
//! script error carries a message; an invalid-output refusal quotes at most
//! `MAX_QUOTED_OUTPUT_LEN` bytes of the output, cut on a char boundary.

#![no_main]

use gecko_engine::sandbox::engine::FailureKind;
use gecko_engine::sandbox::wasm_executor::{
    MAX_QUOTED_OUTPUT_LEN, NOT_ENVELOPE_PREFIX, NOT_JSON_PREFIX, decode_guest_output,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Err((kind, msg)) = decode_guest_output(data) else {
        return;
    };
    match kind {
        FailureKind::Script => assert!(!msg.trim().is_empty(), "blank script error"),
        FailureKind::InvalidOutput => {
            if msg == "guest wrote no output" {
                return;
            }
            let quote = msg
                .strip_prefix(NOT_JSON_PREFIX)
                .or_else(|| msg.strip_prefix(NOT_ENVELOPE_PREFIX))
                .unwrap_or_else(|| panic!("unexpected refusal {msg:?}"));
            let quote = quote.strip_suffix('…').unwrap_or(quote);
            assert!(
                quote.len() <= MAX_QUOTED_OUTPUT_LEN,
                "{} bytes quoted",
                quote.len()
            );
            let text = String::from_utf8_lossy(data);
            assert!(
                text.trim().starts_with(quote),
                "quote is not the output's start"
            );
        }
        other => panic!("unexpected failure kind {other:?}: {msg}"),
    }
});
