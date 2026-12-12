//! A cyber detect call's args as the guest writes them, through the bridge's decoder.
//! An accepted call's args are an object holding only the names its function takes.

#![no_main]

use cyber_gecko::detect::{DETECT_FNS, decode_detect_args, detect_arg_names};
use gecko_engine::sandbox::wasm_executor::decode_guest_args;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let func = DETECT_FNS[sel as usize % DETECT_FNS.len()];
    let Ok(args) = decode_guest_args(rest) else {
        return;
    };
    match decode_detect_args(func, &args) {
        Ok(()) => {
            let accepted = detect_arg_names(func).expect("a detect function");
            let obj = args.as_object().expect("accepted args are an object");
            for key in obj.keys() {
                assert!(accepted.contains(&key.as_str()), "{func} accepted {key:?}");
            }
        }
        Err(e) => assert!(!e.is_empty(), "{func}: empty refusal"),
    }
});
