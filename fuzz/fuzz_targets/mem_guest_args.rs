//! A `mem.*` host call's args as the guest writes them, decoded and then parsed into that
//! function's request for a run of either class. An accepted payload holds only the keys its
//! function takes, and an agent's names no method.

#![no_main]

use gecko_engine::sandbox::mem_host::MemHostFn;
use gecko_engine::sandbox::mem_host::request::{
    Assert, Contest, End, Ingest, Observe, Recall, RestsOn, Withdraw, allowed_keys,
    parse_observations,
};
use gecko_engine::sandbox::wasm_executor::decode_guest_args;
use gecko_extension_api::ledger::ActorClass;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let sel = usize::from(sel);
    let func = MemHostFn::ALL[sel % MemHostFn::ALL.len()];
    let class = if sel / MemHostFn::ALL.len() % 2 == 0 {
        ActorClass::Agent
    } else {
        ActorClass::Human
    };
    let Ok(args) = decode_guest_args(rest) else {
        return;
    };

    let outcome = match func {
        MemHostFn::Observe => Observe::parse(&args).map(drop),
        MemHostFn::Assert => Assert::parse(class, &args).map(drop),
        MemHostFn::End => End::parse(class, &args).map(drop),
        MemHostFn::Withdraw => Withdraw::parse(&args).map(drop),
        MemHostFn::Contest => Contest::parse(&args).map(drop),
        MemHostFn::RestsOn => RestsOn::parse(&args).map(drop),
        MemHostFn::Recall => Recall::parse(&args).map(drop),
        MemHostFn::Observations => parse_observations(&args),
        MemHostFn::Ingest => Ingest::parse(&args).map(drop),
    };
    match outcome {
        Ok(()) => {
            let obj = args.as_object().expect("an accepted payload is an object");
            for key in obj.keys() {
                assert!(
                    allowed_keys(func).contains(&key.as_str()),
                    "{func:?} accepted {key:?}"
                );
            }
            for (list, keys) in [
                ("messages", ["text", "author", "at"]),
                ("candidates", ["text", "from", "confidence"]),
            ] {
                let entries = args.get(list).and_then(|list| list.as_array());
                for key in entries.into_iter().flatten().flat_map(|e| {
                    e.as_object()
                        .expect("an accepted entry is an object")
                        .keys()
                }) {
                    assert!(keys.contains(&key.as_str()), "{list} accepted {key:?}");
                }
            }
            for draft in [Some(&args), args.get("successor")].into_iter().flatten() {
                let method = draft.get("method").filter(|m| !m.is_null());
                assert!(
                    class == ActorClass::Human || method.is_none(),
                    "{func:?} let an agent name a method"
                );
            }
        }
        // The field may be empty: `""` is a key a payload can have.
        Err(e) => assert!(
            !e.message.is_empty(),
            "{func:?}: a refusal without a message: {e:?}"
        ),
    }
});
