//! A `mem.*` host call's args as the guest writes them: decoded, stamped with the run's
//! context, then parsed by that function's decoder. The stamp is always the host's,
//! and an accepted payload holds only the keys its function takes.

#![no_main]

use gecko_engine::sandbox::mem_host::{
    HOST_STAMPED_TIME_KEYS, MemHostFn, RESERVED_PROVENANCE_KEYS, allowed_keys, bind_mem_call,
    parse_contest, parse_derive, parse_recall, parse_remember, parse_rests_on, parse_retract,
    parse_supersede,
};
use gecko_engine::sandbox::wasm_executor::decode_guest_args;
use gecko_extension_api::{ActorId, ConceptId, DateTime, ProvenanceSource, RunContext};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&sel, rest)) = data.split_first() else {
        return;
    };
    let all = MemHostFn::all();
    let func = all[sel as usize % all.len()];
    let Ok(args) = decode_guest_args(rest) else {
        return;
    };
    let ctx = RunContext::new(
        ActorId::new("fuzz"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new("fuzz/doc"),
        },
        DateTime::default(),
    );
    let call = bind_mem_call(&ctx, func, args);
    assert_eq!(call.run_id, ctx.run_id);
    assert_eq!(call.actor, ctx.actor);
    assert_eq!(call.source, ctx.source);
    assert_eq!(call.occurred_at, ctx.occurred_at);
    if let Some(obj) = call.payload.as_object() {
        for key in RESERVED_PROVENANCE_KEYS {
            assert!(!obj.contains_key(key), "{key} survived the stamp");
        }
    }

    let p = &call.payload;
    let outcome = match func {
        MemHostFn::Remember => parse_remember(p).map(drop),
        MemHostFn::Recall => parse_recall(p).map(drop),
        MemHostFn::Derive => parse_derive(p).map(drop),
        MemHostFn::Supersede => parse_supersede(p).map(drop),
        MemHostFn::Contest => parse_contest(p).map(drop),
        MemHostFn::Retract => parse_retract(p).map(drop),
        MemHostFn::RestsOn => parse_rests_on(p).map(drop),
    };
    match outcome {
        Ok(()) => {
            let obj = p.as_object().expect("an accepted payload is an object");
            let allowed = allowed_keys(func);
            for key in obj.keys() {
                assert!(allowed.contains(&key.as_str()), "{func:?} accepted {key:?}");
                assert!(!HOST_STAMPED_TIME_KEYS.contains(&key.as_str()));
            }
        }
        Err(e) => assert!(
            !e.message.is_empty(),
            "{func:?}: empty refusal on {:?}",
            e.field
        ),
    }
});
