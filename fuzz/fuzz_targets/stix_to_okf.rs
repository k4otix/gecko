//! A STIX bundle through the conversion `cyber/sync-stix` runs on uploaded JSON.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = cyber_gecko::stix::to_okf(&String::from_utf8_lossy(data));
});
