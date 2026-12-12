//! A sensor file as the runtime reads it (UTF-8 only), parsed and converted to its OKF
//! bundle: one environment concept plus one concept per sensor, every id distinct.

#![no_main]

use std::collections::HashSet;

use cyber_gecko::sensors::{is_valid_name, parse, to_okf};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(yaml) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(file) = parse(yaml) else {
        return;
    };
    for s in &file.sensors {
        assert!(is_valid_name(&s.name), "{:?}", s.name);
    }
    let bundle = to_okf(&file, "sensors");
    assert_eq!(bundle.concepts.len(), 1 + file.sensors.len());
    let ids: HashSet<&str> = bundle
        .concepts
        .iter()
        .map(|c| c.concept_id.as_str())
        .collect();
    assert_eq!(ids.len(), bundle.concepts.len(), "duplicate concept ids");
});
