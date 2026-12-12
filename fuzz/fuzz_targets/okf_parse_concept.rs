//! One OKF Markdown file through the concept parser, then the body scanners the
//! bundle parser runs on each concept.

#![no_main]

use std::path::Path;

use gecko_engine::okf::linker::{extract_links, footnote_labels};
use gecko_engine::okf::parser::parse_concept_source;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(Some(concept)) = parse_concept_source(data, Path::new("b/page.md"), Path::new("")) {
        let _ = extract_links(&concept.body, &concept.concept_id);
        let _ = footnote_labels(&concept.body);
    }
});
