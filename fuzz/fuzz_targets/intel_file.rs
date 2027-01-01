//! A STIX file as the runtime reads an intelligence source (invalid UTF-8 replaced),
//! converted, and turned into the rows that a sync writes.

#![no_main]

use std::collections::BTreeSet;

use cyber_gecko::intel::convert::convert;
use cyber_gecko::intel::write::import_writes;
use cyber_gecko::intel::{MAX_MENTIONS, MAX_NEXT, MAX_OBJECTS};
use libfuzzer_sys::fuzz_target;

/// The most characters of a file's text in a key of `left_out`, with what precedes it, and
/// in an entry of `unread_markings`.
const MAX_SHOWN: usize = 100;
/// The most keys of `left_out`: a hundred, and `(others)` for each thing that is counted.
const MAX_COUNTS: usize = 110;

fuzz_target!(|data: &[u8]| {
    let Ok(content) = convert(&String::from_utf8_lossy(data)) else {
        return;
    };
    let records = &content.records;
    assert!(records.len() <= MAX_OBJECTS && content.mentions.len() <= MAX_MENTIONS);
    for s in content.statements.values() {
        assert!(records.contains_key(&s.subject) && records.contains_key(&s.object));
    }
    for (naming, named) in &content.mentions {
        assert!(records.contains_key(naming) && records.contains_key(named));
    }
    assert!(content.next.len() <= MAX_NEXT);
    for (before, after, _) in &content.next {
        assert!(records.contains_key(before) && records.contains_key(after));
    }
    assert!(content.left_out.len() <= MAX_COUNTS, "{}", content.left_out.len());
    let shown: BTreeSet<&String> = content
        .left_out
        .keys()
        .chain(&content.unread_markings)
        .collect();
    for text in shown {
        assert!(text.chars().count() <= MAX_SHOWN, "{text:?}");
    }
    for write in import_writes("f", &content) {
        for row in &write.rows {
            assert_eq!(row.len(), write.vars.len(), "{}", write.query);
        }
    }
});
