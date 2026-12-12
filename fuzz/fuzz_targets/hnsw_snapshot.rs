//! Semantic-index snapshot bytes through the warm-start reader and replay.

#![no_main]

use gecko_semantic_index::HnswIndex;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = HnswIndex::replay_snapshot_bytes(data, "fuzz-model", 4, 1 << 20);
});
