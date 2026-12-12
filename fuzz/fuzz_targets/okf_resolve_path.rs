//! A link or path value resolved from concepts at three depths. A resolved path never
//! starts at `/`, a non-empty one has no empty, `.` or `..` segment, and none holds a NUL.

#![no_main]

use gecko_engine::okf::linker::resolve_path;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let value = String::from_utf8_lossy(data);
    for source in ["b", "a/b", "a/b/c"] {
        if let Some(p) = resolve_path(&value, source) {
            assert!(!p.starts_with('/'), "{value:?} from {source}: {p:?}");
            if !p.is_empty() {
                for segment in p.split('/') {
                    assert!(
                        !matches!(segment, "" | "." | ".."),
                        "{value:?} from {source}: {p:?}"
                    );
                }
            }
            assert!(!p.contains('\0'), "{value:?} from {source}: {p:?}");
        }
    }
});
