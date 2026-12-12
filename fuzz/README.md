# Fuzzing the untrusted parsers

A cargo-fuzz crate, outside the root workspace (`exclude = ["fuzz"]`) and outside
per-push CI. It needs the nightly toolchain and `cargo install cargo-fuzz --locked`.

```bash
just fuzz <target> [secs]   # one target, 60 s by default
just fuzz-all [secs]        # every target, 600 s each by default
```

Each run reads the committed seeds in `seeds/<target>/` and writes the inputs it finds
to `corpus/<target>/` (git-ignored), with `-rss_limit_mb=2048 -seed=1`. The bar for a
release of N39's verification is 10 minutes per target with no crash, leak or OOM.

| Target | Feeds | Asserts |
|---|---|---|
| `okf_parse_concept` | one file to `gecko_engine::okf::parser::parse_concept_source` as `b/page.md`; a concept's body to `extract_links` and `footnote_labels` | no panic |
| `okf_resolve_path` | one value to `okf::linker::resolve_path` from `b`, `a/b` and `a/b/c` | no panic; no result starts with `/`; a non-empty result has no `""`, `.` or `..` segment; no result holds a NUL |
| `stix_to_okf` | one STIX bundle (lossy UTF-8) to `cyber_gecko::stix::to_okf` | no panic |
| `hnsw_snapshot` | snapshot bytes to `HnswIndex::replay_snapshot_bytes(_, "fuzz-model", 4, 1 MiB)` | no panic |

The sources are fixed and valid for `okf_resolve_path` because `resolve_path` copies a
source's directory segments unchecked, trusting `file_to_concept_id`.

## Seeds

- `okf_parse_concept`: copies of `sample-bundle/**/*.md` and `core/gecko-engine/tests/okf_v02/*.md`.
- `okf_resolve_path`: the values of `resolve_path_fixed_cases` plus one absolute path.
- `stix_to_okf`: bundles in the shape of the `stix` module's `detection_bundle` test
  helper, and one with an indicator and an SCO.
- `hnsw_snapshot`: 0-, 1- and 5-entry snapshots for `("fuzz-model", 4)`, written once by
  `HnswIndex::open` with `upsert`/`remove`.

## A crash

libFuzzer writes the input to `artifacts/<target>/`. Reproduce it with
`cargo +nightly fuzz run <target> artifacts/<target>/<file>`, then add a unit test in the
owning crate that feeds those bytes to the same entry point and fails, fix the code, and
copy the input into `seeds/<target>/`.

## Dependencies

`Cargo.lock` here is outside `cargo audit`, `cargo deny` and Dependabot, which cover the
root only. Run `cargo update` in this directory before a dispatch run.

## Runs

`just fuzz-all 600` on 2026-12-12 (Apple silicon, local): every target ran 601 s with
no crash, leak or OOM.

| Target | Executions | exec/s | Coverage | Corpus entries | Peak RSS |
|---|---|---|---|---|---|
| `okf_parse_concept` | 3,722,639 | 6,194 | 10,557 | 7,879 | 648 MB |
| `okf_resolve_path` | 5,586,477 | 9,295 | 227 | 257 | 737 MB |
| `stix_to_okf` | 15,479,480 | 25,756 | 2,214 | 1,965 | 655 MB |
| `hnsw_snapshot` | 18,102,285 | 30,120 | 3,699 | 2,854 | 432 MB |
