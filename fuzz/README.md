# Fuzzing the untrusted parsers

A cargo-fuzz crate, outside the root workspace (`exclude = ["fuzz"]`) and outside
per-push CI. It needs the nightly toolchain and `cargo install cargo-fuzz --locked`.

```bash
just fuzz <target> [secs]   # one target, 60 s by default
just fuzz-all [secs]        # every target `cargo fuzz list` names, 600 s each by default
```

Each run reads the committed seeds in `seeds/<target>/` and writes the inputs it finds
to `corpus/<target>/` (git-ignored), with `-rss_limit_mb=2048 -seed=1`, and passes
`dicts/<target>.dict` when that file exists. The bar is 10 minutes per target with no
crash, leak or OOM.

| Target | Feeds | Asserts |
|---|---|---|
| `okf_parse_concept` | one file to `gecko_engine::okf::parser::parse_concept_source` as `b/page.md`; a concept's body to `extract_links` and `footnote_labels` | no panic |
| `okf_resolve_path` | one value to `okf::linker::resolve_path` from `b`, `a/b` and `a/b/c` | no panic; no result starts with `/`; a non-empty result has no `""`, `.` or `..` segment; no result holds a NUL |
| `stix_to_okf` | one STIX bundle (lossy UTF-8) to `cyber_gecko::stix::to_okf` | no panic |
| `mem_guest_args` | byte 0 picks a `MemHostFn` and the class of the run; the rest to `wasm_executor::decode_guest_args`, then that function's request `parse` | an accepted payload is an object holding only `allowed_keys(func)`; an agent's names no `method`; a refusal has a message |
| `cyber_guest_args` | byte 0 picks one of `detect::DETECT_FNS`; the rest to `decode_guest_args`, then `detect::decode_detect_args` | accepted args are an object holding only `detect_arg_names(func)`; a refusal has a message |
| `sensor_file` | UTF-8 bytes to `cyber_gecko::sensors::parse`, then `to_okf(_, "sensors")` | every sensor name is valid; `1 + sensors` concepts, with distinct ids |
| `intel_file` | one STIX file (lossy UTF-8) to `cyber_gecko::intel::convert::convert`, then `import_writes` | records and mentions are within their limits; every statement and mention is between records that are there; text of the file in `left_out` and `unread_markings` is cut; every row has a value for each variable |
| `guest_output` | stdout bytes to `wasm_executor::decode_guest_output` | a script error has a non-blank message; an invalid-output refusal quotes at most `MAX_QUOTED_OUTPUT_LEN` bytes, which start the trimmed output |

The sources are fixed and valid for `okf_resolve_path` because `resolve_path` copies a
source's directory segments unchecked, trusting `file_to_concept_id`.

## Seeds

- `okf_parse_concept`: copies of `sample-bundle/**/*.md` and `core/gecko-engine/tests/okf_v02/*.md`.
- `okf_resolve_path`: the values of `resolve_path_fixed_cases` plus one absolute path.
- `stix_to_okf`: bundles in the shape of the `stix` module's `detection_bundle` test
  helper, and one with an indicator and an SCO.
- `mem_guest_args`: one payload per `mem.*` function that takes one, in the shapes of
  `mem_host`'s tests, plus one that names what the host stamps. Byte 0 is the raw
  `MemHostFn::ALL` index (`\x00`–`\x08`) for an agent's run, and that plus 9 for a
  human's.
- `cyber_guest_args`: one call per detect function, in the shapes of
  `gecko-bin/tests/cyber_detect_test.rs` and the sample playbooks, plus a misspelt
  `visiblity`. Byte 0 is the raw `DETECT_FNS` index (`\x00`–`\x05`).
- `sensor_file`: the sensor files of `gecko-bin/tests/cyber_sensors_sync_test.rs`, and one
  using a YAML anchor.
- `intel_file`: the seeds of `stix_to_okf`, and a report with an author, a marking, labels
  and a relationship whose target the file does not hold.
- `guest_output`: the envelopes of `wasm_executor.rs`'s `read_guest_output` tests, and
  1,027 bytes of invalid UTF-8 with an `é` across the 1024-byte quote cut.

## Dictionaries

`dicts/<target>.dict`, in libFuzzer syntax: one quoted token per line, with `\"`, `\\`
and `\xNN` escapes. They hold the key names and enum values each decoder accepts
(`mem_guest_args`, `cyber_guest_args`), the sensor file's field names and YAML anchor
syntax (`sensor_file`), and the envelope openings (`guest_output`). The other targets
have none.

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
| `okf_parse_concept` | 3,730,504 | 6,207 | 11,286 | 8,283 | 698 MB |
| `okf_resolve_path` | 5,710,828 | 9,502 | 231 | 263 | 613 MB |
| `stix_to_okf` | 11,148,209 | 18,549 | 2,309 | 2,127 | 712 MB |
| `mem_guest_args` | 6,291,774 | 10,468 | 2,382 | 1,581 | 873 MB |
| `cyber_guest_args` | 6,081,943 | 10,119 | 1,696 | 1,643 | 910 MB |
| `sensor_file` | 12,302,456 | 20,469 | 4,290 | 4,172 | 702 MB |
| `guest_output` | 5,969,334 | 9,932 | 1,182 | 1,454 | 732 MB |
