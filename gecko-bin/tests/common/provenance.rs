//! What a raw-seeded memory item needs to commit. Included with
//! `#[path = "common/provenance.rs"] mod provenance;`.
//!
//! The schema requires of every memory item a stamp, one owner and a source, and of every
//! belief a text, a method and the start of its window. [`seed_provenance`] matches the whole
//! database, not only the items the open transaction inserted, and gives each item what it
//! lacks: [`SEED_TIME`], a `private` ownership by [`SEED_AGENT`], and a source-link to
//! [`SEED_RUN`].

use gecko_extension_api::{GraphValue, GraphWrite};

/// The agent that owns every raw-seeded memory item.
pub const SEED_AGENT: &str = "seed-agent";

/// The run every raw-seeded memory item is sourced from.
pub const SEED_RUN: &str = "seed-run";

/// The stamp of a raw-seeded item, and the start of a raw-seeded belief's window.
pub const SEED_TIME: &str = "2026-01-01T00:00:00";

/// Writes that complete every memory item in the database. Run them in the transaction that
/// inserts the raw items, before its commit.
pub fn seed_provenance() -> Vec<GraphWrite> {
    let time = || GraphValue::Datetime(seed_time());
    vec![
        GraphWrite::single(
            "given $aid: string; put $ag isa agent, has agent-id == $aid;",
            vec!["aid".into()],
            vec![GraphValue::from(SEED_AGENT)],
        ),
        GraphWrite::single(
            "given $rid: string, $aid: string, $class: string, $kind: string; \
             put $run isa doc-run, has run-id == $rid, has run-actor == $aid, \
                 has actor-class == $class, has run-kind == $kind;",
            vec!["rid".into(), "aid".into(), "class".into(), "kind".into()],
            [SEED_RUN, SEED_AGENT, "agent", "test-seed"]
                .map(GraphValue::from)
                .to_vec(),
        ),
        GraphWrite::single(
            "given $aid: string, $vis: string; \
             match $ag isa agent, has agent-id $a; $a == $aid; \
                   $m isa memory-item; \
                   not { $o isa ownership, links (owned: $m); }; \
             insert ownership (owned: $m, owner: $ag), has visibility == $vis;",
            vec!["aid".into(), "vis".into()],
            vec![GraphValue::from(SEED_AGENT), GraphValue::from("private")],
        ),
        GraphWrite::single(
            "given $rid: string, $kind: string; \
             match $run isa doc-run, has run-id $r; $r == $rid; \
                   $m isa memory-item; \
                   not { $l isa source-link, links (memory: $m); }; \
             insert source-link (memory: $m, origin: $run), has origin-kind == $kind;",
            vec!["rid".into(), "kind".into()],
            vec![GraphValue::from(SEED_RUN), GraphValue::from("test-seed")],
        ),
        default("memory-item", "created-at", "datetime", time()),
        default("belief", "valid-from", "datetime", time()),
        default("belief", "title", "string", GraphValue::from("a seed")),
        default(
            "belief",
            "method",
            "string",
            GraphValue::from("llm-synthesis"),
        ),
    ]
}

/// [`SEED_TIME`] as a datetime.
fn seed_time() -> gecko_extension_api::DateTime {
    chrono::NaiveDateTime::parse_from_str(SEED_TIME, "%Y-%m-%dT%H:%M:%S")
        .expect("SEED_TIME is a datetime")
        .and_utc()
}

/// A write giving every `kind` that lacks `attr` the value `value` of type `ty`.
fn default(kind: &str, attr: &str, ty: &str, value: GraphValue) -> GraphWrite {
    GraphWrite::single(
        format!(
            "given $v: {ty}; \
             match $m isa {kind}; not {{ $m has {attr} $x; }}; \
             insert $m has {attr} == $v;"
        ),
        vec!["v".into()],
        vec![value],
    )
}
