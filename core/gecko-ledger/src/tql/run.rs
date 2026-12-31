//! The run and the actor every batch is written by.

use gecko_extension_api::{GraphWrite, ProvenanceSource, RunContext};

use super::Params;

/// The kind of a run's source, as `run-kind` and `origin-kind` store it.
fn kind(source: &ProvenanceSource) -> &'static str {
    match source {
        ProvenanceSource::ExecutableDoc { .. } => "executable-doc",
        ProvenanceSource::Sync { .. } => "sync",
        ProvenanceSource::Tool { .. } => "tool",
        ProvenanceSource::Manual => "manual",
    }
}

/// The ops every batch starts with, after the head: they make sure of the run and of the
/// actor's node, and add the concept or the tool of this call, and the scopes that were off,
/// to the run.
///
/// A run has one actor, class and kind, stored with it, and at most one concept. A context
/// that gives a stored run another one fails the batch: the first three by the run's key,
/// the concept by its cardinality. Adding a tool or a scope the run already has changes
/// nothing.
pub(crate) fn ensure_ops(ctx: &RunContext) -> Vec<GraphWrite> {
    let run = || Params::default().string("rid", ctx.run_id.to_string());
    let mut ops = vec![
        run()
            .string("actor", ctx.actor.as_str())
            .string("class", ctx.class.as_str())
            .string("kind", kind(&ctx.source))
            .write(
                "put $run isa doc-run, has run-id == $rid, has run-actor == $actor,
                     has actor-class == $class, has run-kind == $kind;",
            ),
        Params::default()
            .string("aid", ctx.actor.as_str())
            .write("put $ag isa agent, has agent-id == $aid;"),
    ];
    match &ctx.source {
        ProvenanceSource::ExecutableDoc { concept_id } => {
            ops.push(run().string("concept", concept_id.as_str()).write(
                "match $run isa doc-run, has run-id == $rid;
                 insert $run has run-concept == $concept;",
            ));
        }
        ProvenanceSource::Tool { name } => {
            ops.push(run().string("tool", name.as_str()).write(
                "match $run isa doc-run, has run-id == $rid;
                 insert $run has run-tool == $tool;",
            ));
        }
        ProvenanceSource::Sync { .. } | ProvenanceSource::Manual => {}
    }
    ops.extend(ctx.revoked_scopes.iter().map(|scope| {
        run().string("scope", scope.as_str()).write(
            "match $run isa doc-run, has run-id == $rid;
             insert $run has run-scope-off == $scope;",
        )
    }));
    ops
}

/// The parameters `$rid`, `$aid` and `$kind` that [`MATCH`] and [`PROVENANCE`] read.
pub(super) fn params(ctx: &RunContext) -> Params {
    Params::default()
        .string("rid", ctx.run_id.to_string())
        .string("aid", ctx.actor.as_str())
        .string("kind", kind(&ctx.source))
}

/// Matches the run `$run` and the actor `$ag` that [`ensure_ops`] made sure of.
pub(super) const MATCH: &str = "match
  $run isa doc-run, has run-id == $rid;
  $ag isa agent, has agent-id == $aid;
";

/// Links a new item `$x` to its run and its owner, visible to `$vis`.
pub(super) const PROVENANCE: &str = "
  source-link (memory: $x, origin: $run), has origin-kind == $kind;
  ownership (owned: $x, owner: $ag), has visibility == $vis;";
