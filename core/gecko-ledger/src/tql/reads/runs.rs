//! Runs: for each section of a run page, the clause that finds what the run wrote and the
//! reader may see (SPEC 5.13), and the reads built on it.

use gecko_extension_api::ActorId;

use super::observations::may_read;
use super::shows_every_item;
use crate::tql::{Params, Read, visible_to_actor};

/// One section of a run page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Section {
    Beliefs,
    Episodes,
    Observations,
    Contradictions,
    RestsOn,
    Ended,
    Withdrawals,
    Retrievals,
}

/// A fetch entry that lists the withdrawal of the edge `$e`, if it has one.
const WITHDRAWAL: &str = "\"withdrawal\": [
    match $z isa withdrawal, links (withdrawn: $e); fetch { \"at\": $z.created-at };
  ]";

impl Section {
    pub(crate) const ALL: [Section; 8] = [
        Section::Beliefs,
        Section::Episodes,
        Section::Observations,
        Section::Contradictions,
        Section::RestsOn,
        Section::Ended,
        Section::Withdrawals,
        Section::Retrievals,
    ];

    /// Match lines over the run bound as `$run` that bind `$k`, the key of one item the
    /// actor in parameter `$aid` may see: an item's id, or an edge's. An edge is `$e`.
    fn matches(self) -> String {
        match self {
            Section::Beliefs => format!(
                "source-link (memory: $x, origin: $run); $x isa belief, has concept-id $k;
  {}",
                visible_to_actor("$x", "x")
            ),
            // `isa!`: an observation is a kind of episode with a section of its own.
            Section::Episodes => format!(
                "source-link (memory: $x, origin: $run); $x isa! episode, has concept-id $k;
  {}",
                visible_to_actor("$x", "x")
            ),
            Section::Observations => format!(
                "source-link (memory: $x, origin: $run); $x isa observation, has concept-id $k;
  {}",
                may_read("$x", "x")
            ),
            // Seen with two of its claims, whoever owns the anomaly.
            Section::Contradictions => format!(
                "$e isa contradiction, links (run: $run, hub: $h, claim: $c1, claim: $c2);
  $h has concept-id $k;
  {}{}",
                visible_to_actor("$c1", "c1"),
                visible_to_actor("$c2", "c2")
            ),
            Section::RestsOn => format!(
                "$e isa rests-on, links (run: $run), has edge-id $k;
  {}",
                shows_every_item("$e", "e")
            ),
            Section::Ended => format!(
                "$e isa ending, links (run: $run, ended: $x), has edge-id $k;
  {}",
                shows_every_item("$e", "e")
            ),
            // A contradiction is seen with two claims, any other edge with all it touches.
            Section::Withdrawals => format!(
                "$w isa withdrawal, links (run: $run, withdrawn: $e); $e has edge-id $k;
  {{ $e isa contradiction, links (claim: $c1, claim: $c2); {}{} }}
  or {{ {{ $e isa ending; }} or {{ $e isa rests-on; }}; {} }};
  ",
                visible_to_actor("$c1", "c1"),
                visible_to_actor("$c2", "c2"),
                shows_every_item("$e", "e")
            ),
            // A recall is seen by its owner, and with a belief it informed.
            Section::Retrievals => format!(
                "source-link (memory: $x, origin: $run);
  $x isa retrieval-event, has concept-id $k;
  {{ $own isa ownership, links (owned: $x, owner: $ag); $ag has agent-id == $aid; }}
  or {{ informs-synthesis (retrieval: $x, synthesized: $ib); {} }};
  ",
                visible_to_actor("$ib", "ib")
            ),
        }
    }
}

/// Reads `body` once for each of `runs`, after finding the run `$run` with id `$rid`.
fn over_runs(params: Params, runs: &[String], body: &str) -> Read {
    params.read_each(
        "id",
        runs.iter().cloned(),
        &format!("match\n  $run isa doc-run, has run-id $rid; $rid == $id;\n{body}"),
    )
}

/// Reads the section's matches over `runs` as `actor`, with `more` lines and `fields`.
fn section_read(
    actor: &ActorId,
    section: Section,
    runs: &[String],
    more: &str,
    fields: &str,
) -> Read {
    over_runs(
        Params::default().string("aid", actor.as_str()),
        runs,
        &format!(
            "match\n  {}{more}\nfetch {{ \"id\": $rid, \"key\": $k{fields} }};",
            section.matches()
        ),
    )
}

/// Reads the `key` of each item of `section` in each of `runs` that `actor` may see, one
/// document or more per item.
pub(crate) fn keys_read(actor: &ActorId, section: Section, runs: &[String]) -> Read {
    section_read(actor, section, runs, "", "")
}

/// Reads each rests-on of run `run` that `actor` may see, withdrawn ones included.
pub(crate) fn rests_on_read(actor: &ActorId, run: &str) -> Read {
    section_read(
        actor,
        Section::RestsOn,
        &[run.to_owned()],
        "$e links (resting: $x, assumption: $a), has created-at $at;
  $x has concept-id $resting; $a has concept-id $assumption; $run has run-actor $by;",
        &format!(
            ", \"resting\": $resting, \"assumption\": $assumption, \"by\": $by, \"at\": $at, {WITHDRAWAL}"
        ),
    )
}

/// Reads each ending of run `run` that `actor` may see, withdrawn ones included.
pub(crate) fn endings_read(actor: &ActorId, run: &str) -> Read {
    section_read(
        actor,
        Section::Ended,
        &[run.to_owned()],
        "$e has created-at $at; $x has concept-id $belief; $run has run-actor $by;",
        &format!(", \"belief\": $belief, \"by\": $by, \"at\": $at,
  \"effective\": $e.effective-at, \"reason\": $e.reason,
  \"successor\": [ match $e links (successor: $s); $s has concept-id $sc; fetch {{ \"id\": $sc }}; ],
  {WITHDRAWAL}"),
    )
}

/// Reads each withdrawal of run `run` that `actor` may see, with the items its edge touches
/// that `actor` can see. The hub of a contradiction is no such item.
pub(crate) fn withdrawals_read(actor: &ActorId, run: &str) -> Read {
    let items = format!(
        ", \"kind\": $kind, \"by\": $by, \"at\": $at, \"reason\": $w.reason,
  \"items\": [
    match $e links ($p); {{ $p isa belief; }} or {{ $p isa episode; }}; $p has concept-id $pc;
      {}fetch {{ \"id\": $pc }};
  ]",
        visible_to_actor("$p", "p")
    );
    section_read(
        actor,
        Section::Withdrawals,
        &[run.to_owned()],
        "$w has created-at $at; $run has run-actor $by; $e isa! $t; let $kind = label($t);",
        &items,
    )
}

/// Reads the contradiction of each anomaly of `ids`, all ones `actor` can see, with the
/// claims they can see.
pub(crate) fn contradictions_read(actor: &ActorId, ids: &[String]) -> Read {
    Params::default().string("aid", actor.as_str()).read_each(
        "id",
        ids.iter().cloned(),
        &format!(
            "match
  $h isa anomaly, has concept-id $hc; $hc == $id;
match
  $e isa contradiction, links (hub: $h), has edge-id $edge, has created-at $at;
fetch {{
  \"id\": $hc, \"edge\": $edge, \"at\": $at, {WITHDRAWAL},
  \"claims\": [
    match $e links (claim: $c); $c has concept-id $cc;
      {}fetch {{ \"id\": $cc }};
  ]
}};",
            visible_to_actor("$c", "c")
        ),
    )
}

/// Reads each episode of `ids`.
pub(crate) fn episodes_read(ids: &[String]) -> Read {
    Params::default().read_each(
        "id",
        ids.iter().cloned(),
        "match
  $x isa! episode, has concept-id $xc; $xc == $id;
fetch { \"id\": $xc, \"title\": $x.title, \"event\": $x.event-time, \"created\": $x.created-at };",
    )
}

/// Reads what each of `runs` recorded about itself.
pub(crate) fn facts_read(runs: &[String]) -> Read {
    over_runs(
        Params::default(),
        runs,
        "fetch {
  \"id\": $rid, \"actor\": $run.run-actor, \"class\": $run.actor-class, \"kind\": $run.run-kind,
  \"concept\": $run.run-concept,
  \"tools\": [ match $run has run-tool $t; fetch { \"tool\": $t }; ]
};",
    )
}

/// Reads one of the scopes that were off for any run. It names the attribute alone, so it
/// fails with a schema mismatch only on a database without it.
pub(crate) fn keeps_scopes_off_read() -> Read {
    Params::default().read("match $s isa run-scope-off;\nlimit 1;\nfetch { \"scope\": $s };")
}

/// Reads each scope that was off for run `run`.
pub(crate) fn scopes_off_read(run: &str) -> Read {
    Params::default().string("rid", run).read(
        "match $run isa doc-run, has run-id == $rid, has run-scope-off $s;
fetch { \"scope\": $s };",
    )
}

/// Reads the title and retirement of concept `id`; no document when the graph has none.
pub(crate) fn concept_read(id: &str) -> Read {
    Params::default().string("id", id).read(
        "match
  $c isa concept, has concept-id == $id;
fetch { \"title\": $c.title, \"retired\": $c.retired-at };",
    )
}

/// Reads the next `batch` run ids below `below` whose recorded facts match each filter given,
/// newest first.
pub(crate) fn candidates_read(
    actor: Option<&str>,
    kind: Option<&str>,
    concept: Option<&str>,
    below: Option<&str>,
    batch: usize,
) -> Read {
    let mut params = Params::default();
    let mut filters = String::new();
    for (attribute, name, value) in [
        ("run-actor", "actor", actor),
        ("run-kind", "kind", kind),
        ("run-concept", "concept", concept),
    ] {
        if let Some(value) = value {
            params = params.string(name, value);
            filters.push_str(&format!("$run has {attribute} == ${name};\n  "));
        }
    }
    if let Some(below) = below {
        params = params.string("below", below);
        filters.push_str("$id < $below;\n  ");
    }
    // `batch` is a validated integer; TypeQL takes a limit inline, not as a parameter.
    params.read(&format!(
        "match
  $run isa doc-run, has run-id $id;
  {filters}sort $id desc;
limit {batch};
fetch {{ \"id\": $id }};"
    ))
}
