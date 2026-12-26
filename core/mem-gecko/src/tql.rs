//! mem-gecko's TypeQL — the schema-specific query text and typed params for every
//! belief/episode write and every persisted-function read.
//!
//! mem **owns** this TQL (invariant: the engine owns the driver, mem owns its
//! queries). Every value crosses the [`GraphStore`](gecko_extension_api::GraphStore)
//! seam as an out-of-band typed [`GraphValue`] — never string-interpolated — so the
//! write path is injection-safe exactly like the syncer's `given`-stage writes. The
//! only text a builder assembles dynamically is *structure* (how many evidence
//! sources, how many claims), never a value.

use gecko_extension_api::{
    ActorId, BeliefDraft, BeliefEdge, BeliefEdgeDecl, BitemporalPoint, ConceptId, DateTime,
    DerivationMethod, Entrenchment, EpisodeDraft, GraphValue, GraphWrite, MemId, ProvenanceSource,
    RunContext, SupersedeMode, Visibility,
};

/// Open-set `origin-kind` discriminator for a run's provenance source (invariant 9:
/// `origin-kind` is an adapter-extensible open set, never a closed enum).
pub(crate) fn origin_kind(source: &ProvenanceSource) -> &'static str {
    match source {
        ProvenanceSource::ExecutableDoc { .. } => "executable-doc",
        ProvenanceSource::Sync { .. } => "sync",
        ProvenanceSource::Tool { .. } => "tool",
        ProvenanceSource::Manual => "manual",
    }
}

/// Reads the stored `entrenchment` attribute of a belief visible to `actor`, by
/// concept-id (invariant-7 guard input). `None` when the belief is absent, not
/// visible to `actor`, or carries no entrenchment.
pub(crate) fn read_entrenchment_read(
    old: &MemId,
    actor: &ActorId,
) -> (String, Vec<String>, Vec<GraphValue>) {
    let mut p = Params::new();
    p.s("bid", old.0.clone());
    p.s("aid", actor.0.clone());
    p.read(&format!(
        "match $b isa belief, has concept-id $bc, has entrenchment $e; $bc == $bid;
               {}
         fetch {{ \"e\": $e }};",
        visible_to_actor("$b", "b")
    ))
}

/// Reads the tier (`e`, absent when it has none) and the ownership visibilities
/// (`vis`) of belief `old` when it is visible to `actor`. Neither attribute is
/// required, so a belief missing either still answers.
pub(crate) fn supersede_old_read(
    old: &MemId,
    actor: &ActorId,
) -> (String, Vec<String>, Vec<GraphValue>) {
    let mut p = Params::new();
    p.s("bid", old.0.clone());
    p.s("aid", actor.0.clone());
    p.read(&format!(
        "match $b isa belief, has concept-id $bc; $bc == $bid;
               {}
         fetch {{
           \"e\": $b.entrenchment,
           \"vis\": [ match $o isa ownership, links (owned: $b), has visibility $v;
                      fetch {{ \"v\": $v }}; ]
         }};",
        visible_to_actor("$b", "b")
    ))
}

/// Reads the distinct type labels (`rt`) of the relation instances that asserted
/// belief `id` plays a role in, one row per label, when the belief is visible to
/// `actor`. It names no relation or role type, so an abstract relation, or a role
/// only a subtype plays, cannot fail it.
pub(crate) fn domain_edge_relations_read(
    id: &MemId,
    actor: &ActorId,
) -> (String, Vec<String>, Vec<GraphValue>) {
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.s("aid", actor.0.clone());
    p.read(&format!(
        "match $b isa belief, has concept-id $bc, has belief-state \"asserted\"; $bc == $bid;
               {}
               $rel links ($brole: $b); $rel isa! $rt; let $rtl = label($rt);
         select $rtl;
         distinct;
         fetch {{ \"rt\": $rtl }};",
        visible_to_actor("$b", "b")
    ))
}

/// A tiny typed-parameter accumulator: keeps the `given` declaration, the variable
/// names, and the value row in lock-step so a builder cannot desync them.
pub(crate) struct Params {
    names: Vec<String>,
    decls: Vec<String>,
    row: Vec<GraphValue>,
}

impl Params {
    pub(crate) fn new() -> Self {
        Self {
            names: Vec::new(),
            decls: Vec::new(),
            row: Vec::new(),
        }
    }

    fn add(&mut self, name: &str, ty: &str, val: GraphValue) {
        self.names.push(name.to_string());
        self.decls.push(format!("${name}: {ty}"));
        self.row.push(val);
    }

    pub(crate) fn s(&mut self, name: &str, v: impl Into<String>) {
        self.add(name, "string", GraphValue::String(v.into()));
    }

    pub(crate) fn dt(&mut self, name: &str, v: DateTime) {
        self.add(name, "datetime", GraphValue::Datetime(v));
    }

    /// A datetime the graph store resolves to the batch's write stamp.
    pub(crate) fn stamp(&mut self, name: &str) {
        self.add(name, "datetime", GraphValue::WriteStamp);
    }

    pub(crate) fn f(&mut self, name: &str, v: f64) {
        self.add(name, "double", GraphValue::Double(v));
    }

    pub(crate) fn i(&mut self, name: &str, v: i64) {
        self.add(name, "integer", GraphValue::Long(v));
    }

    /// A `float32` vector param of `v.len()` components.
    pub(crate) fn vector(&mut self, name: &str, v: Vec<f32>) {
        let ty = format!("vector({}, \"float32\")", v.len());
        self.add(name, &ty, GraphValue::Vector(v));
    }

    fn given(&self) -> String {
        if self.decls.is_empty() {
            String::new()
        } else {
            format!("given {};\n", self.decls.join(", "))
        }
    }

    /// Finish as a write op.
    pub(crate) fn write(self, body: &str) -> GraphWrite {
        GraphWrite::single(format!("{}{}", self.given(), body), self.names, self.row)
    }

    /// Finish as `(query, vars, row)` for a read.
    pub(crate) fn read(self, body: &str) -> (String, Vec<String>, Vec<GraphValue>) {
        (format!("{}{}", self.given(), body), self.names, self.row)
    }

    /// Finish as a read whose query-local functions, `preamble`, precede the `given`
    /// stage.
    fn read_with(self, preamble: &str, body: &str) -> Read {
        (
            format!("{preamble}{}{body}", self.given()),
            self.names,
            self.row,
        )
    }
}

/// What an id named by a write must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IdKind {
    MemoryItem,
    Belief,
}

impl IdKind {
    /// The schema type an id of this kind has.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::MemoryItem => "memory-item",
            Self::Belief => "belief",
        }
    }

    /// The kind as a message words it.
    pub(crate) fn noun(self) -> &'static str {
        match self {
            Self::MemoryItem => "memory item",
            Self::Belief => "belief",
        }
    }
}

/// Matches `var`, of `kind`, by its concept-id `id_var`, equal to parameter `param`.
fn id_match(kind: IdKind, var: &str, id_var: &str, param: &str) -> String {
    let label = kind.label();
    format!("           {var} isa {label}, has concept-id {id_var}; {id_var} == ${param};\n")
}

/// [`id_match`] for an item that must also be visible to the actor `$aid`
/// ([`visible_to_actor`]). A write that names ids and [`visible_ids_read`], which
/// explains its refusal, both match through here, so they agree on which ids pass.
fn visible_id_match(kind: IdKind, var: &str, id_var: &str, param: &str) -> String {
    id_match(kind, var, id_var, param) + &visible_to_actor(var, param)
}

/// Reads, for each row's `$id`, that id (`id`) when it names an item of `kind` visible
/// to `actor`, and nothing when it does not. One row per id in `ids`.
pub(crate) fn visible_ids_read(
    kind: IdKind,
    ids: &[&MemId],
    actor: &ActorId,
) -> (String, Vec<String>, Vec<Vec<GraphValue>>) {
    let mut p = Params::new();
    p.s("id", String::new());
    p.s("aid", actor.0.clone());
    let (query, vars, first) = p.read(&format!(
        "match\n{}         fetch {{ \"id\": $xc }};",
        visible_id_match(kind, "$x", "$xc", "id")
    ));
    let rows = ids
        .iter()
        .map(|id| {
            let mut row = first.clone();
            row[0] = GraphValue::String(id.0.clone());
            row
        })
        .collect();
    (query, vars, rows)
}

/// Binds a list of concept-ids as typed string params and appends one `line` per id
/// ([`id_match`] or [`visible_id_match`]) binding a fresh variable
/// (`${entity_var}{i}`, via concept var `${concept_var}{i}`) equal to param
/// `${param}{i}`. Returns the bound variable names (e.g. `$m0`, `$m1`) in order so the
/// caller can build the role/insert fragment that references them.
#[expect(
    clippy::too_many_arguments,
    reason = "the names keep the variables of one query apart"
)]
fn bind_id_list<I, S>(
    p: &mut Params,
    match_lines: &mut String,
    ids: I,
    line: fn(IdKind, &str, &str, &str) -> String,
    kind: IdKind,
    entity_var: &str,
    concept_var: &str,
    param: &str,
) -> Vec<String>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut vars = Vec::new();
    for (i, id) in ids.into_iter().enumerate() {
        let (var, param) = (format!("${entity_var}{i}"), format!("{param}{i}"));
        p.s(&param, id.into());
        match_lines.push_str(&line(kind, &var, &format!("${concept_var}{i}"), &param));
        vars.push(var);
    }
    vars
}

// ── Provenance-stamp primitives (invariant 2) ────────────────────────────────

/// Ensures the run's `doc-run` node exists (keyed on run-id).
fn ensure_run(ctx: &RunContext) -> GraphWrite {
    let mut p = Params::new();
    p.s("rid", ctx.run_id.to_string());
    p.write("put $run isa doc-run, has run-id == $rid;")
}

/// The run facts each batch that ensures `ctx`'s run records on it, appended after
/// the batch's own ops: its actor and kind when the run has none yet, the concept a
/// playbook run executed when it has none yet, and the tool an MCP call named when
/// the run does not own that tool yet. None expects a row count: each matches the
/// run once or not at all.
pub(crate) fn run_stamp_ops(ctx: &RunContext) -> Vec<GraphWrite> {
    let once = |attr: &str, value: String| {
        let mut p = Params::new();
        p.s("rid", ctx.run_id.to_string());
        p.s("v", value);
        p.write(&format!(
            "match $run isa doc-run, has run-id $rr; $rr == $rid;
               not {{ $run has {attr} $prev; }};
             insert $run has {attr} == $v;"
        ))
    };
    let mut ops = vec![
        once("run-actor", ctx.actor.0.clone()),
        once("run-kind", origin_kind(&ctx.source).to_string()),
    ];
    match &ctx.source {
        ProvenanceSource::ExecutableDoc { concept_id } => {
            ops.push(once("run-concept", concept_id.0.clone()));
        }
        ProvenanceSource::Tool { name } => {
            let mut p = Params::new();
            p.s("rid", ctx.run_id.to_string());
            p.s("tool", name.clone());
            ops.push(p.write(
                "match $run isa doc-run, has run-id $rr; $rr == $rid;
                   not { $run has run-tool $t; $t == $tool; };
                 insert $run has run-tool == $tool;",
            ));
        }
        ProvenanceSource::Sync { .. } | ProvenanceSource::Manual => {}
    }
    ops
}

/// A batch with the index of its link op: the first op that must match exactly one
/// row, whose mismatch says the write was refused.
#[derive(Debug)]
pub(crate) struct LinkedOps {
    pub(crate) ops: Vec<GraphWrite>,
    pub(crate) link: usize,
}

impl LinkedOps {
    /// `ops` followed by `ctx`'s run stamps, with `link` indexing into `ops`.
    fn stamped(ctx: &RunContext, mut ops: Vec<GraphWrite>, link: usize) -> LinkedOps {
        ops.extend(run_stamp_ops(ctx));
        LinkedOps { ops, link }
    }
}

/// Ensures the actor's `agent` node exists (keyed on agent-id).
fn ensure_agent(ctx: &RunContext) -> GraphWrite {
    let mut p = Params::new();
    p.s("aid", ctx.actor.0.clone());
    p.write("put $ag isa agent, has agent-id == $aid;")
}

/// A match clause requiring memory item `var` to be visible to the actor whose id is
/// the `$aid` parameter: [`gecko_extension_api::visibility::visible_to_actor`] bound
/// to mem's actor parameter name. It never binds the actor's `agent`, so it holds for
/// an actor with no `agent` node yet, and a refused write never has to create one
/// before its check. Each use in one query needs its own `tag`.
pub(crate) fn visible_to_actor(var: &str, tag: &str) -> String {
    gecko_extension_api::visibility::visible_to_actor(var, tag, "aid")
}

// ── Write builders ───────────────────────────────────────────────────────────

/// `observe`: an `episode` with BOTH event-time and ingest-time (invariant 6), a
/// `source-link` → `doc-run` run stamp (invariant 2), and an `ownership` actor
/// stamp.
pub(crate) fn observe_ops(ctx: &RunContext, ep: &EpisodeDraft, id: &MemId) -> Vec<GraphWrite> {
    let mut p = Params::new();
    p.s("eid", id.0.clone());
    p.s("ttl", ep.text.clone());
    p.dt("et", ep.event_time);
    p.dt("it", ep.ingest_time);
    p.s("rid", ctx.run_id.to_string());
    p.s("aid", ctx.actor.0.clone());
    p.s("kind", origin_kind(&ctx.source));
    let body = "match
           $run isa doc-run, has run-id $rr; $rr == $rid;
           $ag isa agent, has agent-id $aa; $aa == $aid;
         insert
           $ep isa episode, has concept-id == $eid, has title == $ttl,
               has event-time == $et, has ingest-time == $it;
           source-link (memory: $ep, origin: $run), has origin-kind == $kind;
           ownership (owned: $ep, owner: $ag);";
    let mut ops = vec![ensure_run(ctx), ensure_agent(ctx), p.write(body)];
    ops.extend(run_stamp_ops(ctx));
    ops
}

/// The belief-insert ops shared by `assert_belief` and `supersede`'s new belief.
/// Sets belief-state "asserted", the ACT-R decay attrs (salience,
/// base-activation, last-access) so recall's `retrieval-score` has inputs, plus the
/// run + actor stamps, and, when `window` is given, the belief's one interval over
/// world time `[valid-from, valid-to)`. With no `window` the batch must write the
/// belief's intervals itself.
pub(crate) fn insert_belief_ops(
    ctx: &RunContext,
    b: &BeliefDraft,
    id: &MemId,
    entrenchment: Entrenchment,
    visibility: Visibility,
    window: Option<(DateTime, Option<DateTime>)>,
) -> Vec<GraphWrite> {
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.s("ttl", b.text.clone());
    p.dt("la", ctx.occurred_at);
    p.s("rid", ctx.run_id.to_string());
    p.s("aid", ctx.actor.0.clone());
    p.s("kind", origin_kind(&ctx.source));
    p.s("vis", visibility.as_str());
    p.s("ent", entrenchment.as_str());
    p.f("sal", b.confidence.unwrap_or(0.5));
    p.f("ba", 1.0);
    let conf_frag = if let Some(c) = b.confidence {
        p.f("cf", c);
        ", has confidence == $cf"
    } else {
        ""
    };
    let body = format!(
        "match
           $run isa doc-run, has run-id $rr; $rr == $rid;
           $ag isa agent, has agent-id $aa; $aa == $aid;
         insert
           $b isa belief, has concept-id == $bid, has title == $ttl, has belief-state \"asserted\",
               has last-access == $la, has salience == $sal,
               has base-activation == $ba, has entrenchment == $ent{conf_frag};
           source-link (memory: $b, origin: $run), has origin-kind == $kind;
           ownership (owned: $b, owner: $ag), has visibility == $vis;"
    );
    let mut ops = vec![ensure_run(ctx), ensure_agent(ctx), p.write(&body)];
    if let Some((vf, vt)) = window {
        ops.push(belief_validity_insert_op(id, vf, vt));
    }
    ops.extend(run_stamp_ops(ctx));
    ops
}

/// One `belief-validity` row on belief `id`: world time `[vf, vt)`, open when `vt` is
/// `None`, recorded from the write stamp. It must match exactly one belief.
pub(crate) fn belief_validity_insert_op(
    id: &MemId,
    vf: DateTime,
    vt: Option<DateTime>,
) -> GraphWrite {
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.dt("vf", vf);
    p.stamp("now");
    let vto_frag = if let Some(vt) = vt {
        p.dt("vto", vt);
        ", has valid-to == $vto"
    } else {
        ""
    };
    p.write(&format!(
        "match $b isa belief, has concept-id $bc; $bc == $bid;
         insert belief-validity (subject: $b), has valid-from == $vf, has recorded-from == $now{vto_frag};"
    ))
    .expecting(1)
}

/// Truncates belief `old`'s currently believed row that contains `eff` and starts
/// before it: closes the row's `recorded-to` at the write stamp and appends a row with
/// the same `valid-from`, ending at `eff`, recorded from the stamp. It matches at most
/// one row and carries no row expectation, so it must follow the link op's
/// visibility-gated `expecting(1)` match on `old` in the same batch.
pub(crate) fn truncate_validity_op(old: &MemId, eff: DateTime) -> GraphWrite {
    let mut p = Params::new();
    p.s("oid", old.0.clone());
    p.dt("eff", eff);
    p.stamp("now");
    p.write(
        "match
           $o isa belief, has concept-id $oc; $oc == $oid;
           $v isa belief-validity, links (subject: $o), has valid-from $vf;
           not { $v has recorded-to $rt; };
           $vf < $eff;
           not { $v has valid-to $vto; $vto <= $eff; };
         update $v has recorded-to == $now;
         insert belief-validity (subject: $o), has $vf, has valid-to == $eff,
                has recorded-from == $now;",
    )
}

/// Closes, at the write stamp, every currently believed row of belief `old` that
/// starts at or after `eff`. It carries no row expectation, so it must follow a
/// link op's visibility-gated `expecting(1)` match on `old` in the same batch.
pub(crate) fn close_validity_from_op(old: &MemId, eff: DateTime) -> GraphWrite {
    let mut p = Params::new();
    p.s("oid", old.0.clone());
    p.dt("eff", eff);
    p.stamp("now");
    p.write(
        "match
           $o isa belief, has concept-id $oc; $oc == $oid;
           $v isa belief-validity, links (subject: $o), has valid-from $vf;
           not { $v has recorded-to $rt; };
           $vf >= $eff;
         update $v has recorded-to == $now;",
    )
}

/// Closes, at the write stamp, every currently believed row of belief `id`. It
/// carries no row expectation, so it must follow the link op's
/// visibility-gated `expecting(1)` match on `id` in the same batch.
pub(crate) fn close_open_validity_op(id: &MemId) -> GraphWrite {
    let mut p = Params::new();
    p.s("id", id.0.clone());
    p.stamp("now");
    p.write(
        "match
           $b isa belief, has concept-id $bc; $bc == $id;
           $v isa belief-validity, links (subject: $b);
           not { $v has recorded-to $rt; };
         update $v has recorded-to == $now;",
    )
}

/// Copies every currently believed row of belief `old` onto belief `new_id`, keeping
/// each row's world-time window and recording the copy from the write stamp. Rows with
/// a `valid-to` and rows without one are copied by separate ops, so no `try` is
/// needed. Neither carries a row expectation, so they must follow the link op's
/// visibility-gated `expecting(1)` match on `old` in the same batch, and precede the
/// close of `old`'s rows.
pub(crate) fn inherit_validity_ops(old: &MemId, new_id: &MemId) -> Vec<GraphWrite> {
    let op = |row: &str, vto: &str| {
        let mut p = Params::new();
        p.s("oid", old.0.clone());
        p.s("nid", new_id.0.clone());
        p.stamp("now");
        p.write(&format!(
            "match
           $o isa belief, has concept-id $oc; $oc == $oid;
           $n isa belief, has concept-id $nc; $nc == $nid;
           $v isa belief-validity, links (subject: $o), has valid-from $vf{row};
           not {{ $v has recorded-to $rt; }};
         insert belief-validity (subject: $n), has $vf{vto}, has recorded-from == $now;"
        ))
    };
    vec![
        op(", has valid-to $vto", ", has $vto"),
        op(";\n           not { $v has valid-to $x; }", ""),
    ]
}

/// The `derivation` for a belief: its evidence MemIds ARE its `source`s (so
/// `derivation-chain` / `blast-radius` traverse them). Returns `None` for an
/// evidence-less belief — `derivation relates source @card(1..)` forbids a
/// sourceless derivation, and a belief with no evidence is a root, not a derived
/// claim. Every piece of evidence must be visible to `actor` ([`visible_to_actor`]:
/// team or shared visibility, or owned by `actor`). Episodes carry no visibility, so
/// in practice they are visible only to their owners.
pub(crate) fn derivation_op(
    id: &MemId,
    actor: &ActorId,
    evidence: &[MemId],
    method: DerivationMethod,
    confidence: Option<f64>,
) -> Option<GraphWrite> {
    if evidence.is_empty() {
        return None;
    }
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.s("aid", actor.0.clone());
    p.s("dm", method.as_str());
    let mut match_lines = String::from("$b isa belief, has concept-id $bc; $bc == $bid;\n");
    let mut source_roles = String::new();
    for var in bind_id_list(
        &mut p,
        &mut match_lines,
        evidence.iter().map(|e| e.0.clone()),
        visible_id_match,
        IdKind::MemoryItem,
        "m",
        "mc",
        "e",
    ) {
        source_roles.push_str(&format!(", source: {var}"));
    }
    let conf_frag = if let Some(c) = confidence {
        p.f("cf", c);
        ", has confidence == $cf"
    } else {
        ""
    };
    let body = format!(
        "match\n           {match_lines}         insert derivation (derived: $b{source_roles}), has derivation-method == $dm{conf_frag};"
    );
    Some(p.write(&body).expecting(1))
}

/// The `not` clause refusing a write stamped `$now` while a currently believed row of
/// belief `var` was recorded after it: a close at `$now` would invert that row's
/// system window. Equal stamps pass.
fn skew_guard(var: &str) -> String {
    format!(
        "not {{ $v0 isa belief-validity, links (subject: {var}), has recorded-from $rf0;
                 not {{ $v0 has recorded-to $rt0; }}; $rf0 > $now; }};"
    )
}

/// The index of [`supersession_ops`]' link op, the op a refused supersede fails on.
pub(crate) const SUPERSESSION_LINK_OP: usize = 0;

/// What a supersede does to the old belief's intervals, resolved once from the
/// requested mode and old's currently believed rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SupersedeResolution {
    /// Keeps old's rows that start before `eff`, truncated at `eff`.
    WorldChange { eff: DateTime },
    /// A world change at `eff` that found no row starting before it: closes every
    /// current row of old, stored as a correction.
    DowngradedCorrection { eff: DateTime },
    /// Closes every current row of old; copies them onto new when `inherit`, and marks the
    /// supersession when `same_claim`.
    Correction { inherit: bool, same_claim: bool },
}

impl SupersedeResolution {
    /// The effective time of the world change the caller requested, if it was one.
    pub(crate) fn requested_eff(self) -> Option<DateTime> {
        match self {
            SupersedeResolution::WorldChange { eff }
            | SupersedeResolution::DowngradedCorrection { eff } => Some(eff),
            SupersedeResolution::Correction { .. } => None,
        }
    }

    /// The mode the supersession is stored with.
    pub(crate) fn applied_mode(self) -> SupersedeMode {
        match self {
            SupersedeResolution::WorldChange { .. } => SupersedeMode::WorldChange,
            SupersedeResolution::DowngradedCorrection { .. }
            | SupersedeResolution::Correction { .. } => SupersedeMode::Correction,
        }
    }
}

/// `supersede`: links old → new with the supersession stamped at the write stamp,
/// recording its mode (and, for a world change, its effective time; for a correction of
/// the same claim, that mark), and flips old's belief-state to "superseded". A world change at `eff` then truncates old's
/// currently believed row that contains `eff` there and closes its rows from `eff`
/// on; a correction copies old's currently believed rows onto new when `inherit` is
/// set, then closes them all. A correction then deletes old's embedding pair, and a
/// world change deletes it only when none of old's rows still runs at the stamp. The
/// link matches only a currently asserted `old` visible to `actor` whose open rows
/// were all recorded at or before the write stamp; a requested world change also
/// needs `holds-at(old, eff)` and old's open rows to match the resolution: some open
/// row starts before `eff` for a world change, none does for a downgraded one. Any other `old` matches no row and rolls the whole
/// batch back.
pub(crate) fn supersession_ops(
    actor: &ActorId,
    old: &MemId,
    new_id: &MemId,
    reason: &str,
    res: SupersedeResolution,
) -> Vec<GraphWrite> {
    let mut link = Params::new();
    link.s("oid", old.0.clone());
    link.s("nid", new_id.0.clone());
    link.s("reason", reason);
    link.stamp("now");
    link.s("aid", actor.0.clone());
    const ROW_BEFORE_EFF: &str =
        "$vk isa belief-validity, links (subject: $o), has valid-from $vkf;
               not { $vk has recorded-to $vkr; }; $vkf < $eff;";
    if let Some(eff) = res.requested_eff() {
        link.dt("eff", eff);
    }
    let (guard, mode) = match res {
        SupersedeResolution::WorldChange { .. } => (
            format!(
                "\n           true == holds-at($o, $eff);\n           not {{ not {{ {ROW_BEFORE_EFF} }}; }};"
            ),
            "has supersession-mode \"world-change\", has effective-at == $eff",
        ),
        SupersedeResolution::DowngradedCorrection { .. } => (
            format!(
                "\n           true == holds-at($o, $eff);\n           not {{ {ROW_BEFORE_EFF} }};"
            ),
            "has supersession-mode \"correction\"",
        ),
        SupersedeResolution::Correction {
            same_claim: true, ..
        } => (
            String::new(),
            "has supersession-mode \"correction\", has same-claim true",
        ),
        SupersedeResolution::Correction { .. } => {
            (String::new(), "has supersession-mode \"correction\"")
        }
    };
    let link_op = link
        .write(&format!(
            "match
           $o isa belief, has concept-id $oc, has belief-state \"asserted\"; $oc == $oid;
           {visible}           {skew}{guard}
           $n isa belief, has concept-id $nc; $nc == $nid;
         insert supersession (superseded: $o, superseding: $n),
             has supersession-reason == $reason, has created-at == $now, {mode};",
            visible = visible_to_actor("$o", "o"),
            skew = skew_guard("$o")
        ))
        .expecting(1);

    let mut flip = Params::new();
    flip.s("oid", old.0.clone());
    let flip_op = flip
        .write(
            "match $o isa belief, has concept-id $oc; $oc == $oid;
         update $o has belief-state \"superseded\";",
        )
        .expecting(1);

    let mut ops = vec![link_op, flip_op];
    match res {
        SupersedeResolution::WorldChange { eff } => {
            ops.push(truncate_validity_op(old, eff));
            ops.push(close_validity_from_op(old, eff));
            ops.push(drop_embedding_if_ended_op(old));
        }
        SupersedeResolution::DowngradedCorrection { .. } => {
            ops.push(close_open_validity_op(old));
            ops.push(drop_embedding_op(old));
        }
        SupersedeResolution::Correction { inherit, .. } => {
            if inherit {
                ops.extend(inherit_validity_ops(old, new_id));
            }
            ops.push(close_open_validity_op(old));
            ops.push(drop_embedding_op(old));
        }
    }
    ops
}

/// Copies each `rests-on` assumption of `old` that the actor may see to its successor
/// `new_id`, one link per assumption, declared by the actor in `ctx`'s run at the write
/// stamp; `old` keeps its own links. It expects no row count: `old` may have no visible
/// assumption, and a hidden one is skipped without a sign. `distinct` keeps one row for
/// an assumption that several links of `old` share, and `$ca` is selected because
/// `select` drops every variable it does not name, a `given` one included.
pub(crate) fn carry_assumptions_op(ctx: &RunContext, old: &MemId, new_id: &MemId) -> GraphWrite {
    let mut p = Params::new();
    p.s("oid", old.0.clone());
    p.s("nid", new_id.0.clone());
    p.s("rid", ctx.run_id.to_string());
    p.s("aid", ctx.actor.0.clone());
    p.stamp("ca");
    p.write(&format!(
        "match
           $o isa belief, has concept-id $oc; $oc == $oid;
           $n isa belief, has concept-id $nc; $nc == $nid;
           $run isa doc-run, has run-id $rr; $rr == $rid;
           $ag isa agent, has agent-id $aa; $aa == $aid;
           rests-on (resting: $o, assumption: $a);
           {}         select $n, $a, $ag, $run, $ca;
         distinct;
         insert rests-on (resting: $n, assumption: $a, declarer: $ag, run: $run), has created-at == $ca;",
        visible_to_actor("$a", "a")
    ))
}

/// The width of a stored `belief-embedding`.
pub(crate) const BELIEF_EMBEDDING_DIM: usize = 1024;

/// The params `$id`, `$e` and `$model` of an embedding write.
fn embedding_params(id: &MemId, v: Vec<f32>, model: &str) -> Params {
    let mut p = Params::new();
    p.s("id", id.0.clone());
    p.vector("e", v);
    p.s("model", model);
    p
}

/// The insert of belief `id`'s pair when it holds neither, with `guard` after the
/// match of the belief.
fn attach_embedding_query(guard: &str) -> String {
    format!(
        "match
           $b isa belief, has concept-id $bc; $bc == $id;{guard}
           not {{ $b has belief-embedding $x; }};
           not {{ $b has embedding-model $y; }};
         insert $b has belief-embedding == $e, has embedding-model == $model;"
    )
}

/// Gives belief `id`, when it holds neither, its `belief-embedding` `v` and the
/// `embedding-model` that produced it. No row expectation: a belief that already holds
/// the pair is left as it is, and the op is never read as another op's refusal.
pub(crate) fn embedding_ops(id: &MemId, v: Vec<f32>, model: &str) -> Vec<GraphWrite> {
    vec![embedding_params(id, v, model).write(&attach_embedding_query(""))]
}

/// A currently believed `belief-validity` row of `var` not ended at `$now`: no
/// `recorded-to`, and no `valid-to` at or before `$now`.
fn current_row(var: &str) -> String {
    format!(
        "$lv isa belief-validity, links (subject: {var}); not {{ $lv has recorded-to $lrt; }}; not {{ $lv has valid-to $lvt; $lvt <= $now; }};"
    )
}

/// Matches only when belief `var` is live at `$now`: it has a currently believed
/// row not ended at `$now`, whatever its belief-state. It binds no variable, so a
/// belief with several such rows matches once.
fn live(var: &str) -> String {
    format!("not {{ not {{ {} }}; }};", current_row(var))
}

/// Gives live belief `id` the embedding `v` from `model`: replaces the pair it holds,
/// or attaches one when it holds neither. A belief that is not live at the batch's
/// write stamp, whatever it held when the embedding was read, is left as it is. No row
/// expectation.
pub(crate) fn replace_embedding_ops(id: &MemId, v: Vec<f32>, model: &str) -> Vec<GraphWrite> {
    let guard = format!("\n           {}", live("$b"));
    let mut replace = embedding_params(id, v.clone(), model);
    replace.stamp("now");
    let mut attach = embedding_params(id, v, model);
    attach.stamp("now");
    vec![
        replace.write(&format!(
            "match
           $b isa belief, has concept-id $bc; $bc == $id;{guard}
           $b has embedding-model $held;
         update $b has belief-embedding == $e, has embedding-model == $model;"
        )),
        attach.write(&attach_embedding_query(&guard)),
    ]
}

/// The match and delete of belief `id`'s embedding pair, with `guard` between them.
fn drop_embedding_query(guard: &str) -> String {
    format!(
        "match
           $o isa belief, has concept-id $oc; $oc == $id;
           $o has belief-embedding $e, has embedding-model $m;{guard}
         delete has $e of $o; has $m of $o;"
    )
}

/// Deletes belief `id`'s `belief-embedding` and `embedding-model` when it holds them.
pub(crate) fn drop_embedding_op(id: &MemId) -> GraphWrite {
    let mut p = Params::new();
    p.s("id", id.0.clone());
    p.write(&drop_embedding_query(""))
}

/// Deletes belief `id`'s embedding pair when, at the batch's write stamp, no
/// currently believed row of it is still running: every open-recorded row has a
/// `valid-to` at or before the stamp. A supersession runs it after the ops that
/// truncate and close the belief's rows in the same batch; the rebuild's prune runs it
/// so a belief that is live at the stamp keeps its pair.
pub(crate) fn drop_embedding_if_ended_op(id: &MemId) -> GraphWrite {
    let mut p = Params::new();
    p.s("id", id.0.clone());
    p.stamp("now");
    p.write(&drop_embedding_query(&format!(
        "\n           not {{ {} }};",
        current_row("$o")
    )))
}

/// `retract`: records who withdrew belief `id`, in which run and why, stamped at the
/// write stamp, flips its belief-state to "retracted", closes every currently
/// believed row of it at the stamp and deletes its embedding pair.
///
/// The link matches only a currently asserted `id` visible to the actor and
/// whose open rows were all recorded at or before the write stamp, so retracting a
/// superseded, retracted, missing or out-of-scope belief, or one recorded after the
/// stamp, matches no row and rolls the whole batch back. An absent `reason` writes no
/// `retraction-reason`.
pub(crate) fn retraction_ops(ctx: &RunContext, id: &MemId, reason: Option<&str>) -> LinkedOps {
    let mut link = Params::new();
    link.s("id", id.0.clone());
    link.s("aid", ctx.actor.0.clone());
    link.s("rid", ctx.run_id.to_string());
    link.stamp("now");
    let reason_frag = match reason {
        Some(r) => {
            link.s("reason", r);
            ", has retraction-reason == $reason"
        }
        None => "",
    };
    let link_op = link
        .write(&format!(
            "match
           $b isa belief, has concept-id $bc, has belief-state \"asserted\"; $bc == $id;
           $ag isa agent, has agent-id $aa; $aa == $aid;
           $run isa doc-run, has run-id $rr; $rr == $rid;
           {visible}           {skew}
         insert retraction (retracted: $b, retractor: $ag, run: $run),
             has created-at == $now{reason_frag};",
            visible = visible_to_actor("$b", "b"),
            skew = skew_guard("$b")
        ))
        .expecting(1);

    let mut flip = Params::new();
    flip.s("id", id.0.clone());
    let flip_op = flip
        .write(
            "match $b isa belief, has concept-id $bc; $bc == $id;
         update $b has belief-state \"retracted\";",
        )
        .expecting(1);

    LinkedOps::stamped(
        ctx,
        vec![
            ensure_run(ctx),
            ensure_agent(ctx),
            link_op,
            flip_op,
            close_open_validity_op(id),
            drop_embedding_op(id),
        ],
        2,
    )
}

/// `contest`: a `contradiction` → `anomaly` hub over `claims` (2..), run + actor
/// stamped, with the contradiction's `created-at` at the write stamp. Every claim
/// must be visible to the actor ([`visible_to_actor`]).
pub(crate) fn contest_ops(ctx: &RunContext, anomaly: &MemId, claims: &[MemId]) -> LinkedOps {
    let mut p = Params::new();
    p.s("anid", anomaly.0.clone());
    p.s("rid", ctx.run_id.to_string());
    p.s("aid", ctx.actor.0.clone());
    p.s("kind", origin_kind(&ctx.source));
    p.stamp("ca");
    let mut match_lines = String::from(
        "$run isa doc-run, has run-id $rr; $rr == $rid;\n           $ag isa agent, has agent-id $aa; $aa == $aid;\n",
    );
    let mut claim_roles = String::new();
    for var in bind_id_list(
        &mut p,
        &mut match_lines,
        claims.iter().map(|c| c.0.clone()),
        visible_id_match,
        IdKind::Belief,
        "cl",
        "cc",
        "c",
    ) {
        claim_roles.push_str(&format!(", claim: {var}"));
    }
    // Strip the leading ", " so the role list starts clean.
    let claim_roles = claim_roles.trim_start_matches(", ").to_string();
    let body = format!(
        "match\n           {match_lines}         insert
           $an isa anomaly, has concept-id == $anid;
           contradiction (hub: $an, {claim_roles}), has created-at == $ca;
           source-link (memory: $an, origin: $run), has origin-kind == $kind;
           ownership (owned: $an, owner: $ag);"
    );
    LinkedOps::stamped(
        ctx,
        vec![
            ensure_run(ctx),
            ensure_agent(ctx),
            p.write(&body).expecting(1),
        ],
        2,
    )
}

/// `rests_on`: a `rests-on` edge (resting depends on assumptions 1..), stamped with
/// the declaring agent, the run and the write stamp. The link op matches only when the
/// resting item and every assumption are visible to the actor, so it is
/// `expecting(1)` and follows the run and agent ensures.
pub(crate) fn rests_on_ops(ctx: &RunContext, resting: &MemId, assumptions: &[MemId]) -> LinkedOps {
    let mut p = Params::new();
    p.s("res", resting.0.clone());
    p.s("rid", ctx.run_id.to_string());
    p.s("aid", ctx.actor.0.clone());
    p.stamp("ca");
    let mut match_lines = String::from(
        "$run isa doc-run, has run-id $rr; $rr == $rid;
           $ag isa agent, has agent-id $aa; $aa == $aid;\n",
    );
    match_lines.push_str(&visible_id_match(IdKind::MemoryItem, "$r", "$rc", "res"));
    let mut roles = String::new();
    for var in bind_id_list(
        &mut p,
        &mut match_lines,
        assumptions.iter().map(|a| a.0.clone()),
        visible_id_match,
        IdKind::MemoryItem,
        "as",
        "asc",
        "asid",
    ) {
        roles.push_str(&format!(", assumption: {var}"));
    }
    let body = format!(
        "match\n           {match_lines}         insert rests-on (resting: $r{roles}, declarer: $ag, run: $run), has created-at == $ca;"
    );
    LinkedOps::stamped(
        ctx,
        vec![
            ensure_run(ctx),
            ensure_agent(ctx),
            p.write(&body).expecting(1),
        ],
        2,
    )
}

/// `record_prediction`: a `prediction-resolution` seeded with the predicted
/// probability (resolving-episode filled later by `resolve_prediction`); matches
/// nothing when the belief is missing or already has an open prediction.
pub(crate) fn record_prediction_op(b: &MemId, p_prob: f64) -> GraphWrite {
    let mut p = Params::new();
    p.s("bid", b.0.clone());
    p.f("pp", p_prob);
    p.write(
        "match $b isa belief, has concept-id $bc; $bc == $bid;
         not { $pr isa prediction-resolution, links (predicted-belief: $b); not { $pr has outcome $o; }; };
         insert prediction-resolution (predicted-belief: $b), has predicted-probability == $pp;",
    )
    .expecting(1)
}

// ── Watermark reads ──────────────────────────────────────────────────────────

/// The `belief-validity` measures as query-local functions: the counts of rows and
/// of closed rows, and the latest `recorded-from` and `recorded-to`.
macro_rules! validity_measures {
    () => {
        "with fun wm-rows() -> integer: match $v isa belief-validity; return count($v);
     with fun wm-closed() -> integer: match $v isa belief-validity, has recorded-to $rt; return count($v);
     with fun wm-last-from() -> datetime?: match $v isa belief-validity, has recorded-from $rf; return max($rf);
     with fun wm-last-to() -> datetime?: match $v isa belief-validity, has recorded-to $rt; return max($rt);
     "
    };
}

/// The episode measures as query-local functions: the count of episodes other than
/// retrieval-events and their latest `ingest-time`.
macro_rules! episode_measures {
    () => {
        "with fun wm-episodes() -> integer: match $e isa episode; not { $e isa retrieval-event; }; return count($e);
     with fun wm-last-ingest() -> datetime?: match $e isa episode, has ingest-time $it; not { $e isa retrieval-event; }; return max($it);
     "
    };
}

/// The knowledge watermark in one read: the `belief-validity` and episode measures and the
/// counts of `anomaly`, `rests-on` and `bundle` and the latest bundle `synced-at`
/// (`null` when none). It always returns exactly one document.
pub(crate) fn knowledge_watermark_read() -> &'static str {
    concat!(
        validity_measures!(),
        episode_measures!(),
        "with fun wm-anomalies() -> integer: match $a isa anomaly; return count($a);
     with fun wm-rests-on() -> integer: match $r isa rests-on; return count($r);
     with fun wm-bundles() -> integer: match $b isa bundle; return count($b);
     with fun wm-last-sync() -> datetime?: match $b isa bundle, has synced-at $sa; return max($sa);
     match let $one = 1;
     fetch { \"rows\": wm-rows(), \"closed\": wm-closed(), \"episodes\": wm-episodes(),
             \"last_from\": wm-last-from(), \"last_to\": wm-last-to(), \"last_ingest\": wm-last-ingest(),
             \"anomalies\": wm-anomalies(), \"rests_on\": wm-rests-on(), \"bundles\": wm-bundles(),
             \"last_sync\": wm-last-sync() };"
    )
}

// ── Embedding status and rebuild reads ──────────────────────────────────────

/// The three needs-rebuild counts at `now` against `model`, in one read that always
/// returns one document: live beliefs with no embedding (`missing`), live beliefs
/// whose embedding another model produced (`mismatched`), and beliefs no longer live
/// that still hold one (`stale`).
pub(crate) fn embedding_status_read(now: DateTime, model: &str) -> Read {
    let mut p = Params::new();
    p.dt("now", now);
    p.s("model", model);
    p.read_with(
        &format!(
            "with fun es-missing($now: datetime) -> integer:
       match $b isa belief; {live}
         not {{ $b has belief-embedding $x; }};
       return count($b);
     with fun es-mismatched($now: datetime, $model: string) -> integer:
       match $b isa belief, has embedding-model $m; $m != $model; {live}
       return count($b);
     with fun es-stale($now: datetime) -> integer:
       match $b isa belief, has belief-embedding $x; not {{ {current} }};
       return count($b);
     ",
            live = live("$b"),
            current = current_row("$b"),
        ),
        "match let $one = 1;
     fetch { \"missing\": es-missing($now), \"mismatched\": es-mismatched($now, $model),
             \"stale\": es-stale($now) };",
    )
}

/// The next `limit` live beliefs at `now` after concept-id `after`, in concept-id
/// order, with the text they embed (`id`, `text`): every one when `all`, otherwise
/// those holding no embedding or one another model than `model` produced.
pub(crate) fn embedding_candidates_read(
    now: DateTime,
    model: &str,
    after: &str,
    limit: usize,
    all: bool,
) -> Read {
    let mut p = Params::new();
    p.dt("now", now);
    p.s("after", after);
    let needs = if all {
        String::new()
    } else {
        p.s("model", model);
        "\n       { not { $b has belief-embedding $x; }; } or { $b has embedding-model $m; $m != $model; };"
            .to_string()
    };
    p.read(&format!(
        "match
       $b isa belief, has concept-id $id, has title $t; $id > $after;
       {live}{needs}
     sort $id asc; limit {limit};
     fetch {{ \"id\": $id, \"text\": $t }};",
        live = live("$b"),
    ))
}

/// The next `limit` beliefs after concept-id `after`, in concept-id order, that hold
/// an embedding though they are no longer live at `now` (`id`).
pub(crate) fn stale_embeddings_read(now: DateTime, after: &str, limit: usize) -> Read {
    let mut p = Params::new();
    p.dt("now", now);
    p.s("after", after);
    p.read(&format!(
        "match
       $b isa belief, has concept-id $id, has belief-embedding $x; $id > $after;
       not {{ {current} }};
     sort $id asc; limit {limit};
     fetch {{ \"id\": $id }};",
        current = current_row("$b"),
    ))
}

// ── Retrieval-provenance write path ───────────────────────────────────────────

/// `retrieval-event`: the stamped episodic record that a semantic retrieval
/// happened, plus a `surfaced` edge per returned chunk (with its similarity score
/// and `was-used=false`). This is an authoritative episodic write, DISTINCT from
/// the belief's embedding (invariant 8 — two ledgers). The last op must match
/// exactly one row, so a candidate that vanished since it was gated fails the write.
pub(crate) fn retrieval_event_ops(
    ctx: &RunContext,
    ev_id: &MemId,
    method: &str,
    candidate_count: i64,
    surfaced: &[(ConceptId, f32)],
) -> Vec<GraphWrite> {
    let mut p = Params::new();
    p.s("eid", ev_id.0.clone());
    p.dt("now", ctx.occurred_at);
    p.s("rid", ctx.run_id.to_string());
    p.s("aid", ctx.actor.0.clone());
    p.s("kind", origin_kind(&ctx.source));
    p.s("meth", method);
    p.i("cc", candidate_count);
    let mut match_lines = String::from(
        "$run isa doc-run, has run-id $rr; $rr == $rid;\n           $ag isa agent, has agent-id $aa; $aa == $aid;\n",
    );
    let item_vars = bind_id_list(
        &mut p,
        &mut match_lines,
        surfaced.iter().map(|(cid, _)| cid.0.clone()),
        id_match,
        IdKind::MemoryItem,
        "it",
        "ic",
        "c",
    );
    let mut surf_inserts = String::new();
    for (idx, ((_, score), var)) in surfaced.iter().zip(item_vars.iter()).enumerate() {
        p.f(&format!("s{idx}"), *score as f64);
        surf_inserts.push_str(&format!(
            "\n           surfaced (surfacer: $re, item: {var}), has similarity-score == $s{idx}, has was-used false;"
        ));
    }
    let body = format!(
        "match\n           {match_lines}         insert
           $re isa retrieval-event, has concept-id == $eid, has event-time == $now,
               has ingest-time == $now, has retrieval-method == $meth, has candidate-count == $cc;
           source-link (memory: $re, origin: $run), has origin-kind == $kind;
           ownership (owned: $re, owner: $ag);{surf_inserts}"
    );
    let mut ops = vec![
        ensure_run(ctx),
        ensure_agent(ctx),
        p.write(&body).expecting(1),
    ];
    ops.extend(run_stamp_ops(ctx));
    ops
}

/// `informs-synthesis(retrieval: $ev, synthesized: $belief)` — ties a synthesized
/// belief to the retrieval-event that fed it (the retrieval ledger).
pub(crate) fn informs_synthesis_op(ev: &MemId, belief: &MemId) -> GraphWrite {
    let mut p = Params::new();
    p.s("eid", ev.0.clone());
    p.s("bid", belief.0.clone());
    p.write(
        "match
           $re isa retrieval-event, has concept-id $rc; $rc == $eid;
           $b isa belief, has concept-id $bc; $bc == $bid;
         insert informs-synthesis (retrieval: $re, synthesized: $b);",
    )
    .expecting(1)
}

/// Flips `was-used` to `true` on the `surfaced` edge linking retrieval-event `ev`
/// to the used evidence item.
pub(crate) fn set_was_used_op(ev: &MemId, item: &MemId) -> GraphWrite {
    let mut p = Params::new();
    p.s("eid", ev.0.clone());
    p.s("iid", item.0.clone());
    p.write(
        "match
           $re isa retrieval-event, has concept-id $rc; $rc == $eid;
           $it isa memory-item, has concept-id $ic; $ic == $iid;
           $s isa surfaced, links (surfacer: $re, item: $it);
         update $s has was-used true;",
    )
    .expecting(1)
}

/// Sets the write-once `retrieval-provenance` summary flag on a belief.
pub(crate) fn set_retrieval_provenance_op(belief: &MemId, provenance: &str) -> GraphWrite {
    let mut p = Params::new();
    p.s("bid", belief.0.clone());
    p.s("pv", provenance);
    p.write(
        "match $b isa belief, has concept-id $bc; $bc == $bid;
         insert $b has retrieval-provenance == $pv;",
    )
}

/// The title of the episode that resolves a prediction with `outcome`.
pub(crate) fn resolution_title(outcome: &str) -> String {
    format!("prediction resolved: {outcome}")
}

/// `resolve_prediction`: mint a resolving `episode` (run + actor stamped) and attach
/// it (plus the outcome) to the belief's open `prediction-resolution`. The link op
/// matches only a prediction with no outcome yet and must affect exactly one row.
pub(crate) fn resolve_prediction_ops(
    ctx: &RunContext,
    b: &MemId,
    ep_id: &MemId,
    outcome: &str,
) -> LinkedOps {
    // 1. resolving episode.
    let mut ep = Params::new();
    ep.s("eid", ep_id.0.clone());
    ep.s("ttl", resolution_title(outcome));
    ep.dt("now", ctx.occurred_at);
    ep.s("rid", ctx.run_id.to_string());
    ep.s("aid", ctx.actor.0.clone());
    ep.s("kind", origin_kind(&ctx.source));
    let ep_op = ep.write(
        "match
           $run isa doc-run, has run-id $rr; $rr == $rid;
           $ag isa agent, has agent-id $aa; $aa == $aid;
         insert
           $ep isa episode, has concept-id == $eid, has title == $ttl,
               has event-time == $now, has ingest-time == $now;
           source-link (memory: $ep, origin: $run), has origin-kind == $kind;
           ownership (owned: $ep, owner: $ag);",
    );

    // 2. link the episode + outcome onto the open prediction-resolution.
    let mut link = Params::new();
    link.s("bid", b.0.clone());
    link.s("eid", ep_id.0.clone());
    link.s("oc", outcome);
    let link_op = link
        .write(
            "match
           $b isa belief, has concept-id $bc; $bc == $bid;
           $pr isa prediction-resolution, links (predicted-belief: $b);
           not { $pr has outcome $prev; };
           $ep isa episode, has concept-id $ec; $ec == $eid;
         insert $pr links (resolving-episode: $ep);
                $pr has outcome == $oc;",
        )
        .expecting(1);

    LinkedOps::stamped(
        ctx,
        vec![ensure_run(ctx), ensure_agent(ctx), ep_op, link_op],
        3,
    )
}

// ── Persisted-function reads ──────────────────────────────────────────────────

/// A read query with its `given` row: query text, param names, param values.
pub(crate) type Read = (String, Vec<String>, Vec<GraphValue>);

/// Matches memory item `b` when `is-superseded($b)` holds.
pub(crate) fn is_superseded_read(b: &MemId) -> Read {
    let mut p = Params::new();
    p.s("bid", b.0.clone());
    p.read(
        "match $b isa memory-item, has concept-id $bc; $bc == $bid;
               true == is-superseded($b);
         fetch { \"ok\": $bc };",
    )
}

/// Matches belief `n` when `gate($n, $aid, $now)` holds for actor `agent`.
pub(crate) fn gate_read(n: &MemId, agent: &ActorId, now: DateTime) -> Read {
    let mut p = Params::new();
    p.s("nid", n.0.clone());
    p.s("aid", agent.0.clone());
    p.dt("now", now);
    p.read(
        "match $b isa belief, has concept-id $bc; $bc == $nid;
               true == gate($b, $aid, $now);
         fetch { \"ok\": $bc };",
    )
}

/// Matches beliefs `b1` and `b2` when `contradicts($b1, $b2)` holds.
pub(crate) fn contradicts_read(b1: &MemId, b2: &MemId) -> Read {
    let mut p = Params::new();
    p.s("id1", b1.0.clone());
    p.s("id2", b2.0.clone());
    p.read(
        "match $b1 isa belief, has concept-id $c1; $c1 == $id1;
               $b2 isa belief, has concept-id $c2; $c2 == $id2;
               true == contradicts($b1, $b2);
         fetch { \"ok\": $c1 };",
    )
}

/// `retrieval-score($m, $now)` of memory item `m`, with its `last-access`.
pub(crate) fn retrieval_score_read(m: &MemId, now: DateTime) -> Read {
    let mut p = Params::new();
    p.s("mid", m.0.clone());
    p.dt("now", now);
    p.read(
        "match $m isa memory-item, has concept-id $mc; $mc == $mid;
               let $s in retrieval-score($m, $now);
         fetch { \"s\": $s, \"la\": $m.last-access };",
    )
}

/// `select-for-context($aid, $now)` for actor `agent`: each belief id, title, score and
/// `last-access`.
pub(crate) fn select_for_context_read(agent: &ActorId, now: DateTime) -> Read {
    let mut p = Params::new();
    p.s("aid", agent.0.clone());
    p.dt("now", now);
    p.read(
        "match let $b, $score in select-for-context($aid, $now);
               $b has concept-id $bid;
         fetch { \"id\": $bid, \"title\": $b.title, \"score\": $score, \"la\": $b.last-access };",
    )
}

/// `blast-radius($r)` of memory item `retracted`.
pub(crate) fn blast_radius_read(retracted: &MemId) -> Read {
    let mut p = Params::new();
    p.s("rid", retracted.0.clone());
    p.read(
        "match $r isa memory-item, has concept-id $rc; $rc == $rid;
               let $m in blast-radius($r);
               $m has concept-id $mid;
         fetch { \"id\": $mid };",
    )
}

/// Binds `$mid` to each belief in `blast-radius($r)` that is visible to the actor
/// whose id is `$aid` and still holds at `$now`; `$r` itself is excluded. `$r` is not
/// gated on its own state, because `retract` reads this after `$r` is retracted.
/// Shared by `retract` and the blast-radius preview, so both report the same beliefs.
pub(crate) fn visible_blast_dependents() -> String {
    format!(
        "let $m in blast-radius($r);
               $m isa belief, has concept-id $mid;
               not {{ $m is $r; }};
               {}
               true == holds-at($m, $now);\n",
        visible_to_actor("$m", "m")
    )
}

/// The beliefs in `blast-radius($r)` of memory item `retracted` that are visible to
/// `actor` and still hold at `now` ([`visible_blast_dependents`]).
pub(crate) fn visible_blast_radius_read(retracted: &MemId, actor: &ActorId, now: DateTime) -> Read {
    let mut p = Params::new();
    p.s("rid", retracted.0.clone());
    p.s("aid", actor.0.clone());
    p.dt("now", now);
    p.read(&format!(
        "match $r isa memory-item, has concept-id $rc; $rc == $rid;
               {}
         fetch {{ \"id\": $mid }};",
        visible_blast_dependents()
    ))
}

/// `canonical-entity-at($rec, $t)` of record `rec` at world time `at`.
pub(crate) fn canonical_entity_read(rec: &ConceptId, at: DateTime) -> Read {
    let mut p = Params::new();
    p.s("rid", rec.0.clone());
    p.dt("t", at);
    p.read(
        "match $r isa concept, has concept-id $rc; $rc == $rid;
               let $o in canonical-entity-at($r, $t);
               $o has concept-id $oid;
         fetch { \"id\": $oid };",
    )
}

/// `retrieval-provenance-of($b)` of belief `b`.
pub(crate) fn retrieval_provenance_of_read(b: &MemId) -> Read {
    let mut p = Params::new();
    p.s("bid", b.0.clone());
    p.read(
        "match $b isa belief, has concept-id $bc; $bc == $bid;
               let $rv in retrieval-provenance-of($b);
               $rv has concept-id $rid;
         fetch { \"id\": $rid };",
    )
}

/// `derivation-chain($b)` of memory item `b`.
pub(crate) fn derivation_chain_read(b: &MemId) -> Read {
    let mut p = Params::new();
    p.s("bid", b.0.clone());
    p.read(
        "match $b isa memory-item, has concept-id $bc; $bc == $bid;
               let $m in derivation-chain($b);
               $m has concept-id $mid;
         fetch { \"id\": $mid };",
    )
}

/// The `let $b in …;` statement binding `$b` to the beliefs holding at `point`, with
/// its `$vt` (and, when recorded time is fixed, `$tt`) bound into `p`. `believed-at`
/// and `believed-as-of` inline the interval window instead of calling a check
/// function per belief.
pub(crate) fn believed_source(point: &BitemporalPoint, p: &mut Params) -> &'static str {
    p.dt("vt", point.valid_at());
    match point.recorded_at() {
        Some(tt) => {
            p.dt("tt", tt);
            "let $b in believed-as-of($vt, $tt);"
        }
        None => "let $b in believed-at($vt);",
    }
}

/// The beliefs holding at `point` that are visible to `actor`: each belief's id and
/// title for as-of recall, newest start of the interval that answered first, ties
/// broken by concept id. An actor with no `agent` node reads team and shared beliefs.
pub(crate) fn believed_chunks_read(point: BitemporalPoint, actor: &ActorId) -> Read {
    let mut p = Params::new();
    let source = believed_source(&point, &mut p);
    p.s("aid", actor.0.clone());
    let since = match point {
        BitemporalPoint::AsRecorded { .. } => "held-since-as-of($b, $vt, $tt)",
        BitemporalPoint::Present { .. } | BitemporalPoint::AsOf { .. } => "held-since($b, $vt)",
    };
    p.read(&format!(
        "match {source}
               {}
               $b has concept-id $bid;
               let $vf in {since};
         sort $vf desc, $bid asc;
         fetch {{ \"id\": $bid, \"title\": $b.title }};",
        visible_to_actor("$b", "b")
    ))
}

/// The belief-state of belief `id` when it is visible to `actor`: the first condition
/// a refused supersede or retract is worded by.
pub(crate) fn visible_belief_state_read(id: &MemId, actor: &ActorId) -> Read {
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.s("aid", actor.0.clone());
    p.read(&format!(
        "match $b isa belief, has concept-id $bc, has belief-state $s; $bc == $bid;
               {}
         fetch {{ \"state\": $s }};",
        visible_to_actor("$b", "b")
    ))
}

/// Matches belief `id` when `holds-at($b, $t)`: a world change at `t` passes the
/// supersede's window guard.
pub(crate) fn holds_at_read(id: &MemId, t: DateTime) -> Read {
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.dt("t", t);
    p.read(
        "match $b isa belief, has concept-id $bc; $bc == $bid;
               true == holds-at($b, $t);
         fetch { \"ok\": $bc };",
    )
}

/// The `valid-from` and `valid-to` (null when absent) of each currently believed row
/// of belief `id`, one per row, when `id` is visible to `actor`.
pub(crate) fn current_rows_read(id: &MemId, actor: &ActorId) -> Read {
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.s("aid", actor.0.clone());
    p.read(&format!(
        "match $b isa belief, has concept-id $bc; $bc == $bid;
               {}
               $v isa belief-validity, links (subject: $b), has valid-from $vf;
               not {{ $v has recorded-to $rt; }};
         fetch {{ \"vf\": $vf, \"vt\": $v.valid-to }};",
        visible_to_actor("$b", "b")
    ))
}

/// The belief that supersedes belief `id`, when both are visible to `actor`.
pub(crate) fn visible_successor_read(id: &MemId, actor: &ActorId) -> Read {
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.s("aid", actor.0.clone());
    p.read(&format!(
        "match $o isa belief, has concept-id $oc; $oc == $bid;
               supersession (superseded: $o, superseding: $n);
               $n isa belief, has concept-id $nc;
               {}               {}
         fetch {{ \"id\": $nc }};",
        visible_to_actor("$o", "o"),
        visible_to_actor("$n", "n")
    ))
}

/// `knowledge-diff($vt, $tt)` restricted to beliefs visible to `actor`: each
/// belief's id and its change, sorted by id.
pub(crate) fn knowledge_diff_read(vt: DateTime, tt: DateTime, actor: &ActorId) -> Read {
    let mut p = Params::new();
    p.dt("vt", vt);
    p.dt("tt", tt);
    p.s("aid", actor.0.clone());
    p.read(&format!(
        "match let $b, $change in knowledge-diff($vt, $tt);
               {}
               $b has concept-id $bid;
         sort $bid asc;
         fetch {{ \"id\": $bid, \"change\": $change }};",
        visible_to_actor("$b", "b")
    ))
}

/// `canonical-entity-as-of($rec, $vt, $tt)` of record `rec`.
pub(crate) fn canonical_entity_as_of_read(rec: &ConceptId, vt: DateTime, tt: DateTime) -> Read {
    let mut p = Params::new();
    p.s("rid", rec.0.clone());
    p.dt("vt", vt);
    p.dt("tt", tt);
    p.read(
        "match $r isa concept, has concept-id $rc; $rc == $rid;
               let $o in canonical-entity-as-of($r, $vt, $tt);
               $o has concept-id $oid;
         fetch { \"id\": $oid };",
    )
}

// ── Belief edges ──────────────────────────────────────────────────────────────
//
// Relation, role, player, key and attribute labels are interpolated into these
// queries: they cannot be `given` parameters. Every label comes from a
// `BeliefEdgeDecl` that the belief-edge registry admitted only after checking it
// against `^[a-z][a-z0-9-]*$`. Values still travel as `given` params.

/// The TypeQL value type that carries `v` in a `given` stage.
fn graph_value_type(v: &GraphValue) -> String {
    match v {
        GraphValue::String(_) => "string".into(),
        GraphValue::Datetime(_) | GraphValue::WriteStamp => "datetime".into(),
        GraphValue::Double(_) => "double".into(),
        GraphValue::Long(_) => "integer".into(),
        GraphValue::Boolean(_) => "boolean".into(),
        GraphValue::Vector(v) => format!("vector({}, \"float32\")", v.len()),
    }
}

/// One `decl` edge from the belief `belief` to the players `edge` names by key,
/// carrying `edge`'s attributes. The op must bind exactly one row, so a missing or
/// ambiguous player fails the write.
///
/// `edge` must already be validated against `decl`: each declared role supplied once,
/// and only declared attributes. Players bind in `decl.roles` order and attributes in
/// `decl.owned_attrs` order.
pub(crate) fn belief_edge_op(
    decl: &BeliefEdgeDecl,
    belief: &MemId,
    edge: &BeliefEdge,
) -> GraphWrite {
    let mut p = Params::new();
    p.s("b", belief.0.clone());
    let mut match_lines = String::from("$bel isa belief, has concept-id $bc; $bc == $b;\n");
    let mut role_players = format!("{}: $bel", decl.belief_role);
    for (i, role) in decl.roles.iter().enumerate() {
        let value = edge
            .players
            .iter()
            .find(|(r, _)| r == role.role)
            .map(|(_, v)| v);
        debug_assert!(
            value.is_some(),
            "edge validated: role {} supplied",
            role.role
        );
        let Some(value) = value else { continue };
        p.add(&format!("p{i}"), &graph_value_type(value), value.clone());
        match_lines.push_str(&format!(
            "           $x{i} isa {}, has {} $k{i}; $k{i} == $p{i};\n",
            role.player, role.key
        ));
        role_players.push_str(&format!(", {}: $x{i}", role.role));
    }
    let mut has = String::new();
    for (i, attr) in decl.owned_attrs.iter().enumerate() {
        let Some((_, value)) = edge.attrs.iter().find(|(a, _)| a == attr.attr) else {
            continue;
        };
        p.add(&format!("a{i}"), attr.value.tql(), value.clone());
        has.push_str(&format!(", has {} == $a{i}", attr.attr));
    }
    let body = format!(
        "match\n           {match_lines}         insert {} ({role_players}){has};",
        decl.relation
    );
    p.write(&body).expecting(1)
}

/// One condition of a belief edge's live-schema check and the type query that
/// confirms it.
pub(crate) struct SchemaCheck {
    /// The condition, as an error message names it.
    pub(crate) condition: String,
    /// A parameterless `fetch` that returns at least one document when the condition
    /// holds.
    pub(crate) read: Read,
}

impl SchemaCheck {
    fn new(condition: String, pattern: &str, var: &str) -> Self {
        let query = format!("match {pattern} let $l = label(${var}); fetch {{ \"l\": $l }};");
        Self {
            condition,
            read: (query, Vec::new(), Vec::new()),
        }
    }
}

/// The type queries that confirm the database schema matches `decl`. Every check
/// passes on at least one document. A check naming a label the schema lacks fails as a
/// query error rather than an empty answer, so an error also fails the check.
///
/// TypeDB cannot match annotations in a type query, so the key check confirms
/// only that the player owns its key, not that the key is `@key` or `@unique`. The
/// write's one-row count still refuses a key that matches more than one player.
pub(crate) fn belief_edge_schema_reads(decl: &BeliefEdgeDecl) -> Vec<SchemaCheck> {
    let rel = decl.relation;
    let mut checks = Vec::new();
    for role in std::iter::once(decl.belief_role).chain(decl.roles.iter().map(|r| r.role)) {
        checks.push(SchemaCheck::new(
            format!("`{rel}` relates `{role}`"),
            &format!("$r label {rel}; $r relates {role};"),
            "r",
        ));
    }
    checks.push(SchemaCheck::new(
        format!("`belief` plays `{rel}:{}`", decl.belief_role),
        &format!("$t label belief; $t plays {rel}:{};", decl.belief_role),
        "t",
    ));
    for role in decl.roles {
        let (player, r, key) = (role.player, role.role, role.key);
        checks.push(SchemaCheck::new(
            format!("`{player}` plays `{rel}:{r}`"),
            &format!("$t label {player}; $t plays {rel}:{r};"),
            "t",
        ));
        checks.push(SchemaCheck::new(
            format!("`{player}` owns its key `{key}`"),
            &format!("$t label {player}; $t owns {key};"),
            "t",
        ));
        // Holds when no type is both a memory item and a `player`, so the role can
        // never bind a belief, an episode or another memory node.
        checks.push(SchemaCheck::new(
            format!("no memory-item type is a `{player}`"),
            &format!("$m label memory-item; not {{ $s sub $m; $s sub {player}; }};"),
            "m",
        ));
    }
    for attr in decl.owned_attrs {
        let a = attr.attr;
        checks.push(SchemaCheck::new(
            format!("`{rel}` owns `{a}`"),
            &format!("$r label {rel}; $r owns {a};"),
            "r",
        ));
    }
    checks
}
