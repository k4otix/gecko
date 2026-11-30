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
    ActorId, BeliefDraft, BeliefEdge, BeliefEdgeDecl, ConceptId, DateTime, DerivationMethod,
    Entrenchment, EpisodeDraft, GraphValue, GraphWrite, MemId, ProvenanceSource, RunContext,
    SchemaMigration, before,
};

/// Schema migrations for databases initialized with an earlier mem schema, oldest
/// first. Each runs only while the database still holds the text it replaces.
pub const MEM_MIGRATIONS: &[SchemaMigration] = &[
    // One cleanup per relation whose roles the shipped schema requires: each
    // deletes the rows missing a required player, so the `@card(1)` the shipped
    // `define` adds commits. Each runs while the role still prints without a card.
    before(
        "mem/derivation-required-roles",
        "relates derived @doc(\"The memory item produced by the derivation.\")",
        "match $r isa derivation; not { $r links (derived: $x); }; delete $r;",
    ),
    before(
        "mem/contradiction-required-roles",
        "relates hub @doc(\"The anomaly node collecting the conflicting claims.\")",
        "match $r isa contradiction; not { $r links (hub: $x); }; delete $r;",
    ),
    before(
        "mem/supersession-required-roles",
        "relates superseded @doc(\"The memory item being deprecated.\")",
        "match $r isa supersession; { not { $r links (superseded: $p0); }; } or { not { $r links (superseding: $p1); }; }; delete $r;",
    ),
    before(
        "mem/source-link-required-roles",
        "relates memory @doc(\"The memory item that was produced.\")",
        "match $r isa source-link; not { $r links (memory: $x); }; delete $r;",
    ),
    before(
        "mem/ownership-required-roles",
        "relates owned @doc(\"The memory item being owned.\")",
        "match $r isa ownership; not { $r links (owned: $x); }; delete $r;",
    ),
    before(
        "mem/rests-on-required-roles",
        "relates resting @doc(\"The memory item that depends on the assumptions.\")",
        "match $r isa rests-on; not { $r links (resting: $x); }; delete $r;",
    ),
    before(
        "mem/resolves-required-roles",
        "relates resolution-belief @doc(\"The identity belief backing the resolution.\")",
        "match $r isa resolves; { not { $r links (resolution-belief: $p0); }; } or { not { $r links (record-a: $p1); }; } or { not { $r links (record-b: $p2); }; }; delete $r;",
    ),
    before(
        "mem/surfaced-required-roles",
        "relates surfacer @doc(\"The retrieval event that surfaced the item.\")",
        "match $r isa surfaced; { not { $r links (surfacer: $p0); }; } or { not { $r links (item: $p1); }; }; delete $r;",
    ),
    before(
        "mem/informs-synthesis-required-roles",
        "relates retrieval @doc(\"The retrieval event that fed the synthesis.\")",
        "match $r isa informs-synthesis; { not { $r links (retrieval: $p0); }; } or { not { $r links (synthesized: $p1); }; }; delete $r;",
    ),
    // Belief's `@doc` sits on its `sub` declaration, which `redefine` cannot reach;
    // the shipped `define` sets the new text once the old one is gone.
    before(
        "mem/belief-required-window-doc",
        "@doc(\"A bitemporal proposition the system holds, with a lifecycle state, optional confidence and entrenchment, and an optional validity window.\")",
        "undefine @doc from belief sub memory-item;",
    ),
    // `memory-item`'s `@doc` likewise sits on its `sub` declaration.
    before(
        "mem/memory-item-doc",
        "@doc(\"Abstract root of the four-layer epistemic memory substrate; every memory node carries activation and salience for recall and can participate in derivation, evidence, support/attack, supersession, and assumption dependencies.\")",
        "undefine @doc from memory-item sub okf-concept;",
    ),
    // An upgraded database can hold another relation that prints the same
    // `owns valid-from` line, so the trigger takes belief's next line and the start
    // of its plays too.
    before(
        "mem/belief-valid-from-required",
        "  owns valid-from @card(0..1),\n  owns valid-to @card(0..1),\n  plays ",
        "redefine belief owns valid-from @card(1);",
    ),
    // The index reports similarity as an unclamped f32, so a recorded score can sit
    // just outside the cosine range; each runs while the score has no range.
    before(
        "mem/similarity-score-clamp-high",
        "owns similarity-score @card(0..1),",
        "match $r isa surfaced, has similarity-score $s; $s > 1.0; update $r has similarity-score 1.0;",
    ),
    before(
        "mem/similarity-score-clamp-low",
        "owns similarity-score @card(0..1),",
        "match $r isa surfaced, has similarity-score $s; $s < -1.0; update $r has similarity-score -1.0;",
    ),
];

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

/// Entrenchment tier implied by a derivation method (invariant 7 flavour: how
/// defeasible the resulting belief is).
pub(crate) fn entrenchment_for(method: DerivationMethod) -> &'static str {
    match method {
        DerivationMethod::HumanAssertion => "user-stated",
        DerivationMethod::LlmSynthesis => "llm",
        DerivationMethod::TypeJoin
        | DerivationMethod::Cardinality
        | DerivationMethod::FunctionalDependency
        | DerivationMethod::TypeDbFunction
        | DerivationMethod::ExternalTool => "tool-derived",
    }
}

/// Entrenchment strength for an entrenchment string read from the graph: **higher
/// is more entrenched** (`axiom` = 4 … `llm` = 0), the @values order. An unknown or
/// absent string ranks as the least entrenched (0) so it can never *block* a
/// supersede — the invariant-7 guard only rejects an explicit downgrade. Delegates
/// to [`Entrenchment::strength`] so the ranking has a single source of truth.
pub(crate) fn entrenchment_rank(entrenchment: &str) -> u8 {
    Entrenchment::from_str(entrenchment)
        .map(|e| e.strength())
        .unwrap_or(0)
}

/// Reads the stored `entrenchment` attribute of a belief `visible-to` `actor`, by
/// concept-id (invariant-7 guard input). `None` when the belief is absent, not
/// visible to `actor`, or carries no entrenchment.
pub(crate) fn read_entrenchment_read(
    old: &MemId,
    actor: &ActorId,
) -> (String, Vec<String>, Vec<GraphValue>) {
    let mut p = Params::new();
    p.s("bid", old.0.clone());
    p.s("aid", actor.0.clone());
    p.read(
        "match $b isa belief, has concept-id $bc, has entrenchment $e; $bc == $bid;
               $ag isa agent, has agent-id $aa; $aa == $aid;
               true == visible-to($b, $ag);
         fetch { \"e\": $e };",
    )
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
}

/// Binds a list of concept-ids as typed string params and appends one `match` line
/// per id binding a fresh entity variable (`${entity_var}{i}`, of type `entity_type`,
/// via concept var `${concept_var}{i}`) equal to param `${param}{i}`. Returns the
/// bound entity variable names (e.g. `$m0`, `$m1`) in order so the caller can build
/// the role/insert fragment that references them. Factors the id-list-binding loop
/// shared by `derivation_op` / `contest_ops` / `rests_on_ops` / `retrieval_event_ops`.
fn bind_id_list<I, S>(
    p: &mut Params,
    match_lines: &mut String,
    ids: I,
    entity_type: &str,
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
        p.s(&format!("{param}{i}"), id.into());
        match_lines.push_str(&format!(
            "           ${entity_var}{i} isa {entity_type}, has concept-id ${concept_var}{i}; ${concept_var}{i} == ${param}{i};\n"
        ));
        vars.push(format!("${entity_var}{i}"));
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

/// Ensures the actor's `agent` node exists (keyed on agent-id).
fn ensure_agent(ctx: &RunContext) -> GraphWrite {
    let mut p = Params::new();
    p.s("aid", ctx.actor.0.clone());
    p.write("put $ag isa agent, has agent-id == $aid;")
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
    vec![ensure_run(ctx), ensure_agent(ctx), p.write(body)]
}

/// The belief-insert ops shared by `assert_belief` and `supersede`'s new belief.
/// Sets belief-state "asserted", valid-from, the ACT-R decay attrs (salience,
/// base-activation, last-access) so recall's `retrieval-score` has inputs, plus the
/// run + actor stamps, and the belief's one open interval from `ctx.occurred_at`.
pub(crate) fn insert_belief_ops(
    ctx: &RunContext,
    b: &BeliefDraft,
    id: &MemId,
    entrenchment: &str,
) -> Vec<GraphWrite> {
    let mut p = Params::new();
    p.s("bid", id.0.clone());
    p.s("ttl", b.text.clone());
    p.dt("vf", ctx.occurred_at);
    p.dt("la", ctx.occurred_at);
    p.s("rid", ctx.run_id.to_string());
    p.s("aid", ctx.actor.0.clone());
    p.s("kind", origin_kind(&ctx.source));
    p.s("vis", b.visibility.as_str());
    p.s("ent", entrenchment);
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
               has valid-from == $vf, has last-access == $la, has salience == $sal,
               has base-activation == $ba, has entrenchment == $ent{conf_frag};
           source-link (memory: $b, origin: $run), has origin-kind == $kind;
           ownership (owned: $b, owner: $ag), has visibility == $vis;"
    );
    vec![
        ensure_run(ctx),
        ensure_agent(ctx),
        p.write(&body),
        belief_validity_insert_op(id, ctx.occurred_at, None),
    ]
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
/// one row and carries no row expectation, so it must follow a `visible-to`-gated
/// `expecting(1)` op on `old` in the same batch.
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
/// `visible-to`-gated `expecting(1)` op on `old` in the same batch.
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
/// carries no row expectation, so it must follow a `visible-to`-gated `expecting(1)`
/// op on `id` in the same batch.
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

/// The `derivation` for a belief: its evidence MemIds ARE its `source`s (so
/// `derivation-chain` / `blast-radius` traverse them). Returns `None` for an
/// evidence-less belief — `derivation relates source @card(1..)` forbids a
/// sourceless derivation, and a belief with no evidence is a root, not a derived
/// claim. Every piece of evidence must be visible to `actor`: a belief through
/// `visible-to`, any other memory item by the same rule applied to its ownership
/// (team or shared visibility, or owned by `actor`). Non-belief items carry no
/// visibility, so in practice they are visible only to their owners.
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
    let mut match_lines = String::from(
        "$b isa belief, has concept-id $bc; $bc == $bid;\n           $ag isa agent, has agent-id $aa; $aa == $aid;\n",
    );
    let mut source_roles = String::new();
    for (i, var) in bind_id_list(
        &mut p,
        &mut match_lines,
        evidence.iter().map(|e| e.0.clone()),
        "memory-item",
        "m",
        "mc",
        "e",
    )
    .into_iter()
    .enumerate()
    {
        match_lines.push_str(&visible_item_clause(&var, &i.to_string()));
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

/// `supersede`: link old → new with the supersession stamped at the write stamp,
/// flip old's belief-state to "superseded" and close old's `valid-to` at `closed_at`,
/// the instant the successor's opens. The link matches only a currently asserted
/// `old` that is `visible-to` `actor`, so superseding a superseded, retracted or
/// out-of-scope belief matches no row and rolls the whole batch back.
pub(crate) fn supersession_ops(
    actor: &ActorId,
    old: &MemId,
    new_id: &MemId,
    reason: &str,
    closed_at: DateTime,
) -> Vec<GraphWrite> {
    let mut link = Params::new();
    link.s("oid", old.0.clone());
    link.s("nid", new_id.0.clone());
    link.s("reason", reason);
    link.stamp("ca");
    link.s("aid", actor.0.clone());
    let link_op = link
        .write(
            "match
           $o isa belief, has concept-id $oc, has belief-state \"asserted\"; $oc == $oid;
           $ag isa agent, has agent-id $aa; $aa == $aid;
           true == visible-to($o, $ag);
           $n isa belief, has concept-id $nc; $nc == $nid;
         insert supersession (superseded: $o, superseding: $n),
             has supersession-reason == $reason, has created-at == $ca;",
        )
        .expecting(1);

    let mut flip = Params::new();
    flip.s("oid", old.0.clone());
    let flip_op = flip
        .write(
            "match $o isa belief, has concept-id $oc; $oc == $oid;
         update $o has belief-state \"superseded\";",
        )
        .expecting(1);

    vec![link_op, flip_op, close_valid_to_op(old, closed_at)]
}

/// Closes belief `id`'s validity window at `at`: sets `valid-to` to `at` unless the
/// window already ended at or before `at`, so it never extends one. It carries no
/// row expectation, because an already-ended window matches nothing, and no
/// visibility gate: it must follow a `visible-to`-gated `expecting(1)` op on the same
/// belief in the same batch, so a refused write rolls it back.
pub(crate) fn close_valid_to_op(id: &MemId, at: DateTime) -> GraphWrite {
    let mut p = Params::new();
    p.s("id", id.0.clone());
    p.dt("t", at);
    p.write(
        "match $b isa belief, has concept-id $bc; $bc == $id;
           not { $b has valid-to $vt; $vt <= $t; };
         update $b has valid-to == $t;",
    )
}

/// The index of [`retraction_ops`]' `visible-to`-gated link op, the first op a
/// refused retract fails on.
pub(crate) const RETRACTION_LINK_OP: usize = 2;

/// `retract`: records who withdrew belief `id`, in which run and why, stamped at the
/// write stamp, flips its belief-state to "retracted" and closes its `valid-to` at
/// `ctx.occurred_at`.
/// The link matches only a currently asserted `id` that is `visible-to` the actor,
/// so retracting a superseded, retracted, missing or out-of-scope belief matches no
/// row and rolls the whole batch back. An absent `reason` writes no
/// `retraction-reason`.
pub(crate) fn retraction_ops(
    ctx: &RunContext,
    id: &MemId,
    reason: Option<&str>,
) -> Vec<GraphWrite> {
    let mut link = Params::new();
    link.s("id", id.0.clone());
    link.s("aid", ctx.actor.0.clone());
    link.s("rid", ctx.run_id.to_string());
    link.stamp("ca");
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
           true == visible-to($b, $ag);
         insert retraction (retracted: $b, retractor: $ag, run: $run),
             has created-at == $ca{reason_frag};"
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

    vec![
        ensure_run(ctx),
        ensure_agent(ctx),
        link_op,
        flip_op,
        close_valid_to_op(id, ctx.occurred_at),
    ]
}

/// `contest`: a `contradiction` → `anomaly` hub over `claims` (2..), run + actor
/// stamped, with the contradiction's `created-at` at the write stamp. Every claim
/// must be `visible-to` the actor.
pub(crate) fn contest_ops(ctx: &RunContext, anomaly: &MemId, claims: &[MemId]) -> Vec<GraphWrite> {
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
        "belief",
        "cl",
        "cc",
        "c",
    ) {
        match_lines.push_str(&format!("           true == visible-to({var}, $ag);\n"));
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
    vec![
        ensure_run(ctx),
        ensure_agent(ctx),
        p.write(&body).expecting(1),
    ]
}

/// A match line requiring memory item `var` to be visible to the actor bound as
/// `$ag`: a belief through `visible-to`, any other memory item through its
/// `ownership` (team or shared visibility, or owned by the actor). `tag` suffixes the
/// clause's own variables, so the clause can appear once per item in one query.
fn visible_item_clause(var: &str, tag: &str) -> String {
    format!(
        "           {{ {var} isa belief; true == visible-to({var}, $ag); }} or {{
             not {{ {var} isa belief; }};
             not {{ not {{
               {{ $vo{tag} isa ownership, links (owned: {var}), has visibility $vv{tag};
                 {{ $vv{tag} == \"team\"; }} or {{ $vv{tag} == \"shared\"; }}; }}
               or {{ $vp{tag} isa ownership, links (owned: {var}, owner: $ag); }};
             }}; }};
           }};\n"
    )
}

/// `rests_on`: a `rests-on` edge (resting depends on assumptions 1..), stamped with
/// the declaring agent, the run and the write stamp. The link op matches only when the
/// resting item and every assumption are visible to the actor, so it is
/// `expecting(1)` and follows the run and agent ensures.
pub(crate) fn rests_on_ops(
    ctx: &RunContext,
    resting: &MemId,
    assumptions: &[MemId],
) -> Vec<GraphWrite> {
    let mut p = Params::new();
    p.s("res", resting.0.clone());
    p.s("rid", ctx.run_id.to_string());
    p.s("aid", ctx.actor.0.clone());
    p.stamp("ca");
    let mut match_lines = String::from(
        "$run isa doc-run, has run-id $rr; $rr == $rid;
           $ag isa agent, has agent-id $aa; $aa == $aid;
           $r isa memory-item, has concept-id $rc; $rc == $res;\n",
    );
    match_lines.push_str(&visible_item_clause("$r", "r"));
    let mut roles = String::new();
    for (k, var) in bind_id_list(
        &mut p,
        &mut match_lines,
        assumptions.iter().map(|a| a.0.clone()),
        "memory-item",
        "as",
        "asc",
        "asid",
    )
    .into_iter()
    .enumerate()
    {
        match_lines.push_str(&visible_item_clause(&var, &format!("as{k}")));
        roles.push_str(&format!(", assumption: {var}"));
    }
    let body = format!(
        "match\n           {match_lines}         insert rests-on (resting: $r{roles}, declarer: $ag, run: $run), has created-at == $ca;"
    );
    vec![
        ensure_run(ctx),
        ensure_agent(ctx),
        p.write(&body).expecting(1),
    ]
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

// ── Index reconciliation reads ────────────────────────────────────────────────

/// Enumerates current-state **beliefs** (asserted, not superseded/retracted) with
/// their embeddable title text and denormalized FilterMeta (owner/visibility). The
/// index is fully rebuildable from these (invariant 8). Deterministic ordering is
/// imposed host-side (sorted by concept-id) so any reconstruction yields an
/// identical ANN graph.
pub(crate) fn enumerate_beliefs_read() -> &'static str {
    "match
       $b isa belief, has concept-id $bid, has title $ttl, has belief-state $st;
       $st == \"asserted\";
       $b has valid-from $vf;
       $own isa ownership, links (owned: $b, owner: $ag);
       $own has visibility $vis;
       $ag has agent-id $aid;
     fetch { \"id\": $bid, \"text\": $ttl, \"owner\": $aid, \"vis\": $vis, \"vf\": $vf };"
}

/// Enumerates current-state **episodes** (excluding retrieval-events, which are
/// provenance records, not embeddable content) with their title text and owner.
pub(crate) fn enumerate_episodes_read() -> &'static str {
    "match
       $e isa episode, has concept-id $eid, has title $ttl, has event-time $et;
       not { $e isa retrieval-event; };
       $own isa ownership, links (owned: $e, owner: $ag);
       $ag has agent-id $aid;
     fetch { \"id\": $eid, \"text\": $ttl, \"owner\": $aid, \"vf\": $et };"
}

// ── Retrieval-provenance write path ───────────────────────────────────────────

/// `retrieval-event`: the stamped episodic record that a semantic retrieval
/// happened, plus a `surfaced` edge per gated candidate (with its similarity score
/// and `was-used=false`). This is an authoritative episodic write, DISTINCT from
/// the best-effort index upsert (invariant 8 — two ledgers). The last op must match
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
        "memory-item",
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
    vec![
        ensure_run(ctx),
        ensure_agent(ctx),
        p.write(&body).expecting(1),
    ]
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
/// it (plus the outcome) to the belief's open `prediction-resolution`. The last op
/// matches only a prediction with no outcome yet and must affect exactly one row.
pub(crate) fn resolve_prediction_ops(
    ctx: &RunContext,
    b: &MemId,
    ep_id: &MemId,
    outcome: &str,
) -> Vec<GraphWrite> {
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

    vec![ensure_run(ctx), ensure_agent(ctx), ep_op, link_op]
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

/// Matches belief `n` when `gate($n, $agent, $now)` holds.
pub(crate) fn gate_read(n: &MemId, agent: &ActorId, now: DateTime) -> Read {
    let mut p = Params::new();
    p.s("nid", n.0.clone());
    p.s("aid", agent.0.clone());
    p.dt("now", now);
    p.read(
        "match $b isa belief, has concept-id $bc; $bc == $nid;
               $ag isa agent, has agent-id $aa; $aa == $aid;
               true == gate($b, $ag, $now);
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

/// `select-for-context($agent, $now)`: each belief id, score and `last-access`.
pub(crate) fn select_for_context_read(agent: &ActorId, now: DateTime) -> Read {
    let mut p = Params::new();
    p.s("aid", agent.0.clone());
    p.dt("now", now);
    p.read(
        "match $ag isa agent, has agent-id $aa; $aa == $aid;
               let $b, $score in select-for-context($ag, $now);
               $b has concept-id $bid;
         fetch { \"id\": $bid, \"score\": $score, \"la\": $b.last-access };",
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

/// The beliefs in `blast-radius($r)` of memory item `retracted` that are
/// `visible-to` `actor` and still current. `retracted` is excluded explicitly,
/// though after a retraction commits `is-superseded` already excludes it.
pub(crate) fn visible_blast_radius_read(retracted: &MemId, actor: &ActorId) -> Read {
    let mut p = Params::new();
    p.s("rid", retracted.0.clone());
    p.s("aid", actor.0.clone());
    p.read(
        "match $r isa memory-item, has concept-id $rc; $rc == $rid;
               $ag isa agent, has agent-id $aa; $aa == $aid;
               let $m in blast-radius($r);
               $m isa belief, has concept-id $mid;
               not { $m is $r; };
               true == visible-to($m, $ag);
               not { true == is-superseded($m); };
         fetch { \"id\": $mid };",
    )
}

/// `canonical-entity($rec)` of record `rec`.
pub(crate) fn canonical_entity_read(rec: &ConceptId) -> Read {
    let mut p = Params::new();
    p.s("rid", rec.0.clone());
    p.read(
        "match $r isa concept, has concept-id $rc; $rc == $rid;
               let $o in canonical-entity($r);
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

/// `believed-at($t)` restricted to beliefs `visible-to` `actor`: each belief's id and
/// title for as-of recall, newest `valid-from` first, ties broken by concept id.
/// A belief superseded after `at` is returned; its successor is not. An actor with
/// no `agent` node matches nothing, so its as-of recall is empty, as with
/// `gated_candidate_read`.
pub(crate) fn believed_at_chunks_read(at: DateTime, actor: &ActorId) -> Read {
    let mut p = Params::new();
    p.dt("t", at);
    p.s("aid", actor.0.clone());
    p.read(
        "match $ag isa agent, has agent-id $aa; $aa == $aid;
               let $b in believed-at($t);
               true == visible-to($b, $ag);
               $b has concept-id $bid, has valid-from $vf;
         sort $vf desc, $bid asc;
         fetch { \"id\": $bid, \"title\": $b.title };",
    )
}

/// One recall candidate's title, `retrieval-score` and `last-access`, matched only
/// when it passes `gate` for `actor` at `now`.
pub(crate) fn gated_candidate_read(cid: &ConceptId, actor: &ActorId, now: DateTime) -> Read {
    let mut p = Params::new();
    p.s("cid", cid.0.clone());
    p.s("aid", actor.0.clone());
    p.dt("now", now);
    p.read(
        "match $b isa belief, has concept-id $bc; $bc == $cid;
               $ag isa agent, has agent-id $aa; $aa == $aid;
               true == gate($b, $ag, $now);
               let $act in retrieval-score($b, $now);
         fetch { \"title\": $b.title, \"act\": $act, \"la\": $b.last-access };",
    )
}

// ── Belief edges ──────────────────────────────────────────────────────────────
//
// Relation, role, player, key and attribute labels are interpolated into these
// queries: they cannot be `given` parameters. Every label comes from a
// `BeliefEdgeDecl` that the belief-edge registry admitted only after checking it
// against `^[a-z][a-z0-9-]*$`. Values still travel as `given` params.

/// The TypeQL value type that carries `v` in a `given` stage.
fn graph_value_type(v: &GraphValue) -> &'static str {
    match v {
        GraphValue::String(_) => "string",
        GraphValue::Datetime(_) | GraphValue::WriteStamp => "datetime",
        GraphValue::Double(_) => "double",
        GraphValue::Long(_) => "integer",
        GraphValue::Boolean(_) => "boolean",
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
        p.add(&format!("p{i}"), graph_value_type(value), value.clone());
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
