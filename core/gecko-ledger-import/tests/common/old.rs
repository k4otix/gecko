//! The memory of the earlier schema, written by query: what its store recorded for each
//! operation, one batch per operation, so the rows of a batch share a stamp.
//!
//! A batch whose guard does not hold commits nothing, as the store refused the operation.

use chrono::Utc;
use gecko_extension_api::{
    DateTime, Embedder, GraphReader, GraphStore, GraphValue, GraphWrite, MemId, ProvenanceSource,
    RunContext,
};
use gecko_semantic_index::StubEmbedder;

use super::Db;

/// What a belief says, and how it is written. `None` takes what the operation takes then.
#[derive(Debug, Clone, Copy, Default)]
pub struct Belief<'a> {
    pub text: &'a str,
    pub visibility: Option<&'a str>,
    pub confidence: Option<f64>,
    pub tier: Option<&'a str>,
    pub from: Option<DateTime>,
    pub to: Option<DateTime>,
}

pub fn belief(text: &str) -> Belief<'_> {
    Belief {
        text,
        ..Belief::default()
    }
}

/// How a supersede relates the successor to the belief it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The world changed at the successor's start.
    WorldChange,
    /// The old belief was wrong.
    Correction,
    /// The old belief was worded wrongly: its assumptions and blast radius pass on.
    SameClaim,
}

/// A retrieval of a run: its event, and what it surfaced, each with its similarity.
pub struct Retrieval {
    pub event: MemId,
    pub surfaced: Vec<(MemId, f64)>,
}

/// An extension's relation on a belief.
pub enum Edge<'a> {
    Detects { logic: &'a str, technique: &'a str },
    Disposes { logic: &'a str, verdict: &'a str },
}

/// Matches `$x` when it is visible to the actor `$aid`.
fn sees(var: &str) -> String {
    format!("true == visible-to({var}, $aid);")
}

fn mint(kind: &str) -> MemId {
    MemId(format!("mem/{kind}/{}", ulid::Ulid::generate()))
}

/// One query and its parameters.
struct Query {
    body: String,
    names: Vec<String>,
    decls: Vec<String>,
    row: Vec<GraphValue>,
    one: bool,
}

fn q(body: impl Into<String>) -> Query {
    Query {
        body: body.into(),
        names: Vec::new(),
        decls: Vec::new(),
        row: Vec::new(),
        one: false,
    }
}

impl Query {
    fn value(mut self, name: &str, value: GraphValue) -> Self {
        let ty = match &value {
            GraphValue::String(_) => "string".to_owned(),
            GraphValue::Datetime(_) | GraphValue::WriteStamp => "datetime".to_owned(),
            GraphValue::Double(_) => "double".to_owned(),
            GraphValue::Long(_) => "integer".to_owned(),
            GraphValue::Boolean(_) => "boolean".to_owned(),
            GraphValue::Vector(v) => format!("vector({}, \"float32\")", v.len()),
        };
        self.names.push(name.to_owned());
        self.decls.push(format!("${name}: {ty}"));
        self.row.push(value);
        self
    }

    fn s(self, name: &str, value: &str) -> Self {
        self.value(name, GraphValue::String(value.to_owned()))
    }

    fn t(self, name: &str, value: DateTime) -> Self {
        self.value(name, GraphValue::Datetime(value))
    }

    fn d(self, name: &str, value: f64) -> Self {
        self.value(name, GraphValue::Double(value))
    }

    /// The batch's stamp, as `$now`.
    fn now(self) -> Self {
        self.value("now", GraphValue::WriteStamp)
    }

    /// The batch is refused unless this query matches exactly one row.
    fn one(mut self) -> Self {
        self.one = true;
        self
    }

    fn text(&self) -> String {
        if self.decls.is_empty() {
            self.body.clone()
        } else {
            format!("given {};\n{}", self.decls.join(", "), self.body)
        }
    }

    fn write(self) -> GraphWrite {
        let text = self.text();
        let write = GraphWrite::single(text, self.names, self.row);
        if self.one { write.expecting(1) } else { write }
    }
}

fn kind_of(source: &ProvenanceSource) -> &'static str {
    match source {
        ProvenanceSource::Manual => "manual",
        ProvenanceSource::Tool { .. } => "tool",
        other => panic!("no history here is written by {other:?}"),
    }
}

/// The run and its actor, and what the run records of itself once.
fn run_rows(ctx: &RunContext) -> Vec<Query> {
    let rid = ctx.run_id.to_string();
    let once = |attr: &str, value: &str| {
        q(format!(
            "match $run isa doc-run, has run-id $rr; $rr == $rid; not {{ $run has {attr} $prev; }};
             insert $run has {attr} == $v;"
        ))
        .s("rid", &rid)
        .s("v", value)
    };
    let mut rows = vec![
        q("put $run isa doc-run, has run-id == $rid;").s("rid", &rid),
        q("put $ag isa agent, has agent-id == $aid;").s("aid", &ctx.actor.0),
        once("run-actor", &ctx.actor.0),
        once("run-kind", kind_of(&ctx.source)),
    ];
    if let ProvenanceSource::Tool { name } = &ctx.source {
        rows.push(
            q("match $run isa doc-run, has run-id $rr; $rr == $rid;
                   not { $run has run-tool $t; $t == $tool; };
                 insert $run has run-tool == $tool;")
            .s("rid", &rid)
            .s("tool", name),
        );
    }
    rows
}

/// A memory item of `ctx`'s run: `statement` inserts it as `$x`, and its origin and owner
/// follow.
fn item(ctx: &RunContext, statement: &str, owned: &str) -> Query {
    q(format!(
        "match $run isa doc-run, has run-id $rr; $rr == $rid; $ag isa agent, has agent-id == $aid;
         insert {statement}
           source-link (memory: $x, origin: $run), has origin-kind == $kind;
           ownership (owned: $x, owner: $ag){owned};"
    ))
    .s("rid", &ctx.run_id.to_string())
    .s("aid", &ctx.actor.0)
    .s("kind", kind_of(&ctx.source))
}

/// One currently believed interval of belief `id`.
fn interval(id: &MemId, from: DateTime, to: Option<DateTime>) -> Query {
    let end = to.map_or("", |_| ", has valid-to == $to");
    let insert = q(format!(
        "match $b isa belief, has concept-id == $id;
         insert belief-validity (subject: $b), has valid-from == $from,
           has recorded-from == $now{end};"
    ))
    .s("id", &id.0)
    .t("from", from)
    .now()
    .one();
    match to {
        Some(to) => insert.t("to", to),
        None => insert,
    }
}

/// The belief and its first interval, when it takes one of its own.
fn belief_rows(
    ctx: &RunContext,
    id: &MemId,
    new: Belief<'_>,
    tier: &str,
    window: Option<(DateTime, Option<DateTime>)>,
) -> Vec<Query> {
    let confidence = new.confidence.map_or("", |_| ", has confidence == $cf");
    let mut insert = item(
        ctx,
        &format!(
            "$x isa belief, has concept-id == $id, has title == $title,
               has belief-state \"asserted\", has last-access == $at, has salience == $salience,
               has base-activation 1.0, has entrenchment == $tier{confidence};"
        ),
        ", has visibility == $visibility",
    )
    .s("id", &id.0)
    .s("title", new.text)
    .t("at", ctx.occurred_at)
    .d("salience", new.confidence.unwrap_or(0.5))
    .s("tier", tier)
    .s("visibility", new.visibility.unwrap_or("private"));
    if let Some(confidence) = new.confidence {
        insert = insert.d("cf", confidence);
    }
    let mut rows = run_rows(ctx);
    rows.push(insert);
    rows.extend(window.map(|(from, to)| interval(id, from, to)));
    rows
}

/// The embedding the belief carries, unless its window is over.
fn embedding(id: &MemId, text: &str, to: Option<DateTime>) -> Option<Query> {
    if to.is_some_and(|to| to <= Utc::now()) {
        return None;
    }
    let embedder = StubEmbedder::default_dim();
    let vector = embedder.embed_document(text).expect("an embedding");
    Some(
        q("match $b isa belief, has concept-id == $id;
           insert $b has belief-embedding == $vector, has embedding-model == $model;")
        .s("id", &id.0)
        .value("vector", GraphValue::Vector(vector))
        .s("model", embedder.model_id())
        .one(),
    )
}

/// What rests on belief `id`'s end: its embedding goes, when no interval still runs, if
/// `ended_only`.
fn drop_embedding(id: &MemId, ended_only: bool) -> Query {
    let guard = if ended_only {
        "not { $v isa belief-validity, links (subject: $b); not { $v has recorded-to $rt; };
           not { $v has valid-to $to; $to <= $now; }; };"
    } else {
        ""
    };
    let query = q(format!(
        "match $b isa belief, has concept-id == $id, has belief-embedding $e,
           has embedding-model $m; {guard}
         delete has $e of $b; has $m of $b;"
    ))
    .s("id", &id.0);
    if ended_only { query.now() } else { query }
}

/// Closes the currently believed intervals of belief `id` that satisfy `guard`.
fn close(id: &MemId, guard: &str) -> Query {
    q(format!(
        "match $b isa belief, has concept-id == $id;
           $v isa belief-validity, links (subject: $b), has valid-from $from;
           not {{ $v has recorded-to $rt; }}; {guard}
         update $v has recorded-to == $now;"
    ))
    .s("id", &id.0)
    .now()
}

/// Matches as `$x{i}` each of `ids` that the actor `$aid` sees.
fn visible(mut query: Query, ids: &[MemId], ty: &str) -> (Query, String) {
    let mut matches = String::new();
    for (i, id) in ids.iter().enumerate() {
        matches.push_str(&format!(
            "$x{i} isa {ty}, has concept-id == $id{i}; {} ",
            sees(&format!("$x{i}"))
        ));
        query = query.s(&format!("id{i}"), &id.0);
    }
    (query, matches)
}

impl Edge<'_> {
    fn row(&self, id: &MemId) -> Query {
        let query = match *self {
            Self::Detects { logic, technique } => q(
                "match $b isa belief, has concept-id == $id; $c isa concept, has concept-id == $logic;
                   $t isa attack-pattern, has attack-id == $technique;
                 insert technique-detection (detection-claim: $b, detecting-logic: $c,
                   detected-technique: $t);",
            )
            .s("logic", logic)
            .s("technique", technique),
            Self::Disposes { logic, verdict } => q(
                "match $b isa belief, has concept-id == $id; $c isa concept, has concept-id == $logic;
                 insert alert-disposition (disposition-belief: $b, dispositioned-logic: $c),
                   has detection-verdict == $verdict;",
            )
            .s("logic", logic)
            .s("verdict", verdict),
        };
        query.s("id", &id.0).one()
    }
}

/// The tier a belief derived by `method` takes.
fn tier_of(method: &str) -> &'static str {
    match method {
        "human-assertion" => "user-stated",
        "llm-synthesis" => "llm",
        _ => "tool-derived",
    }
}

impl Db {
    /// Commits the queries together. False when a guard of one matched no row.
    async fn batch(&self, queries: Vec<Query>) -> bool {
        let writes: Vec<GraphWrite> = queries.into_iter().map(Query::write).collect();
        match self.store.write(&writes).await {
            Ok(_) => true,
            Err(e) if gecko_extension_api::RowCountMismatch::from_error(&e).is_some() => false,
            Err(e) => panic!("{e}"),
        }
    }

    async fn must(&self, queries: Vec<Query>) {
        assert!(self.batch(queries).await, "a guard of the write held");
    }

    pub async fn observe(&self, ctx: &RunContext, text: &str, event: &str, ingest: &str) -> MemId {
        let id = mint("ep");
        let mut rows = run_rows(ctx);
        rows.push(
            item(
                ctx,
                "$x isa episode, has concept-id == $id, has title == $title,
                   has event-time == $event, has ingest-time == $ingest;",
                "",
            )
            .s("id", &id.0)
            .s("title", text)
            .t("event", super::at(event))
            .t("ingest", super::at(ingest)),
        );
        self.must(rows).await;
        id
    }

    /// The batch that asserts `new`, derived from `evidence`, by a run that had made the
    /// retrieval `recalled`.
    fn assertion(
        &self,
        ctx: &RunContext,
        new: Belief<'_>,
        evidence: &[MemId],
        method: &str,
        recalled: Option<&Retrieval>,
    ) -> (MemId, Vec<Query>) {
        let id = mint("bel");
        let tier = new.tier.unwrap_or(tier_of(method));
        let window = (new.from.unwrap_or(ctx.occurred_at), new.to);
        let mut rows = belief_rows(ctx, &id, new, tier, Some(window));

        let derived = q("").s("aid", &ctx.actor.0);
        let (mut derived, matches) = visible(derived, evidence, "memory-item");
        let sources: String = (0..evidence.len())
            .map(|i| format!(", source: $x{i}"))
            .collect();
        let confidence = new.confidence.map_or("", |_| ", has confidence == $cf");
        derived.body = format!(
            "match $b isa belief, has concept-id == $id; {matches}
             insert derivation (derived: $b{sources}), has derivation-method == $method{confidence};"
        );
        if let Some(confidence) = new.confidence {
            derived = derived.d("cf", confidence);
        }
        rows.push(derived.s("id", &id.0).s("method", method).one());

        // What the run's retrievals surfaced of the evidence, and whether any did.
        let used: Vec<&MemId> = recalled
            .iter()
            .flat_map(|r| &r.surfaced)
            .filter_map(|(item, _)| evidence.contains(item).then_some(item))
            .collect();
        if let Some(recalled) = recalled.filter(|_| !used.is_empty()) {
            rows.push(
                q("match $re isa retrieval-event, has concept-id == $event;
                     $b isa belief, has concept-id == $id;
                   insert informs-synthesis (retrieval: $re, synthesized: $b);")
                .s("event", &recalled.event.0)
                .s("id", &id.0)
                .one(),
            );
            rows.extend(used.iter().map(|item| {
                q("match $re isa retrieval-event, has concept-id == $event;
                     $it isa memory-item, has concept-id == $item;
                     $s isa surfaced, links (surfacer: $re, item: $it);
                   update $s has was-used true;")
                .s("event", &recalled.event.0)
                .s("item", &item.0)
                .one()
            }));
        }
        let provenance = if used.is_empty() { "none" } else { "semantic" };
        rows.push(
            q("match $b isa belief, has concept-id == $id;
               insert $b has retrieval-provenance == $provenance;")
            .s("id", &id.0)
            .s("provenance", provenance)
            .one(),
        );
        rows.extend(embedding(&id, new.text, new.to));
        (id, rows)
    }

    pub async fn assert_belief(
        &self,
        ctx: &RunContext,
        new: Belief<'_>,
        evidence: &[MemId],
        method: &str,
    ) -> MemId {
        let (id, rows) = self.assertion(ctx, new, evidence, method, None);
        self.must(rows).await;
        id
    }

    /// [`assert_belief`](Self::assert_belief), by a run that had made `recalled`.
    pub async fn assert_recalling(
        &self,
        ctx: &RunContext,
        new: Belief<'_>,
        evidence: &[MemId],
        method: &str,
        recalled: &Retrieval,
    ) -> MemId {
        let (id, rows) = self.assertion(ctx, new, evidence, method, Some(recalled));
        self.must(rows).await;
        id
    }

    /// [`assert_belief`](Self::assert_belief), with an extension's relations.
    pub async fn claim(
        &self,
        ctx: &RunContext,
        new: Belief<'_>,
        evidence: &[MemId],
        method: &str,
        edges: &[Edge<'_>],
    ) -> MemId {
        let (id, mut rows) = self.assertion(ctx, new, evidence, method, None);
        rows.extend(edges.iter().map(|edge| edge.row(&id)));
        self.must(rows).await;
        id
    }

    /// Ends `old` by a successor, at `old`'s tier and, unless `new` names one, visibility.
    /// `None` when `old` cannot be ended so.
    pub async fn supersede(
        &self,
        ctx: &RunContext,
        old: &MemId,
        new: Belief<'_>,
        reason: &str,
        mode: Mode,
    ) -> Option<MemId> {
        let (id, rows) = self.supersession(ctx, old, new, reason, mode).await?;
        self.batch(rows).await.then_some(id)
    }

    /// A correction of `old` with the successor's own derivation and relations.
    pub async fn promote(
        &self,
        ctx: &RunContext,
        old: &MemId,
        new: Belief<'_>,
        reason: &str,
        evidence: &[MemId],
        edges: &[Edge<'_>],
    ) -> MemId {
        let new = Belief {
            tier: Some("user-stated"),
            ..new
        };
        let superseded = self
            .supersession(ctx, old, new, reason, Mode::Correction)
            .await;
        let (id, mut rows) = superseded.expect("a belief to promote");
        let (mut derived, matches) = visible(q("").s("aid", &ctx.actor.0), evidence, "memory-item");
        let sources: String = (0..evidence.len())
            .map(|i| format!(", source: $x{i}"))
            .collect();
        derived.body = format!(
            "match $b isa belief, has concept-id == $id; {matches}
             insert derivation (derived: $b{sources}), has derivation-method \"human-assertion\";"
        );
        rows.push(derived.s("id", &id.0).one());
        rows.push(
            q("match $b isa belief, has concept-id == $id;
               insert $b has retrieval-provenance \"none\";")
            .s("id", &id.0)
            .one(),
        );
        rows.extend(edges.iter().map(|edge| edge.row(&id)));
        self.must(rows).await;
        id
    }

    async fn supersession(
        &self,
        ctx: &RunContext,
        old: &MemId,
        new: Belief<'_>,
        reason: &str,
        mode: Mode,
    ) -> Option<(MemId, Vec<Query>)> {
        // The successor's own window. A correction that states none inherits the old one's.
        let explicit = new.from.is_some() || new.to.is_some();
        let from = new.from.unwrap_or(ctx.occurred_at);
        let window = (mode == Mode::WorldChange || explicit).then_some((from, new.to));
        if window.is_some_and(|(from, to)| to.is_some_and(|to| to <= from)) {
            return None;
        }
        let read = q(format!(
            "match $b isa belief, has concept-id == $id, has entrenchment $tier; {}
               $o isa ownership, links (owned: $b), has visibility $v;
             fetch {{ \"tier\": $tier, \"visibility\": $v }};",
            sees("$b")
        ))
        .s("id", &old.0)
        .s("aid", &ctx.actor.0);
        let stored = self
            .store
            .read(&read.text(), &read.names, &read.row)
            .await
            .expect("the old belief");
        let stored = stored.first()?;
        let tier = new.tier.unwrap_or(stored["tier"].as_str().expect("a tier"));
        let visibility = new
            .visibility
            .or(stored["visibility"].as_str())
            .expect("a visibility");

        // A world change keeps what starts before it. When nothing does it is a correction.
        let kept = self.starts_before(old, from).await;
        let world = mode == Mode::WorldChange && kept;

        let id = mint("bel");
        let new = Belief {
            visibility: Some(visibility),
            ..new
        };
        let mut rows = belief_rows(ctx, &id, new, tier, window);
        rows.extend(embedding(&id, new.text, window.and_then(|(_, to)| to)));

        let holds = if mode == Mode::WorldChange {
            "true == holds-at($o, $from);"
        } else {
            ""
        };
        let stored_as = match mode {
            _ if world => "has supersession-mode \"world-change\", has effective-at == $from",
            Mode::SameClaim => "has supersession-mode \"correction\", has same-claim true",
            _ => "has supersession-mode \"correction\"",
        };
        let mut link = q(format!(
            "match $o isa belief, has concept-id == $old, has belief-state \"asserted\"; {} {holds}
               $n isa belief, has concept-id == $id;
             insert supersession (superseded: $o, superseding: $n),
               has supersession-reason == $reason, has created-at == $now, {stored_as};",
            sees("$o")
        ))
        .s("old", &old.0)
        .s("aid", &ctx.actor.0)
        .s("id", &id.0)
        .s("reason", reason)
        .now()
        .one();
        if mode == Mode::WorldChange {
            link = link.t("from", from);
        }
        rows.push(link);
        rows.push(
            q("match $o isa belief, has concept-id == $id;
               update $o has belief-state \"superseded\";")
            .s("id", &old.0)
            .one(),
        );
        if world {
            rows.push(
                q("match $o isa belief, has concept-id == $id;
                       $v isa belief-validity, links (subject: $o), has valid-from $vf;
                       not { $v has recorded-to $rt; };
                       $vf < $eff; not { $v has valid-to $vto; $vto <= $eff; };
                     update $v has recorded-to == $now;
                     insert belief-validity (subject: $o), has $vf, has valid-to == $eff,
                       has recorded-from == $now;")
                .s("id", &old.0)
                .t("eff", from)
                .now(),
            );
            rows.push(close(old, "$from >= $eff;").t("eff", from));
            rows.push(drop_embedding(old, true));
        } else {
            if mode != Mode::WorldChange && !explicit {
                for (read, copy) in [
                    (", has valid-to $to", ", has $to"),
                    ("; not { $v has valid-to $any; }", ""),
                ] {
                    rows.push(
                        q(format!(
                            "match $o isa belief, has concept-id == $old;
                               $n isa belief, has concept-id == $id;
                               $v isa belief-validity, links (subject: $o), has valid-from $vf{read};
                               not {{ $v has recorded-to $rt; }};
                             insert belief-validity (subject: $n), has $vf{copy},
                               has recorded-from == $now;"
                        ))
                        .s("old", &old.0)
                        .s("id", &id.0)
                        .now(),
                    );
                }
            }
            rows.push(close(old, ""));
            rows.push(drop_embedding(old, false));
        }
        if mode == Mode::SameClaim {
            rows.push(
                q(format!(
                    "match $o isa belief, has concept-id == $old; $n isa belief, has concept-id == $id;
                       $run isa doc-run, has run-id == $rid; $ag isa agent, has agent-id == $aid;
                       rests-on (resting: $o, assumption: $a); {}
                     select $n, $a, $ag, $run, $now;
                     distinct;
                     insert rests-on (resting: $n, assumption: $a, declarer: $ag, run: $run),
                       has created-at == $now;",
                    sees("$a")
                ))
                .s("old", &old.0)
                .s("id", &id.0)
                .s("rid", &ctx.run_id.to_string())
                .s("aid", &ctx.actor.0)
                .now(),
            );
        }
        Some((id, rows))
    }

    /// Whether a currently believed interval of `id` starts before `t`.
    async fn starts_before(&self, id: &MemId, t: DateTime) -> bool {
        let read = q("match $b isa belief, has concept-id == $id;
               $v isa belief-validity, links (subject: $b), has valid-from $from;
               not { $v has recorded-to $rt; }; $from < $t;
             fetch { \"from\": $from };")
        .s("id", &id.0)
        .t("t", t);
        let rows = self.store.read(&read.text(), &read.names, &read.row).await;
        !rows.expect("the intervals").is_empty()
    }

    /// False when `id` is not a current belief the actor sees.
    pub async fn retract(&self, ctx: &RunContext, id: &MemId, reason: Option<&str>) -> bool {
        let stated = reason.map_or("", |_| ", has retraction-reason == $reason");
        let mut link = q(format!(
            "match $b isa belief, has concept-id == $id, has belief-state \"asserted\"; {}
               $ag isa agent, has agent-id == $aid; $run isa doc-run, has run-id == $rid;
             insert retraction (retracted: $b, retractor: $ag, run: $run),
               has created-at == $now{stated};",
            sees("$b")
        ))
        .s("id", &id.0)
        .s("aid", &ctx.actor.0)
        .s("rid", &ctx.run_id.to_string())
        .now()
        .one();
        if let Some(reason) = reason {
            link = link.s("reason", reason);
        }
        let mut rows = run_rows(ctx);
        rows.extend([
            link,
            q("match $b isa belief, has concept-id == $id;
               update $b has belief-state \"retracted\";")
            .s("id", &id.0)
            .one(),
            close(id, ""),
            drop_embedding(id, false),
        ]);
        self.batch(rows).await
    }

    /// False when the actor does not see an end of the link.
    pub async fn rests_on(&self, ctx: &RunContext, resting: &MemId, on: &[MemId]) -> bool {
        if on.contains(resting) {
            return false;
        }
        let all: Vec<MemId> = [resting].into_iter().chain(on).cloned().collect();
        let (mut link, matches) = visible(q("").s("aid", &ctx.actor.0), &all, "memory-item");
        let roles: String = (1..all.len())
            .map(|i| format!(", assumption: $x{i}"))
            .collect();
        link.body = format!(
            "match $run isa doc-run, has run-id == $rid; $ag isa agent, has agent-id == $aid; {matches}
             insert rests-on (resting: $x0{roles}, declarer: $ag, run: $run),
               has created-at == $now;"
        );
        let mut rows = run_rows(ctx);
        rows.push(link.s("rid", &ctx.run_id.to_string()).now().one());
        self.batch(rows).await
    }

    /// An anomaly over `claims`.
    pub async fn contest(&self, ctx: &RunContext, claims: &[MemId]) {
        let id = mint("anom");
        let (mut hub, matches) = visible(q("").s("aid", &ctx.actor.0), claims, "belief");
        let roles: String = (0..claims.len())
            .map(|i| format!(", claim: $x{i}"))
            .collect();
        hub.body = format!(
            "match $run isa doc-run, has run-id == $rid; $ag isa agent, has agent-id == $aid; {matches}
             insert $x isa anomaly, has concept-id == $id;
               contradiction (hub: $x{roles}), has created-at == $now;
               source-link (memory: $x, origin: $run), has origin-kind == $kind;
               ownership (owned: $x, owner: $ag);"
        );
        let mut rows = run_rows(ctx);
        rows.push(
            hub.s("rid", &ctx.run_id.to_string())
                .s("kind", kind_of(&ctx.source))
                .s("id", &id.0)
                .now()
                .one(),
        );
        self.must(rows).await;
    }

    /// A prediction about `id`, and the episode that confirmed it.
    pub async fn confirmed_prediction(&self, ctx: &RunContext, id: &MemId, probability: f64) {
        self.must(vec![
            q("match $b isa belief, has concept-id == $id;
               insert prediction-resolution (predicted-belief: $b),
                 has predicted-probability == $probability;")
            .s("id", &id.0)
            .d("probability", probability)
            .one(),
        ])
        .await;
        let episode = mint("ep");
        let mut rows = run_rows(ctx);
        rows.push(
            item(
                ctx,
                "$x isa episode, has concept-id == $id, has title \"prediction resolved: confirmed\",
                   has event-time == $at, has ingest-time == $at;",
                "",
            )
            .s("id", &episode.0)
            .t("at", ctx.occurred_at),
        );
        rows.push(
            q("match $b isa belief, has concept-id == $id; $ep isa episode, has concept-id == $episode;
                 $pr isa prediction-resolution, links (predicted-belief: $b);
               insert $pr links (resolving-episode: $ep); $pr has outcome \"confirmed\";")
            .s("id", &id.0)
            .s("episode", &episode.0)
            .one(),
        );
        self.must(rows).await;
    }

    /// The record of a retrieval that surfaced each of `surfaced` with its similarity.
    pub async fn recall(&self, ctx: &RunContext, surfaced: &[(&MemId, f64)]) -> Retrieval {
        let event = mint("ep");
        let mut record = q("").s("aid", &ctx.actor.0);
        let (mut matches, mut edges) = (String::new(), String::new());
        for (i, (item, score)) in surfaced.iter().enumerate() {
            matches.push_str(&format!(
                "$x{i} isa memory-item, has concept-id == $id{i}; "
            ));
            edges.push_str(&format!(
                "surfaced (surfacer: $re, item: $x{i}), has similarity-score == $score{i},
                   has was-used false; "
            ));
            record = record
                .s(&format!("id{i}"), &item.0)
                .d(&format!("score{i}"), *score);
        }
        record.body = format!(
            "match $run isa doc-run, has run-id == $rid; $ag isa agent, has agent-id == $aid; {matches}
             insert $re isa retrieval-event, has concept-id == $id, has event-time == $at,
                 has ingest-time == $at, has retrieval-method \"semantic\",
                 has candidate-count == $count;
               source-link (memory: $re, origin: $run), has origin-kind == $kind;
               ownership (owned: $re, owner: $ag); {edges}"
        );
        let count = i64::try_from(surfaced.len()).expect("a few");
        let mut rows = run_rows(ctx);
        rows.push(
            record
                .s("rid", &ctx.run_id.to_string())
                .s("kind", kind_of(&ctx.source))
                .s("id", &event.0)
                .t("at", ctx.occurred_at)
                .value("count", GraphValue::Long(count))
                .one(),
        );
        self.must(rows).await;
        Retrieval {
            event,
            surfaced: surfaced.iter().map(|(i, s)| ((*i).clone(), *s)).collect(),
        }
    }

    /// The beliefs `actor` sees that hold at `t`, or, given `c`, held at `t` by what was
    /// recorded up to `c`.
    pub async fn believed(&self, actor: &str, t: DateTime, c: Option<DateTime>) -> Vec<MemId> {
        let (recorded, source) = match c {
            Some(c) => (Some(c), "believed-as-of($t, $c)"),
            None => (None, "believed-at($t)"),
        };
        let mut read = q(format!(
            "match let $b in {source}; {} $b has concept-id $id; fetch {{ \"id\": $id }};",
            sees("$b")
        ))
        .s("aid", actor)
        .t("t", t);
        if let Some(c) = recorded {
            read = read.t("c", c);
        }
        let rows = self.store.read(&read.text(), &read.names, &read.row).await;
        let rows = rows.expect("what is believed");
        rows.iter()
            .map(|row| MemId::new(row["id"].as_str().expect("an id")))
            .collect()
    }
}
