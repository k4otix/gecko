//! The oracle's database: one throwaway TypeDB database per test, wiped per case.

use std::collections::BTreeSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use cyber_gecko::CyberGecko;
use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, DbError, TlsMode, TypeDbRouter};
use gecko_engine::db::write_stamp::FixedClock;
use gecko_extension_api::{
    ActorId, BeliefDraft, BeliefEdge, BeliefEdgeWriter, DerivationMethod, EpistemicError,
    EpistemicWriter, GeckoExtension, GraphReader, GraphStore, GraphValue, GraphWrite, MemId,
    ProvenanceSource, RunContext, SupersedeMode,
};
use mem_gecko::{BeliefEdgeRegistry, MemGecko, MemWriter};
use tokio::sync::Mutex;

use crate::graph::*;
use crate::model::{FollowUp, claim_times};

/// A throwaway database with core, mem and cyber schema, and the runtime that drives
/// it. Dropping it deletes the database without panicking.
pub struct Db {
    pub rt: Arc<tokio::runtime::Runtime>,
    pub router: Arc<Mutex<TypeDbRouter>>,
    pub name: String,
    pub registry: BeliefEdgeRegistry,
}

/// A router error as the oracle reads it: an unreachable server is an infrastructure
/// fault, anything else a storage error.
pub fn db_error(e: DbError) -> EpistemicError {
    match e {
        DbError::Unreachable(m) => EpistemicError::Unreachable(m),
        other => EpistemicError::Storage(other.to_string()),
    }
}

/// The belief-edge registry of core, mem and cyber.
pub fn registry() -> BeliefEdgeRegistry {
    BeliefEdgeRegistry::from_extensions(
        CORE_SCHEMA,
        &[mem_gecko::extension(), cyber_gecko::extension()],
    )
    .expect("belief-edge registry")
}

/// A multi-thread runtime for one test.
pub fn runtime() -> Arc<tokio::runtime::Runtime> {
    Arc::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("a runtime"),
    )
}

/// A router for `database` on `address`.
pub fn router(address: &str, database: &str) -> TypeDbRouter {
    TypeDbRouter::new(DbConfig {
        address: address.to_string(),
        database: database.to_string(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    })
}

impl Db {
    /// Creates `cyberoracle_<uuid>` and applies core, mem and cyber schema.
    pub fn create() -> Db {
        let name = format!("cyberoracle_{}", uuid::Uuid::new_v4().simple());
        // The guard exists before the first schema apply creates the database, so a
        // failed apply still drops it.
        let db = Db {
            rt: runtime(),
            router: Arc::new(Mutex::new(router("localhost:1729", &name))),
            name,
            registry: registry(),
        };
        db.rt.block_on(async {
            let mut router = db.router.lock().await;
            router.apply_schema(CORE_SCHEMA).await.expect("core schema");
            for ext in [
                Box::new(MemGecko::new()) as Box<dyn GeckoExtension>,
                Box::new(CyberGecko::new()),
            ] {
                router
                    .apply_schema(ext.schema())
                    .await
                    .unwrap_or_else(|e| panic!("{} schema: {e}", ext.name()));
            }
        });
        db
    }

    /// A store over the database's shared router.
    pub fn store(&self) -> RouterGraphStore {
        RouterGraphStore::new(self.router.clone())
    }

    /// Deletes every relation, then every entity, then every attribute instance, in
    /// one transaction.
    pub async fn reset(&self) -> Result<(), EpistemicError> {
        let writes: Vec<GraphWrite> = ["relation", "entity", "attribute"]
            .iter()
            .map(|kind| GraphWrite::plain(format!("match {kind} $t; $x isa! $t; delete $x;")))
            .collect();
        self.store().write(&writes).await.map(|_| ())
    }

    /// The number of entity and relation instances in the database.
    pub async fn counts(&self) -> Result<(usize, usize), EpistemicError> {
        let store = self.store();
        let mut out = [0; 2];
        for (i, kind) in ["entity", "relation"].into_iter().enumerate() {
            out[i] = store
                .read(
                    &format!("match {kind} $t; $x isa! $t; fetch {{ \"t\": $t }};"),
                    &[],
                    &[],
                )
                .await?
                .len();
        }
        Ok((out[0], out[1]))
    }

    /// A memory writer and its cyber belief-edge writer, both stamping every write
    /// exactly `t` and reading `t` as their clock.
    pub async fn claim_writer_at(
        &self,
        t: DateTime<Utc>,
    ) -> Result<(Arc<MemWriter>, Arc<dyn BeliefEdgeWriter>), EpistemicError> {
        let clock = Arc::new(FixedClock(t));
        let handle = self
            .router
            .lock()
            .await
            .graph_handle()
            .await
            .map_err(db_error)?
            .with_clock(clock.clone());
        let mem = Arc::new(
            MemWriter::new(Arc::new(RouterGraphStore::from_handle(handle)), None)
                .with_clock(clock)
                .with_belief_edges(self.registry.clone()),
        );
        let edges = mem
            .edge_writer_for("cyber-gecko")
            .map_err(|e| EpistemicError::Storage(e.to_string()))?;
        Ok((mem, edges))
    }
}

impl Drop for Db {
    fn drop(&mut self) {
        let (rt, router, name) = (self.rt.clone(), self.router.clone(), self.name.clone());
        let delete = async move {
            let mut router = router.lock().await;
            for _ in 0..30 {
                match router.delete_database(&name).await {
                    Ok(()) => return,
                    Err(e) if e.to_string().contains("in use") => {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                    Err(e) => {
                        eprintln!("cyber oracle: dropping {name} failed: {e}");
                        return;
                    }
                }
            }
            eprintln!("cyber oracle: {name} still in use after retries; leaving it");
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            eprintln!(
                "cyber oracle: {} dropped inside a runtime; leaving it",
                self.name
            );
            return;
        }
        rt.block_on(delete);
    }
}

// ── inserting a generated graph ─────────────────────────────────────────────────

/// Why a case stopped before its end.
#[derive(Debug)]
pub enum CaseError {
    /// A database error: an unreachable server stops the run, anything else fails.
    Db(EpistemicError),
    /// A disagreement with the evaluator, or a setup write refused.
    Fail(String),
}

impl From<EpistemicError> for CaseError {
    fn from(e: EpistemicError) -> Self {
        CaseError::Db(e)
    }
}

/// When the item keyed `key` was retired: 30 days before `NOW` or ten years after it,
/// by the key's byte sum, so a check that compares `retired-at` with a time instead of
/// testing its presence disagrees.
fn retired_at(key: &str) -> DateTime<Utc> {
    if key.bytes().map(u32::from).sum::<u32>() % 2 == 0 {
        crate::now() - chrono::Duration::days(30)
    } else {
        crate::now() + chrono::Duration::days(3650)
    }
}

/// One insert of an entity of `kind`, its attributes passed as `given` parameters.
struct Insert {
    kind: &'static str,
    /// The flags set true.
    flags: Vec<&'static str>,
    clauses: Vec<String>,
    vars: Vec<String>,
    values: Vec<GraphValue>,
}

impl Insert {
    fn new(kind: &'static str, concept_id: String) -> Insert {
        let mut i = Insert {
            kind,
            flags: vec![],
            clauses: vec![],
            vars: vec![],
            values: vec![],
        };
        i.has("concept-id", GraphValue::from(concept_id));
        i
    }

    fn has(&mut self, attr: &str, value: GraphValue) -> &mut Self {
        let var = format!("v{}", self.vars.len());
        self.clauses.push(format!("has {attr} == ${var}"));
        self.vars.push(var);
        self.values.push(value);
        self
    }

    fn has_all(&mut self, attr: &str, values: impl IntoIterator<Item = String>) -> &mut Self {
        for v in values {
            self.has(attr, GraphValue::from(v));
        }
        self
    }

    fn liveness(&mut self, l: Liveness) -> &mut Self {
        match l {
            Liveness::Live => {}
            Liveness::RetiredAt => {
                let key = match &self.values[0] {
                    GraphValue::String(id) => id.clone(),
                    other => unreachable!("the first value is the concept id, not {other:?}"),
                };
                self.has("retired-at", GraphValue::Datetime(retired_at(&key)));
            }
            Liveness::Revoked => self.flag("revoked"),
            Liveness::Deprecated => self.flag("deprecated"),
        }
        self
    }

    fn flag(&mut self, flag: &'static str) {
        self.flags.push(flag);
        self.has(flag, GraphValue::Boolean(true));
    }

    /// The insert; with `explicit_false`, each flag not set true is written `false`.
    fn write(mut self, explicit_false: bool) -> GraphWrite {
        if explicit_false {
            for f in ["revoked", "deprecated"] {
                if !self.flags.contains(&f) {
                    self.has(f, GraphValue::Boolean(false));
                }
            }
        }
        let given: Vec<String> = self
            .vars
            .iter()
            .zip(&self.values)
            .map(|(v, x)| {
                let ty = match x {
                    GraphValue::Datetime(_) => "datetime",
                    GraphValue::Boolean(_) => "boolean",
                    GraphValue::String(_) => "string",
                    other => unreachable!("an insert never binds {other:?}"),
                };
                format!("${v}: {ty}")
            })
            .collect();
        GraphWrite::single(
            format!(
                "given {}; insert $x isa {}, {};",
                given.join(", "),
                self.kind,
                self.clauses.join(", ")
            ),
            self.vars,
            self.values,
        )
    }
}

const AP: &str = "attack-pattern";

/// A relation of `relation` linking the cyber objects whose concept ids are given,
/// by role; it must insert exactly one row.
fn link(relation: &str, players: &[(&str, &str, String)]) -> GraphWrite {
    let given: Vec<String> = (0..players.len())
        .map(|i| format!("$p{i}: string"))
        .collect();
    let matches: Vec<String> = (0..players.len())
        .map(|i| {
            format!(
                "$x{i} isa {}, has concept-id $c{i}; $c{i} == $p{i};",
                players[i].1
            )
        })
        .collect();
    let roles: Vec<String> = players
        .iter()
        .enumerate()
        .map(|(i, (role, _, _))| format!("{role}: $x{i}"))
        .collect();
    GraphWrite::single(
        format!(
            "given {}; match {} insert $r isa {relation}, links ({});",
            given.join(", "),
            matches.join(" "),
            roles.join(", ")
        ),
        (0..players.len()).map(|i| format!("p{i}")).collect(),
        players
            .iter()
            .map(|(_, _, id)| GraphValue::from(id.as_str()))
            .collect(),
    )
    .expecting(1)
}

fn technique_flag(i: &mut Insert, flag: DeadFlag) {
    i.flag(match flag {
        DeadFlag::Revoked => "revoked",
        DeadFlag::Deprecated => "deprecated",
    });
}

fn ctx(actor: &str, t: DateTime<Utc>) -> RunContext {
    RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, t)
}

fn claim_draft(
    c: &GenClaim,
    valid_from: Option<DateTime<Utc>>,
    valid_to: Option<DateTime<Utc>>,
) -> BeliefDraft {
    BeliefDraft {
        text: format!("oracle/logic/{} detects technique {}", c.logic, c.technique),
        visibility: Some(c.visibility),
        confidence: Some(0.9),
        entrenchment: None,
        valid_from,
        valid_to,
    }
}

impl Db {
    /// Inserts `g`'s structure in one transaction, entities before relations.
    pub async fn insert_structure(&self, g: &GenGraph) -> Result<(), EpistemicError> {
        let mut w: Vec<GraphWrite> = Vec::new();
        for (i, t) in g.techniques.iter().enumerate() {
            let mut ins = Insert::new("attack-pattern", technique_concept_id(g, i));
            match t.lifecycle {
                Lifecycle::Live { has_attack_id } => {
                    if has_attack_id {
                        ins.has("attack-id", GraphValue::from(technique_attack_id(i)));
                    }
                }
                Lifecycle::RetiredAt { has_attack_id } => {
                    if has_attack_id {
                        ins.has("attack-id", GraphValue::from(technique_attack_id(i)));
                    }
                    ins.liveness(Liveness::RetiredAt);
                }
                Lifecycle::DeadFromStart {
                    flag,
                    has_retired_id,
                } => {
                    if has_retired_id {
                        ins.has(
                            "retired-attack-id",
                            GraphValue::from(technique_attack_id(i)),
                        );
                    }
                    technique_flag(&mut ins, flag);
                }
                Lifecycle::RetireAfterClaims { .. } => {
                    ins.has("attack-id", GraphValue::from(technique_attack_id(i)));
                }
            }
            w.push(ins.write(g.explicit_false));
        }
        for (k, t) in g.tactics.iter().enumerate() {
            let mut ins = Insert::new("tactic", concept_id("tactic", k));
            ins.has("attack-id", GraphValue::from(tactic_attack_id(k)))
                .has("tactic-shortname", GraphValue::from(tactic_shortname(k)))
                .liveness(t.liveness);
            if t.has_title {
                ins.has("title", GraphValue::from(tactic_title(k)));
            }
            w.push(ins.write(g.explicit_false));
        }
        for (c, comp) in g.components.iter().enumerate() {
            let mut ins = Insert::new("data-component", concept_id("component", c));
            ins.has("title", GraphValue::from(component_title(c)))
                .liveness(comp.liveness);
            if let Some(key) = component_key(g, c) {
                ins.has("component-key", GraphValue::from(key));
            }
            w.push(ins.write(g.explicit_false));
        }
        for (s, st) in g.strategies.iter().enumerate() {
            let mut ins = Insert::new("detection-strategy", concept_id("strategy", s));
            ins.liveness(st.liveness);
            w.push(ins.write(g.explicit_false));
        }
        for (a, an) in g.analytics.iter().enumerate() {
            let mut ins = Insert::new("analytic", analytic_concept_id(g, a));
            if an.has_attack_id {
                ins.has("attack-id", GraphValue::from(analytic_attack_id(a)));
            }
            ins.has_all(
                "platform",
                an.platforms.iter().map(|&p| PLATFORMS[p].to_string()),
            )
            .liveness(an.liveness);
            w.push(ins.write(g.explicit_false));
        }
        for (i, s) in g.sensors.iter().enumerate() {
            let mut ins = Insert::new("sensor", concept_id("sensor", i));
            ins.has("title", GraphValue::from(sensor_title(i)))
                .has_all(
                    "platform",
                    s.platforms.iter().map(|&p| PLATFORMS[p].to_string()),
                )
                .has_all(
                    "log-source-name",
                    s.keys.iter().map(|&(k, sp)| KEYS[k].1[sp].to_string()),
                )
                .has_all(
                    "log-source-key",
                    s.keys
                        .iter()
                        .map(|&(k, _)| KEYS[k].0.to_string())
                        .collect::<BTreeSet<_>>(),
                )
                .has_all(
                    "covered-component-name",
                    s.fallbacks
                        .iter()
                        .map(fallback_name)
                        .collect::<BTreeSet<_>>(),
                )
                .has_all(
                    "covered-component-key",
                    s.fallbacks
                        .iter()
                        .map(|f| fallback_name(f).trim().to_lowercase())
                        .collect::<BTreeSet<_>>(),
                )
                .liveness(s.liveness);
            w.push(ins.write(g.explicit_false));
        }
        for (i, e) in g.environments.iter().enumerate() {
            let mut ins = Insert::new("monitored-environment", concept_id("environment", i));
            ins.has_all(
                "platform",
                e.platforms.iter().map(|&p| PLATFORMS[p].to_string()),
            )
            .liveness(e.liveness);
            w.push(ins.write(g.explicit_false));
        }
        for m in 0..g.malware {
            let mut ins = Insert::new("malware", concept_id("malware", m));
            ins.has("attack-id", GraphValue::from(malware_attack_id(m)));
            w.push(ins.write(g.explicit_false));
        }
        for l in 0..g.logics {
            w.push(Insert::new("concept", concept_id("logic", l)).write(false));
        }

        for (i, t) in g.techniques.iter().enumerate() {
            let tc = technique_concept_id(g, i);
            if let Some(p) = t.parent {
                w.push(link(
                    "subtechnique-of",
                    &[
                        ("subtechnique", AP, tc.clone()),
                        ("parent", AP, technique_concept_id(g, p)),
                    ],
                ));
            }
            if let Some(r) = t.revoked_by {
                let replacement = match r {
                    Replacement::Technique(r) => ("replacement", AP, technique_concept_id(g, r)),
                    Replacement::Malware(m) => ("replacement", "malware", concept_id("malware", m)),
                };
                w.push(link(
                    "revoked-by",
                    &[("revoked", AP, tc.clone()), replacement],
                ));
            }
            for &k in &t.tactics {
                w.push(link(
                    "technique-tactic",
                    &[
                        ("technique", AP, tc.clone()),
                        ("tactic", "tactic", concept_id("tactic", k)),
                    ],
                ));
            }
        }
        for (s, st) in g.strategies.iter().enumerate() {
            for &t in &st.detects {
                w.push(link(
                    "strategy-detects",
                    &[
                        ("strategy", "detection-strategy", concept_id("strategy", s)),
                        ("technique", AP, technique_concept_id(g, t)),
                    ],
                ));
            }
        }
        for (a, an) in g.analytics.iter().enumerate() {
            let ac = analytic_concept_id(g, a);
            for &s in &an.strategies {
                w.push(link(
                    "strategy-analytic",
                    &[
                        ("strategy", "detection-strategy", concept_id("strategy", s)),
                        ("analytic", "analytic", ac.clone()),
                    ],
                ));
            }
            for r in &an.requirements {
                let (key, spellings) = KEYS[r.key];
                let mut vars = vec![
                    "a".to_string(),
                    "c".to_string(),
                    "n".to_string(),
                    "k".to_string(),
                ];
                let mut values = vec![
                    GraphValue::from(ac.as_str()),
                    GraphValue::from(concept_id("component", r.component)),
                    GraphValue::from(spellings[r.spelling]),
                    GraphValue::from(key),
                ];
                let mut channels = String::new();
                for (j, &ch) in r.channels.iter().enumerate() {
                    vars.push(format!("ch{j}"));
                    values.push(GraphValue::from(CHANNELS[ch]));
                    channels.push_str(&format!(", has log-source-channel == $ch{j}"));
                }
                let given: Vec<String> = vars.iter().map(|v| format!("${v}: string")).collect();
                w.push(
                    GraphWrite::single(
                        format!(
                            "given {}; \
                             match $an isa analytic, has concept-id $ac; $ac == $a; \
                                   $co isa data-component, has concept-id $cc; $cc == $c; \
                             insert $r isa analytic-requirement, links (analytic: $an, component: $co), \
                                    has log-source-name == $n, has log-source-key == $k{channels};",
                            given.join(", ")
                        ),
                        vars,
                        values,
                    )
                    .expecting(1),
                );
            }
        }
        self.store().write(&w).await.map(|_| ())
    }

    /// Writes every claim of `g` through the cyber belief-edge writer on fixed-clock
    /// handles, with its follow-up; returns each claim's belief id, in claim order.
    pub async fn write_claims(&self, g: &GenGraph) -> Result<Vec<MemId>, CaseError> {
        let mut ids = Vec::new();
        for (i, c) in g.claims.iter().enumerate() {
            let w = claim_times(i, c.state);
            let actor = WRITERS[c.writer];
            let (_, edges) = self.claim_writer_at(w.stamp).await?;
            let edge = BeliefEdge {
                relation: "technique-detection".into(),
                players: vec![
                    (
                        "detecting-logic".into(),
                        GraphValue::from(concept_id("logic", c.logic)),
                    ),
                    (
                        "detected-technique".into(),
                        GraphValue::from(technique_attack_id(c.technique)),
                    ),
                ],
                attrs: vec![],
            };
            let id = edges
                .assert_belief_with_edges(
                    &ctx(actor, w.stamp),
                    claim_draft(c, Some(w.valid_from), w.valid_to),
                    &[],
                    DerivationMethod::HumanAssertion,
                    &[edge],
                )
                .await
                .map_err(|e| setup(i, c, "assert", e))?;
            if let Some((t, follow_up)) = w.follow_up {
                let (mem, edges) = self.claim_writer_at(t).await?;
                let ctx = ctx(actor, t);
                let result = match follow_up {
                    FollowUp::Retract => mem
                        .retract(&ctx, id.clone(), Some("oracle"))
                        .await
                        .map(|_| ()),
                    FollowUp::Correct => edges
                        .supersede_belief_with_edges(
                            &ctx,
                            id.clone(),
                            claim_draft(c, None, None),
                            "oracle",
                            SupersedeMode::Correction,
                            DerivationMethod::HumanAssertion,
                            &[],
                            &[],
                            &["technique-detection"],
                            gecko_extension_api::Carry::default(),
                        )
                        .await
                        .map(|_| ()),
                    FollowUp::WorldChange { eff } => edges
                        .supersede_belief_with_edges(
                            &ctx,
                            id.clone(),
                            claim_draft(c, Some(eff), None),
                            "oracle",
                            SupersedeMode::WorldChange,
                            DerivationMethod::HumanAssertion,
                            &[],
                            &[],
                            &["technique-detection"],
                            gecko_extension_api::Carry::default(),
                        )
                        .await
                        .map(|_| ()),
                };
                result.map_err(|e| setup(i, c, "follow-up", e))?;
            }
            ids.push(id);
        }
        Ok(ids)
    }

    /// Retires each technique marked to retire after the claims, as a re-sync leaves
    /// a revoked or deprecated technique: its attack-id becomes its
    /// `retired-attack-id`, and its flag is set.
    pub async fn retire_after_claims(&self, g: &GenGraph) -> Result<(), EpistemicError> {
        let mut w = Vec::new();
        for (i, t) in g.techniques.iter().enumerate() {
            let Lifecycle::RetireAfterClaims { flag } = t.lifecycle else {
                continue;
            };
            let flag = match flag {
                DeadFlag::Revoked => "revoked",
                DeadFlag::Deprecated => "deprecated",
            };
            // A graph with explicit `false` flags holds `{flag} false` to replace.
            let (false_match, false_delete) = if g.explicit_false {
                (format!("$t has {flag} $f; $f == false; "), "has $f of $t; ")
            } else {
                (String::new(), "")
            };
            w.push(
                GraphWrite::single(
                    format!(
                        "given $id: string, $aid: string, $yes: boolean; \
                         match $t isa attack-pattern, has concept-id $tc, has attack-id $a; \
                               $tc == $id; $a == $aid; {false_match}\
                         delete has $a of $t; {false_delete}\
                         insert $t has retired-attack-id == $aid, has {flag} == $yes;"
                    ),
                    vec!["id".into(), "aid".into(), "yes".into()],
                    vec![
                        GraphValue::from(technique_concept_id(g, i)),
                        GraphValue::from(technique_attack_id(i)),
                        GraphValue::Boolean(true),
                    ],
                )
                .expecting(1),
            );
        }
        if w.is_empty() {
            return Ok(());
        }
        self.store().write(&w).await.map(|_| ())
    }
}

/// A claim write refused or failed: an unreachable server stays a database error,
/// anything else is a setup failure naming the claim.
fn setup(i: usize, c: &GenClaim, what: &str, e: EpistemicError) -> CaseError {
    match e {
        EpistemicError::Unreachable(_) => CaseError::Db(e),
        e => CaseError::Fail(format!("claim {i} {c:?}: the {what} was refused: {e}")),
    }
}
