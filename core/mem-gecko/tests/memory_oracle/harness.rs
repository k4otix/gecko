//! The oracle's database: one throwaway TypeDB database per test, wiped per case.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, DbError, TlsMode, TypeDbRouter};
use gecko_engine::db::write_stamp::FixedClock;
use gecko_extension_api::{
    ActorId, BeliefDraft, EpisodeDraft, EpistemicError, EpistemicWriter, GeckoExtension,
    GraphReader, GraphStore, GraphValue, GraphWrite, MemId, ProvenanceSource, RunContext,
};
use mem_gecko::MemWriter;
use tokio::sync::Mutex;
use ulid::Ulid;

use crate::model::{
    DerivationMethod, Entrenchment, Interval, ItemRef, ResolvedOp, SEED_CONFIDENCE, SupersedeMode,
    Visibility, WritePolicy,
};
use crate::provenance;

const CORE_SCHEMA: &str = include_str!("../../../gecko-engine/schema/core_schema.tql");

/// The concepts resolutions are seeded over, written at the start of every case.
pub const CONCEPTS: [&str; 4] = ["oracle/k0", "oracle/k1", "oracle/k2", "oracle/k3"];

/// A throwaway database with core and mem schema, and the runtime that drives it.
/// Dropping it deletes the database without panicking.
pub struct Db {
    pub rt: Arc<tokio::runtime::Runtime>,
    pub router: Arc<Mutex<TypeDbRouter>>,
    pub name: String,
}

fn storage(e: impl std::fmt::Display) -> EpistemicError {
    EpistemicError::Storage(e.to_string())
}

/// A router error as the oracle reads it: an unreachable server is an infrastructure
/// fault, anything else a storage error.
pub fn db_error(e: DbError) -> EpistemicError {
    match e {
        DbError::Unreachable(m) => EpistemicError::Unreachable(m),
        other => storage(other),
    }
}

impl Db {
    /// Creates `memoracle_<ulid>` and applies core and mem schema.
    pub fn create() -> Db {
        let rt = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .expect("a runtime"),
        );
        let name = format!("memoracle_{}", Ulid::generate().to_string().to_lowercase());
        let router = rt.block_on(async {
            let mut router = TypeDbRouter::new(DbConfig {
                address: "localhost:1729".to_string(),
                database: name.clone(),
                username: "admin".to_string(),
                password: "password".to_string(),
                tls: TlsMode::Disabled,
            });
            router.apply_schema(CORE_SCHEMA).await.expect("core schema");
            router
                .apply_schema(mem_gecko::MemGecko::new().schema())
                .await
                .expect("mem schema");
            router
        });
        Db {
            rt,
            router: Arc::new(Mutex::new(router)),
            name,
        }
    }

    /// A store over the database's shared router.
    pub fn store(&self) -> RouterGraphStore {
        RouterGraphStore::new(self.router.clone())
    }

    /// Deletes every relation, then every entity, then every attribute instance, in
    /// one transaction.
    pub async fn reset(&self) -> Result<(), EpistemicError> {
        let mut router = self.router.lock().await;
        let tx = router.begin_write().await.map_err(db_error)?;
        for kind in ["relation", "entity", "attribute"] {
            tx.query(&format!("match {kind} $t; $x isa! $t; delete $x;"))
                .await
                .map_err(storage)?;
        }
        tx.commit().await.map_err(db_error)
    }

    /// Writes the concept pool [`CONCEPTS`].
    pub async fn seed_concepts(&self) -> Result<(), EpistemicError> {
        let writes: Vec<GraphWrite> = CONCEPTS
            .iter()
            .map(|id| {
                GraphWrite::single(
                    "given $id: string; insert $k isa concept, has concept-id == $id;",
                    vec!["id".into()],
                    vec![GraphValue::from(*id)],
                )
            })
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
                        eprintln!("memory oracle: dropping {name} failed: {e}");
                        return;
                    }
                }
            }
            eprintln!("memory oracle: {name} still in use after retries; leaving it");
        };
        if tokio::runtime::Handle::try_current().is_ok() {
            eprintln!(
                "memory oracle: {} dropped inside a runtime; leaving it",
                self.name
            );
            return;
        }
        rt.block_on(delete);
    }
}

// ── applying ops ─────────────────────────────────────────────────────────────

/// The id every op names for a belief or item that was never written.
pub const MISSING: &str = "mem/bel/oracle-missing";

/// Model indices to live ids, appended in commit order.
#[derive(Debug, Default, Clone)]
pub struct IdMap {
    pub beliefs: Vec<MemId>,
    pub episodes: Vec<MemId>,
    pub anomalies: Vec<String>,
}

impl IdMap {
    pub fn belief(&self, b: Option<usize>) -> MemId {
        b.map_or_else(|| MemId(MISSING.into()), |b| self.beliefs[b].clone())
    }

    pub fn item(&self, i: Option<ItemRef>) -> MemId {
        match i {
            Some(ItemRef::Belief(b)) => self.beliefs[b].clone(),
            Some(ItemRef::Episode(e)) => self.episodes[e].clone(),
            None => MemId(MISSING.into()),
        }
    }

    /// The model index of live belief `id`.
    pub fn belief_index(&self, id: &str) -> Option<usize> {
        self.beliefs.iter().position(|b| b.0 == id)
    }
}

/// What a successful live write returned.
#[derive(Debug, Default)]
pub struct Applied {
    pub belief: Option<MemId>,
    pub episode: Option<MemId>,
    pub anomaly: Option<String>,
    pub radius: Vec<MemId>,
    pub mode: Option<SupersedeMode>,
}

fn ctx(actor: &str, t: DateTime<Utc>) -> RunContext {
    RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, t)
}

fn draft(
    visibility: Visibility,
    confidence: Option<f64>,
    tier: Option<Entrenchment>,
    valid_from: Option<DateTime<Utc>>,
    valid_to: Option<DateTime<Utc>>,
) -> BeliefDraft {
    BeliefDraft {
        text: "oracle belief".into(),
        visibility,
        confidence,
        entrenchment: tier,
        valid_from,
        valid_to,
    }
}

fn ts(t: DateTime<Utc>) -> GraphValue {
    GraphValue::Datetime(t)
}

impl Db {
    /// A writer whose every write is stamped exactly `t`, whose own clock reads `t`,
    /// under `policy`, with retrieval provenance off.
    pub async fn writer_at(&self, t: DateTime<Utc>, policy: WritePolicy) -> MemWriter {
        let clock = Arc::new(FixedClock(t));
        let handle = self
            .router
            .lock()
            .await
            .graph_handle()
            .await
            .expect("graph handle")
            .with_clock(clock.clone());
        MemWriter::new(Arc::new(RouterGraphStore::from_handle(handle)), None, None)
            .with_clock(clock)
            .with_write_policy(policy)
    }

    /// Applies `op` at stamp `t` to the live database.
    pub async fn apply(
        &self,
        op: &ResolvedOp,
        t: DateTime<Utc>,
        ids: &IdMap,
    ) -> Result<Applied, EpistemicError> {
        let mut out = Applied::default();
        match op {
            ResolvedOp::Assert {
                actor,
                visibility,
                method,
                tier,
                confidence,
                valid_from,
                valid_to,
                evidence,
                policy,
            } => {
                let w = self.writer_at(t, *policy).await;
                let evidence: Vec<MemId> = evidence.iter().map(|e| ids.item(*e)).collect();
                let d = draft(*visibility, *confidence, *tier, *valid_from, *valid_to);
                out.belief = Some(
                    w.assert_belief(&ctx(actor, t), d, &evidence, *method)
                        .await?,
                );
            }
            ResolvedOp::Supersede {
                actor,
                old,
                mode,
                visibility,
                confidence,
                valid_from,
                valid_to,
                tier,
                method,
                policy,
            } => {
                let w = self.writer_at(t, *policy).await;
                let d = draft(*visibility, *confidence, *tier, *valid_from, *valid_to);
                let s = w
                    .supersede_with(
                        &ctx(actor, t),
                        ids.belief(*old),
                        d,
                        "oracle",
                        *mode,
                        *method,
                    )
                    .await?;
                out.belief = Some(s.id);
                out.mode = Some(s.mode);
            }
            ResolvedOp::Retract {
                actor,
                target,
                policy,
            } => {
                let w = self.writer_at(t, *policy).await;
                out.radius = w.retract(&ctx(actor, t), ids.belief(*target), None).await?;
            }
            ResolvedOp::Contest { actor, claims } => {
                let w = self.writer_at(t, WritePolicy::Unrestricted).await;
                let claims: Vec<MemId> = claims.iter().map(|c| ids.belief(*c)).collect();
                out.anomaly = Some(w.contest(&ctx(actor, t), &claims).await?.0);
            }
            ResolvedOp::RestsOn {
                actor,
                resting,
                assumptions,
            } => {
                let w = self.writer_at(t, WritePolicy::Unrestricted).await;
                let assumptions: Vec<MemId> = assumptions.iter().map(|a| ids.item(*a)).collect();
                w.rests_on(&ctx(actor, t), ids.belief(*resting), &assumptions)
                    .await?;
            }
            ResolvedOp::Observe { actor } => {
                let w = self.writer_at(t, WritePolicy::Unrestricted).await;
                let ep = EpisodeDraft {
                    text: "oracle episode".into(),
                    event_time: t,
                    ingest_time: t,
                };
                out.episode = Some(w.observe(&ctx(actor, t), ep).await?);
            }
            ResolvedOp::SeedMultiInterval {
                owner,
                visibility,
                rows,
            } => {
                let (ep, b) = (mint("mem/ep"), mint("mem/bel"));
                let mut writes =
                    seed_belief(owner, &ep, &b, "belief", *visibility, t, "user-stated");
                for (vf, vt) in rows {
                    writes.push(validity_row(&b, *vf, *vt, t));
                }
                writes.push(derivation(&ep, &b, DerivationMethod::HumanAssertion));
                writes.extend(provenance::seed_provenance());
                self.store().write(&writes).await?;
                out.episode = Some(ep);
                out.belief = Some(b);
            }
            ResolvedOp::SeedResolution {
                owner,
                records,
                methods,
            } => {
                let (ep, b) = (mint("mem/ep"), mint("mem/bel"));
                let mut writes = seed_belief(
                    owner,
                    &ep,
                    &b,
                    "resolution",
                    Visibility::Team,
                    t,
                    "tool-derived",
                );
                writes.push(validity_row(&b, t, None, t));
                for m in methods {
                    writes.push(derivation(&ep, &b, *m));
                }
                writes.push(GraphWrite::single(
                    "given $bid: string, $ka: string, $kb: string;
                     match $r isa resolution, has concept-id $rc; $rc == $bid;
                       $a isa concept, has concept-id $ac; $ac == $ka;
                       $b isa concept, has concept-id $bc; $bc == $kb;
                     insert resolves (resolution-belief: $r, record-a: $a, record-b: $b);",
                    vec!["bid".into(), "ka".into(), "kb".into()],
                    vec![
                        b.0.as_str().into(),
                        CONCEPTS[records.0].into(),
                        CONCEPTS[records.1].into(),
                    ],
                ));
                writes.extend(provenance::seed_provenance());
                self.store().write(&writes).await?;
                out.episode = Some(ep);
                out.belief = Some(b);
            }
        }
        Ok(out)
    }

    /// Every belief's stored state and rows, relation counts by type, and agent ids.
    pub async fn snapshot(&self) -> Result<Snapshot, EpistemicError> {
        let store = self.store();
        let mut snap = Snapshot::default();
        let docs = store
            .read(
                "match $b isa belief, has concept-id $id, has belief-state $s,
                   has entrenchment $e;
                 ownership (owned: $b, owner: $ag), has visibility $v;
                 $ag has agent-id $a;
                 fetch { \"id\": $id, \"s\": $s, \"e\": $e, \"v\": $v, \"a\": $a,
                         \"c\": $b.confidence };",
                &[],
                &[],
            )
            .await?;
        for d in docs {
            let s = |k: &str| d[k].as_str().unwrap_or_default().to_string();
            snap.beliefs.insert(
                s("id"),
                StoredBelief {
                    state: s("s"),
                    entrenchment: s("e"),
                    visibility: s("v"),
                    owner: s("a"),
                    confidence: d["c"].as_f64(),
                    rows: Vec::new(),
                },
            );
        }
        let rows = store
            .read(
                "match $v isa belief-validity, links (subject: $b); $b has concept-id $id;
                 fetch { \"id\": $id, \"vf\": $v.valid-from, \"vt\": $v.valid-to,
                         \"rf\": $v.recorded-from, \"rt\": $v.recorded-to };",
                &[],
                &[],
            )
            .await?;
        for d in rows {
            let id = d["id"].as_str().unwrap_or_default().to_string();
            let row = Interval {
                valid_from: dt(&d["vf"]).ok_or_else(|| bad("valid-from", &d))?,
                valid_to: dt(&d["vt"]),
                recorded_from: dt(&d["rf"]).ok_or_else(|| bad("recorded-from", &d))?,
                recorded_to: dt(&d["rt"]),
            };
            snap.rows.entry(id).or_default().push(row);
        }
        for v in snap.rows.values_mut() {
            v.sort();
        }
        for d in store
            .read(
                "match relation $t; $r isa! $t; fetch { \"t\": $t };",
                &[],
                &[],
            )
            .await?
        {
            *snap.relations.entry(d["t"].to_string()).or_default() += 1;
        }
        for d in store
            .read(
                "match $a isa agent, has agent-id $id; fetch { \"id\": $id };",
                &[],
                &[],
            )
            .await?
        {
            snap.agents
                .insert(d["id"].as_str().unwrap_or_default().to_string());
        }
        Ok(snap)
    }
}

fn bad(field: &str, d: &serde_json::Value) -> EpistemicError {
    EpistemicError::Storage(format!("snapshot: a row without {field}: {d}"))
}

/// A fetched datetime, or `None` when absent.
pub fn dt(v: &serde_json::Value) -> Option<DateTime<Utc>> {
    let s = v.as_str()?;
    if let Ok(d) = DateTime::parse_from_rfc3339(s) {
        return Some(d.with_timezone(&Utc));
    }
    ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"]
        .iter()
        .find_map(|f| chrono::NaiveDateTime::parse_from_str(s, f).ok())
        .map(|n| DateTime::from_naive_utc_and_offset(n, Utc))
}

fn mint(prefix: &str) -> MemId {
    MemId(format!("{prefix}/{}", Ulid::generate()))
}

/// The writes for a seeded belief of type `ty` owned by `owner`, and the episode it
/// is derived from, with every attribute `assert_belief` writes.
fn seed_belief(
    owner: &str,
    ep: &MemId,
    b: &MemId,
    ty: &str,
    visibility: Visibility,
    t: DateTime<Utc>,
    tier: &str,
) -> Vec<GraphWrite> {
    vec![
        GraphWrite::single(
            "given $aid: string; put $ag isa agent, has agent-id == $aid;",
            vec!["aid".into()],
            vec![owner.into()],
        ),
        GraphWrite::single(
            "given $eid: string, $aid: string, $t: datetime;
             match $ag isa agent, has agent-id $aa; $aa == $aid;
             insert $ep isa episode, has concept-id == $eid, has title \"oracle seed\",
                 has event-time == $t, has ingest-time == $t;
               ownership (owned: $ep, owner: $ag);",
            vec!["eid".into(), "aid".into(), "t".into()],
            vec![ep.0.as_str().into(), owner.into(), ts(t)],
        ),
        GraphWrite::single(
            format!(
                "given $bid: string, $aid: string, $t: datetime, $vis: string, $ent: string,
                   $cf: double;
                 match $ag isa agent, has agent-id $aa; $aa == $aid;
                 insert $b isa {ty}, has concept-id == $bid, has title \"oracle seed\",
                     has belief-state \"asserted\", has last-access == $t,
                     has salience == $cf, has base-activation 1.0, has entrenchment == $ent,
                     has confidence == $cf;
                   ownership (owned: $b, owner: $ag), has visibility == $vis;"
            ),
            vec![
                "bid".into(),
                "aid".into(),
                "t".into(),
                "vis".into(),
                "ent".into(),
                "cf".into(),
            ],
            vec![
                b.0.as_str().into(),
                owner.into(),
                ts(t),
                visibility.as_str().into(),
                tier.into(),
                GraphValue::Double(SEED_CONFIDENCE),
            ],
        ),
    ]
}

fn validity_row(
    b: &MemId,
    vf: DateTime<Utc>,
    vt: Option<DateTime<Utc>>,
    t: DateTime<Utc>,
) -> GraphWrite {
    let mut vars = vec!["bid".into(), "vf".into(), "rf".into()];
    let mut row = vec![b.0.as_str().into(), ts(vf), ts(t)];
    let end = match vt {
        Some(vt) => {
            vars.push("vt".into());
            row.push(ts(vt));
            ", has valid-to == $vt"
        }
        None => "",
    };
    let given = vars
        .iter()
        .map(|v| {
            let ty = if v == "bid" { "string" } else { "datetime" };
            format!("${v}: {ty}")
        })
        .collect::<Vec<_>>()
        .join(", ");
    GraphWrite::single(
        format!(
            "given {given};
             match $b isa belief, has concept-id $bc; $bc == $bid;
             insert belief-validity (subject: $b), has valid-from == $vf{end},
                 has recorded-from == $rf;"
        ),
        vars,
        row,
    )
}

fn derivation(ep: &MemId, b: &MemId, method: DerivationMethod) -> GraphWrite {
    GraphWrite::single(
        "given $eid: string, $bid: string, $dm: string;
         match $ep isa episode, has concept-id $ec; $ec == $eid;
           $b isa belief, has concept-id $bc; $bc == $bid;
         insert derivation (source: $ep, derived: $b), has derivation-method == $dm;",
        vec!["eid".into(), "bid".into(), "dm".into()],
        vec![
            ep.0.as_str().into(),
            b.0.as_str().into(),
            method.as_str().into(),
        ],
    )
}

/// A belief as stored.
#[derive(Debug, Clone, PartialEq)]
pub struct StoredBelief {
    pub state: String,
    pub entrenchment: String,
    pub visibility: String,
    pub owner: String,
    pub confidence: Option<f64>,
    pub rows: Vec<Interval>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    pub beliefs: BTreeMap<String, StoredBelief>,
    /// Each belief's rows, sorted.
    pub rows: BTreeMap<String, Vec<Interval>>,
    pub relations: BTreeMap<String, usize>,
    pub agents: BTreeSet<String>,
}
