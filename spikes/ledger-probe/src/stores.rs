//! The cost of the shared reads as callers pay it: each store writes the same history
//! through its own operations and answers through its public reader, visibility included.

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::ensure;
use futures_util::future::BoxFuture;
use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::ledger::{
    ActorClass, Audience, Draft, EndRequest, LedgerEdgeWriter, Method, RecallRequest,
};
use gecko_extension_api::{
    ActorId, BeliefDraft, BeliefEdge, BeliefEdgeDecl, BeliefEdgeWriter, Carry, ContextBudget,
    DateTime, DerivationMethod, EdgeScope, Embedder, EpistemicReader, EpistemicWriter,
    GeckoExtension, GraphSnapshots, GraphStore, GraphWrite, MemId, ProvenanceSource, RecallQuery,
    RoleDecl, RunContext, SupersedeMode, Visibility,
};
use gecko_ledger::{Ledger, Thresholds, reads as new_reads};
use gecko_semantic_index::StubEmbedder;
use mem_gecko::{MemGecko, MemWriter, VectorRecall, reads as old_reads};
use tokio::sync::Mutex;

use crate::{ProbeDb, with_probe_db};

const BELIEFS: usize = 10_000;
/// The first beliefs form a chain, each citing the one before.
const CHAIN: usize = 100;
const WARM_UP: usize = 3;
const TIMED: usize = 15;
/// The most a new read may cost relative to the old one.
const LIMIT: f64 = 1.5;

const READER: &str = "human:reader";
const OTHER: &str = "human:other";

/// How many beliefs one run writes.
const RUN: usize = 10;
/// The recall whose floor no belief reaches.
const NO_MATCH: &str = "recall, no belief above the floor";
/// The beliefs one recall returns.
const RECALLED: usize = 20;
/// A floor that no belief reaches, which leaves the search alone to be timed. At one that some
/// reach, the old store misses part of them, so the answers would differ.
const FLOOR: f64 = 0.55;

/// An extension whose one relation links beliefs to the concept `c1`, which both stores accept.
const EXTENSION: &str = "probe";
const EXTENSION_SCHEMA: &str = "define
  relation mark, relates claim, relates about;
  belief plays mark:claim;
  concept plays mark:about;";
const EXTENSION_EDGES: &[BeliefEdgeDecl] = &[BeliefEdgeDecl {
    relation: "mark",
    belief_role: "claim",
    roles: &[RoleDecl {
        role: "about",
        player: "concept",
        key: "concept-id",
    }],
    owned_attrs: &[],
    scope: EdgeScope::EVERYWHERE,
}];

fn mark() -> [BeliefEdge; 1] {
    [BeliefEdge {
        relation: "mark".into(),
        players: vec![("about".into(), "c1".into())],
        attrs: vec![],
    }]
}

/// Whether belief `i`, which stands, is linked to the concept: 248 are.
fn linked(i: usize) -> bool {
    i >= CHAIN && i % 40 == 12
}

/// Whether belief `i` is contradicted by the next: 198 are, and half of these next ones end.
fn contested(i: usize) -> bool {
    i >= CHAIN && i % 50 == 2
}

/// What belief `i` rests on: 75 that stand, right behind the chain, each on one in it.
fn assumed(i: usize) -> Option<usize> {
    let behind = (CHAIN..2 * CHAIN).contains(&i);
    (behind && matches!(fate(i), Fate::Stands) && !owner(i).1).then(|| i - CHAIN)
}

/// What the history does with belief `i` once all are written: a quarter of those behind
/// the chain end, half of these with a successor.
enum Fate {
    Stands,
    Retracted,
    Corrected,
}

fn fate(i: usize) -> Fate {
    match i % 8 {
        _ if i < CHAIN => Fate::Stands,
        3 => Fate::Retracted,
        7 => Fate::Corrected,
        _ => Fate::Stands,
    }
}

/// Behind the chain every tenth belief is private, and every other one of these is another actor's.
fn owner(i: usize) -> (&'static str, bool) {
    match i % 20 {
        _ if i < CHAIN => (READER, false),
        9 => (OTHER, true),
        19 => (READER, true),
        _ => (READER, false),
    }
}

fn run_of(actor: &str, at: DateTime) -> RunContext {
    RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, at).with_class(ActorClass::Human)
}

/// The runs that write the history, each of one actor.
struct RunsOf {
    reader: Vec<RunContext>,
    other: Vec<RunContext>,
}

impl RunsOf {
    fn new(at: DateTime) -> Self {
        let runs = |actor| (0..=BELIEFS / RUN).map(|_| run_of(actor, at)).collect();
        Self {
            reader: runs(READER),
            other: runs(OTHER),
        }
    }

    /// The run that writes belief `i`.
    fn of(&self, i: usize) -> &RunContext {
        match owner(i).0 {
            OTHER => &self.other[i / RUN],
            _ => &self.reader[i / RUN],
        }
    }
}

fn store(db: &ProbeDb) -> Arc<RouterGraphStore> {
    Arc::new(RouterGraphStore::new(Arc::new(Mutex::new(db.router()))))
}

/// The written history: the beliefs in the order they were written, and the moment between
/// the last assert and the first end.
struct Written {
    ids: Vec<MemId>,
    middle: DateTime,
    /// A run that wrote ten beliefs, some of which have ended.
    run: String,
}

impl Written {
    fn new(ids: Vec<MemId>, middle: DateTime, runs: &RunsOf) -> Self {
        let run = runs.of(BELIEFS / 2).run_id.to_string();
        Self { ids, middle, run }
    }
}

async fn write_old(writer: &Arc<MemWriter>, start: DateTime) -> anyhow::Result<Written> {
    let edges: Arc<dyn BeliefEdgeWriter> = writer.edge_writer_for(EXTENSION)?;
    let runs = RunsOf::new(start);
    let of = |i: usize| runs.of(i);
    let draft = |i: usize, text: String| {
        let mut draft = BeliefDraft {
            text,
            visibility: None,
            confidence: None,
            entrenchment: None,
            valid_from: None,
            valid_to: None,
        };
        draft.visibility = Some(match owner(i).1 {
            true => Visibility::Private,
            false => Visibility::Team,
        });
        draft
    };
    let method = DerivationMethod::HumanAssertion;
    let mut ids: Vec<MemId> = Vec::with_capacity(BELIEFS);
    for i in 0..BELIEFS {
        let cites = if (1..CHAIN).contains(&i) {
            vec![ids[i - 1].clone()]
        } else {
            Vec::new()
        };
        let draft = draft(i, format!("belief {i}"));
        ids.push(if linked(i) {
            edges
                .assert_belief_with_edges(of(i), draft, &cites, method, &mark())
                .await?
        } else {
            writer.assert_belief(of(i), draft, &cites, method).await?
        });
        if let Some(on) = assumed(i) {
            let assumed = [ids[on].clone()];
            writer.rests_on(of(i), ids[i].clone(), &assumed).await?;
        }
    }
    for i in (0..BELIEFS).filter(|i| contested(*i)) {
        let claims = [ids[i].clone(), ids[i + 1].clone()];
        writer.contest(of(i), &claims).await?;
    }
    let middle = chrono::Utc::now();
    for (i, id) in ids.iter().enumerate() {
        match fate(i) {
            Fate::Stands => {}
            Fate::Retracted => {
                writer.retract(of(i), id.clone(), Some("wrong")).await?;
            }
            Fate::Corrected => {
                writer
                    .supersede_with(
                        of(i),
                        id.clone(),
                        draft(i, format!("belief {i}, corrected")),
                        "wrong",
                        SupersedeMode::Correction,
                        Some(method),
                        Carry::default(),
                    )
                    .await?;
            }
        }
    }
    Ok(Written::new(ids, middle, &runs))
}

async fn write_new(ledger: &Arc<Ledger>, start: DateTime) -> anyhow::Result<Written> {
    ledger.init().await?;
    let edges: Arc<dyn LedgerEdgeWriter> = ledger.edge_writer_for(EXTENSION)?;
    let runs = RunsOf::new(start);
    let of = |i: usize| runs.of(i);
    let draft = |i: usize, text: String, evidence| Draft {
        text,
        method: Some(Method::HumanAssertion),
        evidence,
        visibility: Some(match owner(i).1 {
            true => Audience::Private,
            false => Audience::Team,
        }),
        ..Draft::default()
    };
    let mut ids: Vec<MemId> = Vec::with_capacity(BELIEFS);
    for i in 0..BELIEFS {
        let cites = if (1..CHAIN).contains(&i) {
            vec![ids[i - 1].clone()]
        } else {
            Vec::new()
        };
        let draft = draft(i, format!("belief {i}"), cites);
        ids.push(if linked(i) {
            edges.assert_with_edges(of(i), draft, &mark()).await?
        } else {
            ledger.assert(of(i), draft).await?
        });
        if let Some(on) = assumed(i) {
            let assumed = [ids[on].clone()];
            ledger.rests_on(of(i), &ids[i], &assumed).await?;
        }
    }
    for i in (0..BELIEFS).filter(|i| contested(*i)) {
        let claims = [ids[i].clone(), ids[i + 1].clone()];
        ledger.contest(of(i), &claims).await?;
    }
    let middle = chrono::Utc::now();
    for (i, id) in ids.iter().enumerate() {
        let successor = match fate(i) {
            Fate::Stands => continue,
            Fate::Retracted => None,
            Fate::Corrected => Some(draft(i, format!("belief {i}, corrected"), Vec::new())),
        };
        let request = EndRequest {
            id: id.clone(),
            successor,
            effective_at: None,
            same_claim: false,
            reason: Some("wrong".into()),
            max_tier: None,
        };
        ledger.end(of(i), request).await?;
    }
    Ok(Written::new(ids, middle, &runs))
}

type Call<'a> = Box<dyn Fn() -> BoxFuture<'a, anyhow::Result<usize>> + 'a>;

fn median(mut times: Vec<Duration>) -> f64 {
    times.sort();
    times[times.len() / 2].as_secs_f64() * 1e3
}

/// Times `old` and `new` turn by turn, so that a change of the machine's load meets both,
/// and prints the row. Returns whether the new one is within the limit.
async fn compare(name: &str, old: Call<'_>, new: Call<'_>) -> anyhow::Result<bool> {
    let (mut old_times, mut new_times) = (Vec::new(), Vec::new());
    let mut rows = 0;
    for round in 0..WARM_UP + TIMED {
        let started = Instant::now();
        let old_rows = old().await?;
        let old_took = started.elapsed();
        let started = Instant::now();
        rows = new().await?;
        let new_took = started.elapsed();
        ensure!(
            old_rows == rows,
            "{name}: the old store answers {old_rows}, the new {rows}"
        );
        if round >= WARM_UP {
            old_times.push(old_took);
            new_times.push(new_took);
        }
    }
    let (old, new) = (median(old_times), median(new_times));
    let ratio = new / old;
    println!("| {name} | {rows} | {old:.2} | {new:.2} | {ratio:.2} |");
    Ok(ratio <= LIMIT)
}

pub async fn run(addr: &str) -> anyhow::Result<()> {
    let extension = MemGecko::new();
    let mem_schema = extension.schema();
    let schema = [CORE_SCHEMA, mem_schema, EXTENSION_SCHEMA];
    with_probe_db(addr, &schema, |old_db| async move {
        with_probe_db(
            addr,
            &[CORE_SCHEMA, gecko_ledger::SCHEMA, EXTENSION_SCHEMA],
            |new_db| async move { timed(&old_db, &new_db).await },
        )
        .await
    })
    .await
}

/// One call of a view of `$reads`, from a snapshot of its own as each caller opens it.
macro_rules! view {
    ($reads:ident, $store:expr, $as_of:expr, |$scope:ident| $rows:expr) => {
        Box::new(|| {
            Box::pin(async {
                let snapshot = $store.snapshot().await?;
                let (actor, now) = $as_of;
                let $scope = $reads::ReadScope::new(&*snapshot, actor, now);
                Ok($rows)
            })
        })
    };
}

async fn timed(old_db: &ProbeDb, new_db: &ProbeDb) -> anyhow::Result<()> {
    let (old_store, new_store) = (store(old_db), store(new_db));
    let concept = GraphWrite::plain("insert $c isa concept, has concept-id \"c1\";");
    old_store.write(std::slice::from_ref(&concept)).await?;
    new_store.write(&[concept]).await?;

    let old_edges = mem_gecko::BeliefEdgeRegistry::build(
        CORE_SCHEMA,
        MemGecko::new().schema(),
        &[mem_gecko::ExtensionFragment {
            name: EXTENSION,
            schema: EXTENSION_SCHEMA,
            decls: EXTENSION_EDGES,
        }],
    )?;
    let new_edges = gecko_ledger::BeliefEdgeRegistry::build(
        CORE_SCHEMA,
        &[gecko_ledger::ExtensionFragment {
            name: EXTENSION,
            schema: EXTENSION_SCHEMA,
            decls: EXTENSION_EDGES,
        }],
    )?;
    let old = Arc::new(MemWriter::new(old_store.clone(), None).with_belief_edges(old_edges));
    let new = Arc::new(Ledger::new(new_store.clone(), None).with_belief_edges(new_edges));
    let start = chrono::Utc::now();
    let writing = Instant::now();
    let (old_history, new_history) =
        tokio::try_join!(write_old(&old, start), write_new(&new, start))?;
    println!("wrote both histories in {:.0?}", writing.elapsed());

    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::default_dim());
    // Like the ledger, it records what a recall returned.
    let old_embedded =
        MemWriter::new(old_store.clone(), Some(embedder.clone())).with_retrieval_provenance(true);
    let new_embedded = Ledger::new(new_store.clone(), Some(embedder.clone()));
    let old_floored = MemWriter::new(old_store.clone(), Some(embedder.clone()))
        .with_retrieval_provenance(true)
        .with_vector_recall(VectorRecall {
            floor: FLOOR,
            ..VectorRecall::default()
        });
    let floors = Thresholds::new(FLOOR, FLOOR).expect("a cosine");
    let new_floored = Ledger::new(new_store.clone(), Some(embedder)).with_thresholds(floors);
    let embedding = Instant::now();
    let (old_rebuild, new_rebuild) = tokio::try_join!(
        old_embedded.rebuild_embeddings(false),
        new_embedded.rebuild_embeddings(false, chrono::Utc::now())
    )?;
    println!(
        "embedded {} and {} beliefs in {:.0?}",
        old_rebuild.reembedded,
        new_rebuild.reembedded,
        embedding.elapsed()
    );

    let ctx = run_of(READER, chrono::Utc::now());
    let now = ctx.occurred_at;
    println!("| read | rows | old, ms | new, ms | new / old |\n|---|---|---|---|---|");
    let mut within = compare(
        "believed-at, now",
        Box::new(|| {
            Box::pin(async { Ok(EpistemicReader::believed_at(&*old, &ctx, now).await?.len()) })
        }),
        Box::new(|| Box::pin(async { Ok(new.believed_at(&ctx, now).await?.len()) })),
    )
    .await?;
    for (name, old_c, new_c) in [
        ("believed-as-of, now", now, now),
        (
            "believed-as-of, before the endings",
            old_history.middle,
            new_history.middle,
        ),
    ] {
        within &= compare(
            name,
            Box::new(|| Box::pin(async { Ok(old.believed_as_of(&ctx, now, old_c).await?.len()) })),
            Box::new(|| Box::pin(async { Ok(new.believed_as_of(&ctx, now, new_c).await?.len()) })),
        )
        .await?;
    }
    let (old_root, new_root) = (&old_history.ids[0], &new_history.ids[0]);
    within &= compare(
        "blast radius, depth 99",
        Box::new(|| Box::pin(async { Ok(old.blast_radius(old_root.clone()).await?.len()) })),
        Box::new(|| Box::pin(async { Ok(new.blast_radius(&ctx, new_root).await?.len()) })),
    )
    .await?;

    let read = Read {
        actor: &ctx.actor,
        now,
        old: (&*old_store, &old_history),
        new: (&*new_store, &new_history),
    };
    within &= read.beliefs().await?;
    within &= read.runs().await?;
    within &= read.queues().await?;

    let request = || RecallRequest {
        text: "belief 4242".into(),
        as_of: None,
        known_at: None,
        max_chunks: RECALLED,
        min_tier: None,
        edge_kind: None,
        exclude_contested: false,
    };
    for (name, old, new) in [
        ("recall, no embeddings", &*old, &*new),
        (
            "recall, every belief above the floor",
            &old_embedded,
            &new_embedded,
        ),
        (NO_MATCH, &old_floored, &new_floored),
    ] {
        let kept = compare(
            name,
            Box::new(|| {
                Box::pin(async {
                    let budget = ContextBudget {
                        max_chunks: RECALLED,
                    };
                    Ok(
                        EpistemicReader::recall(old, &ctx, RecallQuery::now("belief 4242"), budget)
                            .await?
                            .len(),
                    )
                })
            }),
            Box::new(|| Box::pin(async { Ok(new.recall(&ctx, request()).await?.len()) })),
        )
        .await?;
        // The ledger compares the query with every embedded belief, which the index does not,
        // so that it misses none. That may cost more.
        within &= kept || name == NO_MATCH;
    }
    ensure!(within, "a read costs more than {LIMIT} times the old one");
    Ok(())
}

/// The views of both stores, over their histories.
struct Read<'a> {
    actor: &'a ActorId,
    now: DateTime,
    old: (&'a RouterGraphStore, &'a Written),
    new: (&'a RouterGraphStore, &'a Written),
}

impl Read<'_> {
    async fn beliefs(&self) -> anyhow::Result<bool> {
        let at = (self.actor, self.now);
        let ((old, old_history), (new, new_history)) = (self.old, self.new);
        let mut within = true;
        for (name, contested) in [
            ("belief list", None),
            ("belief list, contested", Some(true)),
        ] {
            within &= compare(
                name,
                view!(old_reads, old, at, |scope| {
                    let query = old_reads::BeliefQuery {
                        contested,
                        ..Default::default()
                    };
                    old_reads::belief_list(&scope, &query).await?.beliefs.len()
                }),
                view!(new_reads, new, at, |scope| {
                    let query = new_reads::BeliefQuery {
                        contested,
                        ..Default::default()
                    };
                    new_reads::belief_list(&scope, &query).await?.beliefs.len()
                }),
            )
            .await?;
        }
        // It rests on the chain, or another contradicts it.
        for (name, i) in [
            ("belief card, resting", CHAIN),
            ("belief card, contested", CHAIN + 2),
        ] {
            within &= compare(
                name,
                view!(old_reads, old, at, |scope| {
                    let card = old_reads::belief_card(&scope, old_history.ids[i].as_str()).await?;
                    usize::from(card.is_some())
                }),
                view!(new_reads, new, at, |scope| {
                    new_reads::belief_card(&scope, &new_history.ids[i]).await?;
                    1
                }),
            )
            .await?;
        }
        let relations = &BTreeSet::from(["mark".to_owned()]);
        let cap = NonZeroUsize::new(100).expect("not zero");
        within &= compare(
            "linked beliefs",
            view!(old_reads, old, at, |scope| {
                let linked = old_reads::linked_beliefs(&scope, "c1", relations, cap);
                linked.await?.beliefs.len()
            }),
            view!(new_reads, new, at, |scope| {
                let linked = new_reads::linked_beliefs(&scope, "c1", relations, cap);
                linked.await?.beliefs.len()
            }),
        )
        .await?;
        within &= compare(
            "provenance, depth 99",
            view!(old_reads, old, at, |scope| {
                let bounds = old_reads::ProvenanceBounds {
                    max_depth: CHAIN,
                    max_nodes: 2 * CHAIN,
                };
                let id = old_history.ids[CHAIN - 1].as_str();
                let view = old_reads::provenance(&scope, id, bounds).await?;
                view.map_or(0, |view| view.nodes.len())
            }),
            view!(new_reads, new, at, |scope| {
                let bounds = new_reads::ProvenanceBounds {
                    max_depth: CHAIN,
                    max_nodes: 2 * CHAIN,
                };
                let id = &new_history.ids[CHAIN - 1];
                let view = new_reads::provenance(&scope, id, bounds).await?;
                view.nodes.len()
            }),
        )
        .await?;
        within &= compare(
            "blast preview",
            view!(old_reads, old, at, |scope| {
                let id = old_history.ids[0].as_str();
                let view = old_reads::blast_radius_preview(&scope, id).await?;
                view.map_or(0, |view| view.dependents.len())
            }),
            view!(new_reads, new, at, |scope| {
                let view = new_reads::blast_radius_preview(&scope, &new_history.ids[0]).await?;
                view.dependents.len()
            }),
        )
        .await?;
        Ok(within)
    }

    async fn runs(&self) -> anyhow::Result<bool> {
        let at = (self.actor, self.now);
        let ((old, old_history), (new, new_history)) = (self.old, self.new);
        let list = compare(
            "run list",
            view!(old_reads, old, at, |scope| {
                let page = old_reads::run_list(&scope, &Default::default()).await?;
                page.runs.len()
            }),
            view!(new_reads, new, at, |scope| {
                let page = new_reads::run_list(&scope, &Default::default()).await?;
                page.runs.len()
            }),
        )
        .await?;
        let page = compare(
            "run page",
            view!(old_reads, old, at, |scope| {
                let view = old_reads::run_page(&scope, &old_history.run).await?;
                view.map_or(0, |view| view.beliefs.items.len())
            }),
            view!(new_reads, new, at, |scope| {
                let view = new_reads::run_page(&scope, &new_history.run).await?;
                view.beliefs.items.len()
            }),
        )
        .await?;
        Ok(list && page)
    }

    async fn queues(&self) -> anyhow::Result<bool> {
        let at = (self.actor, self.now);
        let ((old, old_history), (new, new_history)) = (self.old, self.new);
        let limit = NonZeroUsize::new(50).expect("not zero");
        let mut within = compare(
            "diff over the endings",
            view!(old_reads, old, at, |scope| {
                let query = old_reads::DiffQuery {
                    from: old_history.middle,
                    to: scope.now,
                    as_of: None,
                };
                let diff = old_reads::belief_diff(&scope, &query).await?;
                diff.added.len() + diff.removed.len()
            }),
            view!(new_reads, new, at, |scope| {
                let query = new_reads::DiffQuery {
                    from: new_history.middle,
                    to: Some(scope.now),
                    as_of: None,
                };
                let diff = new_reads::belief_diff(&scope, &query).await?;
                diff.added.len() + diff.removed.len()
            }),
        )
        .await?;
        within &= compare(
            "anomaly page",
            view!(old_reads, old, at, |scope| {
                let query = old_reads::AnomalyQuery {
                    status: None,
                    known_at: None,
                    limit,
                    cursor: None,
                };
                old_reads::anomaly_list(&scope, &query)
                    .await?
                    .anomalies
                    .len()
            }),
            view!(new_reads, new, at, |scope| {
                let query = new_reads::AnomalyQuery {
                    status: None,
                    known_at: None,
                    limit,
                    cursor: None,
                };
                new_reads::anomaly_list(&scope, &query)
                    .await?
                    .anomalies
                    .len()
            }),
        )
        .await?;
        within &= compare(
            "timeline page",
            view!(old_reads, old, at, |scope| {
                let query = old_reads::TimelineQuery { limit, after: None };
                old_reads::timeline(&scope, &query).await?.events.len()
            }),
            view!(new_reads, new, at, |scope| {
                let query = new_reads::TimelineQuery { limit, after: None };
                new_reads::timeline(&scope, &query).await?.events.len()
            }),
        )
        .await?;
        within &= compare(
            "watermark",
            view!(old_reads, old, at, |scope| {
                old_reads::knowledge_watermark(scope.graph).await?;
                1
            }),
            view!(new_reads, new, at, |scope| {
                new_reads::knowledge_watermark(scope.snapshot).await?;
                1
            }),
        )
        .await?;
        Ok(within)
    }
}
