//! The cost of the shared reads as callers pay it: each store writes the same history
//! through its own operations and answers through its public reader, visibility included.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::ensure;
use futures_util::future::BoxFuture;
use gecko_engine::db::CORE_SCHEMA;
use gecko_engine::db::graph_store::RouterGraphStore;
use gecko_extension_api::ledger::{ActorClass, Audience, Draft, EndRequest, Method};
use gecko_extension_api::{
    ActorId, BeliefDraft, Carry, DateTime, DerivationMethod, EpistemicReader, EpistemicWriter,
    GeckoExtension, MemId, ProvenanceSource, RunContext, SupersedeMode, Visibility,
};
use gecko_ledger::Ledger;
use mem_gecko::{MemGecko, MemWriter};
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

fn store(db: &ProbeDb) -> Arc<RouterGraphStore> {
    Arc::new(RouterGraphStore::new(Arc::new(Mutex::new(db.router()))))
}

/// The written history: the beliefs in the order they were written, and the moment between
/// the last assert and the first end.
struct Written {
    ids: Vec<MemId>,
    middle: DateTime,
}

async fn write_old(writer: &MemWriter, start: DateTime) -> anyhow::Result<Written> {
    let runs = [run_of(READER, start), run_of(OTHER, start)];
    let of = |i: usize| &runs[usize::from(owner(i).0 == OTHER)];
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
        ids.push(writer.assert_belief(of(i), draft, &cites, method).await?);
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
    Ok(Written { ids, middle })
}

async fn write_new(ledger: &Ledger, start: DateTime) -> anyhow::Result<Written> {
    ledger.init().await?;
    let runs = [run_of(READER, start), run_of(OTHER, start)];
    let of = |i: usize| &runs[usize::from(owner(i).0 == OTHER)];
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
        ids.push(
            ledger
                .assert(of(i), draft(i, format!("belief {i}"), cites))
                .await?,
        );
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
    Ok(Written { ids, middle })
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
    let schema = [CORE_SCHEMA, mem_schema];
    with_probe_db(addr, &schema, |old_db| async move {
        with_probe_db(
            addr,
            &[CORE_SCHEMA, gecko_ledger::SCHEMA],
            |new_db| async move { timed(&old_db, &new_db).await },
        )
        .await
    })
    .await
}

async fn timed(old_db: &ProbeDb, new_db: &ProbeDb) -> anyhow::Result<()> {
    let old = MemWriter::new(store(old_db), None);
    let new = Ledger::new(store(new_db), None);
    let start = chrono::Utc::now();
    let writing = Instant::now();
    let (old_history, new_history) =
        tokio::try_join!(write_old(&old, start), write_new(&new, start))?;
    println!("wrote both histories in {:.0?}", writing.elapsed());

    let ctx = run_of(READER, chrono::Utc::now());
    let now = ctx.occurred_at;
    println!("| read | rows | old, ms | new, ms | new / old |\n|---|---|---|---|---|");
    let mut within = compare(
        "believed-at, now",
        Box::new(|| {
            Box::pin(async { Ok(EpistemicReader::believed_at(&old, &ctx, now).await?.len()) })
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
    ensure!(within, "a read costs more than {LIMIT} times the old one");
    Ok(())
}
