//! Times the ledger's operations over a memory of made-up beliefs, the same on every run.
//!
//! `memory <database> <beliefs> <iterations> [mostly-hidden]` fills the database, which has its schemas and no
//! beliefs, and prints one JSON object: the milliseconds of each run, by operation. With
//! `mostly-hidden`, nineteen in twenty beliefs are another's private ones, and it times a recall.
//! `scripts/bench-live.py` makes the database, runs this and deletes it.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Instant;

use gecko_extension_api::ledger::{
    Audience, CallOutcome, Candidate, CandidateOutcome, IngestRequest, Message, RecallRequest,
};
use gecko_extension_api::{ActorId, GraphSnapshots, MemId};
use gecko_ledger::Ledger;
use gecko_ledger::reads::{
    BeliefQuery, Cited, DiffQuery, ReadScope, belief_card, belief_diff, belief_list,
};

#[path = "../tests/common/mod.rs"]
mod common;

use common::scattered::{MODEL, Scattered, scattered};
use common::seed::{Belief, Row, by, mem};
use common::{Db, agent, at, draft, existing, human};

const READER: &str = "reader";
/// Between the writing of the beliefs and the endings.
const BEFORE_ENDINGS: &str = "2026-05-01T00:00:00Z";
const ENDED: &str = "2026-06-01T00:00:00Z";
const AFTER_ENDINGS: &str = "2026-07-01T00:00:00Z";
const ONE_BATCH: usize = 500;

/// A sentence of words that many beliefs share, and of identifiers that some do.
fn text(n: usize) -> String {
    const WORDS: [&str; 24] = [
        "rule",
        "alert",
        "sensor",
        "process",
        "network",
        "login",
        "host",
        "query",
        "planner",
        "statistics",
        "load",
        "database",
        "report",
        "source",
        "technique",
        "window",
        "session",
        "token",
        "service",
        "driver",
        "registry",
        "script",
        "credential",
        "tunnel",
    ];
    let word = |k: usize| WORDS[(n / 24usize.pow(k as u32) + k * 7 + n * (k + 3)) % 24];
    format!(
        "The {} {} of host-{:03} shows a {} {} before the {} {} in core/src/m{}.rs",
        word(0),
        word(1),
        n % 400,
        word(2),
        word(3),
        word(4),
        word(5),
        n % 90
    )
}

/// Writes `n` beliefs. Those that `hidden` names are another's private ones. A quarter cite one
/// observation, a quarter were ended, and an eighth cite one of 50 messages.
async fn fill(db: &Db, n: usize, hidden: fn(usize) -> bool) {
    let messages: Vec<String> = (0..50).map(|i| format!("mem/ep/m{i:02}")).collect();
    let mut rows = vec![Row::Observation {
        id: "mem/obs/o",
        by: by(READER),
        outcome: CallOutcome::Ok,
    }];
    rows.extend(messages.iter().map(|id| Row::Message {
        id,
        by: by(READER),
        visibility: Audience::Team,
        said: at(BEFORE_ENDINGS),
    }));
    db.seed(&rows).await;

    let all: Vec<usize> = (0..n).collect();
    for batch in all.chunks(ONE_BATCH) {
        let beliefs: Vec<(String, String, String, [&str; 1])> = batch
            .iter()
            .map(|&i| {
                let source = if i % 4 == 1 {
                    "mem/obs/o"
                } else {
                    &messages[i / 8 % messages.len()]
                };
                let id = |kind: &str| format!("mem/{kind}/b{i:06}");
                (id("bel"), id("edge"), text(i), [source])
            })
            .collect();
        let mut rows = Vec::new();
        for (&i, (id, _, text, _)) in batch.iter().zip(&beliefs) {
            let (owner, visibility) = if hidden(i) {
                ("other", Audience::Private)
            } else {
                (READER, Audience::Team)
            };
            rows.push(Row::Belief(Belief {
                id,
                text: Some(text),
                by: by(owner),
                visibility,
                ..Belief::default()
            }));
        }
        for (&i, (id, edge, _, sources)) in batch.iter().zip(&beliefs) {
            if i % 4 == 1 || i % 8 == 3 {
                rows.push(Row::Derivation {
                    derived: id,
                    sources,
                });
            }
            if i % 4 == 2 {
                rows.push(Row::Ending {
                    edge,
                    by: by(READER).created(at(ENDED)),
                    ended: id,
                    successor: None,
                    effective_at: None,
                    same_claim: false,
                });
            }
        }
        db.seed(&rows).await;
        let vectors = beliefs
            .iter()
            .map(|(id, _, text, _)| (id.as_str(), scattered(text)));
        db.embed_vectors(MODEL, vectors).await;
    }
}

/// The milliseconds of each run, by operation.
#[derive(Default)]
struct Times(BTreeMap<&'static str, Vec<f64>>);

impl Times {
    /// Runs `operation` and returns what it does, which the caller checks: an operation that
    /// finds nothing is not the one to time.
    async fn run<T>(&mut self, name: &'static str, operation: impl Future<Output = T>) -> T {
        let started = Instant::now();
        let done = operation.await;
        let ms = started.elapsed().as_secs_f64() * 1e3;
        self.0.entry(name).or_default().push(ms);
        done
    }
}

async fn reads(db: &Db, ledger: &Ledger, times: &mut Times) {
    let request = |text: &str| RecallRequest {
        text: text.into(),
        max_chunks: 20,
        ..RecallRequest::default()
    };
    let recalls = [
        ("recall", request(&text(12))),
        ("recall_identifier", request("core/src/m17.rs")),
        (
            "recall_known_at",
            RecallRequest {
                known_at: Some(at(AFTER_ENDINGS)),
                ..request("")
            },
        ),
    ];
    for (name, request) in recalls {
        let chunks = times
            .run(name, ledger.recall(&agent(READER), request))
            .await;
        assert!(!chunks.expect("recall").is_empty(), "{name}");
    }

    let actor = ActorId::new(READER);
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let scope = ReadScope::new(&*snapshot, &actor, at(AFTER_ENDINGS));
    for (name, cites) in [
        ("belief_page", None),
        ("belief_page_citing_messages", Some(Cited::Episode)),
    ] {
        let query = BeliefQuery {
            cites,
            limit: NonZeroUsize::new(25).expect("not zero"),
            ..BeliefQuery::default()
        };
        let page = times.run(name, belief_list(&scope, &query)).await;
        assert_eq!(page.expect("a page").beliefs.len(), 25, "{name}");
    }
    let id = mem("mem/bel/b000001");
    let card = times.run("belief", belief_card(&scope, &id)).await;
    card.expect("a belief");
    let query = DiffQuery {
        from: at(BEFORE_ENDINGS),
        to: Some(at(AFTER_ENDINGS)),
        as_of: None,
    };
    let diff = times.run("belief_diff", belief_diff(&scope, &query)).await;
    assert!(diff.expect("a diff").removed_total > 0);
}

/// `run` makes the texts of each run new, so that none is a near duplicate.
async fn writes(ledger: &Ledger, times: &mut Times, run: usize) {
    let ctx = human(READER);
    let draft = draft(&ctx, &format!("Assertion {run}"), &[]);
    let asserted = times.run("assert", ledger.assert(&ctx, draft)).await;
    asserted.expect("assert");

    // Neither hidden nor ended.
    let cited: Vec<MemId> = (0..100)
        .map(|i| mem(&format!("mem/bel/b{:06}", 20 * i)))
        .collect();
    let text = format!("Assertion {run} from many");
    let draft = common::draft(&ctx, &text, &cited.iter().collect::<Vec<_>>());
    let asserted = times
        .run("assert_100_sources", ledger.assert(&ctx, draft))
        .await;
    asserted.expect("assert");

    let messages = (0..100).map(|i| Message {
        text: format!("Message {run}-{i}"),
        ..Message::default()
    });
    let candidates = (0..20).map(|i| Candidate {
        text: format!("Candidate {run}-{i}"),
        from: (5 * i..5 * i + 5).collect(),
        confidence: None,
    });
    let request = IngestRequest::new(messages.collect(), candidates.collect(), None);
    let ingest = ledger.ingest(&ctx, request.expect("a request"));
    let ingested = times.run("ingest_20_candidates", ingest).await;
    for outcome in ingested.expect("ingest").results {
        assert!(
            matches!(&outcome, CandidateOutcome::Written { related: Some(r), .. } if !r.is_empty()),
            "{outcome:?}"
        );
    }
}

#[tokio::main]
async fn main() {
    // Cargo adds `--bench` when it runs this itself.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let (name, beliefs, iterations, mostly_hidden) = match &args[..] {
        [name, beliefs, iterations] => (name, beliefs, iterations, false),
        [name, beliefs, iterations, how] if how == "mostly-hidden" => {
            (name, beliefs, iterations, true)
        }
        _ => {
            eprintln!(
                "usage: memory <database> <beliefs> <iterations> [mostly-hidden] \
                 (see scripts/bench-live.py)"
            );
            std::process::exit(2);
        }
    };
    assert!(
        name.starts_with("gecko_bench_"),
        "`{name}` is not a database of the benchmark"
    );
    let beliefs = beliefs.parse().expect("a number of beliefs");
    let iterations: usize = iterations.parse().expect("a number of iterations");

    let db = existing(name);
    let stored = db.read("match $b isa belief; limit 1; fetch { \"c\": $b.concept-id };");
    assert!(stored.await.is_empty(), "`{name}` holds beliefs");
    let ledger = Ledger::new(db.store.clone(), Some(Arc::new(Scattered)));
    if mostly_hidden {
        fill(&db, beliefs, |i| i % 20 != 0).await;
        let mut times = Times::default();
        for _ in 0..=iterations {
            let request = RecallRequest {
                text: text(20),
                max_chunks: 20,
                ..RecallRequest::default()
            };
            let ctx = agent(READER);
            let recall = ledger.recall(&ctx, request);
            let chunks = times.run("recall_mostly_hidden", recall).await;
            assert!(!chunks.expect("recall").is_empty());
        }
        for runs in times.0.values_mut() {
            runs.remove(0);
        }
        println!("{}", serde_json::to_string(&times.0).expect("JSON"));
        return;
    }
    fill(&db, beliefs, |i| i % 5 == 4).await;
    // Not timed: the first run of a query takes longer.
    reads(&db, &ledger, &mut Times::default()).await;
    let mut times = Times::default();
    for _ in 0..iterations {
        reads(&db, &ledger, &mut times).await;
    }
    for run in 0..iterations {
        writes(&ledger, &mut times, run).await;
    }
    println!("{}", serde_json::to_string(&times.0).expect("JSON"));
}
