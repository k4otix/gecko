//! The closure functions return exactly what an independent oracle returns, on
//! random graphs:
//! - `blast-radius` of each belief matches [`reachable`], a Rust reachability over
//!   the graph's `rests-on` and `derivation` edges (resolutions included) that crosses
//!   the supersessions marked `same-claim`;
//! - `canonical-entity-at` of each concept matches its
//!   reference bodies in `tests/fixtures/closure_canonical_ref.tql`, written as one
//!   recursive function each, without step functions.
//!
//! Each case writes a graph under its own concept-id prefix, so the cases share one
//! database without reaching each other: beliefs joined by `rests-on`, by
//! `derivation` (provable and not) and by supersessions (marked and not), and resolutions in random states and windows,
//! derived by random methods, resolving pairs of concepts.

use std::collections::BTreeSet;

use futures_util::StreamExt;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_engine::db::run_graph_writes;
use gecko_extension_api::GeckoExtension;
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use proptest::test_runner::TestRunner;
use ulid::Ulid;

mod common;
#[path = "common/provenance.rs"]
mod provenance;

const CORE_SCHEMA: &str = include_str!("../../gecko-engine/schema/core_schema.tql");
const REFERENCE: &str = include_str!("fixtures/closure_canonical_ref.tql");

const BELIEFS: usize = 6;
const CONCEPTS: usize = 5;
const RESOLUTIONS: usize = 4;
const METHODS: [&str; 5] = [
    "type-join",
    "cardinality",
    "functional-dependency",
    "llm-synthesis",
    "human-assertion",
];
/// The times `canonical-entity-at` is asked at, between the window bounds below.
const AT: [&str; 3] = [
    "2026-02-15T00:00:00",
    "2026-04-15T00:00:00",
    "2026-06-15T00:00:00",
];
const FROMS: [&str; 2] = ["2026-01-01T00:00:00", "2026-03-01T00:00:00"];
const TOS: [&str; 2] = ["2026-04-01T00:00:00", "2026-05-01T00:00:00"];

#[derive(Debug, Clone)]
struct Resolution {
    state: &'static str,
    from: usize,
    to: Option<usize>,
    methods: Vec<usize>,
    records: (usize, usize),
}

#[derive(Debug, Clone)]
struct Graph {
    rests_on: Vec<(usize, usize)>,
    derivations: Vec<(usize, usize, usize)>,
    /// `(superseded, superseding, same-claim)`; a belief has at most one successor and
    /// one predecessor.
    supersessions: Vec<(usize, usize, bool)>,
    resolutions: Vec<Resolution>,
}

fn graph() -> impl Strategy<Value = Graph> {
    let belief = 0..BELIEFS;
    let concept = 0..CONCEPTS;
    let resolution = (
        proptest::sample::select(vec!["asserted", "superseded", "retracted"]),
        0..FROMS.len(),
        proptest::option::of(0..TOS.len()),
        proptest::collection::vec(0..METHODS.len(), 0..=2),
        (concept.clone(), concept),
    )
        .prop_map(|(state, from, to, methods, records)| Resolution {
            state,
            from,
            to,
            methods,
            records,
        });
    (
        proptest::collection::vec((belief.clone(), belief.clone()), 0..=6),
        proptest::collection::vec((belief.clone(), belief.clone(), 0..METHODS.len()), 0..=6),
        proptest::collection::vec(
            (belief.clone(), belief, proptest::bool::weighted(0.75)),
            0..=6,
        ),
        proptest::collection::vec(resolution, 0..=RESOLUTIONS),
    )
        .prop_map(|(rests_on, derivations, pairs, resolutions)| {
            let mut supersessions: Vec<(usize, usize, bool)> = Vec::new();
            for (a, b, marked) in pairs {
                let (old, new) = (a.min(b), a.max(b));
                if old != new && supersessions.iter().all(|(o, n, _)| *o != old && *n != new) {
                    supersessions.push((old, new, marked));
                }
            }
            Graph {
                rests_on,
                derivations,
                supersessions,
                resolutions,
            }
        })
}

/// The beliefs one edge from belief `b` over `rests-on` (assumption to resting) and
/// `derivation` (source to derived, any method).
fn step(g: &Graph, b: usize) -> BTreeSet<usize> {
    let resting = g.rests_on.iter().filter(|(a, _)| *a == b).map(|(_, r)| *r);
    let derived = g
        .derivations
        .iter()
        .filter(|(s, _, _)| *s == b)
        .map(|(_, d, _)| *d);
    resting.chain(derived).collect()
}

/// `b` and every belief it replaced through marked supersessions.
fn with_earlier(g: &Graph, b: usize) -> BTreeSet<usize> {
    chain(b, |at| {
        let marked = g.supersessions.iter().find(|(_, n, m)| *m && *n == at);
        marked.map(|(o, _, _)| *o)
    })
}

/// `b` and every belief that replaced it through marked supersessions.
fn with_later(g: &Graph, b: usize) -> BTreeSet<usize> {
    chain(b, |at| {
        let marked = g.supersessions.iter().find(|(o, _, m)| *m && *o == at);
        marked.map(|(_, n, _)| *n)
    })
}

fn chain(b: usize, next: impl Fn(usize) -> Option<usize>) -> BTreeSet<usize> {
    std::iter::successors(Some(b), |at| next(*at)).collect()
}

/// The beliefs undermined directly by retracting `b`: the dependents of `b` and of its
/// earlier versions, each with its later versions.
fn hop(g: &Graph, b: usize) -> BTreeSet<usize> {
    let sources = with_earlier(g, b);
    let dependents = sources.iter().flat_map(|s| step(g, *s));
    dependents.flat_map(|d| with_later(g, d)).collect()
}

/// [`hop`] without the later versions of an earlier version's dependents.
fn one_sided_hop(g: &Graph, b: usize) -> BTreeSet<usize> {
    let later = step(g, b).into_iter().flat_map(|d| with_later(g, d));
    let earlier = with_earlier(g, b).into_iter().flat_map(|s| step(g, s));
    later.chain(earlier).collect()
}

/// The beliefs reachable from belief `from` in one or more steps of `next`; a belief on a
/// cycle reaches itself.
fn reachable(from: usize, next: impl Fn(usize) -> BTreeSet<usize>) -> BTreeSet<usize> {
    let mut seen = BTreeSet::new();
    let mut frontier: Vec<usize> = next(from).into_iter().collect();
    while let Some(b) = frontier.pop() {
        if seen.insert(b) {
            frontier.extend(next(b));
        }
    }
    seen
}

/// The insert for `g` under the concept-id prefix `p`.
fn insert(p: &str, g: &Graph) -> String {
    let mut q = String::from("insert\n");
    for i in 0..BELIEFS {
        q += &format!(
            "$b{i} isa belief, has concept-id \"{p}/b{i}\", has belief-state \"asserted\";\n"
        );
    }
    for i in 0..CONCEPTS {
        q += &format!("$k{i} isa concept, has concept-id \"{p}/k{i}\";\n");
    }
    q += &format!("$ag isa agent, has agent-id \"{p}/ag\";\n");
    q += &format!("$run isa doc-run, has run-id \"{p}/run\";\n");
    for (a, r) in &g.rests_on {
        q += &format!(
            "rests-on (assumption: $b{a}, resting: $b{r}, declarer: $ag, run: $run), \
             has created-at 2026-01-01T00:00:00;\n"
        );
    }
    for (s, d, m) in &g.derivations {
        q += &format!(
            "derivation (source: $b{s}, derived: $b{d}), has derivation-method \"{}\";\n",
            METHODS[*m]
        );
    }
    for (o, n, marked) in &g.supersessions {
        let mark = if *marked { ", has same-claim true" } else { "" };
        q += &format!(
            "supersession (superseded: $b{o}, superseding: $b{n}), \
             has supersession-mode \"correction\", \
             has created-at 2026-01-01T00:00:00{mark};\n"
        );
    }
    for (i, r) in g.resolutions.iter().enumerate() {
        q += &format!(
            "$r{i} isa resolution, has concept-id \"{p}/r{i}\", has belief-state \"{}\";\n",
            r.state
        );
        q += &format!(
            "belief-validity (subject: $r{i}), has valid-from {}, has recorded-from {}",
            FROMS[r.from], FROMS[r.from]
        );
        if let Some(t) = r.to {
            q += &format!(", has valid-to {}", TOS[t]);
        }
        q += ";\n";
        for m in &r.methods {
            q += &format!(
                "derivation (source: $b0, derived: $r{i}), has derivation-method \"{}\";\n",
                METHODS[*m]
            );
        }
        q += &format!(
            "resolves (resolution-belief: $r{i}, record-a: $k{}, record-b: $k{});\n",
            r.records.0, r.records.1
        );
    }
    q
}

async fn ids(router: &mut TypeDbRouter, query: &str) -> BTreeSet<String> {
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx
        .query(query)
        .await
        .unwrap_or_else(|e| panic!("{query}: {e}"));
    let mut out = BTreeSet::new();
    let mut stream = answer.into_documents();
    while let Some(doc) = stream.next().await {
        let doc: serde_json::Value =
            serde_json::from_str(&doc.expect("document").into_json().to_string()).unwrap();
        out.insert(doc["id"].as_str().expect("id").to_string());
    }
    out
}

/// The ids `function` returns for the node `id`, with `extra` appended to its
/// arguments.
async fn closure(
    router: &mut TypeDbRouter,
    ty: &str,
    id: &str,
    function: &str,
    extra: &str,
) -> BTreeSet<String> {
    ids(
        router,
        &format!(
            "match $x isa {ty}, has concept-id \"{id}\"; let $m in {function}($x{extra}); \
             $m has concept-id $mid; fetch {{ \"id\": $mid }};"
        ),
    )
    .await
}

/// Each closure matches its oracle (module doc) on every generated graph.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closures_match_their_reference_bodies() {
    let name = format!("clostest_{}", Ulid::generate().to_string().to_lowercase());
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
        .apply_schema(REFERENCE)
        .await
        .expect("reference functions");

    const CASES: usize = 40;
    let mut runner = TestRunner::deterministic();
    let graphs: Vec<Graph> = (0..CASES)
        .map(|_| graph().new_tree(&mut runner).expect("a graph").current())
        .collect();
    {
        let tx = router.begin_write().await.expect("write tx");
        for (n, g) in graphs.iter().enumerate() {
            let q = insert(&format!("c{n}"), g);
            tx.query(&q)
                .await
                .unwrap_or_else(|e| panic!("case {n}: {e}\n{q}"));
        }
        run_graph_writes(&tx, &provenance::seed_provenance())
            .await
            .expect("seed provenance");
        tx.commit().await.expect("commit");
    }

    let mut nonempty = 0;
    let (mut crossed, mut both_ways, mut own_past) = (0, 0, 0);
    for (n, g) in graphs.iter().enumerate() {
        let p = format!("c{n}");
        for i in 0..BELIEFS {
            let id = format!("{p}/b{i}");
            let got = closure(&mut router, "belief", &id, "blast-radius", "").await;
            let beliefs = reachable(i, |b| hop(g, b));
            crossed += usize::from(beliefs != reachable(i, |b| step(g, b)));
            both_ways += usize::from(beliefs != reachable(i, |b| one_sided_hop(g, b)));
            let mut past = with_earlier(g, i);
            past.remove(&i);
            own_past += usize::from(!past.is_disjoint(&beliefs));
            // Every resolution with a method is derived from b0 and derives nothing, so it
            // is reached wherever b0 or a later version of it is a source.
            let from_b0 = beliefs
                .iter()
                .chain([&i])
                .any(|b| with_earlier(g, *b).contains(&0));
            let resolutions = g
                .resolutions
                .iter()
                .enumerate()
                .filter(|(_, r)| from_b0 && !r.methods.is_empty())
                .map(|(r, _)| format!("{p}/r{r}"));
            let want: BTreeSet<String> = beliefs
                .iter()
                .map(|b| format!("{p}/b{b}"))
                .chain(resolutions)
                .collect();
            assert_eq!(
                got, want,
                "case {n}: blast-radius({id}) differs from reachability; graph: {g:?}"
            );
            if !got.is_empty() {
                nonempty += 1;
            }
        }
        for i in 0..CONCEPTS {
            let id = format!("{p}/k{i}");
            let mut checks = Vec::new();
            for t in AT {
                checks.push(("canonical-entity-at", format!(", {t}")));
            }
            for (function, extra) in checks {
                let got = closure(&mut router, "concept", &id, function, &extra).await;
                let want = closure(
                    &mut router,
                    "concept",
                    &id,
                    &format!("{function}-ref"),
                    &extra,
                )
                .await;
                assert_eq!(
                    got, want,
                    "case {n}: {function}({id}{extra}) differs from its reference; graph: {g:?}"
                );
                if !got.is_empty() {
                    nonempty += 1;
                }
            }
        }
    }
    eprintln!(
        "{nonempty} nonempty closures across {CASES} graphs; {crossed} radii change with the \
         marks, {both_ways} need an earlier and a later version in one step, {own_past} hold \
         an earlier version of their own belief"
    );
    assert!(crossed > 0 && both_ways > 0 && own_past > 0);
    assert!(
        nonempty > 20,
        "the graphs reached too little: {nonempty} nonempty closures"
    );

    common::drop_db_with_retry(&mut router, &name).await;
}
