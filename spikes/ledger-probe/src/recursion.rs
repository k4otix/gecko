//! Whether a recursive function that steps only over edges in force answers, and
//! answers correctly, over deep `rests-on` chains and a cycle.
//!
//! The expected ids of every query are computed here from the same edge list that
//! seeds the database, so a wrong answer is told apart from a right one.

use std::collections::{BTreeSet, HashMap};
use std::time::{Duration, Instant};

use anyhow::{Context, ensure};
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use futures_util::StreamExt;
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::ProbeDb;

/// The edges of the straight chain, and so the deepest depth probed.
const CHAIN_EDGES: usize = 500;
/// The beliefs of the cycle.
const CYCLE: usize = 40;
const DEPTHS: [usize; 4] = [32, 64, 160, 500];
/// How long one query may run before it counts as unanswered.
const TIMEOUT: Duration = Duration::from_secs(60);
/// The timed runs of an answered query; the fastest is reported.
const RUNS: usize = 3;

const IN_FORCE_NOW: &str = "\
define
fun blast-present($r: belief) -> { belief }:
  match
    { $e isa rests-on (assumption: $r, resting: $m); not { withdrawal (withdrawn: $e); }; }
    or { let $mid in blast-present($r);
         $f isa rests-on (assumption: $mid, resting: $m); not { withdrawal (withdrawn: $f); }; };
  return { $m };
";

const IN_FORCE_AS_OF: &str = "\
define
fun blast-as-of($r: belief, $c: datetime) -> { belief }:
  match
    { $e isa rests-on (assumption: $r, resting: $m), has created-at $t; $t <= $c;
      not { $w isa withdrawal (withdrawn: $e), has created-at $wt; $wt <= $c; }; }
    or { let $mid in blast-as-of($r, $c);
         $f isa rests-on (assumption: $mid, resting: $m), has created-at $u; $u <= $c;
         not { $x isa withdrawal (withdrawn: $f), has created-at $xt; $xt <= $c; }; };
  return { $m };
";

const IN_FORCE_BY_HELPER: &str = "\
define
fun step-in-force($r: belief) -> { belief }:
  match
    $e isa rests-on (assumption: $r, resting: $m);
    not { withdrawal (withdrawn: $e); };
  return { $m };
fun blast-by-helper($r: belief) -> { belief }:
  match
    { let $m in step-in-force($r); }
    or { let $mid in blast-by-helper($r); let $m in step-in-force($mid); };
  return { $m };
";

/// The same left recursion with no in-force test, as the cost baseline.
const EVERY_EDGE: &str = "\
define
fun blast-any($r: belief) -> { belief }:
  match
    { rests-on (assumption: $r, resting: $m); }
    or { let $mid in blast-any($r); rests-on (assumption: $mid, resting: $m); };
  return { $m };
";

/// Which edges a form is meant to step over.
#[derive(Clone, Copy, PartialEq)]
enum Rule {
    NotWithdrawn,
    AsOf,
    Every,
}

struct Form {
    name: &'static str,
    definition: &'static str,
    call: &'static str,
    rule: Rule,
}

const FORMS: [Form; 4] = [
    Form {
        name: "1 present",
        definition: IN_FORCE_NOW,
        call: "given $id: string;\n\
               match $r isa belief, has item-id == $id; let $m in blast-present($r); $m has item-id $found;\n\
               select $found;",
        rule: Rule::NotWithdrawn,
    },
    Form {
        name: "2 as-of",
        definition: IN_FORCE_AS_OF,
        call: "given $id: string, $c: datetime;\n\
               match $r isa belief, has item-id == $id; let $m in blast-as-of($r, $c); $m has item-id $found;\n\
               select $found;",
        rule: Rule::AsOf,
    },
    Form {
        name: "3 helper",
        definition: IN_FORCE_BY_HELPER,
        call: "given $id: string;\n\
               match $r isa belief, has item-id == $id; let $m in blast-by-helper($r); $m has item-id $found;\n\
               select $found;",
        rule: Rule::NotWithdrawn,
    },
    Form {
        name: "no test",
        definition: EVERY_EDGE,
        call: "given $id: string;\n\
               match $r isa belief, has item-id == $id; let $m in blast-any($r); $m has item-id $found;\n\
               select $found;",
        rule: Rule::Every,
    },
];

struct Edge {
    id: String,
    assumption: String,
    resting: String,
    created: NaiveDateTime,
    withdrawn: Option<NaiveDateTime>,
}

#[derive(Default)]
struct Seed {
    beliefs: Vec<String>,
    edges: Vec<Edge>,
}

/// Day `day` of the seeded history.
fn day(day: i64) -> NaiveDateTime {
    let start = NaiveDate::from_ymd_opt(2026, 1, 1)
        .expect("a valid date")
        .and_hms_opt(0, 0, 0)
        .expect("a valid time");
    start + TimeDelta::days(day)
}

/// The stamp the as-of form is asked about: after the early withdrawals and
/// before the late withdrawals and the late edges.
fn as_of() -> NaiveDateTime {
    day(2)
}

impl Seed {
    fn belief(&mut self, id: String) -> String {
        self.beliefs.push(id.clone());
        id
    }

    fn edge(
        &mut self,
        assumption: &str,
        resting: &str,
        created: NaiveDateTime,
        withdrawn: Option<NaiveDateTime>,
    ) {
        self.edges.push(Edge {
            id: format!("e{}", self.edges.len()),
            assumption: assumption.to_string(),
            resting: resting.to_string(),
            created,
            withdrawn,
        });
    }

    /// Adds `nodes`, each resting on the one before it, closing the ring when
    /// `ring`. Every tenth edge is withdrawn and replaced by a fresh edge, so the
    /// path holds only through edges in force. Every tenth node also carries a
    /// belief reachable only through a withdrawn edge, and one reachable only
    /// through an edge made after [`as_of`]. Withdrawals alternate between before
    /// and after [`as_of`] from one decade to the next.
    fn path(&mut self, prefix: &str, count: usize, ring: bool) {
        let nodes: Vec<String> = (0..count)
            .map(|i| self.belief(format!("{prefix}{i}")))
            .collect();
        let withdrawal_of = |i: usize| day(if (i / 10) % 2 == 0 { 1 } else { 3 });
        let edges = if ring { count } else { count - 1 };
        for i in 1..=edges {
            let (from, to) = (&nodes[i - 1], &nodes[i % count]);
            if i % 10 == 0 {
                let at = withdrawal_of(i);
                self.edge(from, to, day(0), Some(at));
                self.edge(from, to, at, None);
            } else {
                self.edge(from, to, day(0), None);
            }
        }
        for (i, node) in nodes.iter().enumerate() {
            if i % 10 == 5 {
                let gone = self.belief(format!("{prefix}{i}-withdrawn"));
                self.edge(node, &gone, day(0), Some(withdrawal_of(i)));
            }
            if i % 10 == 7 {
                let late = self.belief(format!("{prefix}{i}-late"));
                self.edge(node, &late, day(3), None);
            }
        }
    }

    /// The beliefs reachable from `root` by one or more edges that `rule` steps over.
    fn reachable(&self, root: &str, rule: Rule) -> BTreeSet<String> {
        let mut steps: HashMap<&str, Vec<&str>> = HashMap::new();
        for edge in &self.edges {
            let in_force = match rule {
                Rule::Every => true,
                Rule::NotWithdrawn => edge.withdrawn.is_none(),
                Rule::AsOf => {
                    edge.created <= as_of() && edge.withdrawn.is_none_or(|at| at > as_of())
                }
            };
            if in_force {
                steps
                    .entry(&edge.assumption)
                    .or_default()
                    .push(&edge.resting);
            }
        }
        let mut found = BTreeSet::new();
        let mut frontier = vec![root];
        while let Some(node) = frontier.pop() {
            for next in steps.get(node).into_iter().flatten() {
                if found.insert(next.to_string()) {
                    frontier.push(next);
                }
            }
        }
        found
    }

    async fn write(&self, db: &ProbeDb) -> anyhow::Result<()> {
        let mut router = db.router();
        let write = router.begin_write().await?;
        let tx = write.transaction();

        let mut beliefs = GivenRows::new(vec!["id".into(), "at".into()], self.beliefs.len());
        for id in &self.beliefs {
            beliefs.push_row(vec![id.as_str().into(), day(0).into()])?;
        }
        tx.query_with_rows(
            "given $id: string, $at: datetime;\n\
             insert $b isa belief, has item-id == $id, has created-at == $at,\n\
             has valid-from == $at, has method \"probe\";",
            beliefs,
        )
        .await?;

        let columns = ["eid", "from", "to", "at"].map(String::from).to_vec();
        let mut edges = GivenRows::new(columns, self.edges.len());
        for edge in &self.edges {
            edges.push_row(vec![
                edge.id.as_str().into(),
                edge.assumption.as_str().into(),
                edge.resting.as_str().into(),
                edge.created.into(),
            ])?;
        }
        tx.query_with_rows(
            "given $eid: string, $from: string, $to: string, $at: datetime;\n\
             match $a isa belief, has item-id == $from; $b isa belief, has item-id == $to;\n\
             insert rests-on (assumption: $a, resting: $b), has edge-id == $eid, has created-at == $at;",
            edges,
        )
        .await?;

        let rows: Vec<Vec<GivenRowEntry>> = self
            .edges
            .iter()
            .filter_map(|e| e.withdrawn.map(|at| vec![e.id.as_str().into(), at.into()]))
            .collect();
        let expected = rows.len();
        let mut withdrawals = GivenRows::new(vec!["eid".into(), "at".into()], expected);
        for row in rows {
            withdrawals.push_row(row)?;
        }
        let answer = tx
            .query_with_rows(
                "given $eid: string, $at: datetime;\n\
                 match $e isa rests-on, has edge-id == $eid;\n\
                 insert $w isa withdrawal (withdrawn: $e), has created-at == $at;",
                withdrawals,
            )
            .await?;
        let mut stream = answer.into_rows();
        let mut written = 0;
        while let Some(row) = stream.next().await {
            row?;
            written += 1;
        }
        ensure!(
            written == expected,
            "wrote {written} of {expected} withdrawals"
        );
        write.commit().await?;
        Ok(())
    }
}

struct RecursionResult {
    form: &'static str,
    depth: usize,
    cycle: bool,
    answered: bool,
    ms: Option<f64>,
    expected: usize,
    /// The rows of the answer, when there is one.
    rows: Option<usize>,
    correct: bool,
    note: String,
}

impl RecursionResult {
    fn print(&self) {
        let shape = if self.cycle { "cycle" } else { "chain" };
        let outcome = match (self.answered, self.correct) {
            (false, _) => "UNANSWERED",
            (true, true) => "right",
            (true, false) => "WRONG",
        };
        let ms = self.ms.map_or("-".to_string(), |ms| format!("{ms:.1}"));
        let rows = self.rows.map_or("-".to_string(), |n| n.to_string());
        println!(
            "{:<9} {shape:<5} {:>4}  {outcome:<10} rows {rows:>4} expected {:>4}  ms {ms:>8}  {}",
            self.form, self.depth, self.expected, self.note
        );
    }
}

/// Runs `form` from `root` in a fresh read transaction of `router` and returns the
/// ids of its answer, one per row.
async fn ask(
    router: &mut gecko_engine::db::router::TypeDbRouter,
    form: &Form,
    root: &str,
) -> anyhow::Result<Vec<String>> {
    let tx = router.begin_read().await?;
    let given = if form.rule == Rule::AsOf {
        let mut rows = GivenRows::new(vec!["id".into(), "c".into()], 1);
        rows.push_row(vec![root.into(), as_of().into()])?;
        rows
    } else {
        let mut rows = GivenRows::new(vec!["id".into()], 1);
        rows.push_row(vec![root.into()])?;
        rows
    };
    let mut stream = tx.query_with_rows(form.call, given).await?.into_rows();
    let mut found = Vec::new();
    while let Some(row) = stream.next().await {
        let row = row?;
        let id = row
            .get("found")?
            .and_then(|concept| concept.try_get_string())
            .context("a row without an id")?;
        found.push(id.to_string());
    }
    Ok(found)
}

/// How `found` differs from `expected`, in a few words.
fn difference(found: &[String], expected: &BTreeSet<String>) -> String {
    let got: BTreeSet<String> = found.iter().cloned().collect();
    let missing: Vec<&String> = expected.difference(&got).collect();
    let extra: Vec<&String> = got.difference(expected).collect();
    format!(
        "missing {} {:?}, extra {} {:?}, duplicate rows {}",
        missing.len(),
        &missing[..missing.len().min(3)],
        extra.len(),
        &extra[..extra.len().min(3)],
        found.len() - got.len()
    )
}

/// Probes one form from one root on a connection of its own.
async fn measure(
    db: &ProbeDb,
    seed: &Seed,
    form: &Form,
    root: &str,
    depth: usize,
    cycle: bool,
) -> RecursionResult {
    let expected = seed.reachable(root, form.rule);
    let mut result = RecursionResult {
        form: form.name,
        depth,
        cycle,
        answered: false,
        ms: None,
        expected: expected.len(),
        rows: None,
        correct: false,
        note: String::new(),
    };
    let mut router = db.router();
    for _ in 0..RUNS {
        let started = Instant::now();
        let outcome = tokio::time::timeout(TIMEOUT, ask(&mut router, form, root)).await;
        let ms = started.elapsed().as_secs_f64() * 1000.0;
        let found = match outcome {
            Ok(Ok(found)) => found,
            Ok(Err(error)) => {
                result.answered = false;
                result.note = format!("{error:#}").replace('\n', " | ");
                return result;
            }
            Err(_) => {
                result.answered = false;
                result.note = format!("no answer within {} s", TIMEOUT.as_secs());
                return result;
            }
        };
        let distinct: BTreeSet<String> = found.iter().cloned().collect();
        let correct = found.len() == expected.len() && distinct == expected;
        if result.rows.is_none() || !correct {
            result.rows = Some(found.len());
            result.correct = correct;
            if !correct {
                result.note = difference(&found, &expected);
            }
        }
        result.answered = true;
        result.ms = Some(result.ms.map_or(ms, |best: f64| best.min(ms)));
    }
    result
}

/// Seeds the chain and the cycle, then probes every form at every depth.
pub(crate) async fn run(db: ProbeDb) -> anyhow::Result<()> {
    let mut seed = Seed::default();
    seed.path("c", CHAIN_EDGES + 1, false);
    seed.path("y", CYCLE, true);

    let mut roots: Vec<(String, usize, bool)> = DEPTHS
        .iter()
        .map(|&d| (format!("c{}", CHAIN_EDGES - d), d, false))
        .collect();
    roots.push(("y0".to_string(), CYCLE, true));
    // A seed on which the three rules agree could not expose a form that ignores one.
    for (root, ..) in &roots {
        let present = seed.reachable(root, Rule::NotWithdrawn);
        ensure!(
            present != seed.reachable(root, Rule::Every)
                && present != seed.reachable(root, Rule::AsOf),
            "the seed does not tell the rules apart from {root}"
        );
    }

    seed.write(&db).await?;
    println!(
        "seeded {} beliefs, {} rests-on edges, {} withdrawals",
        seed.beliefs.len(),
        seed.edges.len(),
        seed.edges.iter().filter(|e| e.withdrawn.is_some()).count()
    );

    for form in &FORMS {
        if let Err(error) = db.router().apply_schema(form.definition).await {
            println!("{:<9} definition refused: {error}", form.name);
            continue;
        }
        println!("{:<9} defined", form.name);
        for (root, depth, cycle) in &roots {
            measure(&db, &seed, form, root, *depth, *cycle)
                .await
                .print();
        }
    }
    Ok(())
}
