//! The cost of the ending rule: each shared read of the shipped store against the same
//! read of the candidate schema, over one history.
//!
//! A belief of the candidate schema holds while its own window contains the instant and
//! no ending in force has taken effect; an ending is in force until it is withdrawn.
//! The rule is timed in these shapes:
//!
//! - `N` writes it inline as nested negations.
//! - `N2`, for the reads as recorded at an instant, is `N` with every cut but the one on
//!   the belief's `created-at` negated, and with no `isa` on the two relations. Each
//!   attribute cut is present exactly once and each role belongs to one relation, so the
//!   meaning is the same.
//! - `F` calls it as a check function per belief.
//! - `M` reads a stored marker first. The marker says how a belief stands now, not how
//!   it stood at an earlier recorded time, so only the present reads have this shape.
//!
//! `old` is the shipped function call and `old-inline` the shipped function's body
//! without the call, which the inline shapes do not pay for either.

use std::collections::BTreeSet;
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use chrono::{DateTime, Utc};
use futures_util::StreamExt;
use gecko_engine::db::CORE_SCHEMA;
use gecko_extension_api::GeckoExtension;
use typedb_driver::Transaction;
use typedb_driver::concept::Value;
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::seed::{History, OWNER, history, key, seed_new, seed_old};
use crate::{CANDIDATE_SCHEMA, ProbeDb, with_probe_db};

const BELIEFS: usize = 10_000;
const SEED: u64 = 7;

/// The runs of each read that are not timed, and those that are.
const WARM_UP: usize = 5;
const TIMED: usize = 30;

/// The candidates a gated list read tests, and how many it keeps.
const CANDIDATES: usize = 200;

/// The most a new read may cost relative to the old one.
const LIMIT: f64 = 1.5;

/// What the read probe adds to the candidate schema: ownership and the shipped
/// visibility rule, so a gated read does the same work on both stores; the marker of
/// shape `M`; and the rule as the check functions of shape `F`.
const READ_SCHEMA: &str = r#"define
  attribute agent-id value string;
  attribute visibility value string;
  attribute ended-marker value boolean;
  entity agent, owns agent-id @key, plays ownership:owner;
  relation ownership,
    relates owned @card(1),
    relates owner @card(1..),
    owns visibility @card(0..1);
  entity belief,
    owns ended-marker @card(0..1),
    plays ownership:owned @card(1);

  fun visible-to($n: belief, $aid: string) -> boolean:
    match
      {
        $own isa ownership, links (owned: $n), has visibility $vis;
        { $vis == "team"; } or { $vis == "shared"; };
      } or {
        $own2 isa ownership, links (owned: $n, owner: $ag);
        $ag isa agent, has agent-id $ai;
        $ai == $aid;
      };
    return check;

  fun holds($b: belief, $t: datetime) -> boolean:
    match
      $b has valid-from $vf; $vf <= $t;
      not { $b has valid-to $vt; $vt <= $t; };
      not { $e isa ending, links (ended: $b);
            not { $w isa withdrawal, links (withdrawn: $e); };
            not { $e has effective-at $eff; $t < $eff; }; };
    return check;

  fun held($b: belief, $t: datetime, $c: datetime) -> boolean:
    match
      $b has valid-from $vf, has created-at $bc; $vf <= $t; $bc <= $c;
      not { $b has valid-to $vt; $vt <= $t; };
      not { $e isa ending, links (ended: $b), has created-at $ec; $ec <= $c;
            not { $w isa withdrawal, links (withdrawn: $e), has created-at $wc; $wc <= $c; };
            not { $e has effective-at $eff; $t < $eff; }; };
    return check;
"#;

/// `$b` holds at `$t`.
const HOLDS: &str = "$b has valid-from $vf; $vf <= $t;
  not { $b has valid-to $vt; $vt <= $t; };
  not { $e isa ending, links (ended: $b);
        not { $w isa withdrawal, links (withdrawn: $e); };
        not { $e has effective-at $eff; $t < $eff; }; };";

/// `$b` held at `$t` as recorded at `$c`.
const HELD: &str = "$b has valid-from $vf, has created-at $bc; $vf <= $t; $bc <= $c;
  not { $b has valid-to $vt; $vt <= $t; };
  not { $e isa ending, links (ended: $b), has created-at $ec; $ec <= $c;
        not { $w isa withdrawal, links (withdrawn: $e), has created-at $wc; $wc <= $c; };
        not { $e has effective-at $eff; $t < $eff; }; };";

/// [`HELD`] as shape `N2` writes it.
const HELD_NEGATED_CUTS: &str = "$b has created-at $bc; $bc <= $c;
  not { $b has valid-from $vf; $vf > $t; };
  not { $b has valid-to $vt; $vt <= $t; };
  not { $e links (ended: $b);
        not { $e has created-at $ec; $ec > $c; };
        not { $w links (withdrawn: $e);
              not { $w has created-at $wc; $wc > $c; }; };
        not { $e has effective-at $eff; $t < $eff; }; };";

/// The body of the shipped `believed-at`.
const BELIEVED_AT: &str = "$b isa belief;
  $v isa belief-validity, links (subject: $b), has valid-from $vf;
  $vf <= $t;
  not { $v has valid-to $vto; $vto <= $t; };
  not { $v has recorded-to $rt; };";

/// The body of the shipped `believed-as-of`.
const BELIEVED_AS_OF: &str = "$b isa belief;
  $v isa belief-validity, links (subject: $b), has valid-from $vf, has recorded-from $rf;
  $vf <= $t;
  not { $v has valid-to $vto; $vto <= $t; };
  $rf <= $c;
  not { $v has recorded-to $rt; $rt <= $c; };";

/// `$b` holds at `$t`, by its marker: only a marked belief's endings are read, for one
/// in force that takes effect after `$t`.
const HOLDS_BY_MARKER: &str = "$b has valid-from $vf; $vf <= $t;
  not { $b has valid-to $vt; $vt <= $t; };
  not { $b has ended-marker $m;
        not { $e isa ending, links (ended: $b), has effective-at $eff; $t < $eff;
              not { $w isa withdrawal, links (withdrawn: $e); }; }; };";

/// The cost of one read in one shape over its timed runs.
struct Timing {
    name: &'static str,
    shape: &'static str,
    median_ms: f64,
    p95_ms: f64,
    rows: usize,
}

#[derive(Clone, Copy, PartialEq)]
enum Store {
    Old,
    New,
}

/// One way to write a read: the store it runs on and its match, which binds the belief
/// it returns to `$b`.
struct Shape {
    name: &'static str,
    store: Store,
    body: String,
}

fn old(name: &'static str, body: impl Into<String>) -> Shape {
    Shape {
        name,
        store: Store::Old,
        body: body.into(),
    }
}

fn new(name: &'static str, body: impl Into<String>) -> Shape {
    Shape {
        name,
        store: Store::New,
        body: body.into(),
    }
}

/// One read, with its shipped shape first.
struct Read {
    name: &'static str,
    given: &'static [(&'static str, &'static str)],
    /// The stages after the match when the read is timed.
    tail: &'static str,
    old_rows: Vec<Vec<Value>>,
    new_rows: Vec<Vec<Value>>,
    /// The beliefs the history says the read matches.
    expected: BTreeSet<usize>,
    shapes: Vec<Shape>,
}

impl Read {
    /// The given rows of this read on `store`, whose ids are its own.
    fn rows(&self, store: Store) -> &[Vec<Value>] {
        match store {
            Store::Old => &self.old_rows,
            Store::New => &self.new_rows,
        }
    }

    /// The query over `body`, with `tail` after its match.
    fn query(&self, body: &str, tail: &str) -> String {
        let given: Vec<String> = self
            .given
            .iter()
            .map(|(name, ty)| format!("${name}: {ty}"))
            .collect();
        format!("given {};\nmatch {body}\n{tail}", given.join(", "))
    }

    /// The answer of `query` on `store`, its rows unread.
    async fn answer(
        &self,
        tx: &Transaction,
        query: &str,
        store: Store,
    ) -> anyhow::Result<typedb_driver::answer::QueryAnswer> {
        let vars = self
            .given
            .iter()
            .map(|(name, _)| name.to_string())
            .collect();
        let rows = self.rows(store);
        let mut given = GivenRows::new(vars, rows.len());
        for row in rows {
            given.push_row(row.iter().cloned().map(GivenRowEntry::Value).collect())?;
        }
        tx.query_with_rows(query, given)
            .await
            .with_context(|| format!("{}: {query}", self.name))
    }

    /// The keys of the beliefs `shape` matches in `db`. A belief matched twice is an
    /// error.
    async fn keys(&self, db: &ProbeDb, shape: &Shape) -> anyhow::Result<BTreeSet<String>> {
        let key_type = match shape.store {
            Store::Old => "title",
            Store::New => "item-id",
        };
        let mut router = db.router();
        let tx = router.begin_read().await?;
        let query = self.query(
            &shape.body,
            &format!("$b has {key_type} $key;\nselect $key;"),
        );
        let mut answers = self.answer(&tx, &query, shape.store).await?.into_rows();
        let mut keys = BTreeSet::new();
        while let Some(row) = answers.next().await {
            let row = row?;
            let key = row
                .get("key")?
                .and_then(|concept| concept.try_get_string())
                .with_context(|| format!("{}: a row has no key", self.name))?
                .to_string();
            ensure!(!keys.contains(&key), "{}: {key} matched twice", self.name);
            keys.insert(key);
        }
        Ok(keys)
    }

    /// The time to run `shape` once and stream every row, and the row count.
    async fn time(&self, tx: &Transaction, shape: &Shape) -> anyhow::Result<(Duration, usize)> {
        let query = self.query(&shape.body, self.tail);
        let started = Instant::now();
        let mut answers = self.answer(tx, &query, shape.store).await?.into_rows();
        let mut count = 0;
        while let Some(row) = answers.next().await {
            row?;
            count += 1;
        }
        Ok((started.elapsed(), count))
    }
}

fn datetime(at: DateTime<Utc>) -> Value {
    Value::Datetime(at.naive_utc())
}

/// The reads compared. `old_ids` are the shipped store's ids of the history's beliefs.
fn reads(history: &History, old_ids: &[String]) -> Vec<Read> {
    let (now, median) = (history.now(), history.median_stamp());
    let withdrawn = history.withdrawn_beliefs();
    let all = 0..history.beliefs.len();

    let believed_at = Read {
        name: "believed-at(now)",
        given: &[("t", "datetime")],
        tail: "select $b;",
        old_rows: vec![vec![datetime(now)]],
        new_rows: vec![vec![datetime(now)]],
        expected: all
            .clone()
            .filter(|&i| history.holds(i, now, None))
            .collect(),
        shapes: vec![
            old("old", "let $b in believed-at($t);"),
            old("old-inline", BELIEVED_AT),
            new("N", format!("$b isa belief; {HOLDS}")),
            new("F", "$b isa belief; true == holds($b, $t);"),
            new("M", format!("$b isa belief; {HOLDS_BY_MARKER}")),
        ],
    };
    let believed_as_of = |name, at| Read {
        name,
        given: &[("t", "datetime"), ("c", "datetime")],
        tail: "select $b;",
        old_rows: vec![vec![datetime(at), datetime(at)]],
        new_rows: vec![vec![datetime(at), datetime(at)]],
        expected: all
            .clone()
            .filter(|&i| history.holds(i, at, Some(at)))
            .collect(),
        shapes: vec![
            old("old", "let $b in believed-as-of($t, $c);"),
            old("old-inline", BELIEVED_AS_OF),
            new("N", format!("$b isa belief; {HELD}")),
            new("N2", format!("$b isa belief; {HELD_NEGATED_CUTS}")),
            new("F", "$b isa belief; true == held($b, $t, $c);"),
        ],
    };

    const OLD_BY_ID: &str = "$b isa belief, has concept-id $id; $id == $bid;";
    const NEW_BY_ID: &str = "$b isa belief, has item-id $id; $id == $bid;";
    let holds_at = |name, i: usize| {
        let row = |id: &str| vec![vec![Value::String(id.to_string()), datetime(now)]];
        Read {
            name,
            given: &[("bid", "string"), ("t", "datetime")],
            tail: "select $b;",
            old_rows: row(&old_ids[i]),
            new_rows: row(&key(i)),
            expected: [i]
                .into_iter()
                .filter(|&i| history.holds(i, now, None))
                .collect(),
            shapes: vec![
                old("old", format!("{OLD_BY_ID} true == holds-at($b, $t);")),
                new("N", format!("{NEW_BY_ID} {HOLDS}")),
                new("F", format!("{NEW_BY_ID} true == holds($b, $t);")),
                new("M", format!("{NEW_BY_ID} {HOLDS_BY_MARKER}")),
            ],
        }
    };
    let ended = history
        .endings
        .iter()
        .find(|e| e.effective_at.is_none() && !withdrawn.contains(&e.ended))
        .expect("an ending in force")
        .ended;
    let live = all
        .clone()
        .rev()
        .find(|&i| !withdrawn.contains(&i) && history.holds(i, now, None))
        .expect("a belief that holds");

    // Candidates spread evenly over the history, so about half have ended.
    let step = history.beliefs.len() / CANDIDATES;
    let candidates: Vec<usize> = (0..CANDIDATES)
        .map(|c| {
            (c * step..(c + 1) * step)
                .find(|i| !withdrawn.contains(i))
                .expect("a belief whose ending stands")
        })
        .collect();
    let gate_rows = |id: &dyn Fn(usize) -> String| -> Vec<Vec<Value>> {
        candidates
            .iter()
            .map(|&i| {
                vec![
                    Value::String(id(i)),
                    Value::String(OWNER.to_string()),
                    datetime(now),
                ]
            })
            .collect()
    };
    const VISIBLE: &str = "true == visible-to($b, $aid);";
    let gate = Read {
        name: "gate, 20 of 200",
        given: &[("bid", "string"), ("aid", "string"), ("t", "datetime")],
        tail: "sort $id; limit 20; select $b;",
        old_rows: gate_rows(&|i| old_ids[i].clone()),
        new_rows: gate_rows(&key),
        expected: candidates
            .iter()
            .copied()
            .filter(|&i| history.holds(i, now, None))
            .collect(),
        shapes: vec![
            old("old", format!("{OLD_BY_ID} true == gate($b, $aid, $t);")),
            new("N", format!("{NEW_BY_ID} {HOLDS} {VISIBLE}")),
            new("F", format!("{NEW_BY_ID} true == holds($b, $t); {VISIBLE}")),
            new("M", format!("{NEW_BY_ID} {HOLDS_BY_MARKER} {VISIBLE}")),
        ],
    };
    vec![
        believed_at,
        believed_as_of("believed-as-of(now, now)", now),
        believed_as_of("believed-as-of(median, median)", median),
        holds_at("holds-at, a live belief", live),
        holds_at("holds-at, an ended belief", ended),
        gate,
    ]
}

/// Fails with the symmetric difference unless every shape of every read matches the
/// beliefs the history says it does. The shipped store cannot withdraw an ending, so
/// there the beliefs whose ending is withdrawn are left out of the comparison.
async fn check_equal(
    old_db: &ProbeDb,
    new_db: &ProbeDb,
    history: &History,
    reads: &[Read],
) -> anyhow::Result<()> {
    let left_out: BTreeSet<String> = history.withdrawn_beliefs().into_iter().map(key).collect();
    for read in reads {
        let expected: BTreeSet<String> = read.expected.iter().copied().map(key).collect();
        for shape in &read.shapes {
            let (matched, expected) = match shape.store {
                Store::Old => (
                    &read.keys(old_db, shape).await? - &left_out,
                    &expected - &left_out,
                ),
                Store::New => (read.keys(new_db, shape).await?, expected.clone()),
            };
            if matched != expected {
                bail!(
                    "{} in shape {} is wrong: missing {:?}; unexpected {:?}",
                    read.name,
                    shape.name,
                    &expected - &matched,
                    &matched - &expected
                );
            }
        }
        println!(
            "equal in every shape: {}, {} beliefs, {} with a withdrawn ending",
            read.name,
            expected.len(),
            (&expected & &left_out).len()
        );
    }
    Ok(())
}

/// Times every read in every shape. Each round runs all of them once, and rounds
/// alternate between the shipped shape first and last.
async fn measure(
    old_db: &ProbeDb,
    new_db: &ProbeDb,
    reads: &[Read],
) -> anyhow::Result<Vec<Timing>> {
    let (mut old_router, mut new_router) = (old_db.router(), new_db.router());
    let mut samples: Vec<Vec<(Vec<Duration>, usize)>> = reads
        .iter()
        .map(|read| vec![(Vec::new(), 0); read.shapes.len()])
        .collect();
    for round in 0..WARM_UP + TIMED {
        for (read, samples) in reads.iter().zip(&mut samples) {
            let mut order: Vec<usize> = (0..read.shapes.len()).collect();
            if round % 2 == 1 {
                order.reverse();
            }
            for i in order {
                let shape = &read.shapes[i];
                let router = match shape.store {
                    Store::Old => &mut old_router,
                    Store::New => &mut new_router,
                };
                let tx = router.begin_read().await?;
                let (took, rows) = read.time(&tx, shape).await?;
                if round >= WARM_UP {
                    samples[i].0.push(took);
                }
                samples[i].1 = rows;
            }
        }
    }
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    let mut timings = Vec::new();
    for (read, samples) in reads.iter().zip(samples) {
        for (shape, (mut times, rows)) in read.shapes.iter().zip(samples) {
            times.sort();
            let middle = times.len() / 2;
            timings.push(Timing {
                name: read.name,
                shape: shape.name,
                median_ms: ms(times[middle - 1] + times[middle]) / 2.0,
                p95_ms: ms(times[(times.len() * 95).div_ceil(100) - 1]),
                rows,
            });
        }
    }
    Ok(timings)
}

/// Prints one line per timing with its median relative to the shipped shape's, then
/// which reads shapes `N` and `N2` answer over [`LIMIT`].
fn report(timings: &[Timing]) {
    println!(
        "\n{:<32} {:<10} {:>9} {:>9} {:>6} {:>8}",
        "read", "shape", "median ms", "p95 ms", "rows", "new/old"
    );
    let mut old_ms = f64::NAN;
    let mut ratios = Vec::new();
    for t in timings {
        if t.shape == "old" {
            old_ms = t.median_ms;
        }
        let ratio = t.median_ms / old_ms;
        ratios.push((t.shape, t.name, ratio));
        println!(
            "{:<32} {:<10} {:>9.2} {:>9.2} {:>6} {ratio:>8.2}",
            t.name, t.shape, t.median_ms, t.p95_ms, t.rows
        );
    }
    println!();
    for shape in ["N", "N2"] {
        let over: Vec<&str> = ratios
            .iter()
            .filter(|(s, _, ratio)| *s == shape && *ratio > LIMIT)
            .map(|(_, name, _)| *name)
            .collect();
        if over.is_empty() {
            println!("PASS: every {shape} read is within {LIMIT}x of the old");
        } else {
            println!(
                "FAIL: {shape} is over {LIMIT}x of the old for {}",
                over.join("; ")
            );
        }
    }
}

/// Seeds one history into both stores, checks that every read agrees, and times them.
pub async fn run(addr: &str) -> anyhow::Result<()> {
    let history = history(BELIEFS, SEED);
    let mem = mem_gecko::MemGecko::new();
    with_probe_db(addr, &[CORE_SCHEMA, mem.schema()], |old_db| async move {
        with_probe_db(
            addr,
            &[CANDIDATE_SCHEMA, READ_SCHEMA],
            |new_db| async move {
                let started = Instant::now();
                let old_ids: Vec<String> = seed_old(&old_db, &history)
                    .await?
                    .into_iter()
                    .map(|id| id.0)
                    .collect();
                println!("seeded the old store in {:.1?}", started.elapsed());
                let started = Instant::now();
                seed_new(&new_db, &history).await?;
                println!("seeded the new store in {:.1?}", started.elapsed());

                let reads = reads(&history, &old_ids);
                check_equal(&old_db, &new_db, &history, &reads).await?;
                report(&measure(&old_db, &new_db, &reads).await?);
                Ok(())
            },
        )
        .await
    })
    .await
}
