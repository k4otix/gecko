//! Whether two writers that each move the ledger head, from the value each read
//! beforehand, can both commit.

use std::collections::BTreeSet;

use anyhow::{Context, bail, ensure};
use chrono::{NaiveDate, NaiveDateTime, TimeDelta};
use futures_util::StreamExt;
use gecko_engine::db::router::{TypeDbRouter, WriteTransaction};
use typedb_driver::given::{GivenRowEntry, GivenRows};

use crate::ProbeDb;

const TRIALS: u32 = 200;

/// Moves the head from the stamp the writer read; a head that has moved since
/// matches no row.
const UPDATE_HEAD: &str = "\
given $read: datetime, $stamp: datetime;
match $h isa ledger-head, has last-stamp $l; $l == $read;
update $h has last-stamp == $stamp;";

/// [`UPDATE_HEAD`] spelled as a delete and an insert, tried when the update lets
/// a second writer commit.
const REPLACE_HEAD: &str = "\
given $read: datetime, $stamp: datetime;
match $h isa ledger-head, has last-stamp $l; $l == $read;
delete has $l of $h;
insert $h has last-stamp == $stamp;";

/// Moves the head forward whatever the writer read: the guard that admits a
/// writer with a stale read and a later stamp.
const ADVANCE_HEAD: &str = "\
given $stamp: datetime;
match $h isa ledger-head, has last-stamp $l; $l < $stamp;
update $h has last-stamp == $stamp;";

#[derive(Clone, Copy)]
enum Guard {
    Equals,
    /// [`Guard::Equals`], written as a delete and an insert.
    EqualsByReplacing,
    LessThan,
}

const INSERT_BELIEF: &str = "\
given $id: string, $at: datetime;
insert $b isa belief, has item-id == $id, has created-at == $at,
has valid-from == $at, has method \"probe\";";

#[derive(Clone, Copy)]
enum Order {
    /// A commits before B begins.
    Sequential,
    FirstWriter,
    SecondWriter,
    /// A commits first in even trials, B in odd ones.
    Alternating,
}

#[derive(Clone, Copy)]
struct Scenario {
    name: &'static str,
    /// Appended to the name when the guard is not [`Guard::Equals`].
    form: &'static str,
    order: Order,
    guard: Guard,
    /// B's stamp relative to A's, in seconds.
    second_stamp: i64,
    beliefs: bool,
}

const fn scenario(name: &'static str, order: Order, second_stamp: i64, beliefs: bool) -> Scenario {
    Scenario {
        name,
        form: "",
        order,
        guard: Guard::Equals,
        second_stamp,
        beliefs,
    }
}

/// A second writer whose read is stale and whose clock is ahead of the first's.
const CLOCK_AHEAD: Scenario = scenario("5 stale head, clock ahead", Order::Sequential, 1, false);

const SCENARIOS: [Scenario; 5] = [
    scenario("1 stale head, clock behind", Order::Sequential, -1, false),
    scenario("2 interleaved, A first", Order::FirstWriter, 1, false),
    scenario("3 interleaved, B first", Order::SecondWriter, 1, false),
    scenario("4 interleaved, beliefs", Order::Alternating, 1, true),
    CLOCK_AHEAD,
];

/// Two writers that hand the head the same stamp, as two clocks could.
const SAME_STAMP: Scenario = scenario("extra: same stamp", Order::FirstWriter, 0, false);

#[derive(Default)]
struct HeadResult {
    scenario: String,
    trials: u32,
    first_commits: u32,
    second_commits: u32,
    second_refused_guard: u32,
    second_refused_commit: u32,
    error_codes: BTreeSet<String>,
}

impl HeadResult {
    fn print(&self) {
        println!(
            "{:<42} trials {} first_commits {} second_commits {} second_refused_guard {} \
             second_refused_commit {} error_codes {:?}",
            self.scenario,
            self.trials,
            self.first_commits,
            self.second_commits,
            self.second_refused_guard,
            self.second_refused_commit,
            self.error_codes
        );
    }
}

/// The bracketed TypeDB error codes (`[STC2]`) named in `message`.
fn codes(message: &str) -> impl Iterator<Item = String> + '_ {
    message.split('[').skip(1).filter_map(|rest| {
        let (code, _) = rest.split_once(']')?;
        let letters = code.trim_end_matches(|c: char| c.is_ascii_digit());
        let is_code = !letters.is_empty()
            && letters.len() < code.len()
            && letters.chars().all(|c| c.is_ascii_uppercase());
        is_code.then(|| code.to_string())
    })
}

/// Runs a write query over one `given` row and returns its number of answer rows.
async fn rows_written(
    write: &WriteTransaction,
    query: &str,
    vars: &[&str],
    row: Vec<GivenRowEntry>,
) -> anyhow::Result<usize> {
    let mut given = GivenRows::new(vars.iter().map(|v| v.to_string()).collect(), 1);
    given.push_row(row)?;
    let answer = write.transaction().query_with_rows(query, given).await?;
    let mut stream = answer.into_rows();
    let mut rows = 0;
    while let Some(row) = stream.next().await {
        row?;
        rows += 1;
    }
    Ok(rows)
}

/// Moves the head to `stamp` under `guard`, for a writer that read `read`, and
/// returns how many rows the guard matched.
async fn move_head(
    write: &WriteTransaction,
    guard: Guard,
    read: NaiveDateTime,
    stamp: NaiveDateTime,
) -> anyhow::Result<usize> {
    let (query, vars, row): (_, &[&str], _) = match guard {
        Guard::Equals => (
            UPDATE_HEAD,
            &["read", "stamp"],
            vec![read.into(), stamp.into()],
        ),
        Guard::EqualsByReplacing => (
            REPLACE_HEAD,
            &["read", "stamp"],
            vec![read.into(), stamp.into()],
        ),
        Guard::LessThan => (ADVANCE_HEAD, &["stamp"], vec![stamp.into()]),
    };
    rows_written(write, query, vars, row).await
}

async fn insert_belief(
    write: &WriteTransaction,
    id: &str,
    at: NaiveDateTime,
) -> anyhow::Result<()> {
    let rows = rows_written(
        write,
        INSERT_BELIEF,
        &["id", "at"],
        vec![id.into(), at.into()],
    )
    .await?;
    ensure!(rows == 1, "inserting belief {id} wrote {rows} rows");
    Ok(())
}

async fn last_stamp(router: &mut TypeDbRouter) -> anyhow::Result<NaiveDateTime> {
    let tx = router.begin_read().await?;
    let mut stream = tx
        .query("match $h isa ledger-head, has last-stamp $l; select $l;")
        .await?
        .into_rows();
    let mut stamps = Vec::new();
    while let Some(row) = stream.next().await {
        stamps.push(
            row?.get("l")?
                .and_then(|concept| concept.try_get_datetime())
                .context("a head without a stamp")?,
        );
    }
    match stamps[..] {
        [stamp] => Ok(stamp),
        _ => bail!("expected one head stamp, read {stamps:?}"),
    }
}

async fn belief_exists(router: &mut TypeDbRouter, id: &str) -> anyhow::Result<bool> {
    let tx = router.begin_read().await?;
    let mut given = GivenRows::new(vec!["id".into()], 1);
    given.push_row(vec![id.into()])?;
    let mut stream = tx
        .query_with_rows(
            "given $id: string; match $b isa belief, has item-id == $id; select $b;",
            given,
        )
        .await?
        .into_rows();
    match stream.next().await {
        Some(row) => row.map(|_| true).map_err(Into::into),
        None => Ok(false),
    }
}

/// Commits `write`, recording the codes of a refusal.
async fn commit(write: WriteTransaction, result: &mut HeadResult) -> anyhow::Result<bool> {
    match write.commit().await {
        Ok(()) => Ok(true),
        Err(error) => {
            let message = error.to_string();
            let found: Vec<String> = codes(&message).collect();
            ensure!(
                !found.is_empty(),
                "a refusal without an error code: {message}"
            );
            if !result.error_codes.contains(&found[0]) {
                println!("  first refusal: {}", message.replace('\n', " | "));
            }
            result.error_codes.extend(found);
            Ok(false)
        }
    }
}

/// The two writers, each on its own connection and write gate, so both can hold
/// an open write transaction.
struct Writers {
    a: TypeDbRouter,
    b: TypeDbRouter,
    /// The later of every stamp a trial has used.
    clock: NaiveDateTime,
}

impl Writers {
    /// Runs one trial of `scenario`, adding its outcome to `result`, and checks
    /// the head and the beliefs against that outcome.
    async fn trial(
        &mut self,
        scenario: Scenario,
        number: u32,
        result: &mut HeadResult,
    ) -> anyhow::Result<()> {
        self.clock += TimeDelta::seconds(100);
        let stamp_a = self.clock;
        let stamp_b = stamp_a + TimeDelta::seconds(scenario.second_stamp);
        // The clock differs in every trial, so no two trials name the same belief.
        let id = |writer| format!("{stamp_a}-{writer}");
        let (id_a, id_b) = (id("a"), id("b"));
        let before = last_stamp(&mut self.a).await?;

        let a_commits_first = match scenario.order {
            Order::Sequential | Order::FirstWriter => true,
            Order::SecondWriter => false,
            Order::Alternating => number % 2 == 0,
        };

        let a = self.a.begin_write().await?;
        ensure!(
            move_head(&a, scenario.guard, before, stamp_a).await? == 1,
            "A's guard refused stamp {stamp_a}"
        );
        if scenario.beliefs {
            insert_belief(&a, &id_a, stamp_a).await?;
        }

        let (a_committed, b_committed, b_refused_by_guard);
        if matches!(scenario.order, Order::Sequential) {
            a_committed = commit(a, result).await?;
            let b = self.b.begin_write().await?;
            b_refused_by_guard = move_head(&b, scenario.guard, before, stamp_b).await? == 0;
            b_committed = !b_refused_by_guard && commit(b, result).await?;
        } else {
            let b = self.b.begin_write().await?;
            b_refused_by_guard = move_head(&b, scenario.guard, before, stamp_b).await? == 0;
            if b_refused_by_guard {
                a_committed = commit(a, result).await?;
                b_committed = false;
            } else {
                if scenario.beliefs {
                    insert_belief(&b, &id_b, stamp_b).await?;
                }
                if a_commits_first {
                    a_committed = commit(a, result).await?;
                    b_committed = commit(b, result).await?;
                } else {
                    b_committed = commit(b, result).await?;
                    a_committed = commit(a, result).await?;
                }
            }
        }

        // What became of the writer that commits first and of the one after it.
        // A writer the guard refuses commits nothing, which leaves A first.
        let (first, second) = if a_commits_first || b_refused_by_guard {
            (a_committed, b_committed)
        } else {
            (b_committed, a_committed)
        };
        result.trials += 1;
        result.first_commits += u32::from(first);
        result.second_commits += u32::from(second);
        if b_refused_by_guard {
            result.second_refused_guard += 1;
        } else {
            result.second_refused_commit += u32::from(!second);
        }

        let (leading, trailing) = if a_commits_first {
            (stamp_a, stamp_b)
        } else {
            (stamp_b, stamp_a)
        };
        let (leading_committed, trailing_committed) = if a_commits_first {
            (a_committed, b_committed)
        } else {
            (b_committed, a_committed)
        };
        let expected = if trailing_committed {
            trailing
        } else if leading_committed {
            leading
        } else {
            before
        };
        let head = last_stamp(&mut self.a).await?;
        ensure!(
            head == expected,
            "{} trial {number}: head is {head}, the last committed writer stamped {expected}",
            scenario.name
        );
        if scenario.beliefs {
            for (id, committed) in [(&id_a, a_committed), (&id_b, b_committed)] {
                ensure!(
                    belief_exists(&mut self.a, id).await? == committed,
                    "belief {id} does not match its writer's commit ({committed})"
                );
            }
        }
        Ok(())
    }

    /// Gives the head a stamp with a nanosecond part and checks that the value
    /// read back is the one written, that the value cut to microseconds does not
    /// match it, and that a trial guarding on the value read does.
    async fn sub_microsecond(&mut self) -> anyhow::Result<()> {
        self.clock += TimeDelta::seconds(100);
        let stamp = self.clock + TimeDelta::nanoseconds(123_456_789);
        let before = last_stamp(&mut self.a).await?;
        let write = self.a.begin_write().await?;
        ensure!(
            move_head(&write, Guard::Equals, before, stamp).await? == 1,
            "the guard refused the head {before}"
        );
        write.commit().await?;
        let read = last_stamp(&mut self.a).await?;
        ensure!(read == stamp, "wrote {stamp}, read {read}");

        let cut = self.clock + TimeDelta::microseconds(123_456);
        let write = self.a.begin_write().await?;
        ensure!(
            move_head(&write, Guard::Equals, cut, self.clock).await? == 0,
            "{cut} matched the head {stamp}"
        );
        drop(write);

        let scenario = scenario("extra: nanosecond head", Order::Sequential, 1, false);
        let mut result = HeadResult {
            scenario: scenario.name.to_string(),
            ..HeadResult::default()
        };
        self.trial(scenario, 0, &mut result).await?;
        println!("head read back as {read}; cut to microseconds it matched no row");
        result.print();
        ensure!(
            result.first_commits == 1 && result.second_refused_guard == 1,
            "the head {stamp} did not round-trip through the guard"
        );
        Ok(())
    }

    async fn run(&mut self, scenario: Scenario) -> anyhow::Result<HeadResult> {
        let mut result = HeadResult {
            scenario: format!("{}{}", scenario.name, scenario.form),
            ..HeadResult::default()
        };
        for number in 0..TRIALS {
            self.trial(scenario, number, &mut result).await?;
        }
        result.print();
        Ok(result)
    }
}

/// Seeds the head and runs every scenario.
pub(crate) async fn run(db: ProbeDb) -> anyhow::Result<()> {
    let start = NaiveDate::from_ymd_opt(2026, 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .context("the first stamp")?;
    let mut writers = Writers {
        a: db.router(),
        b: db.router(),
        clock: start,
    };
    let seed = writers.a.begin_write().await?;
    let rows = rows_written(
        &seed,
        "given $stamp: datetime; insert $h isa ledger-head, has head-key \"head\", has last-stamp == $stamp;",
        &["stamp"],
        vec![start.into()],
    )
    .await?;
    ensure!(rows == 1, "seeding the head wrote {rows} rows");
    seed.commit().await?;

    let mut second_committed = false;
    for scenario in SCENARIOS {
        let result = writers.run(scenario).await?;
        second_committed |= result.second_commits > 0;
        if scenario.name == CLOCK_AHEAD.name {
            ensure!(
                result.first_commits == TRIALS && result.second_refused_guard == TRIALS,
                "equality let a stale writer with a later stamp past the guard"
            );
        }
    }
    let advanced = writers
        .run(Scenario {
            form: ", less than",
            guard: Guard::LessThan,
            ..CLOCK_AHEAD
        })
        .await?;
    ensure!(
        advanced.first_commits == TRIALS && advanced.second_commits == TRIALS,
        "\"less than\" refused a stale writer with a later stamp"
    );
    if second_committed {
        println!("a second commit succeeded; repeating with delete and insert");
        for scenario in &SCENARIOS[1..] {
            writers
                .run(Scenario {
                    form: ", delete and insert",
                    guard: Guard::EqualsByReplacing,
                    ..*scenario
                })
                .await?;
        }
    }
    writers.run(SAME_STAMP).await?;
    writers.sub_microsecond().await?;
    Ok(())
}
