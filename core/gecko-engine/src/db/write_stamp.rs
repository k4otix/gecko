//! The per-database write stamper and the one UTC conversion path.
//!
//! Recorded times come from a [`WriteStamper`] that every writer of a database
//! shares and that is read only while that database's write gate is held, so stamps
//! strictly increase in commit order. A batch carries [`GraphValue::WriteStamp`]
//! placeholders and the store resolves them all to one stamp.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use chrono::{Duration, NaiveDateTime, Utc};
use gecko_extension_api::{DateTime, EpistemicError, GraphValue, GraphWrite};

/// A source of the current instant.
pub trait WriteClock: Send + Sync {
    /// The instant now.
    fn now(&self) -> DateTime;
}

/// The wall clock.
pub struct SystemClock;

impl WriteClock for SystemClock {
    fn now(&self) -> DateTime {
        Utc::now()
    }
}

/// A clock that always reads the same instant.
pub struct FixedClock(pub DateTime);

impl WriteClock for FixedClock {
    fn now(&self) -> DateTime {
        self.0
    }
}

/// A clock that reads a scripted sequence of instants, then repeats the last.
pub struct StepClock {
    state: Mutex<StepState>,
}

struct StepState {
    steps: std::vec::IntoIter<DateTime>,
    last: Option<DateTime>,
}

impl StepClock {
    /// A clock reading `steps` in order. An empty list reads the epoch.
    pub fn new(steps: Vec<DateTime>) -> Self {
        Self {
            state: Mutex::new(StepState {
                steps: steps.into_iter(),
                last: None,
            }),
        }
    }
}

impl WriteClock for StepClock {
    fn now(&self) -> DateTime {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(next) = state.steps.next() {
            state.last = Some(next);
        }
        state.last.unwrap_or(DateTime::UNIX_EPOCH)
    }
}

/// Hands out strictly increasing instants from a clock.
pub struct WriteStamper {
    clock: Arc<dyn WriteClock>,
    last: Mutex<Option<DateTime>>,
}

impl WriteStamper {
    /// A stamper over `clock`.
    pub fn new(clock: Arc<dyn WriteClock>) -> Self {
        Self {
            clock,
            last: Mutex::new(None),
        }
    }

    /// The later of the clock's instant and one microsecond past the previous
    /// stamp, which it records.
    pub fn stamp(&self) -> DateTime {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let now = self.clock.now();
        let stamp = match *last {
            Some(prev) => now.max(prev + Duration::microseconds(1)),
            None => now,
        };
        *last = Some(stamp);
        stamp
    }
}

impl Default for WriteStamper {
    fn default() -> Self {
        Self::new(Arc::new(SystemClock))
    }
}

/// The datetime TypeDB stores for `dt`: its UTC instant, with no offset.
pub fn graph_datetime(dt: DateTime) -> NaiveDateTime {
    dt.naive_utc()
}

/// The refusal of a [`GraphValue::WriteStamp`] that has no stamper to resolve it.
pub(crate) fn unresolved_stamp() -> EpistemicError {
    EpistemicError::Storage("write stamp placeholder with no stamper".to_string())
}

/// `ops` with every [`GraphValue::WriteStamp`] replaced by one stamp from
/// `stamper`, and that stamp; `ops` itself, borrowed, and `None` when the batch holds
/// no placeholder. A placeholder with no stamper is refused.
pub fn resolve_write_stamp<'a>(
    ops: &'a [GraphWrite],
    stamper: Option<&WriteStamper>,
) -> Result<(Cow<'a, [GraphWrite]>, Option<DateTime>), EpistemicError> {
    let has_placeholder = ops
        .iter()
        .flat_map(|op| op.rows.iter().flatten())
        .any(|v| matches!(v, GraphValue::WriteStamp));
    if !has_placeholder {
        return Ok((Cow::Borrowed(ops), None));
    }
    let stamper = stamper.ok_or_else(unresolved_stamp)?;
    let stamp = stamper.stamp();
    let resolved = ops
        .iter()
        .map(|op| GraphWrite {
            rows: op
                .rows
                .iter()
                .map(|row| {
                    row.iter()
                        .map(|v| match v {
                            GraphValue::WriteStamp => GraphValue::Datetime(stamp),
                            other => other.clone(),
                        })
                        .collect()
                })
                .collect(),
            ..op.clone()
        })
        .collect();
    Ok((Cow::Owned(resolved), Some(stamp)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime {
        chrono::DateTime::parse_from_rfc3339(s)
            .unwrap()
            .with_timezone(&Utc)
    }

    fn op_with_stamps(n: usize) -> GraphWrite {
        GraphWrite::single(
            "q",
            (0..n).map(|i| format!("v{i}")).collect(),
            vec![GraphValue::WriteStamp; n],
        )
    }

    #[test]
    fn stamps_strictly_increase_under_a_backwards_clock() {
        let t1 = at("2026-03-08T07:30:00Z");
        let t2 = t1 + Duration::seconds(5);
        let stamper = WriteStamper::new(Arc::new(StepClock::new(vec![t2, t1])));
        assert_eq!(stamper.stamp(), t2);
        assert_eq!(stamper.stamp(), t2 + Duration::microseconds(1));
    }

    #[test]
    fn a_fixed_clock_stamps_strictly_increasing_instants() {
        let t = at("2026-03-08T07:30:00Z");
        let stamper = WriteStamper::new(Arc::new(FixedClock(t)));
        let (a, b, c) = (stamper.stamp(), stamper.stamp(), stamper.stamp());
        assert!(a < b && b < c, "{a} {b} {c}");
        assert_eq!(a, t);
    }

    #[test]
    fn one_batch_gets_one_stamp() {
        let t = at("2026-03-08T07:30:00Z");
        let stamper = WriteStamper::new(Arc::new(FixedClock(t)));
        let ops = [op_with_stamps(2), op_with_stamps(1)];
        let (resolved, stamp) = resolve_write_stamp(&ops, Some(&stamper)).unwrap();
        let stamp = stamp.expect("a stamp was used");
        let values: Vec<_> = resolved
            .iter()
            .flat_map(|op| op.rows.iter().flatten())
            .collect();
        assert_eq!(values.len(), 3);
        for v in values {
            assert_eq!(v, &GraphValue::Datetime(stamp));
        }
        assert_eq!(stamper.stamp(), stamp + Duration::microseconds(1));
    }

    #[test]
    fn a_batch_without_a_placeholder_takes_no_stamp() {
        let stamper = WriteStamper::new(Arc::new(FixedClock(at("2026-03-08T07:30:00Z"))));
        let op = GraphWrite::single("q", vec!["a".into()], vec![GraphValue::from("x")]);
        let (resolved, stamp) =
            resolve_write_stamp(std::slice::from_ref(&op), Some(&stamper)).unwrap();
        assert!(
            matches!(resolved, Cow::Borrowed(_)),
            "no copy without a placeholder"
        );
        assert_eq!(&*resolved, std::slice::from_ref(&op));
        assert_eq!(stamp, None);
    }

    #[test]
    fn a_placeholder_without_a_stamper_is_refused() {
        let err = resolve_write_stamp(&[op_with_stamps(1)], None).unwrap_err();
        assert!(
            matches!(&err, EpistemicError::Storage(m) if m == "write stamp placeholder with no stamper"),
            "{err:?}"
        );
    }

    #[test]
    fn graph_datetime_is_the_utc_instant() {
        let dt = at("2026-03-08T02:30:00-05:00");
        assert_eq!(
            graph_datetime(dt),
            NaiveDateTime::parse_from_str("2026-03-08T07:30:00", "%Y-%m-%dT%H:%M:%S").unwrap()
        );
    }
}
