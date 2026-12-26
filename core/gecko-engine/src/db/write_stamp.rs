//! The per-database write stamper and the one UTC conversion path.
//!
//! Recorded times come from a [`WriteStamper`] that every writer of a database
//! shares and that is read only while that database's write gate is held, so stamps
//! strictly increase in commit order. A batch carries [`GraphValue::WriteStamp`]
//! placeholders and the store resolves them all to one stamp.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use chrono::{Duration, NaiveDateTime};
pub use gecko_extension_api::clock::{FixedClock, StepClock, SystemClock, WriteClock};
use gecko_extension_api::{DateTime, EpistemicError, GraphValue, GraphWrite};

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
        self.next(None)
    }

    /// The latest of the clock's instant, one microsecond past `floor`, and one
    /// microsecond past the previous stamp, which it records.
    pub fn stamp_above(&self, floor: DateTime) -> DateTime {
        self.next(Some(floor))
    }

    fn next(&self, floor: Option<DateTime>) -> DateTime {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        let now = self.clock.now();
        // `None` orders below every instant, so an absent bound never wins.
        let stamp = match floor.max(*last) {
            Some(bound) => now.max(bound + Duration::microseconds(1)),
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
    if !has_write_stamp(ops) {
        return Ok((Cow::Borrowed(ops), None));
    }
    let stamp = stamper.ok_or_else(unresolved_stamp)?.stamp();
    Ok((Cow::Owned(with_write_stamp(ops, stamp)), Some(stamp)))
}

/// Whether `ops` hold a [`GraphValue::WriteStamp`].
pub(crate) fn has_write_stamp(ops: &[GraphWrite]) -> bool {
    ops.iter()
        .flat_map(|op| op.rows.iter().flatten())
        .any(|v| matches!(v, GraphValue::WriteStamp))
}

/// `ops` with every [`GraphValue::WriteStamp`] replaced by `stamp`.
pub(crate) fn with_write_stamp(ops: &[GraphWrite], stamp: DateTime) -> Vec<GraphWrite> {
    ops.iter()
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
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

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

    /// catches: a stamp at or below the head after the clock steps back.
    #[test]
    fn stamp_above_exceeds_floor_clock_and_previous() {
        let base = at("2026-03-08T07:30:00Z");
        let us = |n| base + Duration::microseconds(n);
        // (clock, previous stamp, floor, expected), in microseconds after `base`.
        for (clock, previous, floor, expected) in [
            (100, None, 50, 100),
            (100, None, 100, 101),
            (100, None, 200, 201),
            (100, Some(150), 50, 151),
            (100, Some(150), 150, 151),
            (100, Some(150), 200, 201),
            (300, Some(150), 200, 300),
        ] {
            let steps = previous.into_iter().chain([clock]).map(us).collect();
            let stamper = WriteStamper::new(Arc::new(StepClock::new(steps)));
            if previous.is_some() {
                stamper.stamp();
            }
            let case = format!("clock {clock}, previous {previous:?}, floor {floor}");
            assert_eq!(stamper.stamp_above(us(floor)), us(expected), "{case}");
            assert_eq!(stamper.stamp(), us(expected + 1), "{case}: recorded");
        }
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
