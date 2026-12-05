//! The audit timeline's event types and the classification of a supersede's effect.

use gecko_extension_api::DateTime;
use serde::{Deserialize, Serialize};

use super::card::IntervalView;

/// What a supersede did to the world, read from the superseded belief's intervals.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum SupersedeEffect {
    /// The fact changed in the world; `effective_at` is when, when it was recorded.
    WorldChange { effective_at: Option<DateTime> },
    /// The earlier record was wrong; nothing changed in the world.
    Correction,
}

/// Classifies the supersede made at `created_at` from all of the superseded
/// belief's interval rows, open and closed.
pub fn supersede_effect(rows: &[IntervalView], created_at: DateTime) -> SupersedeEffect {
    if let Some(vt) = rows
        .iter()
        .filter(|r| r.recorded_from == created_at)
        .find_map(|r| r.valid_to)
    {
        return SupersedeEffect::WorldChange {
            effective_at: Some(vt),
        };
    }
    if rows.iter().any(|r| r.recorded_to.is_none()) {
        let start = rows
            .iter()
            .filter(|r| r.recorded_to == Some(created_at))
            .map(|r| r.valid_from)
            .min();
        return SupersedeEffect::WorldChange {
            effective_at: start,
        };
    }
    SupersedeEffect::Correction
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn d(m: u32, day: u32) -> DateTime {
        chrono::Utc.with_ymd_and_hms(2026, m, day, 0, 0, 0).unwrap()
    }

    fn row(vf: DateTime, vt: Option<DateTime>, rf: DateTime, rt: Option<DateTime>) -> IntervalView {
        IntervalView {
            valid_from: vf,
            valid_to: vt,
            recorded_from: rf,
            recorded_to: rt,
        }
    }

    #[test]
    fn a_truncated_row_gives_its_valid_to() {
        let ca = d(3, 1);
        let rows = [
            row(d(1, 1), None, d(1, 1), Some(ca)),
            row(d(1, 1), Some(d(2, 15)), ca, None),
        ];
        assert_eq!(
            supersede_effect(&rows, ca),
            SupersedeEffect::WorldChange {
                effective_at: Some(d(2, 15))
            }
        );
    }

    #[test]
    fn a_start_aligned_world_change_gives_the_earliest_closed_start() {
        let ca = d(3, 1);
        let rows = [
            row(d(1, 1), Some(d(2, 1)), d(1, 1), None),
            row(d(2, 10), Some(d(2, 20)), d(1, 1), Some(ca)),
            row(d(2, 25), None, d(1, 1), Some(ca)),
        ];
        assert_eq!(
            supersede_effect(&rows, ca),
            SupersedeEffect::WorldChange {
                effective_at: Some(d(2, 10))
            }
        );
    }

    #[test]
    fn an_open_row_with_nothing_at_ca_is_a_legacy_world_change() {
        let rows = [row(d(1, 1), Some(d(2, 1)), d(1, 1), None)];
        assert_eq!(
            supersede_effect(&rows, d(3, 1)),
            SupersedeEffect::WorldChange { effective_at: None }
        );
    }

    #[test]
    fn no_open_row_is_a_correction() {
        let ca = d(3, 1);
        assert_eq!(
            supersede_effect(&[row(d(1, 1), None, d(1, 1), Some(ca))], ca),
            SupersedeEffect::Correction
        );
        assert_eq!(
            supersede_effect(&[row(d(1, 1), None, d(1, 1), Some(d(1, 1)))], ca),
            SupersedeEffect::Correction
        );
    }

    #[test]
    fn effects_serialize_by_mode() {
        assert_eq!(
            serde_json::to_value(SupersedeEffect::Correction).unwrap(),
            serde_json::json!({"mode": "correction"})
        );
        let v = serde_json::to_value(SupersedeEffect::WorldChange {
            effective_at: Some(d(2, 15)),
        })
        .unwrap();
        assert_eq!(v["mode"], "world-change");
        assert!(v["effective_at"].is_string());
    }
}
