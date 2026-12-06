//! A point on the two belief axes (world time and recorded time) that a read
//! evaluates claims at, and the basis label it reports for them.

use serde::{Deserialize, Serialize};

use crate::graph::GraphValue;
use crate::ids::DateTime;

/// The instant a read evaluates beliefs at, on world time and recorded time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BitemporalPoint {
    /// No time was asked for: beliefs holding at `now`, as currently recorded.
    Present { now: DateTime },
    /// Beliefs holding at `valid_at`, as currently recorded.
    AsOf { valid_at: DateTime },
    /// Beliefs holding at `valid_at`, as the graph recorded them at `recorded_at`.
    AsRecorded {
        valid_at: DateTime,
        recorded_at: DateTime,
    },
}

/// Which instant a read's claims were evaluated at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ClaimsBasis {
    /// Holding now, as currently recorded.
    Current,
    /// Holding at the given world time, as currently recorded.
    AsOf,
    /// Holding at the given world time, as recorded at the given recorded time.
    AsRecorded,
}

impl BitemporalPoint {
    /// The point for an optional world time and recorded time; a recorded time
    /// alone reads the world as it was then.
    pub fn resolve(as_of: Option<DateTime>, known_at: Option<DateTime>, now: DateTime) -> Self {
        match (as_of, known_at) {
            (None, None) => Self::Present { now },
            (Some(valid_at), None) => Self::AsOf { valid_at },
            (Some(valid_at), Some(recorded_at)) => Self::AsRecorded {
                valid_at,
                recorded_at,
            },
            (None, Some(kt)) => Self::AsRecorded {
                valid_at: kt,
                recorded_at: kt,
            },
        }
    }

    /// The match clause requiring belief `var` to hold at this point, over the
    /// parameters `$pt_vt` and, when recorded time is fixed, `$pt_tt`.
    pub fn holds_clause(&self, var: &str) -> String {
        match self {
            Self::Present { .. } | Self::AsOf { .. } => {
                format!("true == holds-at({var}, $pt_vt);")
            }
            Self::AsRecorded { .. } => format!("true == held-as-of({var}, $pt_vt, $pt_tt);"),
        }
    }

    /// The `given` declarations for the clause's parameters.
    pub fn given_decls(&self) -> &'static str {
        match self {
            Self::Present { .. } | Self::AsOf { .. } => "$pt_vt: datetime",
            Self::AsRecorded { .. } => "$pt_vt: datetime, $pt_tt: datetime",
        }
    }

    /// The clause's parameter names and values, in the order of [`Self::given_decls`].
    pub fn params(&self) -> (Vec<String>, Vec<GraphValue>) {
        match *self {
            Self::Present { now: vt } | Self::AsOf { valid_at: vt } => {
                (vec!["pt_vt".into()], vec![GraphValue::Datetime(vt)])
            }
            Self::AsRecorded {
                valid_at,
                recorded_at,
            } => (
                vec!["pt_vt".into(), "pt_tt".into()],
                vec![
                    GraphValue::Datetime(valid_at),
                    GraphValue::Datetime(recorded_at),
                ],
            ),
        }
    }

    /// The basis label for claims read at this point.
    pub fn basis(&self) -> ClaimsBasis {
        match self {
            Self::Present { .. } => ClaimsBasis::Current,
            Self::AsOf { .. } => ClaimsBasis::AsOf,
            Self::AsRecorded { .. } => ClaimsBasis::AsRecorded,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(h: u32) -> DateTime {
        chrono::Utc.with_ymd_and_hms(2026, 1, 1, h, 0, 0).unwrap()
    }

    #[test]
    fn resolves_the_four_cases() {
        let (now, vt, kt) = (at(9), at(3), at(5));
        assert_eq!(
            BitemporalPoint::resolve(None, None, now),
            BitemporalPoint::Present { now }
        );
        assert_eq!(
            BitemporalPoint::resolve(Some(vt), None, now),
            BitemporalPoint::AsOf { valid_at: vt }
        );
        assert_eq!(
            BitemporalPoint::resolve(Some(vt), Some(kt), now),
            BitemporalPoint::AsRecorded {
                valid_at: vt,
                recorded_at: kt
            }
        );
        assert_eq!(
            BitemporalPoint::resolve(None, Some(kt), now),
            BitemporalPoint::AsRecorded {
                valid_at: kt,
                recorded_at: kt
            }
        );
    }

    #[test]
    fn an_explicit_as_of_is_as_of_even_at_now() {
        let now = at(9);
        assert_eq!(
            BitemporalPoint::resolve(Some(now), None, now).basis(),
            ClaimsBasis::AsOf
        );
        assert_eq!(
            BitemporalPoint::resolve(None, None, now).basis(),
            ClaimsBasis::Current
        );
    }

    #[test]
    fn clauses_name_the_function() {
        let present = BitemporalPoint::Present { now: at(9) };
        let as_of = BitemporalPoint::AsOf { valid_at: at(3) };
        let recorded = BitemporalPoint::AsRecorded {
            valid_at: at(3),
            recorded_at: at(5),
        };
        assert!(present.holds_clause("$b").contains("holds-at($b, $pt_vt)"));
        assert!(as_of.holds_clause("$b").contains("holds-at($b, $pt_vt)"));
        assert!(
            recorded
                .holds_clause("$b")
                .contains("held-as-of($b, $pt_vt, $pt_tt)")
        );
        assert_eq!(present.params().0, ["pt_vt"]);
        assert_eq!(present.params().1, [GraphValue::Datetime(at(9))]);
        assert_eq!(recorded.params().0, ["pt_vt", "pt_tt"]);
        assert_eq!(
            recorded.params().1,
            [GraphValue::Datetime(at(3)), GraphValue::Datetime(at(5))]
        );
        assert_eq!(present.given_decls(), "$pt_vt: datetime");
        assert_eq!(recorded.given_decls(), "$pt_vt: datetime, $pt_tt: datetime");
    }

    #[test]
    fn basis_serializes_kebab() {
        assert_eq!(
            serde_json::to_value(ClaimsBasis::AsRecorded).unwrap(),
            "as-recorded"
        );
        assert_eq!(
            BitemporalPoint::AsRecorded {
                valid_at: at(1),
                recorded_at: at(2)
            }
            .basis(),
            ClaimsBasis::AsRecorded
        );
    }
}
