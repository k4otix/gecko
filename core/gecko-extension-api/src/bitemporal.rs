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

    /// The world time this point reads at.
    pub fn valid_at(&self) -> DateTime {
        match *self {
            Self::Present { now } => now,
            Self::AsOf { valid_at } | Self::AsRecorded { valid_at, .. } => valid_at,
        }
    }

    /// The recorded time this point reads at, when it is fixed.
    pub fn recorded_at(&self) -> Option<DateTime> {
        match *self {
            Self::AsRecorded { recorded_at, .. } => Some(recorded_at),
            Self::Present { .. } | Self::AsOf { .. } => None,
        }
    }

    /// The match clause requiring belief `var` to exist at this point: a
    /// `belief-validity` row this point can see that is not zero-width and starts at
    /// or before the point's world time. Its variables are suffixed with `tag`.
    pub fn recorded_by_clause(&self, var: &str, tag: &str) -> String {
        let v = format!("$rb{tag}");
        let recorded = match self {
            Self::AsRecorded { .. } => format!(" {v}_rf <= $pt_tt;"),
            Self::Present { .. } | Self::AsOf { .. } => String::new(),
        };
        format!(
            "not {{ not {{ {v} isa belief-validity, links (subject: {var}), \
             has valid-from {v}_vf, has recorded-from {v}_rf; \
             {v}_vf <= $pt_vt;{recorded} \
             not {{ {v} has recorded-to {v}_rt; {v}_rt == {v}_rf; }}; }}; }};"
        )
    }

    /// The match clause requiring belief `var` to hold at this point, inlined from
    /// `holds-at` / `held-as-of`, binding `$hw{tag}_vf` to the holding interval's
    /// `valid-from`.
    pub fn held_at_clause(&self, var: &str, tag: &str) -> String {
        let v = format!("$hw{tag}");
        let recorded = match self {
            Self::Present { .. } | Self::AsOf { .. } => {
                format!("not {{ {v} has recorded-to {v}_rt; }};")
            }
            Self::AsRecorded { .. } => format!(
                "{v}_rf <= $pt_tt; not {{ {v} has recorded-to {v}_rt; {v}_rt <= $pt_tt; }};"
            ),
        };
        format!(
            "{v} isa belief-validity, links (subject: {var}), \
             has valid-from {v}_vf, has recorded-from {v}_rf; \
             {v}_vf <= $pt_vt; not {{ {v} has valid-to {v}_vto; {v}_vto <= $pt_vt; }}; \
             {recorded}"
        )
    }

    /// [`Self::held_at_clause`] whose holding interval started at or after `$cut`,
    /// which the caller declares as a `datetime` parameter.
    pub fn held_in_window_clause(&self, var: &str, tag: &str) -> String {
        format!("{} $hw{tag}_vf >= $cut;", self.held_at_clause(var, tag))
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

    fn points() -> [BitemporalPoint; 3] {
        [
            BitemporalPoint::Present { now: at(9) },
            BitemporalPoint::AsOf { valid_at: at(3) },
            BitemporalPoint::AsRecorded {
                valid_at: at(3),
                recorded_at: at(5),
            },
        ]
    }

    #[test]
    fn valid_at_and_recorded_at_per_variant() {
        let [present, as_of, recorded] = points();
        assert_eq!((present.valid_at(), present.recorded_at()), (at(9), None));
        assert_eq!((as_of.valid_at(), as_of.recorded_at()), (at(3), None));
        assert_eq!(
            (recorded.valid_at(), recorded.recorded_at()),
            (at(3), Some(at(5)))
        );
    }

    #[test]
    fn recorded_by_excludes_zero_width_rows() {
        for p in points() {
            let clause = p.recorded_by_clause("$b", "x");
            assert!(clause.starts_with("not { not {"), "{clause}");
            assert!(
                clause.contains("not { $rbx has recorded-to $rbx_rt; $rbx_rt == $rbx_rf; };"),
                "{clause}"
            );
            assert!(clause.contains("$rbx_vf <= $pt_vt;"), "{clause}");
        }
    }

    #[test]
    fn recorded_by_bounds_recorded_time_only_when_recorded() {
        let [present, as_of, recorded] = points();
        assert!(!present.recorded_by_clause("$b", "x").contains("$pt_tt"));
        assert!(!as_of.recorded_by_clause("$b", "x").contains("$pt_tt"));
        assert!(
            recorded
                .recorded_by_clause("$b", "x")
                .contains("$rbx_rf <= $pt_tt;")
        );
    }

    #[test]
    fn held_in_window_binds_the_start_and_the_cutoff() {
        let [present, as_of, recorded] = points();
        for p in [present, as_of] {
            let clause = p.held_in_window_clause("$b", "x");
            assert!(clause.contains("$hwx_vf >= $cut;"), "{clause}");
            assert!(
                clause.contains("not { $hwx has recorded-to $hwx_rt; };"),
                "{clause}"
            );
            assert!(!clause.contains("$pt_tt"), "{clause}");
        }
        let clause = recorded.held_in_window_clause("$b", "x");
        assert!(clause.contains("$hwx_vf >= $cut;"), "{clause}");
        assert!(clause.contains("$hwx_rf <= $pt_tt;"), "{clause}");
        assert!(
            clause.contains("not { $hwx has recorded-to $hwx_rt; $hwx_rt <= $pt_tt; };"),
            "{clause}"
        );
        for p in points() {
            let clause = p.held_in_window_clause("$b", "x");
            assert!(!clause.contains("holds-at("), "{clause}");
            assert!(!clause.contains("held-as-of("), "{clause}");
        }
    }

    #[test]
    fn held_at_is_the_window_without_the_cutoff() {
        for p in points() {
            let at_clause = p.held_at_clause("$b", "x");
            assert!(at_clause.contains("$hwx_vf <= $pt_vt;"), "{at_clause}");
            assert!(!at_clause.contains("$cut"), "{at_clause}");
            assert_eq!(
                p.held_in_window_clause("$b", "x"),
                format!("{at_clause} $hwx_vf >= $cut;")
            );
        }
    }
}
