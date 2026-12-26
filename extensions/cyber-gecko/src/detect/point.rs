//! The ledger's match clauses at a [`BitemporalPoint`]. Each reads the parameters the
//! point declares: `$pt_vt` and, when recorded time is fixed, `$pt_tt`.

use gecko_extension_api::BitemporalPoint;
use gecko_extension_api::ledger::clauses;

const VALID: &str = "pt_vt";
const RECORDED: &str = "pt_tt";

/// The clause requiring belief `var` to hold at `point`. Each use in one query needs its
/// own `tag`, as for the two clauses below.
pub(super) fn holds(point: &BitemporalPoint, var: &str, tag: &str) -> String {
    match point.recorded_at() {
        Some(_) => clauses::held(var, tag, VALID, RECORDED),
        None => clauses::holds(var, tag, VALID),
    }
}

/// The clause requiring belief `var` to exist at `point`: its window has started and, when
/// recorded time is fixed, it was recorded by then. Whether it still holds is not asked.
pub(super) fn exists(point: &BitemporalPoint, var: &str, tag: &str) -> String {
    let recorded = match point.recorded_at() {
        Some(_) => format!(" {var} has created-at $xc{tag}; $xc{tag} <= ${RECORDED};"),
        None => String::new(),
    };
    format!("{var} has valid-from $xf{tag}; $xf{tag} <= ${VALID};{recorded}")
}

/// The clause requiring edge `var` to be in force by what `point` can see.
pub(super) fn in_force(point: &BitemporalPoint, var: &str, tag: &str) -> String {
    match point.recorded_at() {
        Some(_) => clauses::in_force_at(var, tag, RECORDED),
        None => clauses::in_force(var),
    }
}
