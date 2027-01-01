//! An Attack Flow of a source: what its steps are, in which order, and where they could first
//! be seen here.

/// The scopes of a flow that says what someone could do, and not what anyone did.
const PLANS: [&str; 2] = ["emulation-plan", "attack-tree"];

/// The note on a flow with `scope`, when it tells of nothing that happened.
pub(super) fn plan_note(scope: Option<&str>) -> Option<&'static str> {
    scope.filter(|scope| PLANS.contains(scope)).map(
        |_| "the flow is a plan or a tree of possible attacks, not an account of what happened",
    )
}
