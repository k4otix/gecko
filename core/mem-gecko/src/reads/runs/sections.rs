//! The sections of a run: for each, the match that finds the run's items the reader
//! may see, keyed so that a run's items can be counted and ordered.

use std::collections::{BTreeSet, HashMap};

use super::super::{IdParams, ReadScope, Result, per_id};
use crate::tql::visible_to_actor;
use crate::writer::required_str;

/// One section of a run page.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Kind {
    Beliefs,
    Episodes,
    Contradictions,
}

impl Kind {
    pub(super) const ALL: [Kind; 3] = [Kind::Beliefs, Kind::Episodes, Kind::Contradictions];

    /// Match lines over the run bound as `$run` that bind `$k`, the key of one item
    /// the reader may see (the parameter `$aid`).
    fn key_match(self) -> String {
        match self {
            Kind::Beliefs => format!(
                "source-link (memory: $x, origin: $run);
                 $x isa belief, has concept-id $k;
                 {}",
                visible_to_actor("$x", "x")
            ),
            Kind::Episodes => format!(
                "source-link (memory: $x, origin: $run);
                 $x isa episode, has concept-id $k;
                 not {{ $x isa retrieval-event; }};
                 {}",
                visible_to_actor("$x", "x")
            ),
            // An anomaly is shown when two of its claims are visible, whatever its
            // own ownership says: `contest` owns it privately to its author.
            Kind::Contradictions => format!(
                "source-link (memory: $x, origin: $run);
                 $x isa anomaly, has concept-id $k;
                 $c isa contradiction, links (hub: $x, claim: $c1, claim: $c2);
                 not {{ $c1 is $c2; }};
                 {}{}",
                visible_to_actor("$c1", "c1"),
                visible_to_actor("$c2", "c2")
            ),
        }
    }
}

/// The keys of `kind`'s visible items in each of `runs`, by run id. A run with none
/// is absent.
pub(super) async fn keys(
    scope: &ReadScope<'_>,
    kind: Kind,
    runs: &[String],
) -> Result<HashMap<String, BTreeSet<String>>> {
    let mut p = IdParams::new();
    p.s("aid", scope.actor.0.clone());
    let body = format!(
        "match $run isa doc-run, has run-id $rid; $rid == $id;
               {}
         fetch {{ \"id\": $rid, \"k\": $k }};",
        kind.key_match()
    );
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    for (run, docs) in per_id(scope, runs, p, &body).await? {
        let set = out.entry(run).or_default();
        for d in docs {
            set.insert(required_str(&d, "k")?);
        }
    }
    Ok(out)
}
