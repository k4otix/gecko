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
    Retrievals,
    Superseded,
    Retracted,
    RestsOn,
    Contradictions,
}

impl Kind {
    pub(super) const ALL: [Kind; 7] = [
        Kind::Beliefs,
        Kind::Episodes,
        Kind::Retrievals,
        Kind::Superseded,
        Kind::Retracted,
        Kind::RestsOn,
        Kind::Contradictions,
    ];

    /// The fetch expression of an item's key: an id, or a `rests-on` edge's iid.
    fn key_expr(self) -> &'static str {
        match self {
            Kind::RestsOn => "iid($ro)",
            _ => "$k",
        }
    }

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
            // A retrieval is shown to its owner, and to anyone who sees a belief it
            // informed.
            Kind::Retrievals => format!(
                "source-link (memory: $x, origin: $run);
                 $x isa retrieval-event, has concept-id $k;
                 {{ $o isa ownership, links (owned: $x, owner: $oa);
                   $oa has agent-id $oaid; $oaid == $aid; }}
                 or {{ informs-synthesis (retrieval: $x, synthesized: $ib);
                   {} }};",
                visible_to_actor("$ib", "ib")
            ),
            Kind::Superseded => format!(
                "source-link (memory: $n, origin: $run);
                 $n isa belief;
                 {}supersession (superseding: $n, superseded: $x), has created-at $sca;
                 $x isa belief, has concept-id $k;
                 {}",
                visible_to_actor("$n", "n"),
                visible_to_actor("$x", "x")
            ),
            Kind::Retracted => format!(
                "retraction (run: $run, retracted: $x), has created-at $rca;
                 $x has concept-id $k;
                 {}",
                visible_to_actor("$x", "x")
            ),
            // Shown when its resting item and at least one assumption are visible.
            Kind::RestsOn => format!(
                "$ro isa rests-on, links (run: $run, resting: $x, assumption: $a),
                   has created-at $roca;
                 {}{}",
                visible_to_actor("$x", "x"),
                visible_to_actor("$a", "a")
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
         fetch {{ \"id\": $rid, \"k\": {} }};",
        kind.key_match(),
        kind.key_expr()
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
