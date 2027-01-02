//! The beliefs whose holding can differ between two points, and why.

use gecko_extension_api::{ActorId, DateTime, MemId};

use super::{held, holds, in_force, in_force_at};
use crate::reads::DiffPoint;
use crate::tql::{Params, Read, visible_to_actor};

/// Reads the `id` of each belief `actor` can see that held at the point `at` and that can
/// have changed between `before` and `after`.
///
/// Such a belief was written, ended or restored in the recorded time between the two, or
/// has a bound of its window or of its ending in the world time between them. The first
/// stage finds and deduplicates those before checking holding and visibility, so that the
/// read never starts from all beliefs or evaluates a belief once per branch.
pub(crate) fn held_read(
    actor: &ActorId,
    before: &DiffPoint,
    after: &DiffPoint,
    at: &DiffPoint,
) -> Read {
    let mut params = Params::default()
        .string("aid", actor.as_str())
        .datetime("t", at.world);
    if let Some(since) = before.recorded {
        params = params.datetime("since", since);
    }
    if let Some(until) = after.recorded {
        params = params.datetime("until", until);
    }
    let recorded = |stamp: &str| {
        let since = before.recorded.map(|_| format!("{stamp} > $since;"));
        let until = after.recorded.map(|_| format!("{stamp} <= $until;"));
        [since, until].into_iter().flatten().collect::<String>()
    };
    let mut changed = vec![
        format!("$b isa belief, has created-at $cb; {}", recorded("$cb")),
        format!(
            "$e isa ending, links (ended: $b), has created-at $ce; {}",
            recorded("$ce")
        ),
        format!(
            "$w isa withdrawal, links (withdrawn: $we), has created-at $cw; {}
    $we isa ending, links (ended: $b);",
            recorded("$cw")
        ),
    ];
    if before.world < after.world {
        params = params
            .datetime("opens", before.world)
            .datetime("closes", after.world);
        let passed = |bound: &str| format!("{bound} > $opens; {bound} <= $closes;");
        changed.extend([
            format!("$b isa belief, has valid-from $pf; {}", passed("$pf")),
            format!("$b isa belief, has valid-to $pt; {}", passed("$pt")),
            format!(
                "$pe isa ending, links (ended: $b), has effective-at $px; {}",
                passed("$px")
            ),
        ]);
    }
    let (holding, select_vars) = match at.recorded {
        Some(c) => {
            params = params.datetime("c", c);
            (held("$b", "b"), "$b, $aid, $t, $c")
        }
        None => (holds("$b", "b"), "$b, $aid, $t"),
    };
    params.read(&format!(
        "match
  {{ {} }};
select {select_vars};
distinct;
match
  $b has concept-id $id;
  {holding}{}fetch {{ \"id\": $id }};",
        changed.join(" }\n  or { "),
        visible_to_actor("$b", "b")
    ))
}

/// Reads which of the beliefs `ids` held at world time `t`, by what was recorded up to `c`.
pub(crate) fn held_among_read(ids: &[MemId], t: DateTime, c: DateTime) -> Read {
    Params::default()
        .datetime("t", t)
        .datetime("c", c)
        .read_each(
            "id",
            ids.iter().map(|id| id.0.clone()),
            &format!(
                "match
  $b isa belief, has concept-id $bc; $bc == $id;
match
  {}fetch {{ \"id\": $bc }};",
                held("$b", "b")
            ),
        )
}

/// Reads each of the beliefs `ids` that has an ending in force, now or at the recorded time
/// `c`, with whether that names a successor.
pub(crate) fn ended_read(ids: &[MemId], c: Option<DateTime>) -> Read {
    let mut params = Params::default();
    let in_force = match c {
        Some(c) => {
            params = params.datetime("c", c);
            in_force_at("$e", "e")
        }
        None => in_force("$e"),
    };
    params.read_each(
        "id",
        ids.iter().map(|id| id.0.clone()),
        &format!(
            "match
  $b isa belief, has concept-id $bc; $bc == $id;
match
  $e isa ending, links (ended: $b);
  {in_force}
fetch {{
  \"id\": $bc,
  \"replaced\": [ match $e links (successor: $s); fetch {{ \"since\": $s.created-at }}; ]
}};"
        ),
    )
}
