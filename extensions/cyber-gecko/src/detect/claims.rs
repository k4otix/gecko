//! The claims that hold at a bitemporal point: the one query behind every read that
//! judges claimed techniques, so that they agree on which claims there are.

use gecko_extension_api::visibility::visible_to_actor;
use gecko_extension_api::{ActorId, BitemporalPoint, GraphReader};
use serde_json::Value;

use super::detections::Params;
use super::point::holds;
use super::{ClaimCell, DetectError, field, method, opt_str};

/// `row`'s optional `name`: `None` when absent or null, the value when `get` reads
/// it, and a malformed-row error for any other JSON type.
fn typed<'a, T>(
    row: &'a Value,
    name: &str,
    get: impl Fn(&'a Value) -> Option<T>,
) -> Result<Option<T>, DetectError> {
    match row.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => get(v).map(Some).ok_or_else(|| {
            DetectError::Malformed(format!("a claim row has a wrongly typed `{name}`: {row}"))
        }),
    }
}

/// A visible claim holding at the point.
#[derive(Debug, Clone)]
pub(super) struct PointClaim {
    pub(super) cell: ClaimCell,
    /// The technique's concept id.
    pub(super) technique: String,
    pub(super) attack_id: Option<String>,
    pub(super) retired_attack_id: Option<String>,
    /// Whether the technique is live: not revoked, deprecated or retired.
    pub(super) live: bool,
}

/// Which claims to read.
pub(super) enum Which<'a> {
    All,
    /// Those on any of these techniques, by concept id.
    Techniques(&'a [&'a str]),
    /// Those that name any of these procedures, by concept id.
    Procedures(&'a [&'a str]),
}

/// Every claim holding at `point` that `actor` may see, one per belief and row.
pub(super) async fn point_claims(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
) -> Result<Vec<PointClaim>, DetectError> {
    claims_of(graph, actor, point, Which::All).await
}

/// The claims of [`point_claims`] that `which` selects.
pub(super) async fn claims_of(
    graph: &dyn GraphReader,
    actor: &ActorId,
    point: &BitemporalPoint,
    which: Which<'_>,
) -> Result<Vec<PointClaim>, DetectError> {
    let (given, ids) = match which {
        Which::All => ("", None),
        Which::Techniques(ids) => (
            "match $sel isa concept-id; $sel == $id; match $t isa attack-pattern, has $sel; ",
            Some(ids),
        ),
        Which::Procedures(ids) => (
            "match $sel isa concept-id; $sel == $id; match $p isa attack-procedure, has $sel; \
                   $c isa claim-procedure, links (procedure-claim: $b, claimed-procedure: $p); ",
            Some(ids),
        ),
    };
    let params = Params::new(point, actor);
    let body = format!(
        "{given}match technique-detection (detecting-logic: $d, detected-technique: $t, \
                                          detection-claim: $b); \
               {} \
               {} \
         fetch {{ \"belief_id\": $b.concept-id, \"logic_id\": $d.concept-id, \
                 \"technique_concept_id\": $t.concept-id, \
                 \"attack_id\": $t.attack-id, \"retired\": $t.retired-attack-id, \
                 \"revoked\": $t.revoked, \
                 \"deprecated\": $t.deprecated, \"retired_at\": $t.retired-at, \
                 \"method\": $b.method, \"confidence\": $b.confidence }};",
        holds(point, "$b", "h"),
        visible_to_actor("$b", "c", "actor")
    );
    let rows = match ids {
        None => params.read(graph, &body).await?,
        Some(ids) => params.read_each(graph, "id", ids, &body).await?,
    };
    rows.iter()
        .map(|row| {
            let flag =
                |name: &str| Ok::<_, DetectError>(typed(row, name, Value::as_bool)? == Some(true));
            let retired_at = typed(row, "retired_at", Value::as_str)?.is_some();
            Ok(PointClaim {
                cell: ClaimCell {
                    belief_id: field(row, "belief_id")?,
                    logic_id: field(row, "logic_id")?,
                    entrenchment: method(row)?.tier(),
                    confidence: typed(row, "confidence", Value::as_f64)?,
                },
                technique: field(row, "technique_concept_id")?,
                live: !flag("revoked")? && !flag("deprecated")? && !retired_at,
                attack_id: opt_str(row, "attack_id"),
                retired_attack_id: opt_str(row, "retired"),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use super::super::testing::ScriptedReader;
    use super::*;

    #[tokio::test]
    async fn a_claimed_technique_is_live_unless_revoked_deprecated_or_retired() {
        let claim = |technique: &str, extra: Value| {
            let mut row = json!({
                "belief_id": format!("mem/bel/{technique}"), "logic_id": "detections/d",
                "technique_concept_id": technique, "attack_id": "T1", "retired": null,
                "method": "llm-synthesis", "confidence": 0.8,
            });
            row.as_object_mut()
                .expect("an object")
                .extend(extra.as_object().expect("an object").clone());
            row
        };
        let graph = ScriptedReader::new(vec![vec![
            claim("t/absent", json!({})),
            claim(
                "t/false",
                json!({ "revoked": false, "deprecated": false, "retired_at": null }),
            ),
            claim("t/revoked", json!({ "revoked": true })),
            claim("t/deprecated", json!({ "deprecated": true })),
            claim("t/retired", json!({ "retired_at": "2026-01-01T00:00:00Z" })),
        ]]);
        let point = BitemporalPoint::Present {
            now: chrono::Utc::now(),
        };
        let claims = point_claims(&graph, &ActorId::new("a"), &point)
            .await
            .expect("claims");
        let live: BTreeMap<&str, bool> = claims
            .iter()
            .map(|c| (c.technique.as_str(), c.live))
            .collect();
        assert_eq!(
            live,
            BTreeMap::from([
                ("t/absent", true),
                ("t/deprecated", false),
                ("t/false", true),
                ("t/retired", false),
                ("t/revoked", false),
            ])
        );
    }
}
