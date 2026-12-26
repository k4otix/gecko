//! The domain edges of a card, over relations no loaded extension declares.

use std::collections::BTreeMap;

use gecko_ledger::reads::{DomainEdge, KeyHint};
use serde_json::{Value, json};

use crate::common::seed::{Row, by};
use crate::common::{Db, with_ledger};
use crate::views::{History, READER, try_card, write};

/// One relation for each way an edge can be out of the ordinary.
const EXTENSION: &str = r#"define
  attribute probe-ref value string;
  attribute probe-tag value string;
  attribute probe-verdict value string;
  entity probe-target sub concept @doc("A player found by an attribute of its own."),
      owns probe-ref @unique, owns probe-tag, plays probe-link:object;
  entity bare-thing @doc("Owns no attribute."), plays probe-bare:bare;
  entity titled-thing @doc("Has many titles."), owns title @card(0..), plays probe-titled:thing;

  relation probe-link @doc("An edge with an attribute and two players."),
      owns probe-verdict,
      relates subject @doc("A concept."), relates object @doc("A target."),
      relates claim @doc("The belief.");
  relation probe-many @doc("An edge with several players of a role."),
      relates member @card(0..) @doc("Concepts."), relates claim @doc("The belief.");
  relation probe-seen @doc("An edge to an episode."),
      relates seen @doc("The episode."), relates claim @doc("The belief.");
  relation probe-base @abstract @doc("An abstract edge."),
      relates claim @doc("The belief."), relates thing @doc("A concept.");
  relation probe-sub sub probe-base @doc("A concrete edge.");
  relation probe-bare @doc("An edge to a thing that owns nothing."),
      relates bare @doc("The thing."), relates claim @doc("The belief.");
  relation probe-titled @doc("An edge to a thing with many titles."),
      relates thing @doc("The thing."), relates claim @doc("The belief.");
  relation probe-flag @doc("A flag on the belief alone."),
      owns probe-tag, relates claim @doc("The belief.");
  relation probe-two @doc("An edge the belief plays two roles of."),
      relates one @doc("The belief."), relates two @doc("The belief."),
      relates target @doc("A concept.");

  concept plays probe-link:subject, plays probe-many:member, plays probe-base:thing,
      plays probe-two:target;
  episode plays probe-seen:seen;
  belief plays probe-link:claim, plays probe-many:claim, plays probe-seen:claim,
      plays probe-base:claim, plays probe-bare:claim, plays probe-titled:claim,
      plays probe-flag:claim, plays probe-two:one, plays probe-two:two;
"#;

/// The belief of each case, what is inserted with it as `$b`, and the edges its card shows.
fn cases() -> Vec<(&'static str, &'static str, Value)> {
    let edge = |relation: &str, role: &str, players: Value| json!({"relation": relation, "belief_role": role, "attrs": {}, "players": players});
    let concept = |id: &str| json!({"type_label": "concept", "fields": {"concept-id": id}});
    vec![
        (
            "link",
            r#"$s isa concept, has concept-id "s1", has title "S one", has body "a document",
                 has retired-at 2026-03-01T00:00:00;
               $t isa probe-target, has concept-id "t1", has probe-ref "R1", has probe-tag "x";
               probe-link (claim: $b, subject: $s, object: $t), has probe-verdict "yes";"#,
            json!([{
                "relation": "probe-link", "belief_role": "claim",
                "attrs": {"probe-verdict": "yes"},
                "players": {
                    "subject": [{"type_label": "concept", "fields": {
                        "concept-id": "s1", "title": "S one",
                        "retired-at": "2026-03-01T00:00:00.000000000"}}],
                    "object": [{"type_label": "probe-target", "fields": {
                        "concept-id": "t1", "probe-ref": "R1"}}],
                },
            }]),
        ),
        (
            "many",
            r#"$x isa concept, has concept-id "x2"; $y isa concept, has concept-id "x1";
               probe-many (claim: $b, member: $x, member: $y);"#,
            json!([edge(
                "probe-many",
                "claim",
                json!({"member": [concept("x1"), concept("x2")]})
            )]),
        ),
        (
            "sub",
            r#"$c isa concept, has concept-id "c1"; probe-sub (claim: $b, thing: $c);"#,
            json!([edge(
                "probe-sub",
                "claim",
                json!({"thing": [concept("c1")]})
            )]),
        ),
        (
            "bare",
            "$x isa bare-thing; probe-bare (claim: $b, bare: $x);",
            json!([edge(
                "probe-bare",
                "claim",
                json!({"bare": [{"type_label": "bare-thing", "fields": {}}]})
            )]),
        ),
        (
            "flag",
            r#"probe-flag (claim: $b), has probe-tag "flagged";"#,
            json!([{"relation": "probe-flag", "belief_role": "claim",
                    "attrs": {"probe-tag": "flagged"}, "players": {}}]),
        ),
        // One edge per role the belief plays, which is among the players of neither.
        (
            "two",
            r#"$c isa concept, has concept-id "c2"; probe-two (one: $b, two: $b, target: $c);"#,
            json!([
                edge("probe-two", "one", json!({"target": [concept("c2")]})),
                edge("probe-two", "two", json!({"target": [concept("c2")]})),
            ]),
        ),
        (
            "plain",
            "$c isa concept, has concept-id \"unlinked\";",
            json!([]),
        ),
    ]
}

async fn edges(db: &Db, actor: &str, id: &str, hints: &[KeyHint]) -> Vec<DomainEdge> {
    let card = try_card(db, actor, id, hints).await;
    card.unwrap_or_else(|e| panic!("the card of `{id}`: {e}"))
        .domain_edges
}

/// catches: an edge missing, doubled or misread for the shape of its relation; an attribute
/// of a player shown that nothing identifies it by; the ledger's own edges among them.
#[tokio::test]
async fn a_card_shows_the_edges_of_extensions() {
    with_ledger(async |db| {
        db.define(EXTENSION).await;
        let mut h = History::default();
        for (id, _, _) in cases() {
            h.beliefs(&[id]);
        }
        h.beliefs(&["titled", "seen"]);
        h.rests("plain", "link");
        for (id, owner) in [("mine", READER), ("theirs", "stranger")] {
            h.rows.push(Row::Episode { id, by: by(owner) });
        }
        db.seed(&h.rows).await;
        let insert = async |id: &str, rows: &str| {
            let belief = format!("match $b isa belief, has concept-id \"{id}\"; insert {rows}");
            write(db, &belief).await;
        };

        let hint = |key: &str| KeyHint {
            relation: "probe-link".into(),
            role: "object".into(),
            key: key.into(),
        };
        // A hint that is no label, or that names nothing, does not stop the card.
        let hints = ["probe-ref; delete", "probe-none", "probe-ref"].map(hint);
        for (id, rows, expected) in cases() {
            insert(id, rows).await;
            let shown = edges(db, READER, id, &hints).await;
            assert_eq!(serde_json::to_value(shown).unwrap(), expected, "`{id}`");
        }
        let unhinted = edges(db, READER, "link", &[]).await;
        assert_eq!(
            unhinted[0].players["object"][0].fields,
            BTreeMap::from([("concept-id".to_owned(), json!("t1"))])
        );

        insert(
            "titled",
            r#"$m isa titled-thing, has title "one", has title "two";
               probe-titled (claim: $b, thing: $m);"#,
        )
        .await;
        let shown = edges(db, READER, "titled", &[]).await;
        let titles = shown[0].players["thing"][0].fields["title"].clone();
        let mut titles: Vec<String> = serde_json::from_value(titles).unwrap();
        titles.sort();
        assert_eq!(titles, ["one", "two"]);

        // An edge to an item hidden from the reader is left out whole.
        for episode in ["mine", "theirs"] {
            write(
                db,
                &format!(
                    "match $b isa belief, has concept-id \"seen\";
                       $e isa episode, has concept-id \"{episode}\";
                     insert probe-seen (claim: $b, seen: $e);"
                ),
            )
            .await;
        }
        for (actor, episode) in [(READER, "mine"), ("stranger", "theirs")] {
            let shown = edges(db, actor, "seen", &[]).await;
            assert_eq!(shown.len(), 1, "for {actor}: {shown:?}");
            let fields = &shown[0].players["seen"][0].fields;
            assert_eq!(fields["concept-id"], json!(episode), "for {actor}");
        }
    })
    .await;
}
