//! `linked_beliefs`: the beliefs linked to a concept.

use crate::common::seed::{Row, by};
use crate::common::with_ledger;
use crate::views::{History, READER, linked, write};

/// catches: a relation outside the given set, an episode or a hidden belief listed; a belief
/// repeated for each of its links; a cap that miscounts because of either.
#[tokio::test]
async fn linked_beliefs_are_distinct_visible_and_capped() {
    with_ledger(async |db| {
        db.define(
            r#"define
  relation about @doc("A test edge."),
      relates claim @card(1) @doc("The belief."),
      relates topic @card(1) @doc("The concept."),
      relates seen @card(0..1) @doc("An episode.");
  belief plays about:claim;
  concept plays about:topic;
  episode plays about:seen;
"#,
        )
        .await;
        let mut h = History::default();
        h.beliefs(&["a", "b", "c", "d", "unlinked"]);
        h.private("hidden", "stranger");
        for (id, owner) in [("mine", READER), ("theirs", "stranger")] {
            h.rows.push(Row::Episode { id, by: by(owner) });
        }
        h.contradict(by("filer"), &["a", "unlinked"]);
        db.seed(&h.rows).await;
        write(
            db,
            r#"insert $c isa concept, has concept-id "kb/topic";
                      $o isa concept, has concept-id "kb/other";"#,
        )
        .await;
        for (item, concept, link) in [
            ("a", "kb/topic", "source-link (memory: $i, origin: $c)"),
            // Two links and another two of a second relation: still one belief.
            ("b", "kb/topic", "source-link (memory: $i, origin: $c)"),
            ("b", "kb/topic", "source-link (memory: $i, origin: $c)"),
            ("b", "kb/topic", "about (claim: $i, topic: $c)"),
            ("b", "kb/topic", "about (claim: $i, topic: $c)"),
            ("c", "kb/topic", "about (claim: $i, topic: $c)"),
            ("hidden", "kb/topic", "about (claim: $i, topic: $c)"),
            ("mine", "kb/topic", "source-link (memory: $i, origin: $c)"),
            ("unlinked", "kb/other", "about (claim: $i, topic: $c)"),
        ] {
            let kind = if item == "mine" { "episode" } else { "belief" };
            write(
                db,
                &format!(
                    "match $i isa {kind}, has concept-id \"{item}\";
                       $c isa concept, has concept-id \"{concept}\";
                     insert {link};"
                ),
            )
            .await;
        }
        // A link that says which hidden episode it came from is hidden with it.
        write(
            db,
            r#"match $i isa belief, has concept-id "d"; $e isa episode, has concept-id "theirs";
                 $c isa concept, has concept-id "kb/topic";
               insert about (claim: $i, topic: $c, seen: $e);"#,
        )
        .await;

        let both: &[&str] = &["about", "source-link"];
        type Shown<'a> = &'a [(&'a str, &'a [&'a str])];
        let cases: [(&str, &[&str], usize, Shown<'_>, bool); 7] = [
            (
                READER,
                both,
                3,
                &[("c", &["about"]), ("b", both), ("a", &["source-link"])],
                false,
            ),
            (READER, both, 2, &[("c", &["about"]), ("b", both)], true),
            (
                READER,
                &["source-link"],
                9,
                &[("b", &["source-link"]), ("a", &["source-link"])],
                false,
            ),
            (
                READER,
                &["about"],
                9,
                &[("c", &["about"]), ("b", &["about"])],
                false,
            ),
            (READER, &[], 9, &[], false),
            (READER, &["absent"], 9, &[], false),
            (
                "stranger",
                &["about"],
                usize::MAX,
                &[
                    ("hidden", &["about"]),
                    ("d", &["about"]),
                    ("c", &["about"]),
                    ("b", &["about"]),
                ],
                false,
            ),
        ];
        for (actor, relations, cap, expected, truncated) in cases {
            let linked = linked(db, actor, "kb/topic", relations, cap).await;
            let shown: Vec<(&str, Vec<&str>)> = linked
                .beliefs
                .iter()
                .map(|b| {
                    let relations = b.relations.iter().map(String::as_str).collect();
                    (b.belief.id.as_str(), relations)
                })
                .collect();
            let expected: Vec<(&str, Vec<&str>)> = expected
                .iter()
                .map(|(id, relations)| (*id, relations.to_vec()))
                .collect();
            let case = format!("{relations:?} for {actor}, at most {cap}");
            assert_eq!(shown, expected, "{case}");
            assert_eq!(linked.truncated, truncated, "{case}");
        }
        // The rows are the list's, contradictions included.
        let linked = linked(db, READER, "kb/topic", &["source-link"], 9).await;
        assert!(linked.beliefs[1].belief.contested);
    })
    .await;
}
