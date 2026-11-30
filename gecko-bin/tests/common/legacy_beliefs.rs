//! Beliefs as writers before `belief-validity` stored them, with the window on the
//! belief itself: one of each legacy class the upgrade maps to intervals (design
//! §7.2), and the checks that the upgrade mapped them. Included with
//! `#[path = "…/legacy_beliefs.rs"] mod legacy_beliefs;` beside
//! `#[path = "…/provenance.rs"] mod provenance;`.
//!
//! The classes, all valid from Jan 1:
//! - L1 `legacy/l1`, asserted and open, and `legacy/contested`, raw-written
//!   `"contested"`, which maps as asserted;
//! - L2 `legacy/l2`, asserted and closed on Mar 1;
//! - L3 `legacy/l3`, superseded on Mar 1 with `valid-to` Mar 1, and `legacy/l3-open`,
//!   superseded on Feb 1 with no `valid-to`, as before supersede closed it;
//! - L3 `legacy/l3-ended-early`, `valid-to` Feb 1 and superseded on Mar 1, and L4
//!   `legacy/l4-ended-early`, `valid-to` Feb 1 and retracted on Mar 1, which held only
//!   until their `valid-to`;
//! - L3 `legacy/l3-at-start` and L4 `legacy/l4-at-start`, valid from Feb 1 and
//!   ended on Feb 1, and `legacy/l3-before-start` and `legacy/l4-before-start`, valid
//!   from Mar 1 and ended on Feb 1, which ended at or before they started (the
//!   before-start pair is valid from Mar 1, an exception to "valid from Jan 1");
//! - L3 `legacy/l3-empty-window` and L4 `legacy/l4-empty-window`, valid from Feb 1
//!   with `valid-to` Feb 1 and ended on Mar 1, whose window was empty before the
//!   edge;
//! - L4 `legacy/l4`, retracted on Apr 1;
//! - L4 `legacy/l4-unclosed`, retracted on Mar 1 with no `valid-to`, and
//!   `legacy/l4-closed-late`, retracted on Mar 1 with `valid-to` Apr 1: no release's
//!   retract left either (it closed `valid-to` at the retraction), and the legacy
//!   read, which never read `retraction`, returned both after Mar 1;
//! - L5 `legacy/l5`, labelled superseded with no ending edge;
//! - `legacy/both`, retracted on Feb 1 and superseded on Mar 1, which the earlier
//!   retraction classes as L4;
//! - `legacy/l3-next`, the open successor of `legacy/l3` from Mar 1;
//!
//! and one contradiction over `legacy/l1` and `legacy/contested`, which has no
//! `created-at`.

use std::collections::{BTreeMap, BTreeSet};

use futures_util::StreamExt;
use gecko_engine::db::router::TypeDbRouter;

/// `retraction` as the shipped mem schema declares it. A release from before it
/// lacks the relation, so [`seed`] defines it to seed the retracted classes.
const RETRACTION_TYPES: &str = r#"define
  attribute retraction-reason value string;
  attribute created-at value datetime;
  relation retraction @doc("Records that an agent withdrew a belief during a run, with an optional reason and the time it happened."),
      relates retracted @card(1) @doc("The belief being withdrawn."),
      relates retractor @card(1) @doc("The agent that withdrew the belief."),
      relates run @card(1) @doc("The run during which the belief was withdrawn."),
      owns retraction-reason @card(0..1),
      owns created-at @card(1);
  belief plays retraction:retracted @card(0..1);
  agent plays retraction:retractor;
  doc-run plays retraction:run;
"#;

/// The legacy beliefs, their ending edges and the contradiction, as one insert.
const SEED: &str = r#"insert
  $ag isa agent, has agent-id "legacy-agent";
  $run isa doc-run, has run-id "legacy-run";
  $l1 isa belief, has concept-id "legacy/l1", has belief-state "asserted",
      has valid-from 2026-01-01T00:00:00;
  $con isa belief, has concept-id "legacy/contested", has belief-state "contested",
      has valid-from 2026-01-01T00:00:00;
  $l2 isa belief, has concept-id "legacy/l2", has belief-state "asserted",
      has valid-from 2026-01-01T00:00:00, has valid-to 2026-03-01T00:00:00;
  $l3 isa belief, has concept-id "legacy/l3", has belief-state "superseded",
      has valid-from 2026-01-01T00:00:00, has valid-to 2026-03-01T00:00:00;
  $l3n isa belief, has concept-id "legacy/l3-next", has belief-state "asserted",
      has valid-from 2026-03-01T00:00:00;
  supersession (superseded: $l3, superseding: $l3n), has created-at 2026-03-01T00:00:00;
  $l3o isa belief, has concept-id "legacy/l3-open", has belief-state "superseded",
      has valid-from 2026-01-01T00:00:00;
  supersession (superseded: $l3o, superseding: $l1), has created-at 2026-02-01T00:00:00;
  $l4 isa belief, has concept-id "legacy/l4", has belief-state "retracted",
      has valid-from 2026-01-01T00:00:00, has valid-to 2026-04-01T00:00:00;
  retraction (retracted: $l4, retractor: $ag, run: $run), has created-at 2026-04-01T00:00:00;
  $l5 isa belief, has concept-id "legacy/l5", has belief-state "superseded",
      has valid-from 2026-01-01T00:00:00;
  $both isa belief, has concept-id "legacy/both", has belief-state "retracted",
      has valid-from 2026-01-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  retraction (retracted: $both, retractor: $ag, run: $run), has created-at 2026-02-01T00:00:00;
  supersession (superseded: $both, superseding: $l1), has created-at 2026-03-01T00:00:00;
  $l3e isa belief, has concept-id "legacy/l3-ended-early", has belief-state "superseded",
      has valid-from 2026-01-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  supersession (superseded: $l3e, superseding: $l1), has created-at 2026-03-01T00:00:00;
  $l4e isa belief, has concept-id "legacy/l4-ended-early", has belief-state "retracted",
      has valid-from 2026-01-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  retraction (retracted: $l4e, retractor: $ag, run: $run), has created-at 2026-03-01T00:00:00;
  $l3s isa belief, has concept-id "legacy/l3-at-start", has belief-state "superseded",
      has valid-from 2026-02-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  supersession (superseded: $l3s, superseding: $l1), has created-at 2026-02-01T00:00:00;
  $l3b isa belief, has concept-id "legacy/l3-before-start", has belief-state "superseded",
      has valid-from 2026-03-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  supersession (superseded: $l3b, superseding: $l1), has created-at 2026-02-01T00:00:00;
  $l4s isa belief, has concept-id "legacy/l4-at-start", has belief-state "retracted",
      has valid-from 2026-02-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  retraction (retracted: $l4s, retractor: $ag, run: $run), has created-at 2026-02-01T00:00:00;
  $l4b isa belief, has concept-id "legacy/l4-before-start", has belief-state "retracted",
      has valid-from 2026-03-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  retraction (retracted: $l4b, retractor: $ag, run: $run), has created-at 2026-02-01T00:00:00;
  $l3w isa belief, has concept-id "legacy/l3-empty-window", has belief-state "superseded",
      has valid-from 2026-02-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  supersession (superseded: $l3w, superseding: $l1), has created-at 2026-03-01T00:00:00;
  $l4w isa belief, has concept-id "legacy/l4-empty-window", has belief-state "retracted",
      has valid-from 2026-02-01T00:00:00, has valid-to 2026-02-01T00:00:00;
  retraction (retracted: $l4w, retractor: $ag, run: $run), has created-at 2026-03-01T00:00:00;
  $l4u isa belief, has concept-id "legacy/l4-unclosed", has belief-state "retracted",
      has valid-from 2026-01-01T00:00:00;
  retraction (retracted: $l4u, retractor: $ag, run: $run), has created-at 2026-03-01T00:00:00;
  $l4l isa belief, has concept-id "legacy/l4-closed-late", has belief-state "retracted",
      has valid-from 2026-01-01T00:00:00, has valid-to 2026-04-01T00:00:00;
  retraction (retracted: $l4l, retractor: $ag, run: $run), has created-at 2026-03-01T00:00:00;
  $an isa anomaly, has concept-id "legacy/anomaly";
  contradiction (hub: $an, claim: $l1, claim: $con);"#;

/// The times the legacy and upgraded reads are compared at, around every bound.
const TIMES: [&str; 9] = [
    "2025-12-31T00:00:00",
    "2026-01-01T00:00:00",
    "2026-01-15T00:00:00",
    "2026-02-01T00:00:00",
    "2026-02-15T00:00:00",
    "2026-03-01T00:00:00",
    "2026-03-15T00:00:00",
    "2026-04-01T00:00:00",
    "2026-05-01T00:00:00",
];

/// What a legacy `believed-at` returned among the legacy beliefs, by time.
pub type Answers = BTreeMap<&'static str, BTreeSet<String>>;

/// A `belief-validity` row: valid-from, valid-to, recorded-from, recorded-to.
type Row = (String, Option<String>, String, Option<String>);

/// Defines `retraction` as shipped and writes the legacy beliefs into `router`'s
/// database, whose schema still has `belief` own its window.
pub async fn seed(router: &mut TypeDbRouter) {
    router
        .apply_schema(RETRACTION_TYPES)
        .await
        .expect("the shipped retraction relation");
    let tx = router.begin_write().await.expect("write tx");
    tx.query(SEED).await.expect("seed the legacy beliefs");
    gecko_engine::db::run_graph_writes(&tx, &crate::provenance::seed_legacy_provenance())
        .await
        .expect("seed provenance");
    tx.commit().await.expect("commit the legacy beliefs");
}

/// The legacy beliefs a read binding `$b` for `{t}` returns at each of [`TIMES`].
async fn answers(router: &mut TypeDbRouter, read: &str) -> Answers {
    let mut out = Answers::new();
    for t in TIMES {
        let tx = router.begin_read().await.expect("read tx");
        let query = format!(
            r#"{} $b has concept-id $id; fetch {{ "id": $id }};"#,
            read.replace("{t}", t)
        );
        let answer = tx
            .query(query.as_str())
            .await
            .unwrap_or_else(|e| panic!("{query}: {e}"));
        let mut ids = BTreeSet::new();
        let mut docs = answer.into_documents();
        while let Some(doc) = docs.next().await {
            let doc: serde_json::Value =
                serde_json::from_str(&doc.expect("document").into_json().to_string()).unwrap();
            let id = doc["id"].as_str().expect("an id").to_string();
            if id.starts_with("legacy/") {
                ids.insert(id);
            }
        }
        out.insert(t, ids);
    }
    out
}

/// What a legacy `believed-at` returns at each of [`TIMES`]: the window on the
/// belief, ended by any supersession at or before the time.
pub async fn legacy_believed_at(router: &mut TypeDbRouter) -> Answers {
    answers(
        router,
        "match $b isa belief, has valid-from $vf; $vf <= {t};
               not { $b has valid-to $vt; $vt <= {t}; };
               not { supersession (superseded: $b), has created-at $ca; $ca <= {t}; };",
    )
    .await
}

/// A graph datetime as `YYYY-MM-DDTHH:MM:SS`.
fn second(v: &serde_json::Value) -> String {
    let text = v.as_str().unwrap_or_else(|| panic!("a datetime: {v}"));
    chrono::NaiveDateTime::parse_from_str(text.trim_end_matches('Z'), "%Y-%m-%dT%H:%M:%S%.f")
        .unwrap_or_else(|e| panic!("a datetime `{text}`: {e}"))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string()
}

/// Every legacy belief's `belief-validity` rows, sorted.
async fn rows(router: &mut TypeDbRouter) -> BTreeMap<String, Vec<Row>> {
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx
        .query(
            r#"match $v isa belief-validity, links (subject: $b); $b has concept-id $id;
               fetch { "id": $id, "vf": $v.valid-from, "vt": $v.valid-to,
                       "rf": $v.recorded-from, "rt": $v.recorded-to };"#,
        )
        .await
        .expect("read the rows");
    let mut out: BTreeMap<String, Vec<Row>> = BTreeMap::new();
    let mut docs = answer.into_documents();
    while let Some(doc) = docs.next().await {
        let d: serde_json::Value =
            serde_json::from_str(&doc.expect("document").into_json().to_string()).unwrap();
        let id = d["id"].as_str().expect("an id").to_string();
        if !id.starts_with("legacy/") {
            continue;
        }
        let opt = |v: &serde_json::Value| (!v.is_null()).then(|| second(v));
        out.entry(id).or_default().push((
            second(&d["vf"]),
            opt(&d["vt"]),
            second(&d["rf"]),
            opt(&d["rt"]),
        ));
    }
    for rows in out.values_mut() {
        rows.sort();
    }
    out
}

/// The rows design §7.2 maps each legacy belief to.
fn mapped_rows() -> BTreeMap<String, Vec<Row>> {
    let (jan1, feb1, mar1, apr1) = (
        "2026-01-01T00:00:00",
        "2026-02-01T00:00:00",
        "2026-03-01T00:00:00",
        "2026-04-01T00:00:00",
    );
    let row = |vf: &str, vt: Option<&str>, rf: &str, rt: Option<&str>| {
        (
            vf.to_string(),
            vt.map(str::to_string),
            rf.to_string(),
            rt.map(str::to_string),
        )
    };
    BTreeMap::from([
        ("legacy/l1".into(), vec![row(jan1, None, jan1, None)]),
        ("legacy/contested".into(), vec![row(jan1, None, jan1, None)]),
        ("legacy/l2".into(), vec![row(jan1, Some(mar1), jan1, None)]),
        (
            "legacy/l3".into(),
            vec![
                row(jan1, None, jan1, Some(mar1)),
                row(jan1, Some(mar1), mar1, None),
            ],
        ),
        ("legacy/l3-next".into(), vec![row(mar1, None, mar1, None)]),
        (
            "legacy/l3-open".into(),
            vec![
                row(jan1, None, jan1, Some(feb1)),
                row(jan1, Some(feb1), feb1, None),
            ],
        ),
        (
            "legacy/l3-ended-early".into(),
            vec![row(jan1, Some(feb1), jan1, None)],
        ),
        (
            "legacy/l4-ended-early".into(),
            vec![row(jan1, Some(feb1), jan1, Some(mar1))],
        ),
        (
            "legacy/l3-at-start".into(),
            vec![row(feb1, None, feb1, Some(feb1))],
        ),
        (
            "legacy/l3-before-start".into(),
            vec![row(mar1, None, mar1, Some(mar1))],
        ),
        (
            "legacy/l4-at-start".into(),
            vec![row(feb1, None, feb1, Some(feb1))],
        ),
        (
            "legacy/l4-before-start".into(),
            vec![row(mar1, None, mar1, Some(mar1))],
        ),
        (
            "legacy/l3-empty-window".into(),
            vec![row(feb1, None, feb1, Some(feb1))],
        ),
        (
            "legacy/l4-empty-window".into(),
            vec![row(feb1, None, feb1, Some(feb1))],
        ),
        (
            "legacy/l4-unclosed".into(),
            vec![row(jan1, None, jan1, Some(mar1))],
        ),
        (
            "legacy/l4-closed-late".into(),
            vec![row(jan1, None, jan1, Some(mar1))],
        ),
        ("legacy/l4".into(), vec![row(jan1, None, jan1, Some(apr1))]),
        ("legacy/l5".into(), vec![row(jan1, None, jan1, Some(jan1))]),
        (
            "legacy/both".into(),
            vec![row(jan1, None, jan1, Some(feb1))],
        ),
    ])
}

/// The `entity belief` statement of a schema export.
fn belief_statement(export: &str) -> &str {
    let start = export
        .find("entity belief,")
        .unwrap_or_else(|| panic!("no belief in the export:\n{export}"));
    let end = export[start..].find(";\n").expect("a terminated statement") + start;
    &export[start..=end]
}

/// The retracted beliefs whose `valid-to` was absent or after their retraction, and
/// the retraction time, from which the upgraded read no longer returns them.
const UNCLOSED_RETRACTIONS: [&str; 2] = ["legacy/l4-unclosed", "legacy/l4-closed-late"];
const UNCLOSED_RETRACTED_AT: &str = "2026-03-01T00:00:00";

/// Checks the upgraded database against the legacy beliefs it held: each has the
/// rows of design §7.2; `believed-as-of(t, t)` returns what `legacy` (the legacy
/// `believed-at`) returned at each time, except L5, which nothing returns now, and
/// a retraction that left `valid-to` absent or later, which ends the belief at the
/// retraction; `belief` owns no window; the legacy contradiction has no `created-at`.
pub async fn check_upgraded(router: &mut TypeDbRouter, legacy: &Answers) {
    assert_eq!(rows(router).await, mapped_rows(), "the rows of design §7.2");

    let known_then = answers(router, "match let $b in believed-as-of({t}, {t});").await;
    let mut expected = legacy.clone();
    for ids in expected.values_mut() {
        ids.remove("legacy/l5");
    }
    assert!(
        legacy.values().any(|ids| ids.contains("legacy/l5")),
        "the legacy read returned L5: {legacy:?}"
    );
    for id in UNCLOSED_RETRACTIONS {
        assert!(
            legacy[UNCLOSED_RETRACTED_AT].contains(id),
            "the legacy read returned {id} at its retraction: {legacy:?}"
        );
    }
    for (t, ids) in expected.iter_mut() {
        if *t >= UNCLOSED_RETRACTED_AT {
            for id in UNCLOSED_RETRACTIONS {
                ids.remove(id);
            }
        }
    }
    assert_eq!(
        known_then, expected,
        "as known then, every class but L5 and an unclosed retraction reads as the \
         legacy believed-at did"
    );

    let export = router.database_schema().await.expect("schema");
    let belief = belief_statement(&export);
    assert!(
        !belief.contains("owns valid-from") && !belief.contains("owns valid-to"),
        "belief still owns a window: {belief}"
    );

    let tx = router.begin_read().await.expect("read tx");
    let answer = tx
        .query(
            r#"match $c isa contradiction, links (hub: $an); $an has concept-id "legacy/anomaly";
                     $c has created-at $ca;"#,
        )
        .await
        .expect("read the contradiction");
    assert_eq!(
        answer.into_rows().collect::<Vec<_>>().await.len(),
        0,
        "the legacy contradiction gains no created-at"
    );
}
