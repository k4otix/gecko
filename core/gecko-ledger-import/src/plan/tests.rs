use gecko_extension_api::GraphValue;

use super::*;
use crate::file::Attrs;

/// A name and what it does to an export.
type Change = (&'static str, fn(&mut Export));

const T: [&str; 4] = [
    "2026-01-01T00:00:00Z",
    "2026-02-01T00:00:00Z",
    "2026-03-01T00:00:00Z",
    "2026-04-01T00:00:00Z",
];

fn t(n: usize) -> DateTime {
    T[n].parse().unwrap()
}

fn s(value: &str) -> GraphValue {
    GraphValue::String(value.into())
}

fn d(n: usize) -> GraphValue {
    GraphValue::Datetime(t(n))
}

fn attrs<const N: usize>(attrs: [(&str, GraphValue); N]) -> Attrs {
    let attrs = attrs.into_iter();
    attrs.map(|(k, v)| (k.to_owned(), vec![v])).collect()
}

/// A relation of `kind`; each player is a role, a type and an id.
fn relation<const N: usize>(
    kind: &str,
    owned: [(&str, GraphValue); N],
    players: &[(&str, &str, &str)],
) -> Relation {
    let player = |&(role, kind, id): &(&str, &str, &str)| Player {
        role: role.into(),
        kind: kind.into(),
        key: match kind {
            "agent" => "agent-id",
            "doc-run" => "run-id",
            _ => "concept-id",
        }
        .into(),
        id: s(id),
    };
    Relation {
        kind: kind.into(),
        attrs: attrs(owned),
        players: players.iter().map(player).collect(),
    }
}

fn entity<const N: usize>(kind: &str, id: &str, owned: [(&str, GraphValue); N]) -> Entity {
    Entity {
        kind: kind.into(),
        id: id.into(),
        attrs: attrs(owned),
    }
}

/// `ann`'s run `r1`, of kind `tool`.
fn base() -> Export {
    Export {
        entities: vec![
            entity("agent", "ann", []),
            entity(
                "doc-run",
                "r1",
                [("run-actor", s("ann")), ("run-kind", s("tool"))],
            ),
        ],
        relations: Vec::new(),
    }
}

impl Export {
    /// Adds an item of `ann`'s, written in `r1`.
    fn item(&mut self, entity: Entity) {
        let (kind, id) = (entity.kind.clone(), entity.id.clone());
        self.relations.extend([
            relation(
                "ownership",
                [("visibility", s("private"))],
                &[("owned", &kind, &id), ("owner", "agent", "ann")],
            ),
            relation(
                "source-link",
                [("origin-kind", s("tool"))],
                &[("memory", &kind, &id), ("origin", "doc-run", "r1")],
            ),
        ]);
        self.entities.push(entity);
    }

    /// Adds a belief of `tier`, recorded at `t(0)` and open from then.
    fn belief(&mut self, id: &str, tier: &str) {
        self.item(entity(
            "belief",
            id,
            [("title", s(id)), ("entrenchment", s(tier))],
        ));
        self.interval(id, [Some(0), None, Some(0), None]);
    }

    /// Adds a validity row, of world window and recorded one.
    fn interval(&mut self, id: &str, bounds: [Option<usize>; 4]) {
        let mut row = relation("belief-validity", [], &[("subject", "belief", id)]);
        let labels = ["valid-from", "valid-to", "recorded-from", "recorded-to"];
        for (label, bound) in labels.into_iter().zip(bounds) {
            if let Some(n) = bound {
                row.attrs.insert(label.into(), vec![d(n)]);
            }
        }
        self.relations.push(row);
    }

    /// The first relation of `kind`.
    fn first(&mut self, kind: &str) -> &mut Relation {
        self.relations
            .iter_mut()
            .find(|r| r.kind == kind)
            .expect(kind)
    }

    /// Closes the validity row of `id` at `t(at)`.
    fn close(&mut self, id: &str, at: usize) {
        let of = |r: &&mut Relation| r.kind == "belief-validity" && r.players[0].id == s(id);
        let row = self.relations.iter_mut().find(of).expect("a validity row");
        row.attrs.insert("recorded-to".into(), vec![d(at)]);
    }
}

fn supersession(old: &str, new: &str, mode: &str, effective: Option<usize>) -> Relation {
    let mut relation = relation(
        "supersession",
        [("supersession-mode", s(mode)), ("created-at", d(2))],
        &[
            ("superseded", "belief", old),
            ("superseding", "belief", new),
        ],
    );
    if let Some(n) = effective {
        relation.attrs.insert("effective-at".into(), vec![d(n)]);
    }
    relation
}

fn retraction(id: &str) -> Relation {
    relation(
        "retraction",
        [("created-at", d(2))],
        &[
            ("retracted", "belief", id),
            ("retractor", "agent", "ann"),
            ("run", "doc-run", "r1"),
        ],
    )
}

fn placed(export: &Export) -> Plan {
    plan(export).unwrap_or_else(|e| panic!("{e}"))
}

fn problems(export: &Export) -> Vec<String> {
    match plan(export) {
        Err(Error::Unplaceable(problems)) => problems,
        other => panic!("every row was placed: {other:?}"),
    }
}

fn belief<'a>(plan: &'a Plan, id: &str) -> &'a Belief {
    plan.beliefs.iter().find(|b| b.item.id == id).expect(id)
}

/// catches: a tier or method of the old store mapped to a method of another tier, or a change
/// that is not reported.
#[test]
fn each_tier_and_method_becomes_the_method_of_its_tier() {
    use Method::{ExternalTool, HumanAssertion, LlmSynthesis};
    for (tier, stated, method, reported) in [
        ("axiom", Some("human-assertion"), HumanAssertion, true),
        ("axiom", None, HumanAssertion, true),
        (
            "user-stated",
            Some("human-assertion"),
            HumanAssertion,
            false,
        ),
        ("user-stated", None, HumanAssertion, false),
        ("tool-derived", Some("external-tool"), ExternalTool, false),
        ("tool-derived", Some("type-join"), ExternalTool, true),
        ("tool-derived", Some("cardinality"), ExternalTool, true),
        (
            "tool-derived",
            Some("functional-dependency"),
            ExternalTool,
            true,
        ),
        ("tool-derived", Some("type-db-function"), ExternalTool, true),
        ("inferred", Some("external-tool"), LlmSynthesis, true),
        ("inferred", None, LlmSynthesis, true),
        ("llm", Some("llm-synthesis"), LlmSynthesis, false),
    ] {
        let mut export = base();
        export.item(entity(
            "episode",
            "e",
            [
                ("title", s("e")),
                ("event-time", d(0)),
                ("ingest-time", d(0)),
            ],
        ));
        export.belief("b", tier);
        if let Some(stated) = stated {
            export.relations.push(relation(
                "derivation",
                [("derivation-method", s(stated))],
                &[("derived", "belief", "b"), ("source", "episode", "e")],
            ));
        }
        let plan = placed(&export);
        assert_eq!(belief(&plan, "b").method, method, "{tier} {stated:?}");
        let changed = &plan.report.kinds["belief"].changed;
        assert_eq!(
            !changed.is_empty(),
            reported,
            "{tier} {stated:?}: {changed:?}"
        );
    }
}

/// catches: the two modes confused, an ending that lost its successor, its reason, its run or
/// its same-claim mark.
#[test]
fn supersessions_and_retractions_become_endings() {
    let mut export = base();
    for id in ["a", "b", "c", "x", "y"] {
        export.belief(id, "llm");
    }
    export.close("a", 2);
    export.close("b", 2);
    export.interval("b", [Some(0), Some(1), Some(2), None]);
    export.close("c", 2);
    let mut correction = supersession("a", "x", "correction", None);
    correction
        .attrs
        .insert("same-claim".into(), vec![GraphValue::Boolean(true)]);
    correction
        .attrs
        .insert("supersession-reason".into(), vec![s("typo")]);
    let mut retracted = retraction("c");
    retracted
        .attrs
        .insert("retraction-reason".into(), vec![s("wrong")]);
    export.relations.extend([
        correction,
        supersession("b", "y", "world-change", Some(1)),
        retracted,
    ]);
    let plan = placed(&export);
    let endings: Vec<_> = plan
        .endings
        .iter()
        .map(|e| {
            assert_eq!((&*e.edge.run, e.edge.created), ("r1", t(2)), "{e:?}");
            let reason = e.reason.as_deref();
            (
                &*e.ended,
                e.successor.as_deref(),
                e.effective_at,
                e.same_claim,
                reason,
            )
        })
        .collect();
    assert_eq!(
        endings,
        [
            ("a", Some("x"), None, true, Some("typo")),
            ("b", Some("y"), Some(t(1)), false, None),
            ("c", None, None, false, Some("wrong")),
        ]
    );
}

/// catches: a belief imported with a history other than the old store's, unseen.
#[test]
fn validity_rows_that_the_window_and_ending_do_not_give_are_refused() {
    let open = |export: &mut Export| export.belief("b", "llm");
    let cases: [Change; 5] = [
        ("a row closed with no ending", |e| e.close("b", 2)),
        ("an ending that closed no row", |e| {
            e.relations.push(retraction("b"))
        }),
        ("an ending at another stamp", |e| {
            e.close("b", 3);
            e.relations.push(retraction("b"));
        }),
        ("a second window", |e| {
            e.interval("b", [Some(2), Some(3), Some(0), None])
        }),
        ("a world change that left no window", |e| {
            e.belief("n", "llm");
            e.close("b", 2);
            e.relations
                .push(supersession("b", "n", "world-change", Some(1)));
        }),
    ];
    for (case, change) in cases {
        let mut export = base();
        open(&mut export);
        change(&mut export);
        let problems = problems(&export);
        let [problem] = &problems[..] else {
            panic!("{case}: {problems:?}");
        };
        assert!(
            problem.starts_with("belief `b`") && problem.contains("validity rows"),
            "{case}: {problem}"
        );
    }
}

/// catches: a row that has no place dropped or bent into one, unseen.
#[test]
fn a_row_that_has_no_place_stops_the_import() {
    let cases: [Change; 17] = [
        ("no such kind", |e| {
            e.entities.push(entity("resolution", "z", []))
        }),
        ("no such kind", |e| {
            e.relations
                .push(relation("pivot", [], &[("from", "belief", "b")]));
        }),
        ("half has no place", |e| {
            e.entities
                .iter_mut()
                .find(|e| e.id == "b")
                .unwrap()
                .attrs
                .insert("half".into(), vec![s("x")]);
        }),
        ("tint has no place", |e| {
            e.first("ownership")
                .attrs
                .insert("tint".into(), vec![s("x")]);
        }),
        ("exactly one ownership", |e| {
            e.relations.retain(|r| r.kind != "ownership");
        }),
        ("exactly one owner", |e| {
            let agent = e.first("ownership").players[1].clone();
            e.first("ownership").players.push(agent);
        }),
        ("its method external-tool", |e| {
            e.relations.push(relation(
                "derivation",
                [("derivation-method", s("external-tool"))],
                &[("derived", "belief", "b"), ("source", "belief", "c")],
            ));
        }),
        ("another confidence", |e| {
            e.relations.push(relation(
                "derivation",
                [
                    ("derivation-method", s("llm-synthesis")),
                    ("confidence", GraphValue::Double(0.5)),
                ],
                &[("derived", "belief", "b"), ("source", "belief", "c")],
            ));
        }),
        ("has no entrenchment", |e| {
            e.entities
                .iter_mut()
                .find(|e| e.id == "b")
                .unwrap()
                .attrs
                .remove("entrenchment");
        }),
        ("its visibility is team", |e| {
            e.item(entity("anomaly", "z", []));
            e.relations.push(relation(
                "contradiction",
                [("created-at", d(1))],
                &[
                    ("hub", "anomaly", "z"),
                    ("claim", "belief", "b"),
                    ("claim", "belief", "c"),
                ],
            ));
            let of = |r: &&mut Relation| r.kind == "ownership" && r.players[0].id == s("z");
            e.relations
                .iter_mut()
                .find(of)
                .unwrap()
                .attrs
                .insert("visibility".into(), vec![s("team")]);
        }),
        ("exactly one contradiction", |e| {
            e.item(entity("anomaly", "z", []))
        }),
        ("does not rest on itself", |e| {
            e.relations.push(rests_on("b", &["b"], 1));
        }),
        ("ended twice", |e| {
            e.close("b", 2);
            e.relations.extend([retraction("b"), retraction("b")]);
        }),
        ("which is `bob`'s", |e| {
            e.entities[1]
                .attrs
                .insert("run-actor".into(), vec![s("bob")]);
            e.relations
                .retain(|r| r.players.iter().all(|p| p.id != s("c")));
            e.entities.retain(|e| e.id != "c");
        }),
        ("nothing says which actor", |e| {
            e.entities.push(entity("doc-run", "r2", []))
        }),
        ("its mode is correction", |e| {
            e.relations
                .push(supersession("b", "c", "correction", Some(1)));
        }),
        ("which is not imported", |e| {
            e.relations
                .push(relation("gauge", [], &[("event", "retrieval-event", "r")]));
        }),
    ];
    for (why, change) in cases {
        let mut export = base();
        export.belief("b", "llm");
        export.belief("c", "llm");
        change(&mut export);
        let problems = problems(&export);
        assert!(
            problems.iter().any(|p| p.contains(why)),
            "{why}: {problems:?}"
        );
    }
}

fn rests_on(resting: &str, assumptions: &[&str], at: usize) -> Relation {
    let mut relation = relation(
        "rests-on",
        [("created-at", d(at))],
        &[
            ("resting", "belief", resting),
            ("declarer", "agent", "ann"),
            ("run", "doc-run", "r1"),
        ],
    );
    for assumption in assumptions {
        let player = self::relation("", [], &[("assumption", "belief", assumption)]);
        relation.players.extend(player.players);
    }
    relation
}

/// catches: an assumption lost when one declaration named several, or a pair declared twice
/// kept twice or at its later stamp.
#[test]
fn rests_on_becomes_one_edge_for_each_pair_at_its_first_stamp() {
    let mut export = base();
    for id in ["a", "b", "c"] {
        export.belief(id, "llm");
    }
    export
        .relations
        .extend([rests_on("a", &["b"], 3), rests_on("a", &["b", "c"], 1)]);
    let plan = placed(&export);
    let pairs: Vec<_> = plan
        .rests_on
        .iter()
        .map(|r| (&*r.assumption, r.edge.created))
        .collect();
    assert_eq!(pairs, [("b", t(1)), ("c", t(1))]);
    let tally = &plan.report.kinds["rests-on"];
    assert_eq!((tally.read, tally.written), (2, 2));
    assert_eq!(tally.dropped.values().sum::<u64>(), 1, "{tally:?}");
}

/// catches: a human's run imported as an agent's, or an agent's as a human's.
#[test]
fn a_run_is_a_humans_when_an_agent_could_not_have_made_it() {
    for (kind, tier, class) in [
        ("tool", "llm", ActorClass::Agent),
        ("tool", "tool-derived", ActorClass::Agent),
        ("tool", "user-stated", ActorClass::Human),
        ("manual", "llm", ActorClass::Human),
    ] {
        let mut export = base();
        export.entities[1]
            .attrs
            .insert("run-kind".into(), vec![s(kind)]);
        export.belief("b", tier);
        assert_eq!(placed(&export).runs[0].class, class, "{kind} {tier}");
    }
}

/// catches: a run that ended a human's belief, and wrote none, imported as an agent's.
#[test]
fn a_run_that_retracted_a_humans_belief_is_a_humans() {
    let mut export = base();
    export.belief("b", "user-stated");
    export.close("b", 2);
    let of_r2 = [("run-actor", s("ann")), ("run-kind", s("tool"))];
    export.entities.push(entity("doc-run", "r2", of_r2));
    let mut retraction = retraction("b");
    retraction.players[2].id = s("r2");
    export.relations.push(retraction);
    let plan = placed(&export);
    let run = plan.runs.iter().find(|r| r.id == "r2").unwrap();
    assert_eq!(run.class, ActorClass::Human);
}

/// catches: a run without its optional parts refused, or given another's actor.
#[test]
fn a_run_with_no_actor_or_kind_takes_those_of_what_it_wrote() {
    let mut export = base();
    export.belief("b", "llm");
    export.entities[1].attrs.clear();
    let plan = placed(&export);
    assert_eq!((&*plan.runs[0].actor, &*plan.runs[0].kind), ("ann", "tool"));
    assert_eq!(plan.report.kinds["doc-run"].changed.len(), 3);
}

/// catches: a belief that everyone could see narrowed to its owner, or a private one widened.
#[test]
fn shared_becomes_team_and_no_visibility_stays_private() {
    for (visibility, audience) in [
        (Some("shared"), Audience::Team),
        (Some("team"), Audience::Team),
        (Some("private"), Audience::Private),
        (None, Audience::Private),
    ] {
        let mut export = base();
        export.belief("b", "llm");
        let owned = &mut export.first("ownership").attrs;
        owned.clear();
        owned.extend(visibility.map(|v| ("visibility".to_owned(), vec![s(v)])));
        let plan = placed(&export);
        assert_eq!(belief(&plan, "b").item.audience, audience, "{visibility:?}");
    }
}

/// catches: a head left behind an ending or an anomaly, whose stamp a later write could then
/// repeat; or edge ids that differ between two imports of one file or do not sort by stamp.
#[test]
fn the_head_is_the_greatest_stamp_and_edge_ids_sort_by_stamp() {
    let mut export = base();
    for id in ["a", "b", "c"] {
        export.belief(id, "llm");
    }
    export.close("a", 2);
    export.relations.extend([
        retraction("a"),
        rests_on("a", &["b"], 1),
        rests_on("b", &["c"], 3),
    ]);
    let plan = placed(&export);
    assert_eq!(plan.head, Some(t(3)));
    let ids = |plan: &Plan| {
        let [first, last] = &plan.rests_on[..] else {
            panic!("{:?}", plan.rests_on);
        };
        [&first.edge, &plan.endings[0].edge, &last.edge].map(|e| e.id.clone())
    };
    let named = ids(&plan);
    assert!(
        named.is_sorted() && named[0] < named[1] && named[1] < named[2],
        "{named:?}"
    );
    export.relations.reverse();
    assert_eq!(
        ids(&placed(&export)),
        named,
        "the order of the file does not matter"
    );
}

/// catches: a dropped kind written, or dropped with no word of it.
#[test]
fn predictions_and_the_retrieval_ledger_are_dropped_with_a_reason() {
    let mut export = base();
    export.belief("b", "llm");
    export.item(entity("retrieval-event", "r", []));
    export.relations.extend([
        relation(
            "prediction-resolution",
            [],
            &[("predicted-belief", "belief", "b")],
        ),
        relation(
            "surfaced",
            [],
            &[
                ("item", "belief", "b"),
                ("retrieval", "retrieval-event", "r"),
            ],
        ),
        relation("informs-synthesis", [], &[("synthesis", "belief", "b")]),
    ]);
    let plan = placed(&export);
    for kind in [
        "retrieval-event",
        "prediction-resolution",
        "surfaced",
        "informs-synthesis",
    ] {
        let tally = &plan.report.kinds[kind];
        assert_eq!((tally.read, tally.written), (1, 0), "{kind}");
        assert_eq!(tally.dropped.values().sum::<u64>(), 1, "{kind}");
    }
    assert!(plan.episodes.is_empty() && plan.extension_edges.is_empty());
}
