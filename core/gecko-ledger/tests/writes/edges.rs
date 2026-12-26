//! Extension edges: `assert_with_edges`, `end_with_edges` (SPEC 4.5, 4.6) and their scope.

use std::sync::Arc;

use gecko_extension_api::ledger::{
    Audience, Draft, EdgedEnd, EndRequest, LedgerEdgeWriter, Method,
};
use gecko_extension_api::{
    BeliefEdge, DateTime, EpistemicError, GraphStore, GraphValue, GraphWrite, MemId, RunContext,
};
use gecko_ledger::Ledger;
use serde_json::{Value, json};

use crate::common::extension::{
    Extension, GROUPED, OTHER, PROBE, UNAPPLIED, edge, gauge, mark, registry, writer,
};
use crate::common::refusal::Refusal;
use crate::common::rival::{Moment, RivalStore, rival};
use crate::common::seed::{Belief, Row, by, mem};
use crate::common::{CountingEmbedder, Counts, Db, agent, at, draft, host, human, with_ledger};

/// [`with_ledger`] with the schemas of [`PROBE`] and [`OTHER`], and what their edges link.
async fn with_extensions(test: impl AsyncFnOnce(&Db)) {
    with_ledger(async |db| {
        db.define(PROBE.schema).await;
        db.define(OTHER.schema).await;
        execute(
            db,
            "insert
               $c1 isa concept, has concept-id \"c1\"; $c2 isa concept, has concept-id \"c2\";
               $t1 isa target, has target-ref \"t1\", has target-group \"g\";
               $t2 isa target, has target-ref \"t2\", has target-group \"g\";",
        )
        .await;
        test(db).await;
    })
    .await;
}

async fn execute(db: &Db, query: &str) {
    db.store.write(&[GraphWrite::plain(query)]).await.unwrap();
}

fn text(value: &str) -> (&str, GraphValue) {
    ("g-text", value.into())
}

/// The edges of belief `id`: relation, concept, target if it has the role, and attributes,
/// sorted.
async fn edges_of(db: &Db, id: &MemId) -> Vec<Value> {
    let mut edges = Vec::new();
    for relation in ["gauge", "mark", "other-mark"] {
        let target = if relation == "gauge" {
            "$e links (target: $t); $t has target-ref $r;"
        } else {
            "let $r = \"none\";"
        };
        for mut doc in db
            .read(&format!(
                "match $b isa belief, has concept-id \"{id}\"; $e isa {relation}, links (claim: $b);
                   {target}
                 fetch {{
                   \"about\": [ match $e links (about: $c); $c isa concept, has concept-id $i; fetch {{ \"id\": $i }}; ],
                   \"target\": $r,
                   \"attrs\": {{ $e.* }}
                 }};"
            ))
            .await
        {
            doc["relation"] = json!(relation);
            edges.push(doc);
        }
    }
    edges.sort_by_key(Value::to_string);
    edges
}

/// The targets that the `gauge` edges of belief `id` link, sorted.
async fn targets_of(db: &Db, id: &MemId) -> Vec<String> {
    let docs = db
        .read(&format!(
            "match $b isa belief, has concept-id \"{id}\";
               gauge (claim: $b, target: $t); $t has target-ref $r;
             fetch {{ \"r\": $r }};"
        ))
        .await;
    let mut targets: Vec<String> = docs
        .iter()
        .map(|doc| doc["r"].as_str().unwrap().into())
        .collect();
    targets.sort();
    targets
}

/// How many extension edges there are, with everything else a refused write must leave.
async fn everything(db: &Db) -> (usize, Counts) {
    let edges = db
        .read(
            "match { $e isa gauge; } or { $e isa mark; } or { $e isa other-mark; };
             $e links (claim: $b); fetch { \"at\": $b.created-at };",
        )
        .await;
    (edges.len(), db.counts().await)
}

/// The document [`edges_of`] gives for a `gauge` on `c1` and `target` with `attrs`.
fn gauged(target: &str, attrs: Value) -> Value {
    json!({ "relation": "gauge", "about": [{ "id": "c1" }], "target": target, "attrs": attrs })
}

/// The document [`edges_of`] gives for a `mark` on `concept`.
fn marked(concept: &str) -> Value {
    json!({ "relation": "mark", "about": [{ "id": concept }], "target": "none", "attrs": {} })
}

/// Attributes of every type, the time with nanoseconds.
fn every_type() -> Vec<(&'static str, GraphValue)> {
    vec![
        text("x\"; delete $b;"),
        (
            "g-time",
            GraphValue::Datetime(at("2026-02-03T04:05:06.123456789Z")),
        ),
        ("g-double", GraphValue::Double(-0.25)),
        ("g-integer", GraphValue::Long(i64::MAX)),
        ("g-flag", GraphValue::Boolean(false)),
    ]
}

fn every_type_stored() -> Value {
    json!({
        "g-text": "x\"; delete $b;",
        "g-time": "2026-02-03T04:05:06.123456789",
        "g-double": -0.25,
        "g-integer": i64::MAX,
        "g-flag": false,
    })
}

/// catches: an attribute of one type lost or converted, an optional one required, two edges
/// of one relation merged, or a belief written past the checks and links of a plain one.
#[tokio::test]
async fn a_belief_is_written_with_its_edges() {
    with_extensions(async |db| {
        db.seed_beliefs(&["cited"]).await;
        let embedder = CountingEmbedder::new();
        let writer = writer(
            Ledger::new(db.store.clone(), Some(embedder.clone())),
            &PROBE,
        );
        let ctx = agent("a");
        let before = db.counts().await;
        let id = writer
            .assert_with_edges(
                &ctx,
                draft(&ctx, "mine", &[&mem("cited")]),
                &[
                    gauge("t1", &every_type()),
                    gauge("t2", &[text("plain")]),
                    mark("mark", "c2"),
                ],
            )
            .await
            .unwrap();
        assert_eq!(
            edges_of(db, &id).await,
            [
                gauged("t1", every_type_stored()),
                gauged("t2", json!({ "g-text": "plain" })),
                marked("c2"),
            ]
        );
        let after = db.counts().await;
        assert_eq!(after.head, Some(db.created(&id).await), "one batch");
        assert_eq!(
            (after.items, after.derivations, after.runs),
            (before.items + 1, before.derivations + 1, before.runs + 1)
        );
        assert_eq!(db.method(&id).await, Method::LlmSynthesis);
        assert_eq!(embedder.embedded(), 1);
        assert!(db.embedding_model(&id).await.is_some());
    })
    .await;
}

/// catches: an edge that does not fit its declaration or is another extension's, a check
/// that is missing or out of order, and a refusal that leaves a trace or pays for an
/// embedding.
#[tokio::test]
async fn an_edged_assert_is_refused_by_the_first_check_it_fails() {
    use Refusal::{Invalid, NotFound, Refused};

    with_extensions(async |db| {
        let (human, host) = (human("a"), host("a"));
        let good = || draft(&human, "t", &[]);
        let unmethodical = || Draft {
            method: None,
            ..good()
        };
        let unfounded = || draft(&human, "t", &[&mem("missing")]);
        let (c1, t1) = (("about", "c1".into()), ("target", "t1".into()));
        let measured = |players: &[(&str, GraphValue)]| edge("gauge", players, &[text("x")]);
        let keyed = |key: GraphValue| measured(&[c1.clone(), ("target", key)]);
        let mut cases: Vec<(&str, &RunContext, Draft, Vec<BeliefEdge>, Refusal)> = vec![
            (
                "the class",
                &host,
                good(),
                vec![],
                Invalid("observations only"),
            ),
            ("no edge", &human, good(), vec![], Invalid("at least one")),
            (
                "another extension's",
                &human,
                good(),
                vec![mark("mark", "c1"), mark("other-mark", "c1")],
                Invalid("extension `other`"),
            ),
            (
                "nobody's",
                &human,
                good(),
                vec![mark("ending", "c1")],
                Invalid("no extension declares"),
            ),
            (
                "a role missing",
                &human,
                good(),
                vec![measured(std::slice::from_ref(&c1))],
                Invalid("`target` is not supplied"),
            ),
            (
                "a role twice",
                &human,
                good(),
                vec![measured(&[c1.clone(), t1.clone(), t1.clone()])],
                Invalid("`target` is supplied more than once"),
            ),
            (
                "the belief's role",
                &human,
                good(),
                vec![measured(&[c1.clone(), t1.clone(), ("claim", "b".into())])],
                Invalid("unknown role `claim`"),
            ),
            (
                "a vector as a key",
                &human,
                good(),
                vec![keyed(GraphValue::Vector(vec![1.0]))],
                Invalid("key of role `target`"),
            ),
            (
                "the write stamp as a key",
                &human,
                good(),
                vec![keyed(GraphValue::WriteStamp)],
                Invalid("key of role `target`"),
            ),
            (
                "a required attribute missing",
                &human,
                good(),
                vec![gauge("t1", &[])],
                Invalid("required attribute `g-text`"),
            ),
            (
                "an unknown attribute",
                &human,
                good(),
                vec![gauge("t1", &[text("x"), ("g-mood", "calm".into())])],
                Invalid("unknown attribute `g-mood`"),
            ),
            (
                "an attribute twice",
                &human,
                good(),
                vec![gauge("t1", &[text("x"), text("y")])],
                Invalid("`g-text` is supplied more than once"),
            ),
            (
                "the edges before the draft",
                &human,
                unmethodical(),
                vec![mark("other-mark", "c1")],
                Invalid("extension `other`"),
            ),
            (
                "the draft",
                &human,
                unmethodical(),
                vec![mark("mark", "missing")],
                Invalid("name a method"),
            ),
            (
                "the evidence before the players",
                &human,
                unfounded(),
                vec![mark("mark", "missing")],
                NotFound("evidence", "missing"),
            ),
            (
                "a player missing",
                &human,
                good(),
                vec![mark("mark", "c1"), gauge("nowhere", &[text("x")])],
                NotFound("edges", "nowhere"),
            ),
        ];
        // Each type refuses the value of another, and none takes the write stamp.
        for (attr, value) in [
            ("g-text", GraphValue::Long(1)),
            ("g-time", "2026-01-01".into()),
            ("g-time", GraphValue::WriteStamp),
            ("g-double", GraphValue::Long(1)),
            ("g-integer", GraphValue::Double(1.0)),
            ("g-flag", "true".into()),
        ] {
            let mut attrs = vec![(attr, value)];
            if attr != "g-text" {
                attrs.push(text("x"));
            }
            cases.push((
                attr,
                &human,
                good(),
                vec![gauge("t1", &attrs)],
                Invalid(match attr {
                    "g-text" => "of type string",
                    "g-time" => "of type datetime",
                    "g-double" => "of type double",
                    "g-integer" => "of type integer",
                    _ => "of type boolean",
                }),
            ));
        }

        let embedder = CountingEmbedder::new();
        let embedding = |extension: &Extension| {
            writer(
                Ledger::new(db.store.clone(), Some(embedder.clone())),
                extension,
            )
        };
        let probe = embedding(&PROBE);
        let before = everything(db).await;
        for (case, ctx, draft, edges, expected) in cases {
            let err = probe
                .assert_with_edges(ctx, draft, &edges)
                .await
                .expect_err(case);
            expected.assert_is(case, &err);
        }

        let shared = edge("gauge", &[("target", "g".into())], &[]);
        let err = embedding(&GROUPED)
            .assert_with_edges(&human, good(), &[shared])
            .await
            .unwrap_err();
        Refused("edges", "2").assert_is("a key two players share", &err);

        let err = embedding(&UNAPPLIED)
            .assert_with_edges(&human, good(), &[mark("ghost", "c1")])
            .await
            .unwrap_err();
        assert!(
            matches!(err, EpistemicError::SchemaMismatch { .. }),
            "a schema never applied: {err:?}"
        );
        // Without an embedder the checks run in the attempt alone.
        let err = writer(db.ledger(), &PROBE)
            .assert_with_edges(&human, good(), &[mark("mark", "missing")])
            .await
            .unwrap_err();
        NotFound("edges", "missing").assert_is("no embedder", &err);
        assert_eq!(everything(db).await, before);
        assert_eq!(embedder.embedded(), 0);

        let ledger = Arc::new(db.ledger().with_belief_edges(registry(&[&PROBE])));
        let Err(err) = ledger.edge_writer_for("other") else {
            panic!("a writer for an extension without edges");
        };
        Invalid("declares no belief edges").assert_is("no edges", &err);
    })
    .await;
}

fn replacing(id: &MemId, successor: Draft) -> EdgedEnd {
    EdgedEnd {
        end: EndRequest {
            id: id.clone(),
            successor: Some(successor),
            effective_at: None,
            same_claim: false,
            reason: None,
            max_tier: None,
        },
        written: vec![],
        dropped: vec![],
        keep_others: false,
        keep_assumptions: false,
    }
}

fn dropping(relations: &[&str], request: EdgedEnd) -> EdgedEnd {
    EdgedEnd {
        dropped: relations.iter().map(|r| r.to_string()).collect(),
        ..request
    }
}

/// Writes a belief of `ctx` with `edges`.
async fn edged(
    writer: &Arc<dyn LedgerEdgeWriter>,
    ctx: &RunContext,
    audience: Audience,
    edges: &[BeliefEdge],
) -> MemId {
    let belief = Draft {
        visibility: Some(audience),
        ..draft(ctx, "old", &[])
    };
    writer.assert_with_edges(ctx, belief, edges).await.unwrap()
}

/// catches: an edge lost without being named, one extension dropping or carrying another's,
/// a check of the plain form that the edged one skips, and a refusal that leaves a trace.
#[tokio::test]
async fn an_edged_end_is_refused_by_the_first_check_it_fails() {
    use Refusal::{Denied, Invalid, NotFound, Refused};

    with_extensions(async |db| {
        let (a, b, bot, host) = (human("a"), human("b"), agent("bot"), host("a"));
        let probe = writer(db.ledger(), &PROBE);
        let other = writer(db.ledger(), &OTHER);
        let both = [gauge("t1", &[text("x")]), mark("mark", "c1")];
        let old = edged(&probe, &a, Audience::Team, &both).await;
        let private = edged(&probe, &a, Audience::Private, &both).await;
        let foreign = edged(&other, &a, Audience::Team, &[mark("other-mark", "c1")]).await;

        let good = || replacing(&old, draft(&a, "t", &[]));
        let writing = |edges: &[BeliefEdge], request| EdgedEnd {
            written: edges.to_vec(),
            ..request
        };
        let keeping = |request| EdgedEnd {
            keep_others: true,
            ..request
        };
        let successor = |successor, request: EdgedEnd| EdgedEnd {
            end: EndRequest {
                successor,
                ..request.end
            },
            ..request
        };
        let (gauged, marked) = (gauge("t1", &[text("y")]), mark("mark", "c1"));
        let cases = [
            (
                "the class",
                &host,
                successor(None, good()),
                Invalid("observations only"),
            ),
            (
                "no successor",
                &a,
                successor(None, keeping(good())),
                Invalid("needs a successor"),
            ),
            (
                "writing another extension's",
                &a,
                writing(&[mark("other-mark", "c1")], keeping(good())),
                Invalid("extension `other`"),
            ),
            (
                "dropping another extension's",
                &a,
                dropping(&["other-mark"], keeping(good())),
                Invalid("extension `other`"),
            ),
            (
                "dropping nobody's",
                &a,
                dropping(&["derivation"], keeping(good())),
                Invalid("no extension declares"),
            ),
            (
                "dropping twice",
                &a,
                dropping(&["mark", "mark"], keeping(good())),
                Invalid("more than once"),
            ),
            (
                "written and dropped",
                &a,
                dropping(
                    &["mark"],
                    writing(std::slice::from_ref(&marked), keeping(good())),
                ),
                Invalid("also written"),
            ),
            (
                "same claim and a time",
                &a,
                {
                    let mut request = keeping(good());
                    request.end.same_claim = true;
                    request.end.effective_at = Some(at("2099-01-01T00:00:00Z"));
                    request
                },
                Invalid("same_claim"),
            ),
            (
                "hidden",
                &b,
                keeping(replacing(&private, draft(&b, "t", &[]))),
                // The id is minted, so it is compared below.
                NotFound("id", ""),
            ),
            (
                "above an agent",
                &bot,
                keeping(successor(Some(draft(&bot, "t", &[])), good())),
                Denied("an agent may act"),
            ),
            (
                "a lower tier",
                &a,
                keeping(successor(
                    Some(Draft {
                        method: Some(Method::LlmSynthesis),
                        ..draft(&a, "t", &[])
                    }),
                    good(),
                )),
                Denied("replace"),
            ),
            (
                "one relation not named",
                &a,
                writing(std::slice::from_ref(&gauged), good()),
                Refused("id", "`mark`"),
            ),
            (
                "neither named",
                &a,
                good(),
                Refused("id", "`gauge`, `mark`"),
            ),
            (
                "another extension's kept",
                &a,
                keeping(replacing(&foreign, draft(&a, "t", &[]))),
                Refused("id", "`other-mark`"),
            ),
            (
                "the relations before the players",
                &a,
                writing(&[gauge("nowhere", &[text("x")])], good()),
                Refused("id", "`mark`"),
            ),
            (
                "a player missing",
                &a,
                keeping(writing(&[gauge("nowhere", &[text("x")])], good())),
                NotFound("edges", "nowhere"),
            ),
        ];
        let before = everything(db).await;
        for (case, ctx, request, expected) in cases {
            let err = probe.end_with_edges(ctx, request).await.expect_err(case);
            if case == "hidden" {
                assert!(
                    matches!(&err, EpistemicError::NotFound { field: "id", ids, .. }
                        if *ids.first() == private),
                    "{case}: {err:?}"
                );
            } else {
                expected.assert_is(case, &err);
            }
        }
        assert_eq!(everything(db).await, before);

        // Once ended, it is refused as a plain end refuses it.
        let ended = probe.end_with_edges(&a, keeping(good())).await.unwrap();
        let err = probe.end_with_edges(&a, keeping(good())).await.unwrap_err();
        assert!(
            matches!(&err, EpistemicError::Refused { field: "id", ended: Some(how), .. }
                if how.edge == Some(ended.edge)),
            "{err:?}"
        );
    })
    .await;
}

/// catches: a kept edge that loses a player, an attribute or its twin, one taken from the
/// request where it should be kept or the reverse, a dropped one kept, and an ended belief
/// that loses its own.
#[tokio::test]
async fn a_successor_gets_the_edges_the_request_says() {
    with_extensions(async |db| {
        let ctx = human("a");
        let probe = writer(db.ledger(), &PROBE);
        let old_edges = [
            gauge("t1", &every_type()),
            gauge("t2", &[text("plain")]),
            gauge("t2", &[text("plain")]),
            mark("mark", "c2"),
        ];
        let plain = || gauged("t2", json!({ "g-text": "plain" }));
        let gauges = || vec![gauged("t1", every_type_stored()), plain(), plain()];
        let all: Vec<Value> = gauges().into_iter().chain([marked("c2")]).collect();
        let measured = || gauge("t1", &[text("new")]);
        let new = || gauged("t1", json!({ "g-text": "new" }));

        // (case, written, dropped, keep_others, the successor's edges)
        type Case<'a> = (&'a str, Vec<BeliefEdge>, &'a [&'a str], bool, Vec<Value>);
        let cases: Vec<Case> = vec![
            ("all kept", vec![], &[], true, all.clone()),
            ("all dropped", vec![], &["gauge", "mark"], false, vec![]),
            (
                "one written, one dropped",
                vec![measured()],
                &["mark"],
                false,
                vec![new()],
            ),
            (
                "one written, the other kept",
                vec![measured()],
                &[],
                true,
                vec![new(), marked("c2")],
            ),
            (
                "one dropped, the other kept",
                vec![],
                &["mark"],
                true,
                gauges(),
            ),
        ];
        for (case, written, dropped, keep_others, expected) in cases {
            let old = edged(&probe, &ctx, Audience::Private, &old_edges).await;
            let request = EdgedEnd {
                written,
                keep_others,
                ..dropping(dropped, replacing(&old, draft(&ctx, "new", &[])))
            };
            let ended = probe.end_with_edges(&ctx, request).await.unwrap();
            let successor = ended.successor.expect("a successor");
            assert_eq!(edges_of(db, &successor).await, expected, "{case}");
            assert_eq!(edges_of(db, &old).await, all, "{case}: the ended belief");
        }

        // An edge a belief does not have may be dropped, or written for the first time.
        let bare = edged(&probe, &ctx, Audience::Private, &[mark("mark", "c1")]).await;
        let request = EdgedEnd {
            written: vec![measured()],
            ..dropping(&["mark"], replacing(&bare, draft(&ctx, "new", &[])))
        };
        let next = probe.end_with_edges(&ctx, request).await.unwrap();
        let request = dropping(
            &["mark", "gauge"],
            replacing(&next.successor.unwrap(), draft(&ctx, "newer", &[])),
        );
        let last = probe.end_with_edges(&ctx, request).await.unwrap();
        assert!(edges_of(db, &last.successor.unwrap()).await.is_empty());
    })
    .await;
}

/// catches: a kept edge found again by its players' keys, which a retired node has lost.
#[tokio::test]
async fn an_edge_is_kept_when_its_player_has_no_key_any_more() {
    with_extensions(async |db| {
        // The key of this declaration is not `@key`, so a node can lose it.
        let grouped = writer(db.ledger(), &GROUPED);
        execute(
            db,
            "insert $t isa target, has target-ref \"t3\", has target-group \"alone\";",
        )
        .await;
        let ctx = human("a");
        let link = edge("gauge", &[("target", "alone".into())], &[]);
        let old = edged(&grouped, &ctx, Audience::Private, &[link]).await;
        execute(
            db,
            "match $t isa target, has target-ref \"t3\", has target-group $g;
             delete has $g of $t;",
        )
        .await;
        let request = EdgedEnd {
            keep_others: true,
            ..replacing(&old, draft(&ctx, "new", &[]))
        };
        let ended = grouped.end_with_edges(&ctx, request).await.unwrap();
        assert_eq!(targets_of(db, &ended.successor.unwrap()).await, ["t3"]);
    })
    .await;
}

/// catches: assumptions dropped or copied against the request, a hidden one copied, or a
/// successor of another claim marked as the same.
#[tokio::test]
async fn assumptions_pass_on_only_when_asked() {
    with_extensions(async |db| {
        let ctx = human("a");
        let probe = writer(db.ledger(), &PROBE);
        db.seed(&[
            Row::Belief(Belief {
                id: "seen",
                ..Belief::default()
            }),
            Row::Belief(Belief {
                id: "hidden",
                visibility: Audience::Private,
                ..Belief::default()
            }),
        ])
        .await;
        for (case, keep_assumptions, same_claim, copied) in [
            ("neither", false, false, vec![]),
            ("kept", true, false, vec!["seen"]),
            ("the same claim", false, true, vec!["seen"]),
            ("both", true, true, vec!["seen"]),
        ] {
            let old = edged(&probe, &ctx, Audience::Private, &[mark("mark", "c1")]).await;
            let edges = [format!("{case}-1"), format!("{case}-2")];
            db.seed(&[
                Row::RestsOn {
                    edge: &edges[0],
                    by: by("a"),
                    resting: old.as_str(),
                    assumption: "seen",
                },
                Row::RestsOn {
                    edge: &edges[1],
                    by: by("b"),
                    resting: old.as_str(),
                    assumption: "hidden",
                },
            ])
            .await;
            let mut request = replacing(&old, draft(&ctx, "new", &[]));
            request.keep_others = true;
            request.keep_assumptions = keep_assumptions;
            request.end.same_claim = same_claim;
            let ended = probe.end_with_edges(&ctx, request).await.unwrap();
            let successor = ended.successor.unwrap();
            let docs = db
                .read(&format!(
                    "match $s isa belief, has concept-id \"{successor}\";
                     $e isa ending, links (successor: $s);
                     fetch {{
                       \"same\": $e.same-claim,
                       \"rests\": [ match $r isa rests-on, links (resting: $s, assumption: $x);
                         $x has concept-id $i; fetch {{ \"id\": $i }}; ]
                     }};"
                ))
                .await;
            let expected: Vec<Value> = copied.iter().map(|id| json!({ "id": id })).collect();
            assert_eq!(docs[0]["rests"], json!(expected), "{case}");
            assert_eq!(docs[0]["same"] == json!(true), same_claim, "{case}");
        }
    })
    .await;
}

/// catches: an edge written twice by a retry, and a belief that stays when its edge cannot
/// be written.
#[tokio::test]
async fn a_belief_and_its_edges_commit_together_or_not_at_all() {
    with_extensions(async |db| {
        let ctx = human("a");
        let edges = [gauge("t1", &[text("x")])];
        let assert_beside = async |act: &'static str| {
            let rival_db = db.clone();
            let store = RivalStore::new(
                db.other_store(),
                Moment::BeforeBatch,
                1,
                rival(move || {
                    let db = rival_db.clone();
                    async move { execute(&db, act).await }
                }),
            );
            writer(Ledger::new(store, None), &PROBE)
                .assert_with_edges(&ctx, draft(&ctx, "mine", &[]), &edges)
                .await
        };
        let id = assert_beside(
            "match $h isa ledger-head, has last-stamp $l; let $n = $l + PT0.001S;
             update $h has last-stamp == $n;",
        )
        .await
        .unwrap();
        assert_eq!(edges_of(db, &id).await.len(), 1);

        let before = db.counts().await;
        let err = assert_beside("match $t isa target, has target-ref \"t1\"; delete $t;")
            .await
            .unwrap_err();
        assert!(matches!(err, EpistemicError::Storage(_)), "{err:?}");
        assert_eq!(db.counts().await, before);
    })
    .await;
}

/// The stored scopes, by relation.
async fn scopes(db: &Db) -> Vec<Value> {
    let mut docs = db
        .read(
            "match $s isa edge-scope, has edge-relation $r, has in-recall $a,
               has in-anomaly-queue $q;
             fetch { \"relation\": $r, \"recall\": $a, \"queue\": $q };",
        )
        .await;
    docs.sort_by_key(|doc| doc["relation"].to_string());
    docs
}

/// The beliefs a default recall may return, found from the graph alone.
async fn recallable(db: &Db) -> Vec<String> {
    let docs = db
        .read(
            "match $b isa belief, has concept-id $id;
             not {
               $e links ($b); $e isa! $type; let $label = label($type);
               $s isa edge-scope, has edge-relation == $label, has in-recall false;
             };
             fetch { \"id\": $id };",
        )
        .await;
    let mut ids: Vec<String> = docs
        .iter()
        .map(|doc| doc["id"].as_str().unwrap().into())
        .collect();
    ids.sort();
    ids
}

/// catches: a scope that is lost with its extension, kept when its declaration changes,
/// written twice or by moving the head, and an edge of unknown kind taken as out of scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_graph_keeps_each_edge_scope_as_last_declared() {
    with_extensions(async |db| {
        let ctx = human("a");
        let probe = writer(db.ledger(), &PROBE);
        let gauged = edged(&probe, &ctx, Audience::Team, &[gauge("t1", &[text("x")])]).await;
        let marked = edged(&probe, &ctx, Audience::Team, &[mark("mark", "c1")]).await;
        db.seed_beliefs(&["bare"]).await;
        let sorted = |mut ids: Vec<&str>| {
            ids.sort();
            ids.into_iter().map(str::to_owned).collect::<Vec<_>>()
        };
        let everyone = sorted(vec![gauged.as_str(), marked.as_str(), "bare"]);
        let scope = |relation, recall, queue| {
            json!({ "relation": relation, "recall": recall, "queue": queue })
        };

        // No scope is stored yet, so every kind of edge is unknown.
        assert_eq!(recallable(db).await, everyone);

        let head: Option<DateTime> = db.head().await;
        let inits: Vec<_> = (0..4)
            .map(|_| {
                let ledger = Ledger::new(db.other_store(), None)
                    .with_belief_edges(registry(&[&PROBE, &OTHER]));
                tokio::spawn(async move { ledger.init().await })
            })
            .collect();
        for init in inits {
            init.await.unwrap().unwrap();
        }
        let declared = [
            scope("gauge", false, true),
            scope("mark", true, true),
            scope("other-mark", true, true),
        ];
        assert_eq!(scopes(db).await, declared);
        let recalled = sorted(vec![marked.as_str(), "bare"]);
        assert_eq!(recallable(db).await, recalled);

        db.ledger().init().await.unwrap();
        assert_eq!(scopes(db).await, declared, "without the extensions");

        let changed = db.ledger().with_belief_edges(registry(&[&GROUPED]));
        changed.init().await.unwrap();
        assert_eq!(
            scopes(db).await,
            [
                scope("gauge", true, false),
                scope("mark", true, true),
                scope("other-mark", true, true),
            ]
        );
        assert_eq!(recallable(db).await, everyone);
        assert_eq!(db.head().await, head);

        // An init with nothing to change writes nothing.
        let store = RivalStore::new(db.store.clone(), Moment::BeforeBatch, 0, rival(|| async {}));
        Ledger::new(store.clone(), None)
            .with_belief_edges(registry(&[&GROUPED]))
            .init()
            .await
            .unwrap();
        assert_eq!(store.batches(), 0);
    })
    .await;
}
