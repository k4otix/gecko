//! Histories of the earlier memory, written by query, exported, imported and compared: what
//! each actor believes, by each database's own reads, at every instant something changes.

use std::collections::{BTreeMap, BTreeSet};
use std::slice::from_ref;

use gecko_extension_api::ledger::{ActorClass, EndRequest};
use gecko_extension_api::{DateTime, EpistemicError, MemId};
use gecko_ledger_import::{Error, Export, Source, Verification, file, import, verify};
use serde_json::json;

mod common;
use common::old::{Belief, Edge, Mode, belief};
use common::{Db, at, manual, tool, with_databases};

const ACTORS: [&str; 4] = ["ann", "bob", "bot", "nobody"];

/// The export of `old`, through its file.
async fn exported(old: &Db) -> Export {
    let mut file = Vec::new();
    file::write(&old.export().await, &mut file).unwrap();
    file::read(&file[..]).unwrap()
}

/// Every instant at which something changes in `old`, by its validity rows.
async fn instants(old: &Db) -> Vec<DateTime> {
    let mut instants = BTreeSet::new();
    for end in ["valid-from", "valid-to", "recorded-from", "recorded-to"] {
        let query = format!("match $x isa belief-validity, has {end} $t; fetch {{ \"t\": $t }};");
        for doc in old.read(&query).await {
            instants.insert(at(&format!("{}Z", doc["t"].as_str().unwrap())));
        }
    }
    instants.into_iter().collect()
}

/// Asserts that each actor believes the same in both databases at every pair of instants, and
/// returns how many beliefs that compared.
async fn assert_believed_alike(old: &Db, new: &Db) -> usize {
    let is = new.ledger();
    let instants = instants(old).await;
    let ids = |ids: Vec<MemId>| ids.into_iter().map(|id| id.0).collect::<BTreeSet<_>>();
    let mut compared = 0;
    for actor in ACTORS {
        let ctx = manual(actor);
        for &t in &instants {
            let before = ids(old.believed(actor, t, None).await);
            let after = ids(is.believed_at(&ctx, t).await.unwrap());
            assert_eq!(after, before, "{actor} at {t}");
            compared += before.len();
            for &c in &instants {
                let before = ids(old.believed(actor, t, Some(c)).await);
                let after = ids(is.believed_as_of(&ctx, t, c).await.unwrap());
                assert_eq!(after, before, "{actor} at {t} as recorded by {c}");
                compared += before.len();
            }
        }
    }
    compared
}

async fn verified(old: &Db, new: &Db, points: usize) -> Verification {
    let (snapshot, schema) = old.source().await;
    let source = Source {
        snapshot: &*snapshot,
        schema: &schema,
    };
    let now = at("2026-12-01T00:00:00Z");
    verify(source, new.store.clone(), now, points)
        .await
        .unwrap()
}

/// Every kind of row the earlier memory records, by three actors. Returns the items by name.
async fn write_history(old: &Db) -> BTreeMap<&'static str, MemId> {
    let mut ids = BTreeMap::new();
    let (ann, bot, bob) = (manual("ann"), tool("bot"), manual("bob"));
    let (event, ingest) = ("2026-01-05T06:07:08.123456789Z", "2026-01-06T00:00:00Z");
    let seen = old.observe(&ann, "seen", event, ingest).await;
    let log = old.observe(&bot, "a log", event, ingest).await;
    let team = |text| Belief {
        visibility: Some("team"),
        ..belief(text)
    };

    // Each method, tier and visibility, with and without a window.
    let private = old
        .assert_belief(&ann, belief("private"), from_ref(&seen), "human-assertion")
        .await;
    let axiom = Belief {
        tier: Some("axiom"),
        ..team("axiom")
    };
    let axiom = old
        .assert_belief(&ann, axiom, from_ref(&seen), "human-assertion")
        .await;
    let dated = Belief {
        confidence: Some(0.1 + 0.2),
        from: Some(at("2026-02-01T00:00:00Z")),
        to: Some(at("2026-06-01T00:00:00Z")),
        ..team("dated")
    };
    let evidence = [log.clone()];
    let dated = old
        .assert_belief(&bot, dated, &evidence, "external-tool")
        .await;
    let shared = Belief {
        confidence: Some(0.7),
        visibility: Some("shared"),
        ..belief("shared")
    };
    let evidence = [dated.clone(), log.clone()];
    let shared = old
        .assert_belief(&bot, shared, &evidence, "llm-synthesis")
        .await;
    let mut proven = Vec::new();
    for method in [
        "type-join",
        "cardinality",
        "functional-dependency",
        "type-db-function",
    ] {
        let new = team(method);
        proven.push(old.assert_belief(&bot, new, from_ref(&log), method).await);
    }

    // What rests on what, a pair declared twice, and a mark that follows a correction.
    let assumed = [dated.clone(), axiom.clone(), log.clone()];
    assert!(old.rests_on(&bot, &shared, &assumed).await);
    assert!(old.rests_on(&bob, &shared, from_ref(&axiom)).await);
    let corrected = old
        .supersede(
            &bot,
            &shared,
            belief("shared, corrected"),
            "typo",
            Mode::SameClaim,
        )
        .await
        .unwrap();
    // A world change, and one of its successor that takes effect in the future.
    let later = |text, from| Belief {
        from: Some(at(from)),
        ..belief(text)
    };
    let changed = old
        .supersede(
            &tool("bot"),
            &dated,
            later("dated, changed", "2026-04-01T00:00:00Z"),
            "moved",
            Mode::WorldChange,
        )
        .await
        .unwrap();
    let future = old
        .supersede(
            &bob,
            &changed,
            later("to come", "2030-01-01T00:00:00Z"),
            "planned",
            Mode::WorldChange,
        )
        .await
        .unwrap();

    // Retractions, of a belief others rest on too.
    assert!(old.retract(&ann, &axiom, Some("no longer sure")).await);
    assert!(old.retract(&bot, &proven[0], None).await);

    old.contest(
        &bob,
        &[corrected.clone(), proven[1].clone(), future.clone()],
    )
    .await;
    old.confirmed_prediction(&bot, &proven[2], 0.8).await;

    // A belief derived from what its run recalled.
    let recalling = tool("bot");
    // The belief it asked for, and three that share no word with the question.
    let surfaced = [
        (&corrected, 0.471_404_522_657_394_4),
        (&proven[1], 0.0),
        (&proven[2], 0.0),
        (&proven[3], 0.0),
    ];
    let retrieval = old.recall(&recalling, &surfaced).await;
    let evidence = [corrected.clone()];
    let recalled = old
        .assert_recalling(
            &recalling,
            team("recalled"),
            &evidence,
            "llm-synthesis",
            &retrieval,
        )
        .await;

    // A claim and a verdict, and a promotion that carries the claim's edge.
    let covers = [Edge::Detects {
        logic: "rules/a",
        technique: "T1059",
    }];
    let claim = old
        .claim(
            &bot,
            team("covers"),
            from_ref(&log),
            "llm-synthesis",
            &covers,
        )
        .await;
    let judged = [Edge::Disposes {
        logic: "rules/a",
        verdict: "false-positive",
    }];
    old.claim(
        &ann,
        team("noise"),
        from_ref(&seen),
        "human-assertion",
        &judged,
    )
    .await;
    let promoted = old
        .promote(
            &ann,
            &claim,
            belief("covers, reviewed"),
            "reviewed",
            from_ref(&seen),
            &covers,
        )
        .await;
    ids.extend([
        ("seen", seen),
        ("log", log),
        ("private", private),
        ("axiom", axiom),
        ("dated", dated),
        ("shared", shared),
        ("corrected", corrected),
        ("changed", changed),
        ("future", future),
        ("recalled", recalled),
        ("claim", claim),
        ("promoted", promoted),
    ]);
    ids
}

/// catches: any kind of row lost, bent or dated otherwise on its way from the old database to
/// the new reads; an old database written to.
#[tokio::test(flavor = "multi_thread")]
async fn everything_the_old_memory_records_is_believed_alike_after_an_import() {
    with_databases(async |old, new| {
        let ids = write_history(old).await;
        let export = exported(old).await;
        let report = import(&*new.store, &export).await.unwrap();

        let compared = assert_believed_alike(old, new).await;
        assert!(compared > 100, "the comparison is of something: {compared}");
        let found = verified(old, new, 100).await;
        assert_eq!(found.differences, []);
        assert!(found.actors.len() == 4 && found.points.len() > 20, "{found}");
        assert_eq!(old.export().await, export, "the old database is as it was");

        // Every id and run, and nothing else.
        let query = "match { $x isa belief, has concept-id $id; }
                 or { $x isa episode, has concept-id $id; }
                 or { $x isa anomaly, has concept-id $id; } or { $x isa doc-run, has run-id $id; };
             not { $x isa retrieval-event; }; fetch { \"id\": $id };";
        let imported = new.read(&query.replace("not { $x isa retrieval-event; };", "")).await;
        assert_eq!(imported, old.read(query).await);
        let tally = |kind: &str| {
            let tally = &report.kinds[kind];
            (tally.read, tally.written, tally.dropped.values().sum::<u64>())
        };
        for (kind, written, pattern) in [
            ("supersession", 4, "$x isa ending, has reason $r;"),
            ("contradiction", 1, "$x isa contradiction;"),
            ("derivation", 12, "$x isa derivation;"),
            ("technique-detection", 2, "$x isa technique-detection;"),
            ("alert-disposition", 1, "$x isa alert-disposition;"),
        ] {
            assert_eq!(tally(kind).1, written, "{kind}: {report}");
            // The retraction with a reason is an ending with one too.
            let more = usize::from(kind == "supersession");
            assert_eq!(new.count(pattern).await, written as usize + more, "{kind}");
        }
        for kind in ["retrieval-event", "surfaced", "informs-synthesis", "prediction-resolution"] {
            let (read, written, dropped) = tally(kind);
            assert!(read > 0 && written == 0 && dropped == read, "{kind}: {report}");
        }

        // The contents that no read above compares.
        let row = |name: &str| {
            format!("match $b isa memory-item, has concept-id \"{}\";", ids[name])
        };
        let dated = new
            .read(&format!(
                "{} $b isa belief, has method $m, has confidence $c, has title $t;
                 $l isa source-link, links (memory: $b, origin: $r), has origin-kind $k;
                 $r isa doc-run, has actor-class $class, has run-actor $a;
                 fetch {{ \"m\": $m, \"c\": $c, \"t\": $t, \"k\": $k, \"class\": $class, \"a\": $a }};",
                row("dated")
            ))
            .await;
        let expected = json!({
            "m": "external-tool", "c": 0.1 + 0.2, "t": "dated", "k": "tool", "class": "agent",
            "a": "bot",
        });
        assert_eq!(dated, [expected]);
        let episode = new
            .read(&format!(
                "{} $b isa episode, has event-time $e, has title $t; fetch {{ \"e\": $e, \"t\": $t }};",
                row("log")
            ))
            .await;
        assert_eq!(episode, [json!({ "e": "2026-01-05T06:07:08.123456789", "t": "a log" })]);
        let endings = new
            .read(
                "match $e isa ending, links (ended: $b, successor: $s, run: $r);
                   $b has title $b1; $s has title $s1; $r has run-actor $a;
                 fetch { \"ended\": $b1, \"by\": $s1, \"actor\": $a, \"reason\": $e.reason,
                         \"same\": $e.same-claim };",
            )
            .await;
        assert_eq!(
            endings,
            [
                json!({ "ended": "covers", "by": "covers, reviewed", "actor": "ann",
                        "reason": "reviewed", "same": null }),
                json!({ "ended": "dated, changed", "by": "to come", "actor": "bob",
                        "reason": "planned", "same": null }),
                json!({ "ended": "dated", "by": "dated, changed", "actor": "bot",
                        "reason": "moved", "same": null }),
                json!({ "ended": "shared", "by": "shared, corrected", "actor": "bot",
                        "reason": "typo", "same": true }),
            ]
        );
        let resting = new
            .read(
                "match $e isa rests-on, links (resting: $b, assumption: $s, run: $r);
                   $b has title $b1; $s has title $s1; $r has run-actor $a;
                 fetch { \"resting\": $b1, \"on\": $s1, \"actor\": $a };",
            )
            .await;
        let rests = |belief: &str, on: &str| json!({ "resting": belief, "on": on, "actor": "bot" });
        assert_eq!(
            resting,
            [
                rests("shared", "a log"),
                rests("shared, corrected", "a log"),
                rests("shared", "axiom"),
                rests("shared, corrected", "axiom"),
                rests("shared", "dated"),
                rests("shared, corrected", "dated"),
            ]
        );
    })
    .await;
}

/// catches: an import that leaves the head where a new write would repeat a stamp, or beliefs
/// that the ledger's own writes cannot go on from.
#[tokio::test(flavor = "multi_thread")]
async fn the_ledger_goes_on_from_an_import() {
    with_databases(async |old, new| {
        let ids = write_history(old).await;
        import(&*new.store, &exported(old).await).await.unwrap();
        let greatest = new
            .read(
                "match { $x has created-at $c; } or { $x isa ledger-head, has last-stamp $c; };
                 sort $c desc; limit 1; fetch { \"c\": $c };",
            )
            .await;
        let head = new.read("match $x isa ledger-head, has last-stamp $c; fetch { \"c\": $c };");
        assert_eq!(head.await, greatest);

        let ann = manual("ann").with_class(ActorClass::Human);
        let end = |name: &str| EndRequest {
            id: ids[name].clone(),
            successor: None,
            effective_at: None,
            same_claim: false,
            reason: None,
            max_tier: None,
        };
        let ended = new.ledger().end(&ann, end("private")).await.unwrap();
        new.ledger()
            .withdraw(&ann, ended.edge.as_str(), None)
            .await
            .unwrap();
        match new.ledger().end(&ann, end("axiom")).await {
            Err(EpistemicError::Refused {
                ended: Some(ended), ..
            }) => {
                assert_eq!(ended.id, ids["axiom"]);
            }
            other => panic!("it ended when it was retracted: {other:?}"),
        }
    })
    .await;
}

/// catches: a missing concept that fails as an unnamed count, or an import that writes some of
/// its rows before it stops.
#[tokio::test(flavor = "multi_thread")]
async fn a_missing_player_stops_the_import_and_is_named() {
    with_databases(async |old, new| {
        write_history(old).await;
        let export = exported(old).await;
        new.write("match $x isa attack-pattern; delete $x;").await;
        match import(&*new.store, &export).await {
            Err(Error::MissingPlayers(missing)) => {
                let [missing] = &missing[..] else {
                    panic!("one node, named once: {missing:?}");
                };
                for part in ["attack-pattern", "attack/T1059", "technique-detection"] {
                    assert!(missing.contains(part), "{part}: {missing}");
                }
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(new.count("$x isa memory-item;").await, 0);
        assert_eq!(new.count("$x isa agent;").await, 0);
    })
    .await;
}

/// catches: an import over another's memory, a second import of the same file, or one into a
/// database with no ledger or no head.
#[tokio::test(flavor = "multi_thread")]
async fn a_target_that_is_not_an_empty_ledger_is_refused() {
    with_databases(async |old, new| {
        let (event, ingest) = ("2026-01-05T00:00:00Z", "2026-01-06T00:00:00Z");
        old.observe(&manual("ann"), "seen", event, ingest).await;
        let export = exported(old).await;
        let refused = async |target: &Db, why: &str| match import(&*target.store, &export).await {
            Err(Error::Target(message)) => assert!(message.contains(why), "{why}: {message}"),
            other => panic!("{why}: {other:?}"),
        };
        refused(old, "schema").await;
        import(&*new.store, &export).await.unwrap();
        refused(new, "already holds memory").await;
        assert_eq!(new.count("$x isa episode;").await, 1);
        new.write("match $x isa ledger-head; delete $x;").await;
        refused(new, "not initialised").await;
    })
    .await;
}

/// catches: a comparison that passes over a difference, or gives it no cause.
#[tokio::test(flavor = "multi_thread")]
async fn a_comparison_names_each_difference_and_its_cause() {
    with_databases(async |old, new| {
        let ids = write_history(old).await;
        import(&*new.store, &exported(old).await).await.unwrap();
        let of = |name: &str| format!("$b isa belief, has concept-id \"{}\";", ids[name]);
        // The new database loses an ending, a visibility and a belief's window.
        for change in [
            format!("match {} $e isa ending, links (ended: $b); delete $e;", of("axiom")),
            format!(
                "match {} $o isa ownership, links (owned: $b); update $o has visibility \"private\";",
                of("recalled")
            ),
            format!("match {} insert $b has valid-to 2026-05-01T00:00:00;", of("private")),
            // Later than every instant compared, so no read shows it.
            format!("match {} insert $b has valid-to 2031-01-01T00:00:00;", of("future")),
        ] {
            new.write(&change).await;
        }
        // The old one gains a belief after the export.
        let evidence = [ids["seen"].clone()];
        let late = old
            .assert_belief(&manual("ann"), belief("late"), &evidence, "human-assertion")
            .await;
        // With no instant but now, only what is recorded shows some of them.
        for points in [100, 0] {
            let found = verified(old, new, points).await;
            let causes: BTreeMap<&str, &str> = found
                .differences
                .iter()
                .map(|d| (&*d.belief, &*d.cause))
                .collect();
            assert_eq!(causes.len(), 5, "{found}");
            for (id, cause) in [
                (&ids["axiom"], "ending: recorded at"),
                (&ids["recalled"], "visibility: team in the old database, private in the new"),
                (&ids["private"], "window:"),
                (&ids["future"], "window:"),
                (&late, "in the old database alone"),
            ] {
                assert!(causes[id.as_str()].contains(cause), "{cause}: {found}");
            }
            let unseen = found.differences.iter().filter(|d| d.seen.is_empty());
            let unseen: Vec<&str> = unseen.map(|d| &*d.belief).collect();
            assert_eq!(unseen, [ids["future"].as_str()], "{found}");
        }
    })
    .await;
}

/// catches: an interplay of operations that no hand-written history has.
#[tokio::test(flavor = "multi_thread")]
async fn a_random_history_is_believed_alike_after_an_import() {
    for seed in [1, 2] {
        with_databases(async |old, new| {
            write_random_history(old, seed).await;
            import(&*new.store, &exported(old).await).await.unwrap();
            let compared = assert_believed_alike(old, new).await;
            assert!(compared > 100, "seed {seed}: {compared}");
            let found = verified(old, new, 5).await;
            assert_eq!(found.differences, [], "seed {seed}");
        })
        .await;
    }
}

/// Sixty random operations. One whose guard does not hold leaves the history as it was.
async fn write_random_history(old: &Db, seed: u64) {
    let mut state = seed;
    // SplitMix64.
    let mut random = move |n: usize| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        usize::try_from((z ^ (z >> 31)) % n as u64).unwrap()
    };
    let mut beliefs: Vec<MemId> = Vec::new();
    let mut episodes = BTreeMap::new();
    for actor in ["ann", "bob", "bot"] {
        let (event, ingest) = ("2026-01-05T00:00:00Z", "2026-01-06T00:00:00Z");
        let episode = old.observe(&manual(actor), "seen", event, ingest).await;
        episodes.insert(actor, episode);
    }
    let mut done = [0; 5];
    for n in 0..60 {
        let actor = ["ann", "bob", "bot"][random(3)];
        let ctx = if random(2) == 0 {
            manual(actor)
        } else {
            tool(actor)
        };
        let month = |n: usize| at(&format!("2026-{:02}-01T00:00:00Z", n + 1));
        let from = (random(2) == 0).then(|| random(8));
        let op = if beliefs.len() < 5 { 0 } else { random(5) };
        // A successor keeps the audience of what it replaces.
        let audiences = ["private", "team", "shared"];
        let visibility = (op == 0).then(|| audiences[random(3)]);
        let text = format!("belief {n}");
        let new = Belief {
            visibility,
            from: from.map(month),
            to: (random(3) == 0).then(|| month(from.unwrap_or(3) + 1 + random(3))),
            ..belief(&text)
        };
        let any = |n: usize| -> MemId { beliefs[n % beliefs.len()].clone() };
        let kept = match op {
            0 => {
                let method = ["human-assertion", "external-tool", "llm-synthesis"][random(3)];
                let evidence = [episodes[actor].clone()];
                // A window that ends before it starts is no write.
                let start = new.from.unwrap_or(ctx.occurred_at);
                if new.to.is_some_and(|to| to <= start) {
                    false
                } else {
                    let id = old.assert_belief(&ctx, new, &evidence, method).await;
                    beliefs.push(id);
                    true
                }
            }
            1 | 2 => {
                let mode = [Mode::WorldChange, Mode::Correction][op - 1];
                let ended = any(random(100));
                let superseded = old.supersede(&ctx, &ended, new, "revised", mode).await;
                superseded.map(|id| beliefs.insert(0, id)).is_some()
            }
            3 => old.retract(&ctx, &any(random(100)), None).await,
            _ => {
                let assumed = [any(random(100))];
                old.rests_on(&ctx, &any(random(100)), &assumed).await
            }
        };
        done[op] += usize::from(kept);
    }
    assert!(
        done.iter().all(|n| *n > 0),
        "each operation took place: {done:?}"
    );
}
