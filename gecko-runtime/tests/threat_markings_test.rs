//! Who reads a restricted intelligence source, and that nobody else learns what it says,
//! against live TypeDB (`localhost:1729`). Each test uses a throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::attack::Attack;
use common::cyber::{seeded, sync};
use common::sources::{id, loaded, marked, named, object, repeated, report, states, theirs};
use gecko_runtime::config::{ExtSel, IntelConfig};
use gecko_runtime::{Database, GeckoConfig, RunOpts, Surface, ThreatOpts, ThreatsOpts};
use serde_json::{Value, json};

/// What only the restricted sources say.
const SECRET: &str = "a secret";

/// The first shared STIX id, of an actor that `open` has too.
fn open_actor() -> String {
    id("intrusion-set", 1)
}

fn attack_id(attack: &Attack, id: &str) -> String {
    attack.id(id).as_str().expect("an id").to_string()
}

/// What everyone may read: two actors, which use a technique and a tool, and a report.
async fn load_open(db: &Database, attack: &Attack) {
    let actor = json!(open_actor());
    let objects = [
        marked(object("intrusion-set", 1, "Open Actor"), "tlp:amber"),
        named(theirs("intrusion-set", 2, "G9002"), "Open Other"),
        object("malware", 3, "Open Tool"),
        states(4, &actor, "uses", &attack.id("T1059.001")),
        states(5, &actor, "uses", &json!(id("malware", 3))),
        states(6, &json!(id("malware", 3)), "uses", &attack.id("T1105")),
        report(7, &[&open_actor(), &attack_id(attack, "T1021")]),
    ];
    loaded(db, "open", &objects).await;
}

/// The objects of a source that says something of everything `open` and ATT&CK have: `n` keeps
/// its ids apart from another's.
fn secret(attack: &Attack, n: usize, label: &str) -> Vec<Value> {
    let (actor, group) = (json!(open_actor()), attack.id("G0016"));
    let own = |kind: &str, i: usize| json!(id(kind, n + i));
    // Joins the two actors of `open`, which share nothing without it.
    let mut joins = named(theirs("intrusion-set", 1, "G9002"), "A Secret Name");
    joins["description"] = json!(SECRET);
    let mut known = named(repeated(attack, "G0016"), "Secret Bear");
    known["description"] = json!(SECRET);
    let mut uses = states(n + 1, &group, "uses", &attack.id("T1105"));
    uses["description"] = json!(SECRET);
    let mut again = states(n + 2, &actor, "uses", &attack.id("T1059.001"));
    again["description"] = json!(SECRET);
    let names = [
        attack_id(attack, "G0016"),
        open_actor(),
        attack_id(attack, "T1059"),
        attack_id(attack, "T1059.001"),
        id("attack-pattern", n + 3),
    ];
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    vec![
        joins,
        known,
        uses,
        again,
        marked(object("threat-actor", n, "Secret Actor"), label),
        states(
            n + 4,
            &own("threat-actor", 0),
            "uses",
            &attack.id("T1059.001"),
        ),
        object("campaign", n, "Secret Campaign"),
        states(n + 5, &own("campaign", 0), "attributed-to", &group),
        states(n + 6, &own("campaign", 0), "attributed-to", &actor),
        states(n + 7, &own("campaign", 0), "uses", &attack.id("T1021")),
        object("tool", n, "Secret Tool"),
        states(n + 8, &group, "uses", &own("tool", 0)),
        states(n + 9, &actor, "uses", &own("tool", 0)),
        states(n + 10, &own("tool", 0), "uses", &attack.id("T1053.005")),
        named(theirs("attack-pattern", n + 3, "T9999"), "Secret Technique"),
        states(n + 11, &group, "uses", &own("attack-pattern", 3)),
        states(n + 12, &group, "targets", &actor),
        named(report(n + 13, &names), "Secret Report"),
    ]
}

/// ATT&CK and `open`, and with `restricted` one source of each restricted marking.
async fn database(prefix: &str, restricted: bool) -> (Database, common::Cleanup) {
    let attack = Attack::new();
    let (db, cleanup) = seeded(prefix, &attack.bundle()).await;
    if restricted {
        for (n, name, label) in [
            (100, "red", "tlp:red"),
            (200, "strict", "tlp:amber+strict"),
            (300, "odd", "tlp:mauve"),
        ] {
            loaded(&db, name, &secret(&attack, n, label)).await;
        }
    }
    load_open(&db, &attack).await;
    (db, cleanup)
}

/// `db` for a runtime whose owner lets agents read restricted sources.
fn allowing(db: &Database) -> Database {
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: vec!["cyber".into()],
        },
        intel: IntelConfig {
            agents_read_restricted: true,
        },
        ..GeckoConfig::default()
    };
    common::runtime_of(cfg).database(db.name())
}

/// The questions of `threats`: by a name that `open`, ATT&CK or a restricted source has, and by
/// techniques, with and without what is only named together with them.
fn searches() -> Vec<ThreatsOpts> {
    let names = ["open", "secret", "cozy", "--", "9002"];
    let mut all: Vec<ThreatsOpts> = names
        .map(|q| ThreatsOpts {
            q: Some(q.into()),
            ..ThreatsOpts::default()
        })
        .into();
    for technique in ["T1059", "T1059.001", "T1021", "T1105", "T1053.005"] {
        for include_named_together in [false, true] {
            all.push(ThreatsOpts {
                technique: Some(technique.into()),
                include_named_together,
                ..ThreatsOpts::default()
            });
        }
    }
    all
}

fn all_of(id: &str) -> ThreatOpts {
    ThreatOpts {
        id: id.into(),
        include_software_techniques: true,
        include_named_together: true,
        ..ThreatOpts::default()
    }
}

/// The reply without what differs between two databases: their names and when each was loaded.
fn comparable(reply: impl serde::Serialize) -> Value {
    let mut reply = serde_json::to_value(reply).expect("JSON");
    reply["database"] = Value::Null;
    for source in reply["sources"].as_array_mut().expect("sources") {
        if let Some(source) = source.as_object_mut() {
            source.remove("imported_at");
        }
    }
    reply
}

/// catches: any trace of a withheld source: a name, an order, a count, a note, two of an open
/// source's groups made one, or an error that differs.
#[tokio::test(flavor = "multi_thread")]
async fn an_agent_sees_a_database_without_its_restricted_sources() {
    let (without, _without) = database("gecko_markings_without", false).await;
    let (with, _with) = database("gecko_markings_with", true).await;
    let withheld = |reply: &mut Value| reply["withheld_sources"].take();
    for opts in searches() {
        let ask = async |db: &Database| {
            let found = db.cyber_threats(Surface::Mcp, opts.clone()).await;
            comparable(found.expect("threats"))
        };
        let (mut one, mut other) = (ask(&without).await, ask(&with).await);
        assert_eq!(
            (withheld(&mut one), withheld(&mut other)),
            (json!(0), json!(3))
        );
        assert_eq!(one, other, "{opts:?}");
    }
    for id in ["G0016", &open_actor(), "G9002", "C0030", "S0154"] {
        let ask = async |db: &Database| {
            let found = db.cyber_threat(Surface::Mcp, all_of(id)).await;
            comparable(found.expect(id))
        };
        let (mut one, mut other) = (ask(&without).await, ask(&with).await);
        assert_eq!(
            (withheld(&mut one), withheld(&mut other)),
            (json!(0), json!(3))
        );
        assert_eq!(one, other, "{id}");
    }

    let hidden = [
        id("threat-actor", 100),
        format!("red:{}", id("threat-actor", 100)),
        format!("red:{}", attack_id(&Attack::new(), "G0016")),
    ];
    for id in &hidden {
        let ask = async |db: &Database, id: &str| {
            let refused = db.cyber_threat(Surface::Mcp, all_of(id)).await;
            let refused = refused.expect_err("withheld").to_envelope();
            serde_json::to_string(&refused)
                .expect("JSON")
                .replace(id, "")
        };
        assert_eq!(ask(&with, id).await, ask(&without, id).await);
        assert_eq!(ask(&with, id).await, ask(&with, "nobody--1").await);
    }
}

/// catches: a person refused, a quote without its marking, or a setting that does nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_person_or_an_allowed_agent_sees_them_marked() {
    let (db, _cleanup) = database("gecko_markings_person", true).await;
    let allowed = allowing(&db);
    for (db, surface) in [
        (&db, Surface::Http),
        (&db, Surface::Cli),
        (&allowed, Surface::Mcp),
    ] {
        let found = db.cyber_threat(surface, all_of("G0016")).await;
        let found = found.expect("a threat").threat;
        assert_eq!(found.withheld_sources, 0);
        let red = found.sources.iter().find(|s| s.source.id == "intel/red");
        let red = serde_json::to_value(red.expect("red")).expect("JSON");
        assert_eq!(
            (&red["marking"], &red["says"]["quote"]),
            (&json!("red"), &json!(SECRET))
        );
        let by_name = ThreatsOpts {
            q: Some("secret bear".into()),
            ..ThreatsOpts::default()
        };
        let found = db.cyber_threats(surface, by_name).await.expect("threats");
        assert_eq!(
            (found.threats.total, found.threats.withheld_sources),
            (1, 0)
        );
    }
}

/// catches: the class of a run, or the owner's setting, that does not reach a playbook's reads.
#[tokio::test(flavor = "multi_thread")]
async fn a_playbook_reads_as_who_runs_it() {
    let (db, _cleanup) = database("gecko_markings_playbook", true).await;
    let playbook = "---\ntype: playbook\ntitle: Read\nengine: quickjs\n\
                    scopes: [cyber-gecko:threats, cyber-gecko:threat]\n---\n```javascript\n\
                    const ask = (f, a) => gecko.callExtension(\"cyber-gecko\", f, a).withheld_sources;\n\
                    ([ask(\"threats\", { q: \"secret\" }), ask(\"threat\", { id: \"G0016\" })])\n```\n";
    sync(&db, &[("read.md", playbook.to_string())])
        .await
        .expect("sync");
    let allowed = allowing(&db);
    for (db, opts, withheld) in [
        (&db, RunOpts::http(false), 3),
        (&db, RunOpts::cli(false), 3),
        (&db, RunOpts::mcp(), 3),
        (&db, RunOpts::http(true), 0),
        (&allowed, RunOpts::mcp(), 0),
    ] {
        let class = opts.class();
        let run = db.run_playbook("read", opts).await.expect("run");
        let output = &run.execution.output;
        assert_eq!(
            output,
            &json!([withheld, withheld]),
            "{class:?} {:?}",
            run.execution
        );
    }
}

/// catches: a marking remembered from an earlier import.
#[tokio::test(flavor = "multi_thread")]
async fn a_stricter_import_is_withheld_at_once() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_markings_stricter", &attack.bundle()).await;
    for (label, total, withheld) in [("tlp:amber", 1, 0), ("tlp:red", 0, 1), ("tlp:green", 1, 0)] {
        let actor = marked(object("intrusion-set", 1, "Newcomer"), label);
        loaded(&db, "acme", &[actor]).await;
        let by_name = ThreatsOpts {
            q: Some("newcomer".into()),
            ..ThreatsOpts::default()
        };
        let found = db.cyber_threats(Surface::Mcp, by_name).await;
        let found = found.expect("threats").threats;
        assert_eq!(
            (found.total, found.withheld_sources),
            (total, withheld),
            "{label}"
        );
    }
}
