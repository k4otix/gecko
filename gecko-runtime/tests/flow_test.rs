//! Attack Flows in the sources, against live TypeDB (`localhost:1729`). Each test uses a
//! throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::attack::Attack;
use common::cyber::seeded;
use common::flows::{before_flows, flow};
use common::schema_of;
use common::sources::{id, loaded, object, removed};
use gecko_runtime::{
    Database, ErrorCode, MatchedKind, ReportOpts, ReportsOpts, SourceReport, SourceReportRow,
    Surface, Threat, ThreatOpts, Threats, ThreatsOpts,
};
use serde_json::{Value, json};

/// What a person reads of the source `acme`.
async fn report(db: &Database) -> SourceReport {
    let opts = ReportOpts {
        source: "acme".into(),
        ..ReportOpts::default()
    };
    let outcome = db.cyber_report(Surface::Http, opts).await;
    outcome.expect("a report").report
}

async fn reports(db: &Database, q: Option<&str>) -> Vec<SourceReportRow> {
    let opts = ReportsOpts {
        q: q.map(String::from),
        limit: None,
    };
    let outcome = db.cyber_reports(Surface::Http, opts).await;
    outcome.expect("sources").reports.reports
}

async fn threats(db: &Database, technique: &str, together: bool) -> Threats {
    let opts = ThreatsOpts {
        technique: Some(technique.into()),
        include_named_together: together,
        ..ThreatsOpts::default()
    };
    let outcome = db.cyber_threats(Surface::Http, opts).await;
    outcome.expect("threats").threats
}

async fn threat(db: &Database, id: &str) -> Threat {
    let opts = ThreatOpts {
        id: id.into(),
        ..ThreatOpts::default()
    };
    let outcome = db.cyber_threat(Surface::Http, opts).await;
    outcome.expect("a threat").threat
}

fn noted(notes: &[String], part: &str) -> bool {
    notes.iter().any(|note| note.contains(part))
}

/// [`flow`] with the scope `scope`.
fn scoped(attack: &Attack, scope: &str) -> Vec<Value> {
    let mut objects = flow(attack);
    objects[0]["scope"] = json!(scope);
    objects
}

/// catches: a source that an earlier version loaded, and that no one can remove.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_of_an_earlier_schema_can_be_removed() {
    let tool = [object("tool", 1, "A Tool")];
    let (db, _cleanup) = before_flows("gecko_flow_remove", &Attack::new(), "acme", &tool).await;
    assert!(!removed(&db, "acme").await);
    let left = db.intel_sources().await.expect("the sources");
    assert_eq!(left.sources, []);
}

/// catches: a refused removal that changes the schema all the same.
#[tokio::test(flavor = "multi_thread")]
async fn removing_nothing_changes_nothing() {
    let tool = [object("tool", 1, "A Tool")];
    let (db, _cleanup) = before_flows("gecko_flow_refused", &Attack::new(), "acme", &tool).await;
    let before = schema_of(db.name()).await;
    let refused = db.remove_intel("beta").await.expect_err("no such source");
    assert_eq!(refused.to_envelope().code, ErrorCode::NotFound);
    assert_eq!(schema_of(db.name()).await, before);
}

/// catches: a step shown as another object, as what names one, or in a statement; a step taken
/// for a use, or a technique of a step said to be only named.
#[tokio::test(flavor = "multi_thread")]
async fn a_report_points_to_the_flow_and_lists_no_step() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_flow_report", &attack.bundle()).await;
    loaded(&db, "acme", &flow(&attack)).await;

    let found = report(&db).await;
    let rows = found.reports.iter();
    let rows: Vec<_> = rows.map(|r| (&*r.kind, r.scope.as_deref())).collect();
    assert_eq!(rows, [("attack-flow", Some("campaign"))]);
    let named = found.techniques.iter();
    let named: Vec<_> = named
        .map(|t| (t.held.attack_id.as_deref(), t.in_flow, t.used_by.len()))
        .collect();
    let in_flow = |id| (Some(id), true, 0);
    let want = [in_flow("T1021"), in_flow("T1059.001"), in_flow("T1105")];
    assert_eq!(named, want);
    let other = found.other_techniques.iter();
    let other: Vec<_> = other.map(|t| (t.name.as_deref(), t.in_flow)).collect();
    assert_eq!(other, [(Some("AML.T0051.000"), true)]);
    let others: Vec<_> = found.others.iter().map(|o| &*o.kind).collect();
    assert_eq!(others, ["attack-asset"]);
    assert!(!noted(&found.notes, "only named"), "{:?}", found.notes);
    assert!(noted(&found.notes, "`flow`"), "{:?}", found.notes);
    assert!(!noted(&found.notes, "`statements`"), "{:?}", found.notes);
    let held = found.counts.held;
    let counts = (held.steps, held.step_statements, held.statements);
    assert_eq!(counts, (8, 1, 0));
    let text = serde_json::to_string(&found).expect("JSON");
    for kind in ["attack-action--", "attack-condition--", "attack-operator--"] {
        assert!(!text.contains(kind), "{kind} in {text}");
    }
}

/// catches: a flow that no one finds; an operator found as if `AND` were its name.
#[tokio::test(flavor = "multi_thread")]
async fn a_source_is_found_by_its_flow() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_flow_found", &attack.bundle()).await;
    loaded(&db, "acme", &flow(&attack)).await;
    let all = reports(&db, None).await;
    assert_eq!(all[0].titles, ["A Made-up Flow"]);
    assert_eq!(all[0].flow_scope.as_deref(), Some("campaign"));
    for (q, kind) in [
        ("made-up", MatchedKind::Title),
        ("fool the assistant", MatchedKind::Title),
        ("T1021", MatchedKind::AttackId),
    ] {
        let found = reports(&db, Some(q)).await;
        let found: Vec<_> = found.iter().map(|r| &r.matched).collect();
        let kinds = found.iter().map(|m| m.as_ref().map(|m| m.kind));
        assert_eq!(kinds.collect::<Vec<_>>(), [Some(kind)], "{q}");
    }
    assert_eq!(reports(&db, Some("and")).await, []);
}

/// catches: an actor said to use what only a step of its file's flow does.
#[tokio::test(flavor = "multi_thread")]
async fn a_flow_never_says_that_an_actor_uses_a_technique() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_flow_actor", &attack.bundle()).await;
    loaded(&db, "acme", &flow(&attack)).await;
    let actor = id("threat-actor", 1);
    let rows = async |together| {
        let found = threats(&db, "T1021", together).await.threats;
        let is_it = |t: &&gecko_runtime::ThreatRow| t.object.id == actor;
        found.iter().find(is_it).cloned()
    };
    assert_eq!(rows(false).await, None);
    let row = rows(true).await.expect("the actor, named together");
    assert_eq!(row.used, None);
    let together = row.named_together.iter();
    let together: Vec<_> = together.map(|n| (&*n.id, n.scope.as_deref())).collect();
    let whole = id("attack-flow", 1);
    assert_eq!(together, [(&*whole, Some("campaign"))]);

    let found = threat(&db, &actor).await;
    assert_eq!(found.techniques, []);
    let named = &found.reports[0];
    let named = (&*named.id, &*named.kind, named.scope.as_deref());
    assert_eq!(named, (&*whole, "attack-flow", Some("campaign")));

    let tool = threat(&db, &id("tool", 1)).await;
    assert!(noted(&tool.notes, "1 statement that"), "{:?}", tool.notes);
    assert!(noted(&tool.notes, "`flow`"), "{:?}", tool.notes);
    assert!(!noted(&tool.notes, "`report`"), "{:?}", tool.notes);
}

/// catches: a plan, or a tree of what could happen, read as an account of an incident.
#[tokio::test(flavor = "multi_thread")]
async fn a_plan_is_no_account_of_what_happened() {
    let attack = Attack::new();
    let (db, _cleanup) = seeded("gecko_flow_plan", &attack.bundle()).await;
    for (scope, is_plan) in [
        ("emulation-plan", true),
        ("attack-tree", true),
        ("campaign", false),
    ] {
        loaded(&db, "acme", &scoped(&attack, scope)).await;
        let notes = report(&db).await.notes;
        assert_eq!(
            noted(&notes, "not an account"),
            is_plan,
            "{scope}: {notes:?}"
        );
    }
}

/// catches: a read that asks an earlier version's database for what only a flow has.
#[tokio::test(flavor = "multi_thread")]
async fn the_other_reads_answer_on_the_earlier_schema() {
    let attack = Attack::new();
    let tool = [object("tool", 1, "A Tool")];
    let (db, _cleanup) = before_flows("gecko_flow_before", &attack, "acme", &tool).await;
    assert_eq!(report(&db).await.software.len(), 1);
    assert_eq!(reports(&db, Some("a tool")).await.len(), 1);
    assert_eq!(threats(&db, "T1021", true).await.total, 1);
    assert_eq!(threat(&db, &id("tool", 1)).await.techniques, []);
}
