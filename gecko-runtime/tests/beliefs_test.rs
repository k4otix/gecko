//! The belief read views over a live TypeDB: one not-found, "view as", and a
//! missing database.

mod common;

use common::*;
use gecko_runtime::{Database, ErrorEnvelope, ProvenanceOpts, Tier};

async fn private_belief(db: &Database, actor: &str) -> String {
    assert(&person(db, actor), &format!("{actor}'s view"), &[]).await
}

#[tokio::test(flavor = "multi_thread")]
async fn not_found_is_identical_across_views() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_beliefs_nf").await;
    let hidden = private_belief(&db, "alice").await;
    let episode = observe(&person(&db, "alice"), "seen").await;
    let bob = as_actor(&db, "bob");

    let mut shapes = Vec::new();
    for id in ["mem/bel/01NOTHINGHERE0000000000000", &hidden, &episode] {
        let card = bob.belief_card(id).await.unwrap_err().to_envelope();
        let prov = bob
            .provenance(ProvenanceOpts {
                id: id.to_string(),
                max_depth: None,
                max_nodes: None,
            })
            .await
            .unwrap_err()
            .to_envelope();
        let blast = bob
            .blast_radius_preview(id)
            .await
            .unwrap_err()
            .to_envelope();
        shapes.extend([shape(card, id), shape(prov, id), shape(blast, id)]);
    }
    assert!(shapes.iter().all(|s| s == &shapes[0]), "{shapes:#?}");
    assert!(
        shapes[0].contains("belief `<id>` not found"),
        "{}",
        shapes[0]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn view_as_reads_another_actors_scope() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_beliefs_viewas").await;
    let private = private_belief(&db, "alice").await;

    let alice = as_actor(&db, "alice");
    let listed = alice.belief_list(Default::default()).await.expect("list");
    assert_eq!(listed.actor, "alice");
    assert!(listed.page.beliefs.iter().any(|b| b.row.id == private));
    assert_eq!(
        alice
            .belief_card(&private)
            .await
            .expect("card")
            .card
            .row
            .row
            .id,
        private
    );

    let bob = as_actor(&db, "bob");
    let listed = bob.belief_list(Default::default()).await.expect("list");
    assert!(!listed.page.beliefs.iter().any(|b| b.row.id == private));
    assert!(bob.belief_card(&private).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_database_answers_as_query_does() {
    let name = unique("gecko_beliefs_missing");
    let _cleanup = Cleanup(name.clone());
    let db = runtime(None).database(&name);
    let queried = db
        .query("match $x isa entity;", gecko_runtime::QueryOpts::default())
        .await
        .unwrap_err()
        .to_envelope()
        .code;
    let codes = [
        db.belief_list(Default::default())
            .await
            .unwrap_err()
            .to_envelope()
            .code,
        db.belief_card("mem/bel/x")
            .await
            .unwrap_err()
            .to_envelope()
            .code,
        db.provenance(ProvenanceOpts {
            id: "mem/bel/x".into(),
            max_depth: None,
            max_nodes: None,
        })
        .await
        .unwrap_err()
        .to_envelope()
        .code,
        db.blast_radius_preview("mem/bel/x")
            .await
            .unwrap_err()
            .to_envelope()
            .code,
    ];
    for code in codes {
        assert_eq!(code, queried);
    }
}

/// A regression pin over the real cyber schema: a detection claim's card names the
/// technique by its declared key and shows no document body.
#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread")]
async fn a_cyber_claim_card_shows_the_technique_by_its_attack_id() {
    use gecko_extension_api::{GraphStore, GraphValue, GraphWrite};

    let name = unique("gecko_beliefs_cyber");
    let _cleanup = Cleanup(name.clone());
    let rt = runtime_of(gecko_runtime::GeckoConfig {
        extensions: gecko_runtime::config::ExtSel {
            enabled: vec!["cyber".into()],
        },
        ..config(None)
    });
    let db = rt.database(&name);
    db.schema_init(None).await.expect("schema with cyber");
    let claim = private_belief(&db, "system").await;

    let store = store(&name).await;
    store
        .write(&[GraphWrite::single(
            "given $bid: string;
             match $b isa belief, has concept-id $bc; $bc == $bid;
             insert $c isa concept, has concept-id \"rules/encoded_powershell\",
                      has title \"Encoded PowerShell\", has body \"# a whole rule document\";
                    $t isa attack-pattern, has concept-id \"attack-pattern--t1059-001\",
                      has attack-id \"T1059.001\", has title \"PowerShell\";
                    technique-detection (detecting-logic: $c, detected-technique: $t,
                      detection-claim: $b);",
            vec!["bid".into()],
            vec![GraphValue::String(claim.clone())],
        )])
        .await
        .expect("the claim's edge is written");

    let card = db.belief_card(&claim).await.expect("card").card;
    assert_eq!(card.domain_edges.len(), 1, "{:?}", card.domain_edges);
    let edge = &card.domain_edges[0];
    assert_eq!(edge.relation, "technique-detection");
    assert_eq!(edge.belief_role, "detection-claim");
    let technique = &edge.players["detected-technique"][0];
    assert_eq!(technique.type_label, "attack-pattern");
    assert_eq!(
        technique.fields["attack-id"],
        serde_json::json!("T1059.001")
    );
    assert_eq!(technique.fields["title"], serde_json::json!("PowerShell"));
    let logic = &edge.players["detecting-logic"][0];
    assert_eq!(
        logic.fields["concept-id"],
        serde_json::json!("rules/encoded_powershell")
    );
    assert!(!logic.fields.contains_key("body"));
}

/// Regression test: a graph read on a database that holds no GECKO schema answers
/// `SCHEMA_MISSING`, naming the database and `schema-init`.
#[tokio::test(flavor = "multi_thread")]
async fn a_graph_read_on_an_empty_database_is_schema_missing() {
    let name = unique("gecko_beliefs_empty");
    let _cleanup = Cleanup(name.clone());
    shared()
        .router(&name)
        .ensure_database()
        .await
        .expect("an empty database");

    let err = runtime(None)
        .database(&name)
        .belief_list(Default::default())
        .await
        .expect_err("no schema");
    let env: ErrorEnvelope = err.to_envelope();
    assert_eq!(env.code, gecko_runtime::ErrorCode::SchemaMissing, "{err:?}");
    assert_eq!(env.details.as_ref().unwrap()["database"], name.as_str());
    assert!(
        env.message
            .contains(&format!("gecko schema-init --database {name}")),
        "{}",
        env.message
    );
}

/// catches: a filter that is dropped on its way to the list, or one of the ledger's own
/// relations answered as if it were an extension's.
#[tokio::test(flavor = "multi_thread")]
async fn the_list_filters_by_tier_and_refuses_a_relation_of_the_ledger() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_beliefs_filters").await;
    let s = person(&db, "alice");
    let said = assert(&s, "alice says so", &[]).await;
    let mut by_tier = vec![said];
    for method in [
        gecko_runtime::Method::ExternalTool,
        gecko_runtime::Method::LlmSynthesis,
    ] {
        by_tier.push(assert_by(&s, method.as_str(), &[], Some(method)).await);
    }
    let alice = as_actor(&db, "alice");
    for (tier, count) in [
        (Tier::UserStated, 1),
        (Tier::ToolDerived, 2),
        (Tier::Llm, 3),
    ] {
        let listed = alice
            .belief_list(gecko_runtime::BeliefListOpts {
                min_tier: Some(tier),
                ..Default::default()
            })
            .await
            .expect("list");
        let mut ids: Vec<_> = listed.page.beliefs.into_iter().map(|b| b.row.id).collect();
        ids.sort();
        let mut want = by_tier[..count].to_vec();
        want.sort();
        assert_eq!(ids, want, "{tier:?}");
    }
    let own = gecko_runtime::BeliefListOpts {
        edge_kind: Some("rests-on".into()),
        ..Default::default()
    };
    let err = alice.belief_list(own).await.unwrap_err();
    assert_eq!(refused_field(err), "edge_kind");
}

/// catches: a preview that says nothing of a belief's dependents, or names one that the
/// reader cannot see.
#[tokio::test(flavor = "multi_thread")]
async fn the_blast_radius_names_the_visible_dependents() {
    let (db, _cleanup) = fresh(&runtime(None), "gecko_beliefs_blast").await;
    let (alice, bob) = (person(&db, "alice"), person(&db, "bob"));
    let base = assert_team(&alice, "the base").await;
    let hers = assert(&alice, "alice builds on it", &[&base]).await;
    let theirs = assert(&bob, "so does bob", &[&base]).await;
    for (session, dependent) in [(&alice, hers), (&bob, theirs)] {
        let preview = session.database().blast_radius_preview(&base).await;
        let preview = preview.expect("a preview").preview;
        let ids: Vec<_> = preview.dependents.iter().map(|d| d.id.as_str()).collect();
        assert_eq!(ids, [dependent.as_str()]);
        assert_eq!(preview.dependents_total, 1);
    }
}
