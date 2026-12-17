//! The belief read views over a live TypeDB: one not-found, "view as", and a
//! missing database.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_runtime::{
    ActorName, ConnectionOpts, Database, DerivationMethod, DeriveOpts, ErrorEnvelope, GeckoConfig,
    GeckoRuntime, ProvenanceOpts, ProvenanceSource, RememberOpts,
};

const LIVE: &str = "127.0.0.1:1729";

fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let conn = Arc::new(SharedConnection::new(DbConfig {
                    address: LIVE.to_string(),
                    database: String::new(),
                    username: "admin".to_string(),
                    password: "password".to_string(),
                    tls: TlsMode::Disabled,
                }));
                let _ = conn.router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

fn runtime() -> GeckoRuntime {
    GeckoRuntime::new(
        GeckoConfig::default(),
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    )
}

fn as_actor(db: &Database, actor: &str) -> Database {
    db.with_actor(ActorName::try_from(actor.to_string()).unwrap())
}

fn tool() -> ProvenanceSource {
    ProvenanceSource::Tool {
        name: "test".into(),
    }
}

async fn private_belief(db: &Database, actor: &str) -> String {
    as_actor(db, actor)
        .mem_session()
        .derive(DeriveOpts {
            visibility: None,
            text: format!("{actor}'s view"),
            evidence: vec![],
            method: DerivationMethod::HumanAssertion,
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            source: tool(),
        })
        .await
        .expect("derive")
        .id
}

/// The envelope with the id it names replaced, so envelopes for different ids compare.
fn shape(envelope: ErrorEnvelope, id: &str) -> String {
    serde_json::to_string(&envelope)
        .unwrap()
        .replace(id, "<id>")
}

#[tokio::test(flavor = "multi_thread")]
async fn not_found_is_identical_across_views() {
    let name = unique("gecko_beliefs_nf");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.schema_init(None).await.expect("schema");
    let hidden = private_belief(&db, "alice").await;
    let episode = as_actor(&db, "alice")
        .mem_session()
        .remember(RememberOpts {
            text: "seen".into(),
            event_time: None,
            source: tool(),
        })
        .await
        .expect("remember")
        .id;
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
    let name = unique("gecko_beliefs_viewas");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
    db.schema_init(None).await.expect("schema");
    let private = private_belief(&db, "alice").await;

    let alice = as_actor(&db, "alice");
    let listed = alice.belief_list(Default::default()).await.expect("list");
    assert_eq!(listed.actor, "alice");
    assert!(listed.page.beliefs.iter().any(|b| b.id == private));
    assert_eq!(
        alice.belief_card(&private).await.expect("card").card.row.id,
        private
    );

    let bob = as_actor(&db, "bob");
    let listed = bob.belief_list(Default::default()).await.expect("list");
    assert!(!listed.page.beliefs.iter().any(|b| b.id == private));
    assert!(bob.belief_card(&private).await.is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_database_answers_as_query_does() {
    let name = unique("gecko_beliefs_missing");
    let _cleanup = Cleanup(name.clone());
    let db = runtime().database(&name);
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
    use gecko_engine::db::RouterGraphStore;
    use gecko_extension_api::{GraphStore, GraphValue, GraphWrite};

    let name = unique("gecko_beliefs_cyber");
    let _cleanup = Cleanup(name.clone());
    let rt = GeckoRuntime::new(
        GeckoConfig {
            extensions: gecko_runtime::config::ExtSel {
                enabled: vec!["cyber".into()],
            },
            ..GeckoConfig::default()
        },
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    );
    let db = rt.database(&name);
    db.schema_init(None).await.expect("schema with cyber");
    let claim = private_belief(&db, "system").await;

    let conn = Arc::new(SharedConnection::new(DbConfig {
        address: LIVE.to_string(),
        database: String::new(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    }));
    let store = RouterGraphStore::from_handle(conn.router(&name).graph_handle().await.unwrap());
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
    let conn = Arc::new(SharedConnection::new(DbConfig {
        address: LIVE.to_string(),
        database: String::new(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    }));
    conn.router(&name)
        .ensure_database()
        .await
        .expect("an empty database");

    let err = runtime()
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
