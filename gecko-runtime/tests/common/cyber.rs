//! What the live tests of cyber's documents share: a database that holds the walkthrough's
//! ATT&CK, and bundles of procedures written on the spot.

use std::path::{Path, PathBuf};

use gecko_runtime::config::ExtSel;
use gecko_runtime::{
    Audience, ClaimOpts, Database, ErrorCode, ErrorEnvelope, GeckoConfig, GeckoRuntime, QueryOpts,
    QueryPayload, RuntimeError, SyncOkfOutcome,
};
use serde_json::Value;

use super::attack::Attack;
use super::{Cleanup, LIVE, agent, conn, tool, unique};

#[path = "../../../gecko-bin/tests/common/walkthrough.rs"]
pub mod walkthrough;

pub fn runtime(enabled: &[&str]) -> GeckoRuntime {
    let cfg = GeckoConfig {
        extensions: ExtSel {
            enabled: enabled.iter().map(|e| e.to_string()).collect(),
        },
        ..GeckoConfig::default()
    };
    GeckoRuntime::new(cfg, conn(LIVE))
}

pub fn repo(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(path)
}

pub async fn sync_attack(db: &Database, stix: &str) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("attack.json");
    std::fs::write(&file, stix).expect("write the fixture");
    db.sync_stix(&file, None).await.expect("sync ATT&CK");
}

/// A throwaway database holding `stix`.
pub async fn seeded(prefix: &str, stix: &str) -> (Database, Cleanup) {
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let db = runtime(&["cyber"]).database(&name);
    sync_attack(&db, stix).await;
    (db, cleanup)
}

/// A throwaway database that holds `attack` and whose schema is cyber's before the section
/// `heading`, as an earlier version left it.
pub async fn before_section(prefix: &str, attack: &Attack, heading: &str) -> (Database, Cleanup) {
    use cyber_gecko::stix::{cyber_post_sync, to_okf};
    use gecko_extension_api::GeckoExtension;
    let name = unique(prefix);
    let cleanup = Cleanup(name.clone());
    let bare = runtime(&[]).database(&name);
    bare.schema_init(None).await.expect("memory's schema");
    let mut router = super::shared().router(&name);
    let cyber = cyber_gecko::CyberGecko::new().schema().to_string();
    let (before, _) = cyber.split_once(heading).expect("the section");
    router.apply_schema(before).await.expect("apply a schema");
    let (bundle, relationships) = to_okf(&attack.bundle()).expect("ATT&CK");
    let writes = cyber_post_sync(&relationships);
    let roots = gecko_ledger::TIER_ROOTS;
    let synced = gecko_engine::syncer::bundle::sync_bundle(&mut router, &bundle, &writes, roots);
    synced.await.expect("sync ATT&CK");
    (runtime(&["cyber"]).database(&name), cleanup)
}

/// A procedure's file, its lists as YAML writes them.
pub fn procedure(techniques: &str, platforms: &str, visible_in: &str) -> String {
    format!(
        "---\ntype: attack-procedure\ntitle: A way\ntechniques: {techniques}\n\
         platforms: {platforms}\nvisible_in: {visible_in}\n---\nWhat it does.\n"
    )
}

pub fn on(techniques: &str) -> String {
    procedure(techniques, "[Windows]", "[WinEventLog:Security]")
}

/// Syncs the bundle `ways` of `files`, each a name and its text, into `db`.
pub async fn sync(db: &Database, files: &[(&str, String)]) -> Result<SyncOkfOutcome, RuntimeError> {
    sync_as(db, "ways", files).await
}

/// Syncs the bundle `name` of `files`, each a name and its text, into `db`.
pub async fn sync_as(
    db: &Database,
    name: &str,
    files: &[(&str, String)],
) -> Result<SyncOkfOutcome, RuntimeError> {
    let dir = tempfile::tempdir().expect("tempdir");
    let manifest = serde_json::json!({ "name": name }).to_string();
    std::fs::write(dir.path().join("bundle.json"), manifest).expect("write");
    for (file, text) in files {
        std::fs::write(dir.path().join(file), text).expect("write a file");
    }
    db.sync_okf(dir.path()).await
}

/// A hunt's file, its procedures as a YAML list.
pub fn hunt(procedures: &str) -> String {
    format!(
        "---\ntype: threat-hunt\ntitle: A search\nhypothesis: Someone persists this way\n\
         procedures: {procedures}\n---\nWhere to look.\n"
    )
}

pub fn refused(result: Result<SyncOkfOutcome, RuntimeError>) -> ErrorEnvelope {
    let envelope = result.expect_err("refused").to_envelope();
    assert_eq!(envelope.code, ErrorCode::InvalidInput, "{envelope:?}");
    envelope
}

pub async fn documents(db: &Database, tql: &str) -> Vec<Value> {
    let outcome = db.query(tql, QueryOpts::default()).await.expect("query");
    match outcome.payload {
        QueryPayload::Documents { documents } => documents,
        other => panic!("expected documents, got {other:?}"),
    }
}

/// Declares Windows and Linux, and has the sample's Windows sensor alone.
pub async fn sync_sensors(db: &Database) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let file = tmp.path().join("sensors.yaml");
    let text = "platforms: [Windows, Linux]\nsensors:\n  - name: windows-sysmon\n    \
                platforms: [Windows]\n    \
                log_sources: [WinEventLog:Sysmon, WinEventLog:PowerShell]\n";
    std::fs::write(&file, text).expect("write the sensor file");
    db.sync_sensors(&file, None).await.expect("sync sensors");
}

/// A detection rule's file.
pub fn rule() -> String {
    "---\ntype: concept\ntitle: A rule\ntags: [detection]\n---\nWhat it finds.\n".into()
}

/// The text of the belief `id`.
pub async fn text_of(db: &Database, id: &str) -> Value {
    let all = documents(
        db,
        "match $b isa belief; fetch { \"id\": $b.concept-id, \"text\": $b.title };",
    )
    .await;
    let found = all.iter().find(|b| b["id"] == id);
    found.unwrap_or_else(|| panic!("no belief {id}: {all:?}"))["text"].clone()
}

/// A private claim that `rule` detects `technique`.
pub fn claim(rule: &str, technique: &str, procedure: Option<&str>) -> ClaimOpts {
    ClaimOpts {
        logic_id: rule.into(),
        technique_id: technique.into(),
        procedure_id: procedure.map(str::to_string),
        method: None,
        confidence: 0.8,
        evidence: vec![],
        visibility: Audience::Private,
        source: tool("cyber_claim"),
    }
}

/// Claims as `actor` and returns the belief's id.
pub async fn claimed(db: &Database, actor: &str, opts: ClaimOpts) -> String {
    let outcome = agent(db, actor).claim(opts).await.expect("a claim");
    outcome.reply.belief_id
}
