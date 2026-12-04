// Verifies core + mem schema initialization on every push, including the
// candle-free Tier-2 command (`cargo test --test '*' --no-default-features`).
// Only the `cyber-entity` assertion is gated behind the `cyber` feature, since
// that type only exists when the `cyber` extension is compiled in.
use futures_util::StreamExt;

#[cfg(feature = "cyber")]
use cyber_gecko::CyberGecko;
use gecko_engine::extension::GeckoExtension;
use mem_gecko::MemGecko;

#[cfg(feature = "cyber")]
#[path = "common/attack.rs"]
mod attack;
mod common;
#[cfg(feature = "cyber")]
#[path = "common/legacy_beliefs.rs"]
mod legacy_beliefs;
// Only the legacy seed is used here; the shipped-schema seed is not.
#[cfg(feature = "cyber")]
#[allow(dead_code)]
#[path = "common/provenance.rs"]
mod provenance;
#[cfg(feature = "cyber")]
#[path = "common/stix_objects.rs"]
mod stix_objects;
use common::TestDb;

#[tokio::test]
async fn test_schema_initialization() {
    // Self-cleaning database: dropped from the server when `test_db` goes out of
    // scope (declared first so it drops last, after `db` closes).
    let test_db = TestDb::new("gecko_test_schema");

    // 1. Initialize router and create DB
    let mut db = test_db.router();

    // 2. Apply core schema
    let core_schema = include_str!("../../core/gecko-engine/schema/core_schema.tql");
    db.apply_schema(core_schema)
        .await
        .expect("Failed to apply core schema");

    // 3. Assemble extensions
    #[allow(unused_mut)]
    let mut extensions: Vec<Box<dyn GeckoExtension>> = vec![Box::new(MemGecko::new())];
    #[cfg(feature = "cyber")]
    extensions.push(Box::new(CyberGecko::new()));

    // 4. Apply extension schemas
    for ext in extensions {
        let schema = ext.schema();
        if !schema.trim().is_empty() {
            db.apply_schema(schema)
                .await
                .unwrap_or_else(|e| panic!("Failed to apply {} schema: {}", ext.name(), e));
        }
    }

    // 5. Verify schemas were applied by querying the defined types
    let tx = db
        .begin_read()
        .await
        .expect("Failed to begin read transaction");

    // Check for a core type
    let answer = tx
        .query("match $t sub concept;")
        .await
        .expect("Failed to query core type");
    assert!(answer.is_row_stream());
    let rows: Vec<_> = answer.into_rows().collect::<Vec<_>>().await;
    assert!(!rows.is_empty(), "Core schema 'concept' type not found");

    // Check for a cyber extension type (only when the `cyber` feature compiled
    // the extension in and its schema was applied above).
    #[cfg(feature = "cyber")]
    {
        let answer = tx
            .query("match $t sub cyber-object;")
            .await
            .expect("Failed to query cyber type");
        let cyber_rows: Vec<_> = answer.into_rows().collect::<Vec<_>>().await;
        assert!(
            !cyber_rows.is_empty(),
            "Cyber schema 'cyber-object' type not found"
        );
    }

    // Check for a mem extension type
    let answer = tx
        .query("match $t sub execution-episode;")
        .await
        .expect("Failed to query mem type");
    let mem_rows: Vec<_> = answer.into_rows().collect::<Vec<_>>().await;
    assert!(
        !mem_rows.is_empty(),
        "Mem schema 'execution-episode' type not found"
    );
}

const OLD_BUNDLE_DOC: &str = "entity bundle @doc(\"The single OKF documentation bundle ingested into this database, keyed by its declared name; bundle-path is machine-local provenance, not identity.\")";
const NEW_BUNDLE_SENTENCE: &str = "An OKF documentation bundle synced into this database, keyed by its declared name and containing its concepts; several bundles may share a database, and bundle-path is machine-local provenance, not identity.";

/// The citation docs a migration changes: (the previous text, the shipped text).
const CITATION_DOCS: [(&str, &str); 4] = [
    (
        "relation citation sub okf-link @doc(\"A concept's citation of an external resource, resolved from a markdown link to an absolute URL.\")",
        "relation citation sub okf-link @doc(\"A concept's citation of a source it derives from, an OKF sources entry or, for a concept without sources, an http(s) body link; it cites an external resource or another concept.\")",
    ),
    (
        "relates cited-resource as target @card(1) @doc(\"The external resource being cited.\")",
        "relates cited-resource as target @card(1) @doc(\"The source being cited: an external resource or another concept.\")",
    ),
    (
        "entity external-resource @doc(\"An external citation target addressed by absolute URL; the cited endpoint of a citation.\")",
        "entity external-resource @doc(\"A source outside the bundle, as written: a URL, a locator nobody can follow, or a scope descriptor; the cited end of a citation.\")",
    ),
    (
        "attribute target-url value string;",
        "attribute target-url @doc(\"A cited source outside the bundle, as written.\"), value string;",
    ),
];

/// The OKF attribute docs: (attribute, the previous text, the shipped text).
const OKF_DOCS: [(&str, &str, &str); 3] = [
    (
        "trust-tier",
        "A concept's OKF trust tier, derived from its verified actors; absence means unverified.",
        "A concept's OKF trust tier, derived from its current verification events, those at or after the concept's timestamp (all of them when it has none); absence means unverified.",
    ),
    (
        "okf-status",
        "A concept's OKF lifecycle status as written, such as draft, stable or deprecated; absence means stable.",
        "A concept's OKF lifecycle status as written, such as draft, stable or deprecated; absence means stable, and a value other than draft, stable or deprecated is not stable.",
    ),
    (
        "stale-after",
        "The instant from which a concept's content is stale (OKF stale_after).",
        "The instant from which a concept's content is stale (OKF stale_after); 1970-01-01T00:00:00Z marks a value that could not be read, which is kept as written in metadata-json.",
    ),
];

#[tokio::test]
async fn previous_core_schema_upgrades_to_the_shipped_schema() {
    use gecko_engine::db::{CORE_MIGRATIONS, CORE_SCHEMA};

    let test_db = TestDb::new("gecko_test_core_migration");
    let mut db = test_db.router();

    let new_statement = format!("entity bundle @doc(\"{NEW_BUNDLE_SENTENCE}\")");
    let mut previous = CORE_SCHEMA.replace(&new_statement, OLD_BUNDLE_DOC);
    for (attr, old, new) in OKF_DOCS {
        let new_doc = format!("attribute {attr} @doc(\"{new}\")");
        assert!(
            previous.contains(&new_doc),
            "the shipped {attr} doc drifted"
        );
        previous = previous.replace(&new_doc, &format!("attribute {attr} @doc(\"{old}\")"));
    }
    for (old, new) in CITATION_DOCS {
        assert!(
            previous.contains(new),
            "the shipped citation doc drifted: {new}"
        );
        previous = previous.replace(new, old);
    }
    assert_ne!(
        previous, CORE_SCHEMA,
        "the previous schema must differ from the shipped one"
    );
    db.apply_schema(&previous)
        .await
        .expect("previous core schema applies");

    let err = db
        .apply_schema(CORE_SCHEMA)
        .await
        .expect_err("a changed annotation needs a migration");
    assert!(err.to_string().contains("DEX15"), "unexpected error: {err}");

    for _ in 0..2 {
        db.apply_schema_with_migrations(CORE_SCHEMA, CORE_MIGRATIONS)
            .await
            .expect("core schema applies with its migrations");
    }

    let schema = db.database_schema().await.expect("schema");
    assert!(
        !CORE_MIGRATIONS
            .iter()
            .any(|m| schema.contains(m.applies_when)),
        "a migration's replaced text is still in the database"
    );
    assert!(schema.contains(NEW_BUNDLE_SENTENCE));
    for (attr, old, new) in OKF_DOCS {
        assert!(schema.contains(new), "{attr}: the new doc landed");
        assert!(!schema.contains(old), "{attr}: the old doc is gone");
    }
    for (old, new) in CITATION_DOCS {
        let doc = |text: &str| text[text.find("@doc(").expect("a doc")..].to_string();
        let new_doc = doc(new);
        let new_doc = new_doc.trim_end_matches(", value string;");
        assert!(schema.contains(new_doc), "the new doc landed: {new_doc}");
        if old.contains("@doc(") {
            assert!(!schema.contains(&doc(old)), "the old doc is gone: {old}");
        }
    }
}

/// An extension carrying the cyber schema as of the frozen fixture and the cyber
/// migrations, as the belief-edge registry reads an extension.
#[cfg(feature = "cyber")]
struct FrozenCyber {
    schema: &'static str,
}

#[cfg(feature = "cyber")]
impl GeckoExtension for FrozenCyber {
    fn name(&self) -> &str {
        "cyber-gecko"
    }
    fn schema(&self) -> &str {
        self.schema
    }
    fn schema_migrations(&self) -> &[gecko_extension_api::SchemaMigration] {
        &cyber_gecko::migrations::CYBER_MIGRATIONS
    }
    fn belief_edges(&self) -> &[gecko_extension_api::BeliefEdgeDecl] {
        &cyber_gecko::CYBER_BELIEF_EDGES
    }
    fn host_imports(&self) -> Vec<gecko_extension_api::HostImportDef> {
        vec![]
    }
    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!("no import {name}"))
    }
}

#[cfg(feature = "cyber")]
#[tokio::test]
async fn old_cyber_detection_types_migrate_away() {
    use gecko_engine::db::{CORE_MIGRATIONS, CORE_SCHEMA};
    use gecko_extension_api::GeckoExtension as _;

    const FROZEN: &str = include_str!("fixtures/cyber_schema_1cd621d.tql");
    let migrations = &cyber_gecko::migrations::CYBER_MIGRATIONS;

    // The registry accepts the migrations: none names a core or mem type.
    let exts: Vec<Box<dyn GeckoExtension>> = vec![
        Box::new(MemGecko::new()),
        Box::new(FrozenCyber { schema: FROZEN }),
    ];
    mem_gecko::BeliefEdgeRegistry::from_extensions(CORE_SCHEMA, &exts)
        .expect("the registry accepts the cyber migrations");

    // The frozen cyber schema has `population` play a role, so the database starts
    // on the pre-tightening core and mem, which declare it, and takes the shipped
    // core and mem with their migrations before the frozen cyber schema.
    let test_db = TestDb::new("gecko_test_cyber_migration");
    let mut db = test_db.router();
    db.apply_schema(PRE_CORE)
        .await
        .expect("pre-tightening core");
    db.apply_schema(&pre_mem_schema())
        .await
        .expect("pre-tightening mem");
    db.apply_schema_with_migrations(CORE_SCHEMA, CORE_MIGRATIONS)
        .await
        .expect("core schema");
    let mem = MemGecko::new();
    db.apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect("mem schema");
    db.apply_schema(FROZEN).await.expect("frozen cyber schema");

    let before = db.database_schema().await.expect("schema");
    for gone in [
        "relation evidence-of",
        "relation requires-evidence",
        "relation sensor-coverage",
        "fun blinded-detections",
    ] {
        assert!(before.contains(gone), "frozen schema lacks {gone}");
    }

    // The seeded coverage names no sensor: the shipped schema requires a sensor to
    // own a platform, which the frozen schema's sensor cannot.
    let tx = db.begin_write().await.expect("begin write");
    tx.query(
        "insert $s isa data-source, has concept-id 'ds-1'; \
         $c isa data-component, has concept-id 'dc-1'; \
         $t isa attack-pattern, has concept-id 'tp-1'; \
         $p isa population, has spec-hash 'pop-1'; \
         evidence-of (evidence-component: $c, evidence-source: $s); \
         requires-evidence (technique: $t, required: $c); \
         sensor-coverage (covered-source: $s, covered-component: $c, coverage-scope: $p);",
    )
    .await
    .expect("seed instances");
    tx.commit().await.expect("commit seed");

    // A plain `define` of the shipped schema is refused over the changed `@doc`s.
    let shipped = CyberGecko::new();
    let err = db
        .apply_schema(shipped.schema())
        .await
        .expect_err("a changed annotation needs a migration");
    assert!(err.to_string().contains("DEX16"), "unexpected error: {err}");

    // The migrations run ahead of the shipped schema, and a second run is a no-op.
    for _ in 0..2 {
        db.apply_schema_with_migrations(shipped.schema(), migrations)
            .await
            .expect("cyber migrations apply");
    }

    let after = db.database_schema().await.expect("schema");
    for gone in [
        "evidence-of",
        "requires-evidence",
        "sensor-coverage",
        "blinded-detections",
        "coverage-scope",
    ] {
        assert!(!after.contains(gone), "{gone} survived the migration");
    }
    assert!(after.contains("entity data-source"));
    assert!(after.contains("entity population"));
    assert!(
        !migrations.iter().any(|m| after.contains(m.applies_when)),
        "a migration's replaced text is still in the database"
    );
    for doc in [
        "imported for reference since ATT&CK deprecates every data source.",
        "an analytic reads through a log source",
        "A deployed telemetry sensor from a sensor file",
    ] {
        assert!(
            after.contains(doc),
            "the shipped @doc {doc:?} is not installed"
        );
    }
    assert!(after.contains("fun claim-platforms"));
}

/// The shipped `@doc` of `undetected-techniques()`, and the one it replaced.
#[cfg(feature = "cyber")]
const LIVE_GAPS_DOC: &str = "The coverage-gap list: live ATT&CK techniques with no detection claim holding at world time $now against them.";
#[cfg(feature = "cyber")]
const OLD_GAPS_DOC: &str =
    "The coverage-gap list: live ATT&CK techniques with no asserted detection claim against them.";

#[cfg(feature = "cyber")]
#[tokio::test]
async fn a_changed_function_doc_reaches_an_existing_database() {
    use gecko_engine::db::{CORE_MIGRATIONS, CORE_SCHEMA};

    let shipped = CyberGecko::new();
    let previous = shipped.schema().replace(LIVE_GAPS_DOC, OLD_GAPS_DOC);
    assert_ne!(
        previous,
        shipped.schema(),
        "the shipped schema carries the live gaps @doc"
    );

    let test_db = TestDb::new("gecko_test_function_doc_redefine");
    let mut db = test_db.router();
    db.apply_schema_with_migrations(CORE_SCHEMA, CORE_MIGRATIONS)
        .await
        .expect("core schema");
    let mem = MemGecko::new();
    db.apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect("mem schema");
    db.apply_schema(&previous)
        .await
        .expect("the previous cyber schema applies");
    assert!(
        db.database_schema()
            .await
            .expect("schema")
            .contains(OLD_GAPS_DOC)
    );

    for _ in 0..2 {
        db.apply_schema_with_migrations(shipped.schema(), shipped.schema_migrations())
            .await
            .expect("the shipped cyber schema redefines the function");
    }
    let after = db.database_schema().await.expect("schema");
    assert!(
        after.contains(LIVE_GAPS_DOC),
        "the new @doc is not installed"
    );
    assert!(!after.contains(OLD_GAPS_DOC), "the old @doc survived");
}

/// A database holding the argument-free `undetected-techniques()` and
/// `claim-platforms()` takes their `$now` signatures from the shipped schema.
#[cfg(feature = "cyber")]
#[tokio::test]
async fn a_changed_function_signature_reaches_an_existing_database() {
    use gecko_engine::db::{CORE_MIGRATIONS, CORE_SCHEMA};

    let shipped = CyberGecko::new();
    let previous = shipped
        .schema()
        .replace(
            "fun undetected-techniques($now: datetime)",
            "fun undetected-techniques()",
        )
        .replace(
            "fun claim-platforms($now: datetime)",
            "fun claim-platforms()",
        )
        .replace(
            "true == holds-at($b, $now);",
            "$b has belief-state \"asserted\";",
        );
    assert_ne!(previous, shipped.schema());

    let test_db = TestDb::new("gecko_test_function_signature_redefine");
    let mut db = test_db.router();
    db.apply_schema_with_migrations(CORE_SCHEMA, CORE_MIGRATIONS)
        .await
        .expect("core schema");
    let mem = MemGecko::new();
    db.apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect("mem schema");
    db.apply_schema(&previous)
        .await
        .expect("the previous cyber schema applies");
    let before = db.database_schema().await.expect("schema");
    assert!(before.contains("fun undetected-techniques()"));

    db.apply_schema_with_migrations(shipped.schema(), shipped.schema_migrations())
        .await
        .expect("the shipped cyber schema redefines the signatures");
    let after = db.database_schema().await.expect("schema");
    assert!(after.contains("fun undetected-techniques($now: datetime)"));
    assert!(after.contains("fun claim-platforms($now: datetime)"));
    assert!(!after.contains("fun undetected-techniques()"));
}

/// The schemas as released before the schema tightening.
const PRE_CORE: &str = include_str!("fixtures/schemas_pre_tightening/core_schema.tql");
const PRE_MEM_TYPES: &str = include_str!("fixtures/schemas_pre_tightening/mem_types.tql");
const PRE_MEM_FUNCTIONS: &str = include_str!("fixtures/schemas_pre_tightening/mem_functions.tql");

#[cfg(feature = "cyber")]
const PRE_CYBER: &str = include_str!("fixtures/schemas_pre_tightening/cyber_schema.tql");
#[cfg(feature = "cyber")]
const PRE_CYBER_FUNCTIONS: &str =
    include_str!("fixtures/schemas_pre_tightening/cyber_functions.tql");

/// The cyber schema and functions as released before the schema tightening.
#[cfg(feature = "cyber")]
fn pre_cyber_schema() -> String {
    format!("{PRE_CYBER}\n{PRE_CYBER_FUNCTIONS}")
}

/// The cyber types and relations added after the pre-tightening release, as the
/// shipped schema spells them.
#[cfg(feature = "cyber")]
const NEW_CYBER_RELATIONS: &str = r#"define
  attribute retired-attack-id value string;
  attribute tactic-shortname value string;

  cyber-object owns retired-attack-id @card(0..1);

  entity tactic sub cyber-object @doc("An ATT&CK tactic (STIX x-mitre-tactic): the adversary goal a technique serves, matched to techniques by its shortname."),
      owns tactic-shortname @card(1),
      plays technique-tactic:tactic;

  relation subtechnique-of @doc("An ATT&CK 'subtechnique-of' relationship: a sub-technique refines a parent technique, and a sub-technique has one parent."),
      relates subtechnique @card(1) @doc("The sub-technique that refines the parent."),
      relates parent @card(1) @doc("The technique the sub-technique refines.");

  relation revoked-by @doc("An ATT&CK 'revoked-by' relationship: a revoked object points to the object that replaced it, and a revoked object has one replacement."),
      relates revoked @card(1) @doc("The revoked object."),
      relates replacement @card(1) @doc("The object that replaced the revoked one.");

  relation technique-tactic @doc("Ties a technique to a tactic whose shortname is one of its kill-chain phases."),
      relates technique @card(1) @doc("The technique that serves the tactic."),
      relates tactic @card(1) @doc("The tactic the technique serves.");

  attack-pattern plays technique-tactic:technique,
      plays subtechnique-of:subtechnique @card(0..1),
      plays subtechnique-of:parent,
      plays revoked-by:revoked @card(0..1),
      plays revoked-by:replacement;
  intrusion-set plays revoked-by:revoked @card(0..1),
      plays revoked-by:replacement;
  malware plays revoked-by:revoked @card(0..1),
      plays revoked-by:replacement;
  tool plays revoked-by:revoked @card(0..1),
      plays revoked-by:replacement;
"#;

/// The mem types today's writer writes that the pre-tightening release never
/// declared, as the shipped schema spells them: a belief's `belief-validity` intervals,
/// a contradiction's `created-at`, and the run facts on `doc-run`.
const NEW_MEM_INTERVAL_TYPES: &str = r#"define
  attribute recorded-from value datetime;
  attribute recorded-to value datetime;
  belief plays belief-validity:subject;
  relation belief-validity @doc("One interval of a belief's bitemporal history: the belief held over world time [valid-from, valid-to) according to what the system recorded over [recorded-from, recorded-to); a committed interval is never changed except to close recorded-to."),
      relates subject @card(1) @doc("The belief this interval belongs to."),
      owns valid-from @card(1),
      owns valid-to @card(0..1),
      owns recorded-from @card(1),
      owns recorded-to @card(0..1);
  contradiction owns created-at @card(0..1);
  attribute run-actor @doc("The actor a run wrote memory as."), value string;
  attribute run-kind @doc("The kind of run, as origin-kind names it: executable-doc, sync, tool or manual, an open set."), value string;
  attribute run-concept @doc("The id of the concept a playbook run executed, kept as text so it outlives the concept."), value string;
  attribute run-tool @doc("A tool an MCP session called during the run."), value string;
  doc-run owns run-actor @card(0..1), owns run-kind @card(0..1),
      owns run-concept @card(0..1), owns run-tool @card(0..);
"#;

/// [`NEW_MEM_INTERVAL_TYPES`] spells its attributes and its `belief-validity` relation as
/// the shipped mem schema does.
#[test]
fn the_interval_types_match_the_shipped_mem_schema() {
    let shipped = MemGecko::new().schema().to_string();
    let relation_start = NEW_MEM_INTERVAL_TYPES
        .find("  relation belief-validity")
        .expect("the relation");
    let relation_end = NEW_MEM_INTERVAL_TYPES[relation_start..]
        .find(";\n")
        .expect("a terminated relation")
        + relation_start;
    let relation = &NEW_MEM_INTERVAL_TYPES[relation_start..=relation_end];
    for text in [
        "  attribute recorded-from value datetime;",
        "  attribute recorded-to value datetime;",
        relation,
        r#"  attribute run-actor @doc("The actor a run wrote memory as."), value string;"#,
        r#"  attribute run-kind @doc("The kind of run, as origin-kind names it: executable-doc, sync, tool or manual, an open set."), value string;"#,
        r#"  attribute run-concept @doc("The id of the concept a playbook run executed, kept as text so it outlives the concept."), value string;"#,
        r#"  attribute run-tool @doc("A tool an MCP session called during the run."), value string;"#,
    ] {
        assert!(shipped.contains(text), "not shipped as spelled:\n{text}");
    }
}

/// The shipped `holds-at`, `held-since` and `gate`, as one `define`: today's writer and
/// recall read intervals through them, so where they stand in for an earlier release's, the
/// database reads as shipped.
#[cfg(feature = "cyber")]
fn shipped_interval_reads() -> String {
    let schema = MemGecko::new().schema().to_string();
    let function = |name: &str| {
        let start = schema
            .find(&format!("  fun {name}("))
            .unwrap_or_else(|| panic!("the shipped schema declares {name}"));
        let end = schema[start..].find("\n\n").expect("a blank line ends it") + start;
        schema[start..end].to_string()
    };
    format!(
        "define\n{}\n\n{}\n\n{}\n",
        function("holds-at"),
        function("held-since"),
        function("gate")
    )
}

/// The mem types and functions as one `define`, composed as mem-gecko composes them.
fn pre_mem_schema() -> String {
    let functions = PRE_MEM_FUNCTIONS
        .trim_start()
        .strip_prefix("define")
        .expect("the functions fragment starts with define");
    format!("{}\n{functions}", PRE_MEM_TYPES.trim_end())
}

/// `text` with each `(from, to)` replacement made, each `from` occurring exactly once.
fn tightened(text: &str, edits: &[(&str, &str)]) -> String {
    let mut out = text.to_string();
    for (from, to) in edits {
        assert_eq!(out.matches(from).count(), 1, "{from:?} is not unique");
        out = out.replace(from, to);
    }
    out
}

async fn count_rows(db: &mut gecko_engine::db::router::TypeDbRouter, tql: &str) -> usize {
    let tx = db.begin_read().await.expect("read tx");
    let answer = tx.query(tql).await.expect("count query");
    answer.into_rows().collect::<Vec<_>>().await.len()
}

async fn write_rows(db: &mut gecko_engine::db::router::TypeDbRouter, tql: &str) {
    let tx = db.begin_write().await.expect("write tx");
    tx.query(tql).await.expect("write query");
    tx.commit().await.expect("commit");
}

/// An extension with the given name, schema, migrations and belief edges, as the
/// belief-edge registry reads an extension.
struct ProbeExtension {
    name: &'static str,
    schema: String,
    migrations: Vec<gecko_extension_api::SchemaMigration>,
    belief_edges: &'static [gecko_extension_api::BeliefEdgeDecl],
}

impl GeckoExtension for ProbeExtension {
    fn name(&self) -> &str {
        self.name
    }
    fn schema(&self) -> &str {
        &self.schema
    }
    fn schema_migrations(&self) -> &[gecko_extension_api::SchemaMigration] {
        &self.migrations
    }
    fn belief_edges(&self) -> &[gecko_extension_api::BeliefEdgeDecl] {
        self.belief_edges
    }
    fn host_imports(&self) -> Vec<gecko_extension_api::HostImportDef> {
        vec![]
    }
    fn call_import(
        &self,
        name: &str,
        _args: &serde_json::Value,
    ) -> Result<serde_json::Value, String> {
        Err(format!("no import {name}"))
    }
}

/// The tightening's mem fragment: required `population-member` roles and a
/// required `belief` valid-from, carried by a standalone statement.
fn tightened_mem() -> String {
    tightened(
        &pre_mem_schema(),
        &[
            (
                "relates owning-population @doc(",
                "relates owning-population @card(1) @doc(",
            ),
            (
                "relates member @doc(\"A concept the population's",
                "relates member @card(1) @doc(\"A concept the population's",
            ),
            (
                "      owns valid-from @card(0..1),\n      owns valid-to @card(0..1),\n      owns retrieval-provenance",
                "      owns valid-to @card(0..1),\n      owns retrieval-provenance",
            ),
            (
                "  entity playbook sub memory-item",
                "  belief owns valid-from @card(1);\n\n  entity playbook sub memory-item",
            ),
        ],
    )
}

/// mem's migrations ahead of the tightened fragment: a one-player cleanup, then the
/// `redefine` of `belief`'s explicit valid-from card. The shipped belief-field
/// migrations are left out: this probe carries its own valid-from `redefine`, its
/// fragment keeps belief's, contradiction's and doc-run's old `@doc`s and an unranged
/// similarity score, and its belief keeps its window, so no interval migration
/// applies.
fn tightened_mem_migrations() -> Vec<gecko_extension_api::SchemaMigration> {
    let mut migrations: Vec<_> = mem_gecko::MEM_MIGRATIONS
        .iter()
        .copied()
        .filter(|m| {
            m.phase == gecko_extension_api::MigrationPhase::BeforeDefine
                && !matches!(
                    m.id,
                    "mem/belief-required-window-doc"
                        | "mem/memory-item-doc"
                        | "mem/similarity-score-clamp-high"
                        | "mem/similarity-score-clamp-low"
                        | "mem/belief-interval-doc"
                        | "mem/contradiction-created-at-doc"
                        | "mem/doc-run-doc"
                )
        })
        .collect();
    migrations.extend([
        gecko_extension_api::before(
            "probe/population-member-one-player",
            "relates member @doc(\"A concept the population's spec currently matches.\")",
            "match $r isa population-member; { not { $r links (owning-population: $p); }; } or \
             { not { $r links (member: $m); }; }; delete $r;",
        ),
        gecko_extension_api::before(
            "probe/belief-valid-from-required",
            "  owns valid-from @card(0..1),\n  owns valid-to @card(0..1),\n  plays ",
            "redefine belief owns valid-from @card(1);",
        ),
    ]);
    migrations
}

#[tokio::test]
async fn tightening_forms_apply_to_the_pre_tightening_core_and_mem() {
    use gecko_engine::db::CORE_MIGRATIONS;

    let core = tightened(
        PRE_CORE,
        &[
            (
                "relates container @doc(",
                "relates container @card(1) @doc(",
            ),
            (
                "relates member @doc(\"A concept belonging",
                "relates member @card(1) @doc(\"A concept belonging",
            ),
        ],
    );
    // The target here is the pre-tightening core, not the shipped one. A `@doc`
    // migration leads to a schema only when that schema no longer holds the text it
    // replaces, so one whose old text this target still holds is left out.
    let mut core_migrations: Vec<_> = CORE_MIGRATIONS
        .iter()
        .copied()
        .filter(|m| m.tql.starts_with("match ") || !core.contains(m.applies_when))
        .collect();
    core_migrations.push(gecko_extension_api::before(
        "probe/containment-one-player",
        "relates container @doc(\"The bundle that contains the members.\")",
        "match $r isa containment; { not { $r links (container: $c); }; } or \
         { not { $r links (member: $m); }; }; delete $r;",
    ));
    let mem = tightened_mem();
    let mem_migrations = tightened_mem_migrations();

    // The registry accepts mem's cleanup and `redefine` entries.
    let exts: Vec<Box<dyn GeckoExtension>> = vec![Box::new(ProbeExtension {
        name: "mem-gecko",
        schema: mem.clone(),
        migrations: mem_migrations.clone(),
        belief_edges: &[],
    })];
    mem_gecko::BeliefEdgeRegistry::from_extensions(&core, &exts)
        .expect("the registry accepts mem's tightening migrations");

    let test_db = TestDb::new("gecko_test_tightening_core_mem");
    let mut db = test_db.router();
    db.apply_schema(PRE_CORE)
        .await
        .expect("pre-tightening core");
    db.apply_schema(&pre_mem_schema())
        .await
        .expect("pre-tightening mem");
    write_rows(
        &mut db,
        "insert $b isa bundle, has bundle-name 'probe-b'; \
         $c isa concept, has concept-id 'probe/c'; \
         $p isa population, has spec-hash 'probe-pop'; \
         containment (container: $b, member: $c); \
         containment (container: $b); \
         population-member (owning-population: $p, member: $c); \
         population-member (owning-population: $p);",
    )
    .await;

    let before = db.database_schema().await.expect("schema");
    for m in core_migrations.iter().chain(&mem_migrations) {
        assert!(
            before.matches(m.applies_when).count() <= 1,
            "{}: the trigger is not unique",
            m.id
        );
    }
    for m in [&core_migrations, &mem_migrations]
        .into_iter()
        .flat_map(|ms| ms.iter().filter(|m| m.id.starts_with("probe/")))
    {
        assert_eq!(before.matches(m.applies_when).count(), 1, "{}", m.id);
    }

    // Without its cleanup, each tightened fragment is refused over the one-player row.
    let core_without_cleanup: Vec<_> = core_migrations
        .iter()
        .copied()
        .filter(|m| !m.tql.starts_with("match $r isa containment;"))
        .collect();
    let err = db
        .apply_schema_with_migrations(&core, &core_without_cleanup)
        .await
        .expect_err("a one-player containment fails the required roles");
    assert!(err.to_string().contains("'containment'"), "{err}");
    for _ in 0..2 {
        db.apply_schema_with_migrations(&core, &core_migrations)
            .await
            .expect("core cleanup, then the tightened core");
    }
    let without_cleanup: Vec<_> = mem_migrations
        .iter()
        .copied()
        .filter(|m| !m.tql.starts_with("match $r isa population-member;"))
        .collect();
    let err = db
        .apply_schema_with_migrations(&mem, &without_cleanup)
        .await
        .expect_err("a one-player population-member fails the required roles");
    assert!(err.to_string().contains("'population-member'"), "{err}");
    for _ in 0..2 {
        db.apply_schema_with_migrations(&mem, &mem_migrations)
            .await
            .expect("mem cleanup and redefine, then the tightened mem");
    }

    // The shipped cleanups for relations this probe leaves untightened stay
    // pending; every other migration has run.
    let after = db.database_schema().await.expect("schema");
    let untightened = |m: &gecko_extension_api::SchemaMigration| {
        (m.id.starts_with("mem/") || m.id.starts_with("core/"))
            && m.tql.starts_with("match ")
            && !m.tql.starts_with("match $r isa population-member;")
            && !m.tql.starts_with("match $r isa containment;")
    };
    for m in core_migrations
        .iter()
        .chain(&mem_migrations)
        .filter(|m| !untightened(m))
    {
        assert!(!after.contains(m.applies_when), "{} still pending", m.id);
    }
    assert!(
        after.contains(
            "relates container @card(1..1) @doc(\"The bundle that contains the members.\")"
        )
    );
    assert!(after.contains(
        "relates member @card(1..1) @doc(\"A concept the population's spec currently matches.\")"
    ));
    assert_eq!(after.matches("owns valid-from @card(1..1)").count(), 1);
    assert_eq!(after.matches("owns valid-from @card(0..1)").count(), 1);
    assert_eq!(count_rows(&mut db, "match $r isa containment;").await, 1);
    assert_eq!(
        count_rows(&mut db, "match $r isa population-member;").await,
        1
    );
}

#[cfg(feature = "cyber")]
#[tokio::test]
async fn tightening_forms_apply_to_the_pre_tightening_cyber() {
    let pre_cyber = pre_cyber_schema();
    let cyber = tightened(
        &pre_cyber,
        &[
            ("relates user @doc(", "relates user @card(1) @doc("),
            ("relates used @doc(", "relates used @card(1) @doc("),
            (
                "relates detecting-logic @doc(",
                "relates detecting-logic @card(1) @doc(",
            ),
            (
                "relates detected-technique @doc(",
                "relates detected-technique @card(1) @doc(",
            ),
            (
                "relates detection-claim @doc(",
                "relates detection-claim @card(1) @doc(",
            ),
        ],
    );
    // The shipped cleanups are left out: the probe tightens only `uses` and
    // `technique-detection`, with cleanups of its own.
    let shipped: Vec<_> = cyber_gecko::migrations::CYBER_MIGRATIONS
        .iter()
        .filter(|m| !m.id.ends_with("-required-roles"))
        .cloned()
        .collect();
    let mut cyber_migrations = shipped.clone();
    cyber_migrations.extend([
        gecko_extension_api::before(
            "probe/uses-one-player",
            "relates used @doc(\"The technique, malware, or tool being used.\")",
            "match $r isa uses; { not { $r links (user: $u); }; } or \
             { not { $r links (used: $d); }; }; delete $r;",
        ),
        gecko_extension_api::before(
            "probe/technique-detection-one-player",
            "relates detecting-logic @doc(\"The concept holding the detection logic.\")",
            "match $r isa technique-detection; { not { $r links (detecting-logic: $l); }; } or \
             { not { $r links (detected-technique: $t); }; } or \
             { not { $r links (detection-claim: $c); }; }; delete $r;",
        ),
    ]);

    // The registry accepts the cleanups through cyber's migrations, one of them on a
    // belief edge cyber owns.
    let exts: Vec<Box<dyn GeckoExtension>> = vec![
        Box::new(ProbeExtension {
            name: "mem-gecko",
            schema: tightened_mem(),
            migrations: tightened_mem_migrations(),
            belief_edges: &[],
        }),
        Box::new(ProbeExtension {
            name: "cyber-gecko",
            schema: cyber.clone(),
            migrations: cyber_migrations.clone(),
            belief_edges: &cyber_gecko::CYBER_BELIEF_EDGES,
        }),
    ];
    mem_gecko::BeliefEdgeRegistry::from_extensions(PRE_CORE, &exts)
        .expect("the registry accepts cyber's tightening migrations");

    let test_db = TestDb::new("gecko_test_tightening_cyber");
    let mut db = test_db.router();
    db.apply_schema(PRE_CORE)
        .await
        .expect("pre-tightening core");
    db.apply_schema(&pre_mem_schema())
        .await
        .expect("pre-tightening mem");
    db.apply_schema(&pre_cyber)
        .await
        .expect("pre-tightening cyber");
    write_rows(
        &mut db,
        "insert $g isa intrusion-set, has concept-id 'probe-g'; \
         $t isa attack-pattern, has concept-id 'probe-t'; \
         uses (user: $g, used: $t); \
         uses (used: $t);",
    )
    .await;
    let before = db.database_schema().await.expect("schema");
    for m in cyber_migrations
        .iter()
        .filter(|m| m.id.starts_with("probe/"))
    {
        assert_eq!(before.matches(m.applies_when).count(), 1, "{}", m.id);
    }

    let err = db
        .apply_schema_with_migrations(&cyber, &shipped)
        .await
        .expect_err("a one-player uses fails the required roles");
    assert!(err.to_string().contains("'uses'"), "{err}");
    for _ in 0..2 {
        db.apply_schema_with_migrations(&cyber, &cyber_migrations)
            .await
            .expect("cyber cleanups, then the tightened cyber");
    }
    let after = db.database_schema().await.expect("schema");
    for m in &cyber_migrations {
        assert!(!after.contains(m.applies_when), "{} still pending", m.id);
    }
    assert!(after.contains(
        "relates used @card(1..1) @doc(\"The technique, malware, or tool being used.\")"
    ));
    assert_eq!(count_rows(&mut db, "match $r isa uses;").await, 1);
}

#[tokio::test]
async fn a_database_holding_a_one_player_core_relation_upgrades() {
    use gecko_engine::db::{CORE_MIGRATIONS, CORE_SCHEMA};

    let test_db = TestDb::new("gecko_test_core_one_player_upgrade");
    let mut db = test_db.router();
    db.apply_schema(PRE_CORE)
        .await
        .expect("pre-tightening core");
    write_rows(
        &mut db,
        "insert $b isa bundle, has bundle-name 'up-b'; \
         $c isa concept, has concept-id 'up/c'; \
         $d isa concept, has concept-id 'up/d'; \
         $e isa external-resource, has target-url 'https://example.com/up'; \
         containment (container: $b, member: $c); \
         containment (container: $b); \
         containment (member: $d); \
         hierarchy (parent: $c, child: $d); \
         hierarchy (parent: $c); \
         hierarchy (child: $d); \
         concept-link (source: $c, target: $d); \
         concept-link (source: $c); \
         concept-link (target: $d); \
         citation (citing-concept: $c, cited-resource: $e); \
         citation (citing-concept: $c); \
         citation (cited-resource: $e);",
    )
    .await;

    // Each cleanup's trigger is in the pre-tightening export exactly once.
    let before = db.database_schema().await.expect("schema");
    let cleanups: Vec<_> = CORE_MIGRATIONS
        .iter()
        .filter(|m| m.tql.starts_with("match "))
        .collect();
    assert_eq!(cleanups.len(), 4, "one cleanup per core relation");
    for m in &cleanups {
        assert_eq!(before.matches(m.applies_when).count(), 1, "{}", m.id);
    }

    for _ in 0..2 {
        db.apply_schema_with_migrations(CORE_SCHEMA, CORE_MIGRATIONS)
            .await
            .expect("core cleanups, then the shipped core");
    }

    let after = db.database_schema().await.expect("schema");
    for m in CORE_MIGRATIONS {
        assert!(!after.contains(m.applies_when), "{} still pending", m.id);
    }
    // `citation` carries its own cards on the roles it specializes, beside the
    // ones it inherits through them from `okf-link`.
    for role in [
        "relates source @card(1..1)",
        "relates target @card(1..1)",
        "relates citing-concept as source @card(1..1)",
        "relates cited-resource as target @card(1..1)",
    ] {
        assert!(after.contains(role), "the export lacks {role:?}");
    }
    for (relation, full) in [
        ("containment", "links (container: $x, member: $y)"),
        ("hierarchy", "links (parent: $x, child: $y)"),
        ("concept-link", "links (source: $x, target: $y)"),
        ("citation", "links (citing-concept: $x, cited-resource: $y)"),
    ] {
        assert_eq!(
            count_rows(&mut db, &format!("match $r isa {relation};")).await,
            1,
            "only the fully played {relation} survives"
        );
        assert_eq!(
            count_rows(&mut db, &format!("match $r isa {relation}, {full};")).await,
            1,
            "the surviving {relation} is the fully played one"
        );
    }
}

/// Whether a shipped migration is one added since the pre-tightening release: a
/// one-player cleanup ahead of a required role, belief's required fields, the
/// similarity clamp ahead of its range, the move of a belief's window into
/// intervals, or the contradiction `@doc` that names its `created-at`.
#[cfg(feature = "cyber")]
fn added_by_the_tightening(id: &str) -> bool {
    id.ends_with("-required-roles")
        || id.starts_with("mem/belief-window-")
        || id.starts_with("mem/belief-valid-")
        || matches!(
            id,
            "mem/belief-required-window-doc"
                | "mem/contradiction-created-at-doc"
                | "mem/similarity-score-clamp-high"
                | "mem/similarity-score-clamp-low"
        )
}

/// Runs `writes` in one write transaction and returns the error that refuses them,
/// at the query or at the commit.
#[cfg(feature = "cyber")]
async fn refusal(
    db: &mut gecko_engine::db::router::TypeDbRouter,
    writes: &[gecko_extension_api::GraphWrite],
) -> String {
    let tx = db.begin_write().await.expect("write tx");
    if let Err(e) = gecko_engine::db::run_graph_writes(&tx, writes).await {
        return e.to_string();
    }
    tx.commit()
        .await
        .expect_err("the write commits over the tightened schema")
        .to_string()
}

/// The ATT&CK fixture with a malware that uses its technique and an indicator that
/// indicates the malware.
#[cfg(feature = "cyber")]
fn attack_with_malware() -> String {
    const MALWARE: &str = "malware--b0000000-0000-4000-8000-000000000001";
    const INDICATOR: &str = "indicator--c0000000-0000-4000-8000-000000000001";
    let mut bundle: serde_json::Value =
        serde_json::from_str(&attack::fixture_json()).expect("the fixture is JSON");
    let objects = bundle["objects"].as_array_mut().expect("objects");
    objects.extend([
        serde_json::json!({ "type": "malware", "id": MALWARE, "name": "ExampleRAT" }),
        serde_json::json!({
            "type": "indicator",
            "id": INDICATOR,
            "name": "Bad IP",
            "pattern": "[ipv4-addr:value = '1.1.1.1']",
        }),
        serde_json::json!({
            "type": "relationship",
            "id": "relationship--e0000000-0000-4000-8000-000000000002",
            "relationship_type": "uses",
            "source_ref": MALWARE,
            "target_ref": attack::TECHNIQUE_STIX_ID,
        }),
        serde_json::json!({
            "type": "relationship",
            "id": "relationship--e0000000-0000-4000-8000-000000000003",
            "relationship_type": "indicates",
            "source_ref": INDICATOR,
            "target_ref": MALWARE,
        }),
    ]);
    bundle.to_string()
}

/// The schema parts an upgraded pre-tightening database keeps that a fresh database
/// does not have. Each is inert: nothing shipped references it. A `fun <name>` entry
/// names a function whose text is the pre-tightening fixture's own; any other entry
/// is a `schema_parts` part verbatim.
#[cfg(feature = "cyber")]
const CUT_LEFTOVERS: &[&str] = &[
    "fun blast-radius-at",
    "fun population-members",
    "fun population-members-at",
    "attribute computed-at | value datetime",
    "attribute consolidation-action | value string",
    "attribute consolidation-state | value string @values(\"raw\", \"candidate\", \"consolidated\", \"archived\", \"tombstoned\")",
    "attribute spec-dialect | value string",
    "attribute spec-hash | value string",
    "attribute spec-text | value string",
    "attribute corroboration-count | value integer",
    "attribute deadline | value datetime",
    "attribute execution-status | value string @values(\"pending\", \"active\", \"suspended\", \"completed\", \"failed\")",
    "attribute justification-status | value string @values(\"in\", \"out\")",
    "attribute stability-tier | value string @values(\"volatile\", \"provisional\", \"stable\", \"canonical\")",
    "attribute tool-name | value string",
    "entity agent @doc(\"An actor that owns memory and makes investigative moves; keyed by agent-id and used as the subject of visibility scoping.\") | plays consolidation-step:performer",
    "entity belief | plays scoped:scoped-belief",
    "entity concept | plays population-member:member",
    "entity belief | plays divergence-precedence:overridden",
    "entity belief | plays divergence-precedence:prevailing",
    "entity concept | plays divergence-precedence:exception-scope",
    "entity divergence-exception | plays divergence-precedence:exception-belief",
    "entity divergence-exception | sub belief @doc(\"A reified disposition belief recording that one belief takes precedence over another for a scoped member, carrying the ranking evidence as provenance.\")",
    "entity doc-run @doc(\"One run that wrote memory (a playbook execution, an MCP session or a manual write), keyed by run-id, with the actor, kind, concept and tools it recorded.\") | plays consolidation-step:run",
    "entity memory-item @abstract | owns consolidation-state @card(0..1)",
    "entity memory-item @abstract | plays consolidation-step:affected",
    "entity population @doc(\"A named cohort defined by a stored TypeDB match predicate (spec-text); the source-of-truth for a set of concepts, deduplicated by spec-hash.\") | owns spec-dialect @card(0..1)",
    "entity population @doc(\"A named cohort defined by a stored TypeDB match predicate (spec-text); the source-of-truth for a set of concepts, deduplicated by spec-hash.\") | owns spec-text @card(0..1)",
    "entity population @doc(\"A named cohort defined by a stored TypeDB match predicate (spec-text); the source-of-truth for a set of concepts, deduplicated by spec-hash.\") | owns spec-hash @key",
    "entity population @doc(\"A named cohort defined by a stored TypeDB match predicate (spec-text); the source-of-truth for a set of concepts, deduplicated by spec-hash.\") | plays scoped:population",
    "entity population @doc(\"A named cohort defined by a stored TypeDB match predicate (spec-text); the source-of-truth for a set of concepts, deduplicated by spec-hash.\") | plays population-member:owning-population",
    "entity concept | plays contextualizes:context-target",
    "entity doc-run @doc(\"One run that wrote memory (a playbook execution, an MCP session or a manual write), keyed by run-id, with the actor, kind, concept and tools it recorded.\") | plays execution:run",
    "entity episode | plays execution:episode-step",
    "entity episode | plays tool-invocation:invocation-episode",
    "entity intention | owns deadline @card(0..1)",
    "entity intention | owns execution-status @card(1..1)",
    "entity intention | plays goal-hierarchy:child-goal",
    "entity intention | plays goal-hierarchy:parent-goal",
    "entity intention | sub memory-item @doc(\"A prospective goal the system holds, with an execution status, optional deadline, and a place in a goal hierarchy.\")",
    "entity learned-constraint | owns condition @card(0..1)",
    "entity learned-constraint | plays contextualizes:constraint",
    "entity learned-constraint | sub memory-item @doc(\"A learned anti-context rule: a condition under which some concept does not apply, used to suppress out-of-context recall.\")",
    "entity memory-item @abstract | plays attack:attacked",
    "entity memory-item @abstract | plays attack:attacker",
    "entity memory-item @abstract | plays evidence:evidence-item",
    "entity memory-item @abstract | plays evidence:evidenced",
    "entity memory-item @abstract | plays justification:antecedent",
    "entity memory-item @abstract | plays justification:consequent",
    "entity memory-item @abstract | plays support:supported",
    "entity memory-item @abstract | plays support:supporter",
    "entity observable | plays sighting-of:sighted-observable",
    "entity playbook | owns corroboration-count @card(0..1)",
    "entity playbook | owns stability-tier @card(0..1)",
    "entity playbook | sub memory-item @doc(\"A reusable procedure held in memory, with a stability tier and a count of how many times it has been corroborated.\")",
    "entity sighting | owns ioc-value @card(0..1)",
    "entity sighting | plays sighting-of:sighting-instance",
    "entity sighting | sub execution-episode @doc(\"An episodic observation that a given IOC was seen; a concrete sighting of an observable.\")",
    "entity working-set | sub memory-item @doc(\"A transient grouping of memory items held together for the duration of a task.\")",
    "relation consolidation-step @doc(\"Records one consolidation action taken on a memory item, by which agent, in which run, and when.\") | relates affected @doc(\"The memory item the consolidation action was applied to.\")",
    "relation consolidation-step @doc(\"Records one consolidation action taken on a memory item, by which agent, in which run, and when.\") | relates run @doc(\"The doc-run the consolidation action happened in.\")",
    "relation consolidation-step @doc(\"Records one consolidation action taken on a memory item, by which agent, in which run, and when.\") | relates performer @doc(\"The agent that performed the consolidation action.\")",
    "relation consolidation-step @doc(\"Records one consolidation action taken on a memory item, by which agent, in which run, and when.\") | owns consolidation-action @card(1..1)",
    "relation consolidation-step @doc(\"Records one consolidation action taken on a memory item, by which agent, in which run, and when.\") | owns created-at @card(1..1)",
    "relation scoped @doc(\"Scopes a belief to the population it is about.\") | relates scoped-belief @doc(\"The belief scoped to the population.\")",
    "relation scoped @doc(\"Scopes a belief to the population it is about.\") | relates population @doc(\"The population the belief concerns.\")",
    "relation population-member @doc(\"Materialized cache of a population's membership: the concepts the spec currently evaluates to, over the window it held and with a staleness marker.\") | relates owning-population @doc(\"The population the membership belongs to.\")",
    "relation population-member @doc(\"Materialized cache of a population's membership: the concepts the spec currently evaluates to, over the window it held and with a staleness marker.\") | relates member @doc(\"A concept the population's spec currently matches.\")",
    "relation population-member @doc(\"Materialized cache of a population's membership: the concepts the spec currently evaluates to, over the window it held and with a staleness marker.\") | owns valid-from @card(0..1)",
    "relation population-member @doc(\"Materialized cache of a population's membership: the concepts the spec currently evaluates to, over the window it held and with a staleness marker.\") | owns valid-to @card(0..1)",
    "relation population-member @doc(\"Materialized cache of a population's membership: the concepts the spec currently evaluates to, over the window it held and with a staleness marker.\") | owns computed-at @card(0..1)",
    "relation divergence-precedence @doc(\"Anchors a divergence-exception belief to the beliefs it disposes between and the member concept the exception is scoped to.\") | relates exception-belief @card(1..1) @doc(\"The disposition belief carrying provenance and retractability for this precedence.\")",
    "relation divergence-precedence @doc(\"Anchors a divergence-exception belief to the beliefs it disposes between and the member concept the exception is scoped to.\") | relates exception-scope @card(0..1) @doc(\"The member concept the exception is scoped to.\")",
    "relation divergence-precedence @doc(\"Anchors a divergence-exception belief to the beliefs it disposes between and the member concept the exception is scoped to.\") | relates overridden @doc(\"The belief overridden for the scoped member.\")",
    "relation divergence-precedence @doc(\"Anchors a divergence-exception belief to the beliefs it disposes between and the member concept the exception is scoped to.\") | relates prevailing @doc(\"The belief the disposition resolved toward.\")",
    "relation attack @doc(\"One memory item argues against another.\") | relates attacked @doc(\"The memory item being attacked.\")",
    "relation attack @doc(\"One memory item argues against another.\") | relates attacker @doc(\"The memory item making the attack.\")",
    "relation contextualizes @doc(\"Applies a learned constraint to the concept whose context it narrows.\") | relates constraint @doc(\"The learned constraint being applied.\")",
    "relation contextualizes @doc(\"Applies a learned constraint to the concept whose context it narrows.\") | relates context-target @doc(\"The concept the constraint contextualizes.\")",
    "relation evidence @doc(\"Ties a memory item to the one or more evidence items that support it.\") | relates evidence-item @card(1..) @doc(\"A memory item serving as evidence.\")",
    "relation evidence @doc(\"Ties a memory item to the one or more evidence items that support it.\") | relates evidenced @doc(\"The memory item being evidenced.\")",
    "relation execution @doc(\"Groups the episode steps that make up a doc-run.\") | relates episode-step @doc(\"An episode recorded as a step of the run.\")",
    "relation execution @doc(\"Groups the episode steps that make up a doc-run.\") | relates run @doc(\"The doc-run being executed.\")",
    "relation goal-hierarchy @doc(\"Parent/child decomposition of an intention into sub-goals.\") | relates child-goal @doc(\"A sub-goal of the parent.\")",
    "relation goal-hierarchy @doc(\"Parent/child decomposition of an intention into sub-goals.\") | relates parent-goal @doc(\"The enclosing goal.\")",
    "relation justification @doc(\"A JTMS justification: a consequent held IN or OUT depending on the status of its antecedents.\") | owns justification-status @card(0..1)",
    "relation justification @doc(\"A JTMS justification: a consequent held IN or OUT depending on the status of its antecedents.\") | relates antecedent @card(0..) @doc(\"A memory item the justification depends on; zero antecedents is an unconditional premise.\")",
    "relation justification @doc(\"A JTMS justification: a consequent held IN or OUT depending on the status of its antecedents.\") | relates consequent @doc(\"The memory item justified by the antecedents.\")",
    "relation sighting-of @doc(\"Ties a sighting episode to the observable that was sighted.\") | relates sighted-observable @doc(\"The observable that was sighted.\")",
    "relation sighting-of @doc(\"Ties a sighting episode to the observable that was sighted.\") | relates sighting-instance @doc(\"The sighting episode.\")",
    "relation support @doc(\"One memory item lends support to another.\") | relates supported @doc(\"The memory item being supported.\")",
    "relation support @doc(\"One memory item lends support to another.\") | relates supporter @doc(\"The memory item offering support.\")",
    "relation tool-invocation @doc(\"An episode recording a call to an external tool, identified by tool name.\") | owns tool-name @card(0..1)",
    "relation tool-invocation @doc(\"An episode recording a call to an external tool, identified by tool name.\") | relates invocation-episode @doc(\"The episode in which the tool was invoked.\")",
];

/// [`CUT_LEFTOVERS`] as `schema_parts` parts, each function read from the
/// pre-tightening fixture.
#[cfg(feature = "cyber")]
fn cut_leftover_parts() -> std::collections::BTreeSet<String> {
    CUT_LEFTOVERS
        .iter()
        .map(|entry| match entry.strip_prefix("fun ") {
            Some(name) => {
                let start = PRE_MEM_FUNCTIONS
                    .find(&format!("  fun {name}("))
                    .unwrap_or_else(|| panic!("the fixture declares no function {name}"));
                let text = &PRE_MEM_FUNCTIONS[start..];
                text[..text.find("\n\n").unwrap_or(text.len())]
                    .trim()
                    .to_string()
            }
            None => entry.to_string(),
        })
        .collect()
}

/// A database schema export as the set of its `(type head, capability)` pairs and
/// the set of its function texts. An upgrade appends a newly defined type, capability
/// or function after the existing ones, where a fresh database lists it in definition
/// order; that order carries no meaning. A type with no capability contributes its
/// head alone.
#[cfg(feature = "cyber")]
fn schema_parts(schema: &str) -> std::collections::BTreeSet<String> {
    let mut chunks = schema.split("\nfun ");
    let types_text = chunks.next().unwrap_or_default();
    let mut parts = std::collections::BTreeSet::new();
    for decl in types_text.trim_start_matches("define").split(";\n") {
        let decl = decl.trim().trim_end_matches(';');
        let mut lines = decl.split(",\n").map(str::trim);
        let head = lines.next().unwrap_or_default();
        let mut capabilities = lines.peekable();
        if capabilities.peek().is_none() {
            parts.insert(head.to_string());
        }
        for capability in capabilities {
            parts.insert(format!("{head} | {capability}"));
        }
    }
    parts.extend(chunks.map(|f| format!("fun {}", f.trim_end())));
    parts
}

/// A database on the pre-tightening schemas, populated by every current writer path
/// except `rests_on` (an unstamped `rests-on` fails the upgrade, as
/// `an_unstamped_rests_on_fails_the_upgrade` pins) plus the one-player rows an earlier
/// release's GC could leave, takes the shipped schemas.
#[cfg(feature = "cyber")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tightened_schema_applies_to_a_populated_database() {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use gecko_engine::db::{CORE_MIGRATIONS, CORE_SCHEMA, RouterGraphStore};
    use gecko_engine::okf::parser::parse_bundle;
    use gecko_engine::syncer::bundle::sync_bundle;
    use gecko_extension_api::{
        ActorId, BeliefDraft, BeliefEdge, ConceptId, ContextBudget, DerivationMethod, Embedder,
        EpisodeDraft, EpistemicWriter, GraphValue, GraphWrite, Outcome, ProvenanceSource,
        RecallQuery, RunContext, Visibility,
    };
    use gecko_semantic_index::{HnswIndex, StubEmbedder};
    use mem_gecko::{BELIEF_TIER_ROOT, BeliefEdgeRegistry, MemWriter};

    const LOGIC: &str = "notes/a";
    let test_db = TestDb::new("gecko_test_tightened_populated");
    let mut db = test_db.router();
    db.apply_schema(PRE_CORE)
        .await
        .expect("pre-tightening core");
    db.apply_schema(&pre_mem_schema())
        .await
        .expect("pre-tightening mem");
    db.apply_schema(&pre_cyber_schema())
        .await
        .expect("pre-tightening cyber");
    // The ATT&CK post-sync sweep reads every typed relation, and the adapter
    // writes retired-attack-id; the types the pre-tightening release never
    // declared are defined as shipped.
    db.apply_schema(NEW_CYBER_RELATIONS)
        .await
        .expect("the relations declared with required roles");
    // Today's writer stands in for the earlier release's, so the types it writes
    // are defined as shipped too.
    db.apply_schema(NEW_MEM_INTERVAL_TYPES)
        .await
        .expect("the interval types");
    db.apply_schema(&shipped_interval_reads())
        .await
        .expect("the interval reads");
    // Beliefs as that release's writer stored them, and what its believed-at read.
    legacy_beliefs::seed(&mut db).await;
    let legacy = legacy_beliefs::legacy_believed_at(&mut db).await;

    // An OKF bundle with a concept link, a citation and a hierarchy.
    let okf = tempfile::TempDir::new().expect("temp dir");
    std::fs::create_dir_all(okf.path().join("notes/deep")).expect("okf dirs");
    std::fs::write(
        okf.path().join("bundle.json"),
        serde_json::json!({ "name": "upgrade-notes" }).to_string(),
    )
    .expect("bundle.json");
    for (path, body) in [
        (
            "notes/a.md",
            "See [b](b.md) and [x](https://example.com/upgrade).",
        ),
        ("notes/b.md", "Linked."),
        ("notes/deep/c.md", "Nested."),
    ] {
        std::fs::write(
            okf.path().join(path),
            format!("---\ntype: Note\ntitle: {path}\n---\n\n{body}\n"),
        )
        .expect("write a concept");
    }
    let notes = parse_bundle(okf.path()).expect("parse the OKF bundle");
    let r = sync_bundle(&mut db, &notes, &[], BELIEF_TIER_ROOT)
        .await
        .expect("sync the OKF bundle");
    assert!(
        r.links_attempted >= 1 && r.citations_attempted >= 1,
        "{r:?}"
    );
    // An edit re-syncs in place on the old schema: clearing a concept's content and
    // the bundle's `okf-version` must not name a type the schema lacks.
    std::fs::write(
        okf.path().join("notes/b.md"),
        "---\ntype: Note\ntitle: notes/b.md\n---\n\nEdited.\n",
    )
    .expect("edit a concept");
    let notes = parse_bundle(okf.path()).expect("parse the edited OKF bundle");
    let r = sync_bundle(&mut db, &notes, &[], BELIEF_TIER_ROOT)
        .await
        .expect("re-sync the edited OKF bundle on the old schema");
    assert_eq!(r.concepts_updated, 1, "{r:?}");

    // ATT&CK with its post-sync writes, then a sensor file.
    let (attack_okf, rels) = cyber_gecko::stix::to_okf(&attack_with_malware()).expect("converts");
    sync_bundle(
        &mut db,
        &attack_okf,
        &cyber_gecko::stix::cyber_post_sync(&rels),
        BELIEF_TIER_ROOT,
    )
    .await
    .expect("sync ATT&CK");
    let sensors = cyber_gecko::sensors::parse(
        "platforms: [Windows]\nsensors:\n  - name: windows-edr\n    platforms: [Windows]\n    \
         log_sources: [WinEventLog:Sysmon]\n    components: [Process Creation]\n",
    )
    .expect("the sensor file parses");
    sync_bundle(
        &mut db,
        &cyber_gecko::sensors::to_okf(&sensors, cyber_gecko::sensors::DEFAULT_BUNDLE_NAME),
        &[],
        BELIEF_TIER_ROOT,
    )
    .await
    .expect("sync the sensor file");

    // A GC by an earlier release deleted a concept's containment and then the
    // entity, so the malware's `uses` and `indicates` are left with one player each.
    {
        let tx = db.begin_write().await.expect("write tx");
        tx.query("match $m isa malware; $r isa containment, links (member: $m); delete $r;")
            .await
            .expect("delete the malware's containment");
        tx.query("match $m isa malware; delete $m;")
            .await
            .expect("delete the malware");
        tx.commit().await.expect("commit the earlier release's GC");
    }
    assert_eq!(
        count_rows(&mut db, "match $r isa uses; not { $r links (user: $u); };").await,
        1,
        "the earlier release's GC leaves a one-player uses"
    );

    // Every MemWriter write path the reconciliation rig drives.
    let store = Arc::new(RouterGraphStore::new(Arc::new(tokio::sync::Mutex::new(
        test_db.router(),
    ))));
    let embedder = Arc::new(StubEmbedder::new(384));
    let index_dir = tempfile::TempDir::new().expect("index dir");
    let index = HnswIndex::open(
        index_dir.path().join("upgrade.hnsw"),
        embedder.model_id(),
        384,
    )
    .expect("open the index");
    let registry = BeliefEdgeRegistry::from_extensions(
        CORE_SCHEMA,
        &[mem_gecko::extension(), cyber_gecko::extension()],
    )
    .expect("belief-edge registry");
    let writer = Arc::new(
        MemWriter::new(store, Some(embedder), Some(Arc::new(index)))
            .with_retrieval_provenance(true)
            .with_belief_edges(registry),
    );
    let ctx = RunContext::new(
        ActorId::new("system"),
        ProvenanceSource::ExecutableDoc {
            concept_id: ConceptId::new(LOGIC),
        },
        chrono::Utc::now(),
    );
    let draft = |text: &str, confidence: Option<f64>| BeliefDraft {
        text: text.to_string(),
        owner: ctx.actor.clone(),
        visibility: Visibility::Private,
        confidence,
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    };
    let episode = || EpisodeDraft {
        text: "smb lateral movement observed".to_string(),
        event_time: ctx.occurred_at,
        ingest_time: ctx.occurred_at,
    };
    writer.observe(&ctx, episode()).await.expect("observe");
    let asserted = writer
        .assert_belief(
            &ctx,
            draft("host is not compromised", None),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("assert");
    let chunks = writer
        .clone()
        .as_epistemic_reader()
        .expect("mem writer is a reader")
        .recall(
            &ctx,
            RecallQuery {
                text: "host is not compromised".to_string(),
                as_of: None,
                known_at: None,
            },
            ContextBudget { max_chunks: 5 },
        )
        .await
        .expect("recall");
    assert!(!chunks.is_empty(), "recall surfaced nothing");
    let recalled: Vec<_> = chunks.iter().map(|c| c.id.clone()).collect();
    let derived = writer
        .assert_belief(
            &ctx,
            draft("host is compromised via smb", Some(0.6)),
            &recalled,
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect("derive from the recall");
    let superseding = writer
        .supersede(
            &ctx,
            derived,
            draft("host is compromised via smb and rdp", None),
            "revised",
            gecko_extension_api::SupersedeMode::WorldChange,
        )
        .await
        .map(|s| s.id)
        .expect("supersede");
    writer
        .contest(&ctx, &[superseding.clone(), asserted.clone()])
        .await
        .expect("contest");
    writer
        .record_prediction(&ctx, asserted.clone(), 0.7)
        .await
        .expect("record_prediction");
    writer
        .resolve_prediction(&ctx, asserted.clone(), Outcome::Confirmed)
        .await
        .expect("resolve_prediction");

    // cyber-gecko's two belief-edge writes.
    let edges = writer
        .edge_writer_for("cyber-gecko")
        .expect("cyber-gecko edge writer");
    edges
        .assert_belief_with_edges(
            &ctx,
            draft("notes/a detects T1059", Some(0.9)),
            &[],
            DerivationMethod::ExternalTool,
            &[BeliefEdge {
                relation: "technique-detection".into(),
                players: vec![
                    ("detecting-logic".into(), GraphValue::from(LOGIC)),
                    (
                        "detected-technique".into(),
                        GraphValue::from(attack::TECHNIQUE_ATTACK_ID),
                    ),
                ],
                attrs: vec![],
            }],
        )
        .await
        .expect("claim");
    edges
        .assert_belief_with_edges(
            &ctx,
            draft("disposition of notes/a: true-positive", None),
            &[],
            DerivationMethod::HumanAssertion,
            &[BeliefEdge {
                relation: "alert-disposition".into(),
                players: vec![("dispositioned-logic".into(), GraphValue::from(LOGIC))],
                attrs: vec![(
                    "detection-verdict".into(),
                    GraphValue::from("true-positive"),
                )],
            }],
        )
        .await
        .expect("disposition");

    // A one-player concept link a database synced by an earlier release can hold,
    // which today's GC deletes with its concept.
    let seed = [GraphWrite::single(
        "given $id: string; \
         match $c isa concept, has concept-id $cid; $cid == $id; \
         insert concept-link (source: $c);",
        vec!["id".into()],
        vec![GraphValue::from(LOGIC)],
    )
    .expecting(1)];
    {
        let tx = db.begin_write().await.expect("write tx");
        gecko_engine::db::run_graph_writes(&tx, &seed)
            .await
            .expect("seed one-player rows");
        tx.commit().await.expect("commit the one-player rows");
    }

    // Every trigger the tightening adds is in the populated database's export once.
    let migrations: Vec<(&str, &[gecko_extension_api::SchemaMigration])> = vec![
        ("core", CORE_MIGRATIONS),
        ("mem", mem_gecko::MEM_MIGRATIONS),
        ("cyber", &cyber_gecko::migrations::CYBER_MIGRATIONS),
    ];
    let before = db.database_schema().await.expect("schema");
    let mut added = BTreeMap::new();
    for (owner, list) in &migrations {
        for m in list.iter().filter(|m| added_by_the_tightening(m.id)) {
            assert_eq!(
                before.matches(m.applies_when).count(),
                1,
                "{}: the trigger is not in the pre-tightening export once",
                m.id
            );
            *added.entry(*owner).or_insert(0) += 1;
        }
    }
    assert_eq!(
        added,
        BTreeMap::from([("core", 4), ("mem", 26), ("cyber", 9)]),
        "the triggers checked"
    );

    // The shipped schemas with their migrations, as `schema-init` applies them.
    let extensions = [mem_gecko::extension(), cyber_gecko::extension()];
    BeliefEdgeRegistry::from_extensions(CORE_SCHEMA, &extensions)
        .expect("the registry accepts the shipped schemas");
    for _ in 0..2 {
        db.apply_schema_with_migrations(CORE_SCHEMA, CORE_MIGRATIONS)
            .await
            .expect("the shipped core applies to the populated database");
        for ext in &extensions {
            db.apply_schema_with_migrations(ext.schema(), ext.schema_migrations())
                .await
                .unwrap_or_else(|e| panic!("the shipped {} applies: {e}", ext.name()));
        }
    }
    // The upgraded database takes a stamped rests-on.
    writer
        .rests_on(&ctx, asserted.clone(), std::slice::from_ref(&superseding))
        .await
        .expect("rests_on on the upgraded database");
    assert_eq!(
        count_rows(
            &mut db,
            "match $r isa rests-on, links (declarer: $ag, run: $run), has created-at $t;"
        )
        .await,
        1,
        "the upgraded database holds one stamped rests-on"
    );
    let after = db.database_schema().await.expect("schema");
    for (_, list) in &migrations {
        for m in list.iter() {
            assert!(!after.contains(m.applies_when), "{} still pending", m.id);
        }
    }

    // The upgraded schema is the one a fresh database gets.
    let fresh_db = TestDb::new("gecko_test_tightened_fresh");
    attack::sync_fixture(&fresh_db).await;
    let fresh = fresh_db.router().database_schema().await.expect("schema");
    let (after_parts, fresh_parts) = (schema_parts(&after), schema_parts(&fresh));
    let missing: Vec<&String> = fresh_parts.difference(&after_parts).collect();
    assert!(
        missing.is_empty(),
        "the upgraded schema lacks parts a fresh one has: {missing:#?}"
    );
    let leftovers: std::collections::BTreeSet<String> =
        after_parts.difference(&fresh_parts).cloned().collect();
    assert_eq!(
        leftovers,
        cut_leftover_parts(),
        "the upgraded schema keeps exactly the named leftovers beyond a fresh one"
    );

    // core's required roles: the one-player link is gone, the synced link stays.
    assert_eq!(
        count_rows(&mut db, "match $r isa concept-link;").await,
        1,
        "only the synced concept link survives"
    );
    assert_eq!(
        count_rows(
            &mut db,
            "match $r isa concept-link, links (source: $s, target: $t);"
        )
        .await,
        1
    );
    let err = refusal(&mut db, &[seed[0].clone()]).await;
    assert!(err.contains("concept-link"), "{err}");

    // cyber's required roles: the one-player SROs are gone, and another is refused.
    for (relation, full) in [
        ("uses", "links (user: $x, used: $y)"),
        ("indicates", "links (indicator-source: $x, indicated: $y)"),
    ] {
        assert_eq!(
            count_rows(&mut db, &format!("match $r isa {relation};")).await,
            count_rows(&mut db, &format!("match $r isa {relation}, {full};")).await,
            "a one-player {relation} survived"
        );
    }
    let err = refusal(
        &mut db,
        &[GraphWrite::single(
            "given $id: string; \
             match $t isa attack-pattern, has attack-id $a; $a == $id; \
             insert uses (used: $t);",
            vec!["id".into()],
            vec![GraphValue::from(attack::TECHNIQUE_ATTACK_ID)],
        )],
    )
    .await;
    assert!(err.contains("uses"), "{err}");

    // The legacy beliefs map to their intervals.
    legacy_beliefs::check_upgraded(&mut db, &legacy).await;

    // belief's required fields and the score range hold on every written row.
    assert!(count_rows(&mut db, "match $b isa belief;").await >= 5);
    assert_eq!(
        count_rows(
            &mut db,
            "match $b isa belief; not { belief-validity (subject: $b); };"
        )
        .await,
        0,
        "a belief lacks an interval"
    );
    for attr in ["salience", "base-activation", "last-access"] {
        assert_eq!(
            count_rows(
                &mut db,
                &format!("match $b isa belief; not {{ $b has {attr} $v; }};")
            )
            .await,
            0,
            "a belief lacks {attr}"
        );
    }
    assert!(count_rows(&mut db, "match $r isa surfaced, has similarity-score $s;").await >= 1);
    let err = refusal(
        &mut db,
        &[GraphWrite::single(
            "given $id: string; \
             match $b isa belief, has concept-id $cid; $cid == $id; \
                   $v isa belief-validity, links (subject: $b); \
             delete $v;",
            vec!["id".into()],
            vec![GraphValue::from(asserted.0.as_str())],
        )
        .expecting(1)],
    )
    .await;
    assert!(err.contains("belief-validity"), "{err}");
}

/// A `rests-on` written before the edge was stamped has no declarer, run or
/// `created-at`. No migration invents them, so the shipped mem schema refuses the
/// upgrade naming the relation; once the row is removed by hand, it applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unstamped_rests_on_fails_the_upgrade() {
    use std::sync::Arc;

    use gecko_engine::db::{CORE_MIGRATIONS, CORE_SCHEMA, RouterGraphStore};
    use gecko_extension_api::{
        ActorId, BeliefDraft, DerivationMethod, EpistemicWriter, GraphValue, GraphWrite,
        ProvenanceSource, RunContext, Visibility,
    };
    use mem_gecko::MemWriter;

    let test_db = TestDb::new("gecko_test_unstamped_rests_on");
    let mut db = test_db.router();
    db.apply_schema(PRE_CORE)
        .await
        .expect("pre-tightening core");
    db.apply_schema(&pre_mem_schema())
        .await
        .expect("pre-tightening mem");
    // Today's writer writes the interval types, defined as shipped.
    db.apply_schema(NEW_MEM_INTERVAL_TYPES)
        .await
        .expect("the interval types");

    let writer = MemWriter::without_index(Arc::new(RouterGraphStore::new(Arc::new(
        tokio::sync::Mutex::new(test_db.router()),
    ))));
    let ctx = RunContext::new(
        ActorId::new("system"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    );
    let mut ids = Vec::new();
    for text in ["the assumption", "the dependent"] {
        let draft = BeliefDraft {
            text: text.to_string(),
            owner: ctx.actor.clone(),
            visibility: Visibility::Private,
            confidence: None,
            entrenchment: None,
            valid_from: None,
            valid_to: None,
        };
        ids.push(
            writer
                .assert_belief(&ctx, draft, &[], DerivationMethod::HumanAssertion)
                .await
                .expect("assert"),
        );
    }
    let bare = |verb: &str| {
        GraphWrite::single(
            format!(
                "given $a: string, $d: string; \
                 match $x isa belief, has concept-id $xc; $xc == $a; \
                       $y isa belief, has concept-id $yc; $yc == $d; \
                 {verb}"
            ),
            vec!["a".into(), "d".into()],
            vec![
                GraphValue::from(ids[0].0.as_str()),
                GraphValue::from(ids[1].0.as_str()),
            ],
        )
        .expecting(1)
    };
    let write = |w: GraphWrite| {
        let mut db = test_db.router();
        async move {
            let tx = db.begin_write().await.expect("write tx");
            gecko_engine::db::run_graph_writes(&tx, &[w])
                .await
                .expect("write");
            tx.commit().await.expect("commit");
        }
    };
    write(bare("insert rests-on (resting: $y, assumption: $x);")).await;

    let mem = mem_gecko::extension();
    db.apply_schema_with_migrations(CORE_SCHEMA, CORE_MIGRATIONS)
        .await
        .expect("the shipped core applies");
    let err = db
        .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect_err("an unstamped rests-on fails the shipped mem schema");
    assert!(err.to_string().contains("'rests-on"), "{err}");

    write(bare(
        "$r isa rests-on, links (resting: $y, assumption: $x); delete $r;",
    ))
    .await;
    db.apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect("with the row removed, the shipped mem schema applies");
}

/// The shipped core schema without the `concept-supersession` relation.
const SUPERSESSION_SCHEMA: [&str; 3] = [
    "  relation concept-supersession sub okf-link @doc(\"A deprecated concept's OKF superseded_by: the concept that replaces it.\"),\n    relates superseded-concept as source @card(1) @doc(\"The deprecated concept.\"),\n    relates replacing-concept as target @card(1) @doc(\"The concept that replaces it.\");\n",
    "    plays concept-supersession:superseded-concept,\n",
    "    plays concept-supersession:replacing-concept,\n",
];

/// `schema` with each of `texts` removed, asserting each was present.
fn without(schema: &str, texts: &[&str]) -> String {
    let mut out = schema.to_string();
    for text in texts {
        assert!(out.contains(text), "the shipped schema lacks {text:?}");
        out = out.replace(text, "");
    }
    out
}

/// Parses and syncs the OKF bundle at `dir`.
async fn sync_okf(
    db: &mut gecko_engine::db::router::TypeDbRouter,
    dir: &std::path::Path,
) -> Result<gecko_engine::syncer::bundle::SyncResult, gecko_engine::db::router::DbError> {
    let bundle = gecko_engine::okf::parser::parse_bundle(dir).expect("parse");
    gecko_engine::syncer::bundle::sync_bundle(db, &bundle, &[], mem_gecko::BELIEF_TIER_ROOT).await
}

/// Writes the OKF concept `rel` with `frontmatter` under `dir`.
fn write_okf(dir: &std::path::Path, rel: &str, frontmatter: &str) {
    std::fs::write(
        dir.join(rel),
        format!("---\ntype: Note\n{frontmatter}\n---\n\nBody.\n"),
    )
    .expect("write a concept");
}

#[tokio::test]
async fn a_supersession_against_an_older_schema_fails_the_sync() {
    use gecko_engine::db::CORE_SCHEMA;

    let test_db = TestDb::new("gecko_test_supersession_older_schema");
    let mut db = test_db.router();
    db.apply_schema(&without(CORE_SCHEMA, &SUPERSESSION_SCHEMA))
        .await
        .expect("the older core schema");
    db.apply_schema(MemGecko::new().schema())
        .await
        .expect("mem schema");

    let okf = tempfile::TempDir::new().expect("temp dir");
    write_okf(okf.path(), "a.md", "title: A");
    write_okf(okf.path(), "b.md", "title: B");
    sync_okf(&mut db, okf.path())
        .await
        .expect("a bundle without superseded_by syncs");
    write_okf(okf.path(), "a.md", "title: A, edited");
    let r = sync_okf(&mut db, okf.path())
        .await
        .expect("an edited concept re-syncs: the supersession delete is guarded");
    assert_eq!(r.concepts_updated, 1, "{r:?}");

    write_okf(
        okf.path(),
        "a.md",
        "status: deprecated\nsuperseded_by: /b.md",
    );
    let err = sync_okf(&mut db, okf.path())
        .await
        .expect_err("a supersession the schema can't hold fails the sync");
    assert!(err.to_string().contains("concept-supersession"), "{err}");
}

/// The shipped core schema without the `okf-license` attribute.
const LICENSE_SCHEMA: [&str; 2] = [
    "  attribute okf-license @doc(\"The license of a bundle's content as its root index declares it (OKF §8.1): an SPDX expression or a path, as written.\"), value string;\n",
    "    owns okf-license @card(0..1),\n",
];

#[tokio::test]
async fn a_license_against_an_older_schema_fails_the_sync() {
    use gecko_engine::db::CORE_SCHEMA;

    let test_db = TestDb::new("gecko_test_license_older_schema");
    let mut db = test_db.router();
    db.apply_schema(&without(CORE_SCHEMA, &LICENSE_SCHEMA))
        .await
        .expect("the older core schema");
    db.apply_schema(MemGecko::new().schema())
        .await
        .expect("mem schema");

    let okf = tempfile::TempDir::new().expect("temp dir");
    write_okf(okf.path(), "a.md", "title: A");
    std::fs::write(okf.path().join("index.md"), "---\ntitle: T\n---\n").expect("index");
    sync_okf(&mut db, okf.path())
        .await
        .expect("a bundle without a license syncs");
    sync_okf(&mut db, okf.path())
        .await
        .expect("and re-syncs: the license delete is guarded");

    std::fs::write(okf.path().join("index.md"), "---\nlicense: MIT\n---\n").expect("index");
    let err = sync_okf(&mut db, okf.path())
        .await
        .expect_err("a license the schema can't hold fails the sync");
    assert!(err.to_string().contains("okf-license"), "{err}");
}

/// The shipped core schema's `sources` additions: the signal attributes, their
/// ownership by `citation`, and `concept` as a cited end.
const SOURCES_SCHEMA: [&str; 15] = [
    "  attribute source-id @doc(\"The id of an OKF sources entry, which a footnote label names to attribute a claim to it.\"), value string;\n",
    "  attribute source-title @doc(\"The title of an OKF sources entry, a label for humans.\"), value string;\n",
    "  attribute source-author @doc(\"Who or what made the source of an OKF sources entry, as an actor.\"), value string;\n",
    "  attribute usage-count @doc(\"How often something used the resource of an OKF sources entry during its usage window.\"), value integer;\n",
    "  attribute source-last-modified @doc(\"When the source of an OKF sources entry itself last changed.\"), value datetime;\n",
    "  attribute usage-window-from @doc(\"The start of the range the usage count of an OKF sources entry covers.\"), value datetime;\n",
    "  attribute usage-window-to @doc(\"The end of the range the usage count of an OKF sources entry covers.\"), value datetime;\n",
    "    owns source-id @card(0..1),\n",
    "    owns source-title @card(0..1),\n",
    "    owns source-author @card(0..1),\n",
    "    owns usage-count @card(0..1) @range(0..),\n",
    "    owns source-last-modified @card(0..1),\n",
    "    owns usage-window-from @card(0..1),\n",
    "    owns usage-window-to @card(0..1),\n",
    "    plays citation:cited-resource,\n",
];

#[tokio::test]
async fn sources_against_an_older_schema_fail_the_sync() {
    use gecko_engine::db::CORE_SCHEMA;

    let test_db = TestDb::new("gecko_test_sources_older_schema");
    let mut db = test_db.router();
    db.apply_schema(&without(CORE_SCHEMA, &SOURCES_SCHEMA))
        .await
        .expect("the older core schema");
    db.apply_schema(MemGecko::new().schema())
        .await
        .expect("mem schema");

    let okf = tempfile::TempDir::new().expect("temp dir");
    write_okf(
        okf.path(),
        "a.md",
        "sources:\n  - { id: s, resource: https://x }",
    );
    let err = sync_okf(&mut db, okf.path())
        .await
        .expect_err("a source the schema can't hold fails the sync");
    assert!(err.to_string().contains("source-id"), "{err}");
}

/// Regression: a body-link citation with no `sources` keeps syncing against a schema
/// without `source-id`, because the guard naming it is included only when the schema
/// defines it.
#[tokio::test]
async fn body_link_citations_sync_against_an_older_schema() {
    use gecko_engine::db::CORE_SCHEMA;

    let test_db = TestDb::new("gecko_test_body_links_older_schema");
    let mut db = test_db.router();
    db.apply_schema(&without(CORE_SCHEMA, &SOURCES_SCHEMA))
        .await
        .expect("the older core schema");
    db.apply_schema(MemGecko::new().schema())
        .await
        .expect("mem schema");

    let okf = tempfile::TempDir::new().expect("temp dir");
    let page = okf.path().join("a.md");
    std::fs::write(&page, "---\ntype: Note\n---\n\nSee [y](https://y).\n").expect("write");
    sync_okf(&mut db, okf.path())
        .await
        .expect("a body link syncs");
    std::fs::write(
        &page,
        "---\ntype: Note\ntitle: A\n---\n\nSee [y](https://y).\n",
    )
    .expect("write");
    sync_okf(&mut db, okf.path())
        .await
        .expect("and re-syncs after an edit");

    let tx = db.begin_read().await.expect("read");
    let rows: Vec<_> = tx
        .query("match $x isa citation;")
        .await
        .expect("query")
        .into_rows()
        .collect::<Vec<_>>()
        .await;
    assert_eq!(rows.len(), 1);
}

/// A fragment before and after it adds a relation that tags every item.
const ITEM_V1: &str = "define attribute probe-name value string; \
                       entity probe-item owns probe-name;";
const ITEM_V2: &str = "define attribute probe-name value string; \
                       relation probe-tag relates tagged; \
                       entity probe-item owns probe-name, plays probe-tag:tagged;";

#[tokio::test]
async fn after_define_migrations_run_after_the_define_in_one_schema_transaction() {
    // The relation the backfill inserts exists only once the define has run, so the
    // backfill succeeding at all shows the order; the `not` guard keeps it idempotent.
    const BACKFILL: &[gecko_extension_api::SchemaMigration] = &[gecko_extension_api::after(
        "probe/tag-every-item",
        "entity probe-item,\n  owns probe-name;",
        "match $i isa probe-item; not { probe-tag (tagged: $i); }; \
         insert probe-tag (tagged: $i);",
    )];

    let test_db = TestDb::new("gecko_test_after_define_migration");
    let mut db = test_db.router();
    db.apply_schema(ITEM_V1).await.expect("first schema");
    let exported = db.database_schema().await.expect("schema");
    assert!(
        exported.contains(BACKFILL[0].applies_when),
        "the trigger reads the first schema's export: {exported}"
    );
    write_rows(&mut db, "insert $i isa probe-item, has probe-name 'a';").await;

    db.apply_schema_with_migrations(ITEM_V2, BACKFILL)
        .await
        .expect("the define and the backfill commit together");
    let tagged = "match $i isa probe-item; probe-tag (tagged: $i);";
    assert_eq!(count_rows(&mut db, tagged).await, 1, "the item is tagged");

    // A later item is left untagged, so a second backfill would show as a second row.
    write_rows(&mut db, "insert $i isa probe-item, has probe-name 'b';").await;
    db.apply_schema_with_migrations(ITEM_V2, BACKFILL)
        .await
        .expect("a second apply");
    assert_eq!(
        count_rows(&mut db, tagged).await,
        1,
        "the second apply ran no migration"
    );
}
