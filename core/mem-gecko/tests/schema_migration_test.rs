//! Schema re-application on an already-initialized database (live TypeDB).
//!
//! Applying the schema again must succeed, and a function whose shipped body
//! changed must take effect on a database that already stores the old body.
//! Each test provisions its own throwaway database and drops it; the real
//! `gecko` database is never touched.

use futures_util::StreamExt;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_engine::db::schema_apply;
use gecko_extension_api::{GeckoExtension, SchemaMigration, before};
use ulid::Ulid;

mod common;
#[path = "../../../gecko-bin/tests/common/legacy_beliefs.rs"]
mod legacy_beliefs;
#[path = "common/provenance.rs"]
mod provenance;

const CORE_SCHEMA: &str = include_str!("../../gecko-engine/schema/core_schema.tql");

/// The mem schema of an earlier release, before belief's `@doc` changed.
const PREVIOUS_MEM_SCHEMA: &str = include_str!("fixtures/mem_schema_95ebac1.tql");

/// The shipped `canonical-step` body's first line, which matches only asserted
/// resolutions, and a variant that matches resolutions in any belief-state.
const NEW_BODY: &str = "          $res isa resolution, has belief-state \"asserted\";";
const OLD_BODY: &str = "          $res isa resolution;";

/// `memory-item`'s shipped `@doc`, and the one databases initialized before it hold.
const NEW_MEMORY_ITEM_DOC: &str = "Abstract supertype of the substrate's memory: episodes, beliefs and anomalies, linked by derivation, supersession, assumption and provenance edges.";
const OLD_MEMORY_ITEM_DOC: &str = "Abstract root of the four-layer epistemic memory substrate; every memory node carries activation and salience for recall and can participate in derivation, evidence, support/attack, supersession, and assumption dependencies.";

fn router() -> (TypeDbRouter, String) {
    let name = format!("migtest_{}", Ulid::generate().to_string().to_lowercase());
    let router = TypeDbRouter::new(DbConfig {
        address: "localhost:1729".to_string(),
        database: name.clone(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    });
    (router, name)
}

/// The records `canonical-step` resolves `r/a` to directly, sorted.
async fn steps(router: &mut TypeDbRouter) -> Vec<String> {
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx
        .query(
            r#"match $r isa concept, has concept-id "r/a";
                     let $o in canonical-step($r);
                     $o has concept-id $id;
               fetch { "id": $id };"#,
        )
        .await
        .expect("read query");
    let mut out = Vec::new();
    let mut stream = answer.into_documents();
    while let Some(doc) = stream.next().await {
        let v: serde_json::Value =
            serde_json::from_str(&doc.expect("document").into_json().to_string()).unwrap();
        out.push(v["id"].as_str().unwrap().to_string());
    }
    out.sort();
    out
}

#[tokio::test]
async fn reapplying_the_schema_is_idempotent() {
    let (mut router, name) = router();
    let mem = mem_gecko::MemGecko::new();
    for _ in 0..2 {
        router.apply_schema(CORE_SCHEMA).await.expect("core schema");
        router
            .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
            .await
            .expect("mem schema");
    }

    // The exported functions read back as the shipped text, so a further apply
    // plans no function define or redefine.
    let exported = router.database_schema().await.expect("schema");
    let stored = schema_apply::stored_functions(&exported).expect("stored functions");
    for fragment in [CORE_SCHEMA, mem.schema()] {
        let plan = schema_apply::plan_queries(fragment, &stored).expect("plan");
        let functions: Vec<&String> = plan.iter().filter(|q| q.contains("fun ")).collect();
        assert!(
            functions.is_empty(),
            "a re-apply would rewrite functions: {functions:?}"
        );
    }
    common::drop_db_with_retry(&mut router, &name).await;
}

#[tokio::test]
async fn previous_release_upgrades_to_the_shipped_schema() {
    let (mut router, name) = router();
    let mem = mem_gecko::MemGecko::new();
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    router
        .apply_schema(PREVIOUS_MEM_SCHEMA)
        .await
        .expect("previous mem schema");
    legacy_beliefs::seed(&mut router).await;
    let legacy = legacy_beliefs::legacy_believed_at(&mut router).await;

    // A changed annotation is refused by a plain re-define…
    let err = router
        .apply_schema(mem.schema())
        .await
        .expect_err("a changed @doc cannot be re-defined");
    let err = format!("{err}");
    assert!(err.contains("DEX15") || err.contains("DEX16"), "{err}");

    // …and lands through the migrations, together with the new functions, in one
    // transaction. A second apply skips the migrations.
    for _ in 0..2 {
        router.apply_schema(CORE_SCHEMA).await.expect("core schema");
        router
            .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
            .await
            .expect("upgrade to the shipped mem schema");
    }
    let schema = router.database_schema().await.expect("schema");
    for m in mem.schema_migrations() {
        assert!(!schema.contains(m.applies_when), "{} left old text", m.id);
    }
    // The shipped functions land alongside the migrations; the earlier release's
    // population function and relation stay stored and unused.
    for shipped in [
        "fun blast-step($r: memory-item)",
        "fun canonical-entity-at(",
    ] {
        assert!(schema.contains(shipped), "upgrade lacks `{shipped}`");
    }
    // `believed-at` reads intervals, neither supersessions nor belief-state.
    let stored = schema_apply::stored_functions(&schema).expect("stored functions");
    let believed_at = &stored["believed-at"].text;
    assert!(
        believed_at.contains("belief-validity, links (subject: $b)"),
        "{believed_at}"
    );
    assert!(!believed_at.contains("supersession"), "{believed_at}");
    assert!(!believed_at.contains("has belief-state"), "{believed_at}");
    legacy_beliefs::check_upgraded(&mut router, &legacy).await;
    for leftover in ["fun population-members(", "relation population-member"] {
        assert!(schema.contains(leftover), "upgrade dropped `{leftover}`");
    }

    common::drop_db_with_retry(&mut router, &name).await;
}

/// The memory schema as shipped before run facts.
const PRE_RUN_FACTS_TYPES: &str =
    include_str!("../../../gecko-runtime/tests/fixtures/mem_types_pre_run_facts.tql");
const PRE_RUN_FACTS_FUNCTIONS: &str =
    include_str!("../../../gecko-runtime/tests/fixtures/mem_functions_pre_run_facts.tql");

/// `doc-run`'s `@doc` before it named every kind of run.
const OLD_DOC_RUN_DOC: &str = "A single execution run of a playbook code block; the provenance origin stamped onto memory produced during the run, keyed by run-id.";

#[tokio::test]
async fn doc_run_doc_upgrades_from_every_vintage() {
    let mem = mem_gecko::MemGecko::new();
    let vintages: [(&str, &[&str]); 2] = [
        ("95ebac1", &[PREVIOUS_MEM_SCHEMA]),
        (
            "pre-run-facts",
            &[PRE_RUN_FACTS_TYPES, PRE_RUN_FACTS_FUNCTIONS],
        ),
    ];
    for (vintage, old) in vintages {
        assert!(
            old[0].contains(OLD_DOC_RUN_DOC),
            "{vintage} holds the old doc"
        );
        let (mut router, name) = router();
        router.apply_schema(CORE_SCHEMA).await.expect("core schema");
        for part in old {
            router.apply_schema(part).await.expect("the old mem schema");
        }
        router
            .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
            .await
            .unwrap_or_else(|e| panic!("{vintage} upgrades: {e}"));
        let schema = router.database_schema().await.expect("schema");
        assert!(
            !schema.contains(OLD_DOC_RUN_DOC),
            "{vintage} kept the old doc"
        );
        for attr in ["run-actor", "run-kind", "run-concept", "run-tool"] {
            assert!(
                gecko_engine::db::required::type_owns(&schema, "doc-run", attr),
                "{vintage}: doc-run owns {attr}"
            );
        }
        common::drop_db_with_retry(&mut router, &name).await;
    }
}

#[tokio::test]
async fn a_database_holding_the_old_memory_item_doc_upgrades() {
    let (mut router, name) = router();
    let mem = mem_gecko::MemGecko::new();
    let shipped = mem.schema().to_string();
    assert_eq!(
        shipped.matches(NEW_MEMORY_ITEM_DOC).count(),
        1,
        "the shipped doc"
    );
    let old = shipped.replace(NEW_MEMORY_ITEM_DOC, OLD_MEMORY_ITEM_DOC);
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    router.apply_schema(&old).await.expect("the old mem schema");

    // A second apply finds the old text gone and skips the migration.
    for _ in 0..2 {
        router
            .apply_schema_with_migrations(&shipped, mem.schema_migrations())
            .await
            .expect("upgrade to the shipped mem schema");
    }
    let schema = router.database_schema().await.expect("schema");
    assert!(schema.contains(NEW_MEMORY_ITEM_DOC), "the new doc landed");
    assert!(!schema.contains(OLD_MEMORY_ITEM_DOC), "the old doc is gone");

    common::drop_db_with_retry(&mut router, &name).await;
}

#[tokio::test]
async fn changed_function_body_reaches_an_initialized_database() {
    let (mut router, name) = router();
    let shipped = mem_gecko::MemGecko::new().schema().to_string();
    assert_eq!(
        shipped.matches(NEW_BODY).count(),
        1,
        "shipped body drifted from the test"
    );
    let old_schema = shipped.replace(NEW_BODY, OLD_BODY);

    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    router
        .apply_schema(&old_schema)
        .await
        .expect("old mem schema");

    // Two provable resolutions of `r/a`: one asserted, one retracted.
    write_seed(
        &mut router,
        r#"insert
             $a isa concept, has concept-id "r/a";
             $b isa concept, has concept-id "r/b";
             $c isa concept, has concept-id "r/c";
             $ep isa episode, has concept-id "mem/ep/r",
                 has event-time 2026-01-01T00:00:00, has ingest-time 2026-01-01T00:00:00;
             $live isa resolution, has concept-id "mem/bel/r-live", has belief-state "asserted";
             $gone isa resolution, has concept-id "mem/bel/r-gone", has belief-state "retracted";
             derivation (derived: $live, source: $ep), has derivation-method "type-join";
             derivation (derived: $gone, source: $ep), has derivation-method "type-join";
             resolves (resolution-belief: $live, record-a: $a, record-b: $b);
             resolves (resolution-belief: $gone, record-a: $a, record-b: $c);"#,
    )
    .await
    .expect("seed resolutions");
    assert_eq!(
        steps(&mut router).await,
        ["r/b", "r/c"],
        "the old body follows the retracted resolution"
    );

    router
        .apply_schema(&shipped)
        .await
        .expect("re-apply shipped schema");
    assert_eq!(
        steps(&mut router).await,
        ["r/b"],
        "the shipped body replaced the stored one"
    );

    common::drop_db_with_retry(&mut router, &name).await;
}

#[tokio::test]
async fn trailing_statement_after_a_function_reapplies() {
    let (mut router, name) = router();
    let fragment = r#"define
  entity widget, owns label;
  attribute label, value string;
  attribute tag, value string;
  fun widgets() -> { widget }:
      match $w isa widget;
      return { $w };
  # an additive statement after the last function
  widget owns tag @card(0..1);
"#;
    for _ in 0..3 {
        router.apply_schema(fragment).await.expect("apply fragment");
    }
    let schema = router.database_schema().await.expect("schema");
    assert!(schema.contains("owns tag @card(0..1)"), "{schema}");
    common::drop_db_with_retry(&mut router, &name).await;
}

#[tokio::test]
async fn callee_signature_change_lands_before_its_caller() {
    let (mut router, name) = router();
    let before = r#"define
  entity widget, owns label;
  attribute label, value string;
  fun pick($w: widget) -> { widget }:
      match $w isa widget;
      return { $w };
  fun uses-pick($w: widget) -> boolean:
      match let $x in pick($w);
      return check;
"#;
    // The caller precedes the callee, and the callee gains a parameter.
    let after = r#"define
  entity widget, owns label;
  attribute label, value string;
  fun uses-pick($w: widget) -> boolean:
      match let $x in pick($w, "a");
      return check;
  fun pick($w: widget, $l: string) -> { widget }:
      match $w isa widget, has label == $l;
      return { $w };
"#;
    router.apply_schema(before).await.expect("first release");
    for _ in 0..2 {
        router.apply_schema(after).await.expect("second release");
    }
    let schema = router.database_schema().await.expect("schema");
    assert!(
        schema.contains("fun pick($w: widget, $l: string)"),
        "{schema}"
    );
    assert!(schema.contains("pick($w, \"a\")"), "{schema}");
    common::drop_db_with_retry(&mut router, &name).await;
}

#[tokio::test]
async fn narrowing_a_callee_under_a_stored_caller_applies() {
    let (mut router, name) = router();
    // Both functions take the supertype, and the caller calls the callee.
    let before = r#"define
  entity gadget, owns label;
  entity widget sub gadget;
  attribute label, value string;
  fun reach($g: gadget) -> { gadget }:
      match let $x in step($g);
      return { $x };
  fun step($g: gadget) -> { gadget }:
      match $g isa gadget;
      return { $g };
"#;
    // Both narrow to the subtype. The plan redefines the callee first, so TypeDB
    // checks the narrowed callee against the stored, still-wide caller.
    let after = r#"define
  entity gadget, owns label;
  entity widget sub gadget;
  attribute label, value string;
  fun reach($w: widget) -> { gadget }:
      match let $x in step($w);
      return { $x };
  fun step($w: widget) -> { gadget }:
      match $w isa widget;
      return { $w };
"#;
    router.apply_schema(before).await.expect("first release");
    write(&mut router, r#"insert $w isa widget, has label "w";"#)
        .await
        .expect("seed a widget");
    for _ in 0..2 {
        router.apply_schema(after).await.expect("narrowed release");
    }
    let schema = router.database_schema().await.expect("schema");
    assert!(schema.contains("fun step($w: widget)"), "{schema}");
    assert!(schema.contains("fun reach($w: widget)"), "{schema}");
    assert_eq!(
        count(
            &mut router,
            r#"match $w isa widget, has label "w"; let $x in reach($w);"#
        )
        .await,
        1,
        "the caller answers through the narrowed callee"
    );
    common::drop_db_with_retry(&mut router, &name).await;
}

/// The probe's schema before tightening. `probe-mark` is owned with an explicit
/// card by two types, as the pre-tightening fixture owns `valid-from`.
const PROBE_BEFORE: &str = r#"define
  attribute probe-weight @doc("A score the probe bounds to [0, 1]."), value double;
  attribute probe-count @doc("A count the probe bounds below by zero."), value integer;
  attribute probe-mark @doc("A mark the probe makes required on one owner."), value string;
  attribute probe-label @doc("A label the probe makes required on a subtype."), value string;
  entity probe-base @abstract @doc("An abstract owner of an optional label."),
      owns probe-label @card(0..1);
  entity probe-leaf sub probe-base @doc("A subtype that comes to require the inherited label.");
  entity probe-node @doc("A node the probe links and scores."),
      owns probe-weight @card(0..1),
      owns probe-count @card(0..1),
      owns probe-mark @card(0..1),
      plays probe-link:probe-from,
      plays probe-link:probe-to,
      plays probe-pair:left,
      plays probe-pair:right;
  relation probe-link @doc("A link whose roles the probe makes required."),
      relates probe-from @doc("The node the link starts at."),
      relates probe-to @doc("The node the link ends at.");
  relation probe-pair @doc("A pair that keeps an optional mark."),
      relates left @doc("The first node of the pair."),
      relates right @doc("The second node of the pair."),
      owns probe-mark @card(0..1);
"#;

/// The probe's schema after tightening: required roles and an inherited owns
/// specialized by additive `define`, ranges beside the existing cards, and a
/// standalone statement for the card a migration replaces.
const PROBE_AFTER: &str = r#"define
  attribute probe-weight @doc("A score the probe bounds to [0, 1]."), value double;
  attribute probe-count @doc("A count the probe bounds below by zero."), value integer;
  attribute probe-mark @doc("A mark the probe makes required on one owner."), value string;
  attribute probe-label @doc("A label the probe makes required on a subtype."), value string;
  entity probe-base @abstract @doc("An abstract owner of an optional label."),
      owns probe-label @card(0..1);
  entity probe-leaf sub probe-base @doc("A subtype that comes to require the inherited label.");
  probe-leaf owns probe-label @card(1);
  entity probe-node @doc("A node the probe links and scores."),
      owns probe-weight @card(0..1) @range(0.0..1.0),
      owns probe-count @card(0..1) @range(0..),
      plays probe-link:probe-from,
      plays probe-link:probe-to,
      plays probe-pair:left,
      plays probe-pair:right;
  probe-node owns probe-mark @card(1);
  relation probe-link @doc("A link whose roles the probe makes required."),
      relates probe-from @card(1) @doc("The node the link starts at."),
      relates probe-to @card(1) @doc("The node the link ends at.");
  relation probe-pair @doc("A pair that keeps an optional mark."),
      relates left @doc("The first node of the pair."),
      relates right @doc("The second node of the pair."),
      owns probe-mark @card(0..1);
"#;

/// The exported text of `probe-node`'s mark before tightening. The export lists a
/// type's owns alphabetically and prints `probe-pair`'s identical line, so the
/// trigger spans to the next line, which only `probe-node` has.
const PROBE_MARK_TRIGGER: &str = "  owns probe-mark @card(0..1),\n  owns probe-weight";

/// The probe's upgrade: drop links missing either role, then replace the mark's
/// explicit card. Each trigger is exported text the shipped schema no longer shows.
const PROBE_MIGRATIONS: &[SchemaMigration] = &[
    before(
        "probe/delete-one-player-links",
        "relates probe-from @doc(\"The node the link starts at.\")",
        "match $r isa probe-link; { not { $r links (probe-from: $f); }; } or { not { $r links (probe-to: $t); }; }; delete $r;",
    ),
    before(
        "probe/node-mark-required",
        PROBE_MARK_TRIGGER,
        "redefine probe-node owns probe-mark @card(1);",
    ),
];

async fn write(router: &mut TypeDbRouter, tql: &str) -> Result<(), String> {
    let tx = router.begin_write().await.map_err(|e| e.to_string())?;
    tx.query(tql).await.map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())
}

async fn count(router: &mut TypeDbRouter, tql: &str) -> usize {
    let tx = router.begin_read().await.expect("read tx");
    let answer = tx.query(tql).await.expect("count query");
    answer.into_rows().collect::<Vec<_>>().await.len()
}

const SEED_NODES: &str = r#"insert
    $a isa probe-node, has probe-mark "a";
    $b isa probe-node, has probe-mark "b";
    probe-link (probe-from: $a, probe-to: $b);
    probe-pair (left: $a, right: $b);"#;

const SEED_ONE_PLAYER_LINK: &str = r#"match $a isa probe-node, has probe-mark "a";
    insert probe-link (probe-from: $a);"#;

#[tokio::test]
async fn tightening_forms_probe() {
    // Forms 1–4 and 8 on conforming data: the tightened schema and its migrations
    // apply, a second apply is a no-op, and each constraint refuses a violation.
    let (mut router, name) = router();
    router
        .apply_schema(PROBE_BEFORE)
        .await
        .expect("probe schema");
    write(&mut router, SEED_NODES).await.expect("seed");
    let before = router.database_schema().await.expect("schema");
    for m in PROBE_MIGRATIONS {
        assert_eq!(
            before.matches(m.applies_when).count(),
            1,
            "{}: the trigger is not unique to its target:\n{before}",
            m.id
        );
    }
    // `define` cannot replace an explicit card; the migration's `redefine` does.
    let err = router
        .apply_schema(PROBE_AFTER)
        .await
        .expect_err("define over an explicit card is refused");
    eprintln!("define over an explicit card: {err}");
    assert!(format!("{err}").contains("DEX16"), "{err}");
    for _ in 0..2 {
        router
            .apply_schema_with_migrations(PROBE_AFTER, PROBE_MIGRATIONS)
            .await
            .expect("tightened probe schema");
    }
    let after = router.database_schema().await.expect("schema");
    eprintln!("probe export after tightening:\n{after}");
    for m in PROBE_MIGRATIONS {
        assert!(!after.contains(m.applies_when), "{} still pending", m.id);
    }
    // A repeated identical `redefine` is refused, which the trigger prevents.
    let err = {
        let tx = router.begin_schema().await.expect("schema tx");
        tx.query(PROBE_MIGRATIONS[1].tql).await.err()
    };
    eprintln!("repeated redefine: {err:?}");
    assert!(format!("{err:?}").contains("REX27"), "{err:?}");

    let refusals = [
        // Form 1: a required role.
        (SEED_ONE_PLAYER_LINK, "probe-link"),
        // Form 2: an inherited owns specialized to a required card.
        ("insert $l isa probe-leaf;", "probe-leaf"),
        // Form 3: an explicit card replaced by `redefine`.
        ("insert $n isa probe-node;", "probe-node"),
        // Form 4: ranges on the owns.
        (
            r#"insert $n isa probe-node, has probe-mark "c", has probe-weight 1.5;"#,
            "probe-weight",
        ),
        (
            r#"insert $n isa probe-node, has probe-mark "d", has probe-count -1;"#,
            "probe-count",
        ),
    ];
    for (tql, names) in refusals {
        let err = write(&mut router, tql)
            .await
            .expect_err("the tightened schema refuses the write");
        eprintln!("refused {names}: {err}");
        assert!(err.contains(names), "{err}");
    }
    // The other owner of the mark keeps its optional card.
    write(
        &mut router,
        r#"match $a isa probe-node, has probe-mark "a"; $b isa probe-node, has probe-mark "b";
           insert probe-pair (left: $a, right: $b);"#,
    )
    .await
    .expect("probe-pair's mark stays optional");
    write(
        &mut router,
        r#"insert $l isa probe-leaf, has probe-label "l";
           $n isa probe-node, has probe-mark "e", has probe-weight 1.0, has probe-count 0;"#,
    )
    .await
    .expect("conforming rows commit");
    common::drop_db_with_retry(&mut router, &name).await;
    drop(router);

    // Forms 6 and 7 on a database holding a one-player link: the tightened schema
    // alone is refused with an error naming the relation, and with the cleanup
    // ahead of it in the same schema transaction it commits.
    let (mut router, name) = self::router();
    router
        .apply_schema(PROBE_BEFORE)
        .await
        .expect("probe schema");
    write(&mut router, SEED_NODES).await.expect("seed");
    write(&mut router, SEED_ONE_PLAYER_LINK)
        .await
        .expect("a one-player link commits before tightening");
    write(
        &mut router,
        r#"match $b isa probe-node, has probe-mark "b"; insert probe-link (probe-to: $b);"#,
    )
    .await
    .expect("a link missing its other role commits before tightening");
    let err = router
        .apply_schema_with_migrations(PROBE_AFTER, &PROBE_MIGRATIONS[1..])
        .await
        .expect_err("the one-player links fail the required roles");
    eprintln!("tightening over violating data: {err}");
    assert!(format!("{err}").contains("probe-link"), "{err}");
    for _ in 0..2 {
        router
            .apply_schema_with_migrations(PROBE_AFTER, PROBE_MIGRATIONS)
            .await
            .expect("cleanup, then the tightened schema");
    }
    assert_eq!(count(&mut router, "match $r isa probe-link;").await, 1);
    common::drop_db_with_retry(&mut router, &name).await;
}

/// The shipped mem extension with extra migrations appended, for the registry probe.
struct ProbeMem {
    mem: mem_gecko::MemGecko,
    migrations: Vec<SchemaMigration>,
}

impl GeckoExtension for ProbeMem {
    fn name(&self) -> &str {
        "mem-gecko"
    }
    fn schema(&self) -> &str {
        self.mem.schema()
    }
    fn schema_migrations(&self) -> &[SchemaMigration] {
        &self.migrations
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

#[test]
fn the_registry_accepts_the_tightening_migrations() {
    // Form 5: a one-player cleanup, as a mem migration, passes the belief-edge
    // registry.
    let mut migrations = mem_gecko::MEM_MIGRATIONS.to_vec();
    migrations.extend([before(
        "probe/resolves-one-player",
        "relates record-b @card(1) @doc(\"The other record being resolved together.\")",
        "match $r isa resolves; { not { $r links (record-a: $a); }; } or \
             { not { $r links (record-b: $b); }; }; delete $r;",
    )]);
    let exts: Vec<Box<dyn GeckoExtension>> = vec![Box::new(ProbeMem {
        mem: mem_gecko::MemGecko::new(),
        migrations,
    })];
    mem_gecko::BeliefEdgeRegistry::from_extensions(CORE_SCHEMA, &exts)
        .expect("the registry accepts the tightening migrations");
}

/// The mem schema released before beliefs carried `belief-validity` intervals.
const PRE_BT_MEM_TYPES: &str =
    include_str!("../../../gecko-bin/tests/fixtures/schemas_pre_bitemporal/mem_types.tql");
const PRE_BT_MEM_FUNCTIONS: &str =
    include_str!("../../../gecko-bin/tests/fixtures/schemas_pre_bitemporal/mem_functions.tql");

/// A mem types fragment and its functions fragment as one `define`.
fn one_define(types: &str, functions: &str) -> String {
    let functions = functions
        .trim_start()
        .strip_prefix("define")
        .expect("the functions fragment starts with define");
    format!("{}\n{functions}", types.trim_end())
}

/// The schema export of a fresh database holding `core` and then `mem`.
async fn export_of(core: &str, mem: &str) -> String {
    let (mut router, name) = router();
    router.apply_schema(core).await.expect("core schema");
    router.apply_schema(mem).await.expect("mem schema");
    let export = router.database_schema().await.expect("schema");
    common::drop_db_with_retry(&mut router, &name).await;
    export
}

#[tokio::test]
async fn the_legacy_belief_window_trigger_matches_once_in_every_legacy_export_and_never_in_the_shipped_one()
 {
    let trigger = mem_gecko::LEGACY_BELIEF_WINDOW_TRIGGER;
    let legacy = [
        ("95ebac1", export_of(CORE_SCHEMA, PREVIOUS_MEM_SCHEMA).await),
        (
            "pre-tightening",
            export_of(PRE_CORE, &pre_mem_schema()).await,
        ),
        (
            "pre-bitemporal",
            export_of(
                CORE_SCHEMA,
                &one_define(PRE_BT_MEM_TYPES, PRE_BT_MEM_FUNCTIONS),
            )
            .await,
        ),
    ];
    for (vintage, export) in &legacy {
        assert_eq!(
            export.matches(trigger).count(),
            1,
            "the trigger is not in the {vintage} export once:\n{export}"
        );
    }
    let shipped = export_of(CORE_SCHEMA, mem_gecko::MemGecko::new().schema()).await;
    assert_eq!(
        shipped.matches(trigger).count(),
        0,
        "the trigger is in the shipped export:\n{shipped}"
    );
    for m in mem_gecko::MEM_MIGRATIONS
        .iter()
        .filter(|m| m.phase == gecko_extension_api::MigrationPhase::AfterDefine)
    {
        assert_eq!(m.applies_when, trigger, "{} has another trigger", m.id);
    }
}

/// The core and mem schemas as released before belief fields were required.
const PRE_CORE: &str =
    include_str!("../../../gecko-bin/tests/fixtures/schemas_pre_tightening/core_schema.tql");
const PRE_MEM_TYPES: &str =
    include_str!("../../../gecko-bin/tests/fixtures/schemas_pre_tightening/mem_types.tql");
const PRE_MEM_FUNCTIONS: &str =
    include_str!("../../../gecko-bin/tests/fixtures/schemas_pre_tightening/mem_functions.tql");

/// The pre-change mem types and functions as one `define`, composed as mem-gecko
/// composes its shipped schema.
fn pre_mem_schema() -> String {
    let functions = PRE_MEM_FUNCTIONS
        .trim_start()
        .strip_prefix("define")
        .expect("the functions fragment starts with define");
    format!("{}\n{functions}", PRE_MEM_TYPES.trim_end())
}

/// Runs a write transaction whose raw memory items get their ownership, source-link,
/// belief fields and intervals from [`provenance::seed_provenance`] before the commit.
async fn write_seed(router: &mut TypeDbRouter, tql: &str) -> Result<(), String> {
    write_with(router, tql, provenance::seed_provenance()).await
}

/// [`write_seed`] for a schema without intervals, through
/// [`provenance::seed_legacy_provenance`].
async fn write_legacy_seed(router: &mut TypeDbRouter, tql: &str) -> Result<(), String> {
    write_with(router, tql, provenance::seed_legacy_provenance()).await
}

async fn write_with(
    router: &mut TypeDbRouter,
    tql: &str,
    seed: Vec<gecko_extension_api::GraphWrite>,
) -> Result<(), String> {
    let tx = router.begin_write().await.map_err(|e| e.to_string())?;
    tx.query(tql).await.map_err(|e| e.to_string())?;
    gecko_engine::db::run_graph_writes(&tx, &seed)
        .await
        .map_err(|e| e.to_string())?;
    tx.commit().await.map_err(|e| e.to_string())
}

#[tokio::test]
async fn a_pre_tightening_belief_without_valid_from_fails_the_upgrade_naming_belief_validity() {
    let (mut router, name) = router();
    router
        .apply_schema(PRE_CORE)
        .await
        .expect("pre-change core");
    router
        .apply_schema(&pre_mem_schema())
        .await
        .expect("pre-change mem");
    // A belief with a window, one without, and a similarity score just above 1
    // from an f32 cosine.
    write_legacy_seed(
        &mut router,
        r#"insert
          $b isa belief, has concept-id "mem/bel/vf", has belief-state "asserted",
              has valid-from 2026-01-01T00:00:00;
          $n isa belief, has concept-id "mem/bel/no-vf", has belief-state "asserted";
          $re isa retrieval-event, has concept-id "mem/re/vf",
              has event-time 2026-01-01T00:00:00, has ingest-time 2026-01-01T00:00:00;
          surfaced (surfacer: $re, item: $b), has similarity-score 1.0000001192092896;"#,
    )
    .await
    .expect("seed the pre-change database");

    let mem = mem_gecko::MemGecko::new();
    router
        .apply_schema_with_migrations(CORE_SCHEMA, gecko_engine::db::CORE_MIGRATIONS)
        .await
        .expect("core upgrades");
    let err = router
        .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect_err("a belief with no window gets no interval and fails the upgrade");
    let err = err.to_string();
    assert!(err.contains("belief-validity"), "{err}");

    // Removed by hand, the rest of the database upgrades, once.
    write(
        &mut router,
        r#"match $b isa belief, has concept-id "mem/bel/no-vf";
                 $l isa source-link, links (memory: $b); $o isa ownership, links (owned: $b);
           delete $l; $o; $b;"#,
    )
    .await
    .expect("remove the belief without a window");
    for _ in 0..2 {
        router
            .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
            .await
            .expect("mem upgrades, and a second apply is a no-op");
    }
    let after = router.database_schema().await.expect("schema");
    for m in mem.schema_migrations() {
        assert!(!after.contains(m.applies_when), "{} left old text", m.id);
    }
    assert_eq!(
        count(
            &mut router,
            r#"match $b isa belief, has concept-id "mem/bel/vf";
                     $v isa belief-validity, links (subject: $b), has valid-from $vf;
                     $vf == 2026-01-01T00:00:00;"#
        )
        .await,
        1,
        "the belief with a window has its interval"
    );
    assert_eq!(
        count(
            &mut router,
            "match $s isa surfaced, has similarity-score $v; $v == 1.0;"
        )
        .await,
        1,
        "the similarity score above 1 is clamped"
    );
    common::drop_db_with_retry(&mut router, &name).await;
}

#[tokio::test]
async fn the_bitemporal_upgrade_is_idempotent() {
    let (mut router, name) = router();
    let mem = mem_gecko::MemGecko::new();
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    router
        .apply_schema(&one_define(PRE_BT_MEM_TYPES, PRE_BT_MEM_FUNCTIONS))
        .await
        .expect("the mem schema before intervals");
    legacy_beliefs::seed(&mut router).await;
    let legacy = legacy_beliefs::legacy_believed_at(&mut router).await;
    router
        .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect("the upgrade");
    legacy_beliefs::check_upgraded(&mut router, &legacy).await;

    let rows = "match $v isa belief-validity;";
    let (export, interval_count) = (
        router.database_schema().await.expect("schema"),
        count(&mut router, rows).await,
    );
    let stored = schema_apply::stored_functions(&export).expect("stored functions");
    let plan = schema_apply::plan_queries(mem.schema(), &stored).expect("plan");
    assert!(
        plan.iter().all(|q| !q.contains("fun ")),
        "a second schema-init would rewrite functions: {plan:?}"
    );
    for m in mem.schema_migrations() {
        assert!(
            !export.contains(m.applies_when),
            "{} is still pending",
            m.id
        );
    }
    router
        .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect("a second schema-init");
    assert_eq!(
        router.database_schema().await.expect("schema"),
        export,
        "a second schema-init changes no schema"
    );
    assert_eq!(
        count(&mut router, rows).await,
        interval_count,
        "a second schema-init writes no interval"
    );
    legacy_beliefs::check_upgraded(&mut router, &legacy).await;
    common::drop_db_with_retry(&mut router, &name).await;
}

#[tokio::test]
async fn a_forked_supersession_lineage_fails_the_upgrade_naming_the_type() {
    let (mut router, name) = router();
    let mem = mem_gecko::MemGecko::new();
    router.apply_schema(CORE_SCHEMA).await.expect("core schema");
    router
        .apply_schema(&one_define(PRE_BT_MEM_TYPES, PRE_BT_MEM_FUNCTIONS))
        .await
        .expect("the mem schema before intervals");
    legacy_beliefs::seed(&mut router).await;
    // `legacy/l3` was superseded by `legacy/l3-next`; a second supersession forks it.
    write(
        &mut router,
        r#"match $old isa belief, has concept-id "legacy/l3";
                 $new isa belief, has concept-id "legacy/l1";
           insert supersession (superseded: $old, superseding: $new),
                  has created-at 2026-03-02T00:00:00;"#,
    )
    .await
    .expect("seed a forked lineage");

    let err = router
        .apply_schema_with_migrations(mem.schema(), mem.schema_migrations())
        .await
        .expect_err("a belief superseded twice fails the upgrade");
    let err = err.to_string();
    assert!(
        err.contains("[CNT5]")
            && err.contains("@card(0..1)")
            && err.contains("'supersession:superseded'"),
        "a [CNT5] cardinality error naming the role: {err}"
    );
    common::drop_db_with_retry(&mut router, &name).await;
}
