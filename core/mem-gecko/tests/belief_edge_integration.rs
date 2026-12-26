//! Live TypeDB acceptance tests for two suites:
//!
//! - **Write-count enforcement.** These drive [`RouterGraphStore::write`] directly to
//!   prove that a [`GraphWrite`] carrying an expected row count commits only when its
//!   `match` bound exactly that many rows, and otherwise rolls the whole transaction
//!   back.
//! - **The belief-edge seam.** These drive a bound `BeliefEdgeWriter` over a probe
//!   extension fragment to prove that a belief and its declared edges commit together,
//!   that a missing, ambiguous or ill-typed player commits nothing, and that a
//!   declaration the live schema does not match is refused before any write.
//!
//! Each test provisions its own throwaway database on `localhost:1729`
//! (admin/password), applies core + mem schema, and drops it. The real `gecko`
//! database is never touched. Requires a running TypeDB service (CI provides one).

use std::sync::Arc;

use futures_util::StreamExt;
use tokio::sync::Mutex;

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, TlsMode, TypeDbRouter};
use gecko_extension_api::{
    ActorId, AttrDecl, AttrValueType, BeliefDraft, BeliefEdge, BeliefEdgeDecl, BeliefEdgeWriter,
    Carry, DerivationMethod, EdgeScope, EpisodeDraft, EpistemicError, EpistemicWriter,
    GeckoExtension, GraphReader, GraphStore, GraphValue, GraphWrite, MemId, ProvenanceSource,
    RoleDecl, RowCountMismatch, RunContext, SupersedeMode, Visibility, WritePolicy,
};
use mem_gecko::{BeliefEdgeRegistry, ExtensionFragment, MemWriter};
use ulid::Ulid;

mod common;

const CORE_SCHEMA: &str = include_str!("../../gecko-engine/schema/core_schema.tql");

/// A probe extension's schema: one relation linking a belief, a concept and a
/// `probe-target` found by a unique non-key attribute.
const PROBE_SCHEMA: &str = r#"define
  attribute probe-ref value string;
  attribute probe-tag value string;
  attribute probe-verdict value string @values("yes", "no");
  entity probe-target sub concept @doc("Test player looked up by a unique non-key attribute."),
      owns probe-ref @unique,
      owns probe-tag;
  relation probe-link @doc("Test belief edge."),
      owns probe-verdict @card(1),
      relates probe-subject @doc("Subject."),
      relates probe-object @doc("Object."),
      relates probe-claim @doc("The belief.");
  concept plays probe-link:probe-subject;
  probe-target plays probe-link:probe-object;
  belief plays probe-link:probe-claim;
"#;

/// A test harness: a shared router with core + mem schema applied.
struct Fixture {
    shared: Arc<Mutex<TypeDbRouter>>,
    name: String,
}

impl Fixture {
    async fn new() -> Self {
        let name = format!("betest_{}", Ulid::generate().to_string().to_lowercase());
        let mut router = TypeDbRouter::new(DbConfig {
            address: "localhost:1729".to_string(),
            database: name.clone(),
            username: "admin".to_string(),
            password: "password".to_string(),
            tls: TlsMode::Disabled,
        });
        router
            .apply_schema(CORE_SCHEMA)
            .await
            .expect("core schema applies");
        router
            .apply_schema(mem_gecko::MemGecko::new().schema())
            .await
            .expect("mem substrate schema applies");
        router
            .apply_schema(PROBE_SCHEMA)
            .await
            .expect("probe schema applies");
        Fixture {
            shared: Arc::new(Mutex::new(router)),
            name,
        }
    }

    fn store(&self) -> RouterGraphStore {
        RouterGraphStore::new(self.shared.clone())
    }

    /// Low-level fetch (bypasses the store) for verifying stored graph state.
    async fn raw_fetch(&self, tql: &str) -> Vec<serde_json::Value> {
        let mut router = self.shared.lock().await;
        let tx = router.begin_read().await.expect("read tx");
        let answer = tx.query(tql).await.expect("read query");
        let mut out = Vec::new();
        if answer.is_document_stream() {
            let mut stream = answer.into_documents();
            while let Some(item) = stream.next().await {
                let doc = item.expect("document stream item");
                out.push(serde_json::from_str(&doc.into_json().to_string()).unwrap());
            }
        }
        out
    }

    /// Low-level write (bypasses the store) for seeding fixtures.
    async fn raw_write(&self, tql: &str) {
        let mut router = self.shared.lock().await;
        let tx = router.begin_write().await.expect("write tx");
        tx.query(tql).await.expect("write query");
        tx.commit().await.expect("commit");
    }

    async fn drop_db(&self) {
        let mut router = self.shared.lock().await;
        common::drop_db_with_retry(&mut router, &self.name).await;
    }
}

/// Seeds concepts `c/a` and `c/b`, both tagged `"shared"`.
async fn seed_two_concepts(fx: &Fixture) {
    fx.raw_write(
        r#"insert
             $a isa concept, has concept-id "c/a", has tag "shared";
             $b isa concept, has concept-id "c/b", has tag "shared";"#,
    )
    .await;
}

/// A `hierarchy` insert matching a parent and a child by `concept-id`.
fn hierarchy_op(parent: &str, child: &str) -> GraphWrite {
    GraphWrite::single(
        "given $p: string, $c: string;
         match
           $a isa concept, has concept-id $pa; $pa == $p;
           $b isa concept, has concept-id $cb; $cb == $c;
         insert hierarchy (parent: $a, child: $b);",
        vec!["p".into(), "c".into()],
        vec![GraphValue::from(parent), GraphValue::from(child)],
    )
}

async fn hierarchy_count(fx: &Fixture) -> usize {
    fx.raw_fetch(
        r#"match
             hierarchy (parent: $a, child: $b);
             $a has concept-id $pa; $b has concept-id $cb;
           fetch { "p": $pa, "c": $cb };"#,
    )
    .await
    .len()
}

fn storage_msg(e: EpistemicError) -> String {
    match e {
        EpistemicError::Storage(m) => m,
        other => panic!("expected a Storage error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn expect_rows_accepts_an_exact_insert_match() {
    let fx = Fixture::new().await;
    seed_two_concepts(&fx).await;

    fx.store()
        .write(&[hierarchy_op("c/a", "c/b").expecting(1)])
        .await
        .expect("an exact single match commits");

    let rows = fx
        .raw_fetch(
            r#"match
                 hierarchy (parent: $a, child: $b);
                 $a has concept-id $pa; $b has concept-id $cb;
               fetch { "p": $pa, "c": $cb };"#,
        )
        .await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["p"], "c/a");
    assert_eq!(rows[0]["c"], "c/b");

    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn expect_rows_rolls_back_a_zero_match() {
    let fx = Fixture::new().await;
    seed_two_concepts(&fx).await;

    let err = fx
        .store()
        .write(&[
            GraphWrite::plain(r#"insert $c isa concept, has concept-id "c/third";"#),
            hierarchy_op("c/a", "c/missing").expecting(1),
        ])
        .await
        .expect_err("a zero-match insert must not commit");
    assert_eq!(
        RowCountMismatch::from_error(&err),
        Some(RowCountMismatch {
            op: 1,
            expected: 1,
            got: 0
        }),
        "the error names the second op: {err:?}"
    );

    let third = fx
        .raw_fetch(
            r#"match $c isa concept, has concept-id "c/third";
               fetch { "id": $c.concept-id };"#,
        )
        .await;
    assert!(third.is_empty(), "the earlier op in the batch rolled back");
    assert_eq!(hierarchy_count(&fx).await, 0);

    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn expect_rows_rolls_back_a_double_match() {
    let fx = Fixture::new().await;
    seed_two_concepts(&fx).await;
    fx.raw_write(r#"insert $p isa concept, has concept-id "c/parent";"#)
        .await;

    let op = GraphWrite::single(
        "given $p: string, $t: string;
         match
           $a isa concept, has concept-id $pa; $pa == $p;
           $c isa concept, has tag $ct; $ct == $t;
         insert hierarchy (parent: $a, child: $c);",
        vec!["p".into(), "t".into()],
        vec![GraphValue::from("c/parent"), GraphValue::from("shared")],
    )
    .expecting(1);

    let err = fx
        .store()
        .write(&[op])
        .await
        .expect_err("a double-match insert must not commit");
    let msg = storage_msg(err);
    assert!(msg.contains("expected 1"), "unexpected message: {msg}");
    assert!(msg.contains("matched 2"), "unexpected message: {msg}");
    assert_eq!(hierarchy_count(&fx).await, 0);

    fx.drop_db().await;
}

/// A `match … update` answer is a row stream with one row per updated match, so
/// an expected count applies to it exactly as it does to an insert.
#[tokio::test(flavor = "multi_thread")]
async fn expect_rows_counts_an_update() {
    let fx = Fixture::new().await;
    seed_two_concepts(&fx).await;

    let store = Arc::new(fx.store());
    let writer = MemWriter::new(store.clone(), None);
    let ctx = RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    );
    let id = writer
        .assert_belief(
            &ctx,
            BeliefDraft {
                text: "the host is compromised".to_string(),
                visibility: None,
                confidence: Some(0.8),
                entrenchment: None,
                valid_from: None,
                valid_to: None,
            },
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect("belief commits");

    let op = GraphWrite::single(
        "given $id: string;
         match $b isa belief, has concept-id $bc; $bc == $id;
         update $b has belief-state \"superseded\";",
        vec!["id".into()],
        vec![GraphValue::String(id.0.clone())],
    )
    .expecting(1);
    store
        .write(&[op])
        .await
        .expect("an exact single-match update commits");

    let state = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}", has belief-state $s;
               fetch {{ "s": $s }};"#,
            id.0
        ))
        .await;
    assert_eq!(state.len(), 1);
    assert_eq!(state[0]["s"], "superseded");

    fx.drop_db().await;
}

const VERDICT: &[AttrDecl] = &[AttrDecl {
    attr: "probe-verdict",
    value: AttrValueType::String,
    required: true,
}];

const ROLES_BY_REF: &[RoleDecl] = &[
    RoleDecl {
        role: "probe-subject",
        player: "concept",
        key: "concept-id",
    },
    RoleDecl {
        role: "probe-object",
        player: "probe-target",
        key: "probe-ref",
    },
];

const ROLES_BY_TAG: &[RoleDecl] = &[
    RoleDecl {
        role: "probe-subject",
        player: "concept",
        key: "concept-id",
    },
    RoleDecl {
        role: "probe-object",
        player: "probe-target",
        key: "probe-tag",
    },
];

const ROLES_MISSING: &[RoleDecl] = &[RoleDecl {
    role: "probe-missing",
    player: "concept",
    key: "concept-id",
}];

static DECL_BY_REF: [BeliefEdgeDecl; 1] = [BeliefEdgeDecl {
    relation: "probe-link",
    belief_role: "probe-claim",
    roles: ROLES_BY_REF,
    owned_attrs: VERDICT,
    scope: EdgeScope::EVERYWHERE,
}];

static DECL_BY_TAG: [BeliefEdgeDecl; 1] = [BeliefEdgeDecl {
    relation: "probe-link",
    belief_role: "probe-claim",
    roles: ROLES_BY_TAG,
    owned_attrs: VERDICT,
    scope: EdgeScope::EVERYWHERE,
}];

static DECL_MISSING: [BeliefEdgeDecl; 1] = [BeliefEdgeDecl {
    relation: "probe-link",
    belief_role: "probe-claim",
    roles: ROLES_MISSING,
    owned_attrs: &[],
    scope: EdgeScope::EVERYWHERE,
}];

/// A fragment the registry accepts that gives `probe-link` a role the applied
/// schema never defines.
const GHOST_SCHEMA: &str = r#"define
  relation probe-link @doc("Test belief edge."),
      relates probe-missing @doc("Absent role."),
      relates probe-claim @doc("The belief.");
  concept plays probe-link:probe-missing;
  belief plays probe-link:probe-claim;
"#;

fn registry(schema: &'static str, decls: &'static [BeliefEdgeDecl]) -> BeliefEdgeRegistry {
    BeliefEdgeRegistry::build(
        CORE_SCHEMA,
        mem_gecko::MemGecko::new().schema(),
        &[ExtensionFragment {
            name: "probe-ext",
            schema,
            decls,
        }],
    )
    .expect("registry builds")
}

fn writer_with(
    fx: &Fixture,
    registry: BeliefEdgeRegistry,
) -> Arc<dyn gecko_extension_api::BeliefEdgeWriter> {
    let arc =
        Arc::new(MemWriter::without_embedder(Arc::new(fx.store())).with_belief_edges(registry));
    arc.edge_writer_for("probe-ext")
        .expect("probe-ext declares belief edges")
}

fn run_ctx() -> RunContext {
    RunContext::new(
        ActorId::new("agent-1"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    )
}

fn draft(text: &str) -> BeliefDraft {
    BeliefDraft {
        text: text.to_string(),
        visibility: None,
        confidence: Some(0.8),
        entrenchment: None,
        valid_from: None,
        valid_to: None,
    }
}

fn edge(object_key: &str, object: &str, verdict: &str) -> BeliefEdge {
    BeliefEdge {
        relation: "probe-link".to_string(),
        players: vec![
            ("probe-subject".to_string(), GraphValue::from("s1")),
            (object_key.to_string(), GraphValue::from(object)),
        ],
        attrs: vec![("probe-verdict".to_string(), GraphValue::from(verdict))],
    }
}

async fn seed_probe(fx: &Fixture) {
    fx.raw_write(
        r#"insert
             $s isa concept, has concept-id "s1";
             $t1 isa probe-target, has concept-id "t1", has probe-ref "t1", has probe-tag "shared";
             $t2 isa probe-target, has concept-id "t2", has probe-ref "t2", has probe-tag "shared";"#,
    )
    .await;
}

/// Beliefs whose title is `text`.
async fn beliefs_titled(fx: &Fixture, text: &str) -> usize {
    fx.raw_fetch(&format!(
        r#"match $b isa belief, has title "{text}", has concept-id $id;
           fetch {{ "id": $id }};"#
    ))
    .await
    .len()
}

async fn assert_no_probe_links(fx: &Fixture) {
    let links = fx
        .raw_fetch(r#"match $l isa probe-link; fetch { "v": $l.probe-verdict };"#)
        .await;
    assert!(links.is_empty(), "a refused write leaves no probe-link");
}

#[tokio::test(flavor = "multi_thread")]
async fn belief_edge_decl_registry_writes_run_stamped() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();

    let id: MemId = w
        .assert_belief_with_edges(
            &ctx,
            draft("probe belief one"),
            &[],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "t1", "yes")],
        )
        .await
        .expect("belief and edge commit");

    let links = fx
        .raw_fetch(
            r#"match
                 $l isa probe-link, links (probe-claim: $c, probe-subject: $s, probe-object: $o);
                 $c has concept-id $cid;
                 $s has concept-id $sid;
                 $o has concept-id $oid;
               fetch { "c": $cid, "s": $sid, "o": $oid, "v": $l.probe-verdict };"#,
        )
        .await;
    assert_eq!(links.len(), 1, "exactly one probe-link");
    assert_eq!(links[0]["c"], id.0);
    assert_eq!(links[0]["s"], "s1");
    assert_eq!(links[0]["o"], "t1");
    assert_eq!(links[0]["v"], "yes");

    let stamp = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{}";
                 source-link (memory: $b, origin: $run);
                 $run isa doc-run, has run-id $rid;
               fetch {{ "rid": $rid }};"#,
            id.0
        ))
        .await;
    assert_eq!(stamp.len(), 1, "belief carries a source-link to a doc-run");
    assert_eq!(stamp[0]["rid"], ctx.run_id.to_string());

    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_player_commits_no_belief() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));

    let err = w
        .assert_belief_with_edges(
            &run_ctx(),
            draft("probe missing player"),
            &[],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "nope", "yes")],
        )
        .await
        .expect_err("an unmatched player must not commit");
    let EpistemicError::Storage(msg) = &err else {
        panic!("expected Storage, got {err:?}");
    };
    assert!(msg.contains("probe-link"), "{msg}");
    assert!(msg.contains("probe-object probe-ref=nope"), "{msg}");
    assert!(msg.contains("matched 0 rows"), "{msg}");
    assert_eq!(beliefs_titled(&fx, "probe missing player").await, 0);
    assert_no_probe_links(&fx).await;

    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn belief_with_edges_and_a_missing_evidence_id_names_the_evidence() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));

    let err = w
        .assert_belief_with_edges(
            &run_ctx(),
            draft("probe missing evidence"),
            &[MemId::new("mem/ep/does-not-exist")],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "t1", "yes")],
        )
        .await
        .expect_err("a missing evidence id must not commit");
    let EpistemicError::NotFound { message: msg, .. } = &err else {
        panic!("expected NotFound, got {err:?}");
    };
    assert!(msg.contains("mem/ep/does-not-exist"), "{msg}");
    assert!(msg.contains("no memory item"), "{msg}");
    assert!(!msg.contains("belief edge"), "{msg}");
    assert_eq!(beliefs_titled(&fx, "probe missing evidence").await, 0);
    assert_no_probe_links(&fx).await;

    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn value_outside_values_commits_no_belief() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));

    w.assert_belief_with_edges(
        &run_ctx(),
        draft("probe bad verdict"),
        &[],
        DerivationMethod::LlmSynthesis,
        &[edge("probe-object", "t1", "maybe")],
    )
    .await
    .expect_err("a value outside @values must not commit");
    assert_eq!(beliefs_titled(&fx, "probe bad verdict").await, 0);
    assert_no_probe_links(&fx).await;

    fx.drop_db().await;
}

/// `probe-tag` is shared by two targets, so a key lookup on it binds two rows. The
/// live schema check does not test `@key`/`@unique` (TypeDB rejects annotation
/// matching), so the commit-time row count refuses the write as `Storage`.
#[tokio::test(flavor = "multi_thread")]
async fn non_unique_key_commits_no_belief() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_TAG));

    let err = w
        .assert_belief_with_edges(
            &run_ctx(),
            draft("probe non-unique key"),
            &[],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "shared", "yes")],
        )
        .await
        .expect_err("a non-unique key must not commit");
    let EpistemicError::Storage(msg) = &err else {
        panic!("expected Storage, got {err:?}");
    };
    assert!(msg.contains("probe-object probe-tag=shared"), "{msg}");
    assert!(msg.contains("matched 2 rows"), "{msg}");
    assert_eq!(beliefs_titled(&fx, "probe non-unique key").await, 0);
    assert_no_probe_links(&fx).await;

    fx.drop_db().await;
}

/// A duplicate evidence id is refused before the edge declarations are checked
/// against the live schema, so nothing is read or written.
#[tokio::test(flavor = "multi_thread")]
async fn a_claim_refuses_duplicate_evidence_before_live_check() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(GHOST_SCHEMA, &DECL_MISSING));
    let e = MemId::new("mem/ep/dup");

    let err = w
        .assert_belief_with_edges(
            &run_ctx(),
            draft("probe dup"),
            &[e.clone(), e],
            DerivationMethod::LlmSynthesis,
            &[BeliefEdge {
                relation: "probe-link".to_string(),
                players: vec![("probe-missing".to_string(), GraphValue::from("s1"))],
                attrs: vec![],
            }],
        )
        .await
        .expect_err("duplicate evidence is refused");
    match err {
        EpistemicError::InvalidInput(m) => {
            assert!(
                m.contains("mem/ep/dup") && m.contains("more than once"),
                "{m}"
            )
        }
        other => panic!("expected InvalidInput, got {other:?}"),
    }
    assert_eq!(beliefs_titled(&fx, "probe dup").await, 0);

    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn live_schema_mismatch_is_refused_before_writing() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(GHOST_SCHEMA, &DECL_MISSING));

    let err = w
        .assert_belief_with_edges(
            &run_ctx(),
            draft("probe ghost"),
            &[],
            DerivationMethod::LlmSynthesis,
            &[BeliefEdge {
                relation: "probe-link".to_string(),
                players: vec![("probe-missing".to_string(), GraphValue::from("s1"))],
                attrs: vec![],
            }],
        )
        .await
        .expect_err("a declaration absent from the database is refused");
    match err {
        EpistemicError::SchemaMismatch { label, message } => {
            let named = label
                .as_deref()
                .is_some_and(|l| l.contains("probe-missing"))
                || message.contains("probe-missing");
            assert!(named, "the mismatch names the role: {label:?} {message}")
        }
        other => panic!("expected SchemaMismatch, got {other:?}"),
    }
    assert_eq!(beliefs_titled(&fx, "probe ghost").await, 0);

    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn two_edges_of_one_relation_both_land() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));

    let id = w
        .assert_belief_with_edges(
            &run_ctx(),
            draft("probe two edges"),
            &[],
            DerivationMethod::LlmSynthesis,
            &[
                edge("probe-object", "t1", "yes"),
                edge("probe-object", "t2", "no"),
            ],
        )
        .await
        .expect("both edges commit");

    let links = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{}";
                 $l isa probe-link, links (probe-claim: $b, probe-object: $o);
                 $o has concept-id $oid;
               fetch {{ "o": $oid }};"#,
            id.0
        ))
        .await;
    let mut objects: Vec<String> = links
        .iter()
        .map(|l| l["o"].as_str().unwrap().to_string())
        .collect();
    objects.sort();
    assert_eq!(objects, ["t1", "t2"]);

    fx.drop_db().await;
}

const TAG_READ: &str = "given $t: string;
     match $p isa probe-target, has probe-tag $tag, has probe-ref $r;
     $tag == $t;
     fetch { \"ref\": $r, \"tag\": $tag };";

async fn seed_tagged_targets(fx: &Fixture) {
    fx.raw_write(
        r#"insert
             $a isa probe-target, has concept-id "c/r1", has probe-ref "r1", has probe-tag "red";
             $b isa probe-target, has concept-id "c/r2", has probe-ref "r2", has probe-tag "red";
             $c isa probe-target, has concept-id "c/r3", has probe-ref "r3", has probe-tag "blue";
             $d isa probe-target, has concept-id "c/r4", has probe-ref "r4", has probe-tag "green";"#,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn read_rows_returns_the_union_with_each_matched_key() {
    let fx = Fixture::new().await;
    seed_tagged_targets(&fx).await;

    let rows = vec![
        vec![GraphValue::from("red")],
        vec![GraphValue::from("blue")],
    ];
    let docs = fx
        .store()
        .read_rows(TAG_READ, &["t".to_string()], &rows)
        .await
        .expect("a multi-row read succeeds");

    let mut got: Vec<(String, String)> = docs
        .iter()
        .map(|d| {
            (
                d["tag"].as_str().unwrap().to_string(),
                d["ref"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    got.sort();
    assert_eq!(
        got,
        vec![
            ("blue".to_string(), "r3".to_string()),
            ("red".to_string(), "r1".to_string()),
            ("red".to_string(), "r2".to_string()),
        ]
    );

    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn read_rows_with_no_rows_issues_no_query() {
    // The database does not exist, so any query (even opening a transaction) would
    // fail; an empty batch still succeeds.
    let docs = absent_store()
        .read_rows(TAG_READ, &["t".to_string()], &[])
        .await
        .expect("empty rows return without a query");
    assert!(docs.is_empty());
}

/// A store over a database that does not exist, so any query it ran would fail.
fn absent_store() -> RouterGraphStore {
    let router = TypeDbRouter::new(DbConfig {
        address: "localhost:1729".to_string(),
        database: format!(
            "betest_absent_{}",
            Ulid::generate().to_string().to_lowercase()
        ),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    });
    RouterGraphStore::new(Arc::new(Mutex::new(router)))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_without_fetch_is_refused() {
    let fx = Fixture::new().await;
    seed_tagged_targets(&fx).await;
    let err = fx
        .store()
        .read("match $x isa probe-target;", &[], &[])
        .await
        .expect_err("a read that fetches nothing is refused");
    assert!(matches!(err, EpistemicError::InvalidInput(_)), "{err:?}");
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn read_rows_refuses_a_row_of_the_wrong_length() {
    // Validation runs before any query, so the absent database is never reached.
    let store = absent_store();
    let rows = vec![
        vec![GraphValue::from("red")],
        vec![GraphValue::from("blue"), GraphValue::from("extra")],
    ];
    let err = store
        .read_rows(TAG_READ, &["t".to_string()], &rows)
        .await
        .expect_err("a ragged row is refused");
    assert!(matches!(err, EpistemicError::InvalidInput(_)), "{err:?}");

    let err = store
        .read_rows(TAG_READ, &[], &[Vec::new()])
        .await
        .expect_err("empty vars are refused");
    assert!(matches!(err, EpistemicError::InvalidInput(_)), "{err:?}");
}

// ── The belief card's domain edges ───────────────────────────────────────────

mod card_edges {
    use std::sync::Arc;

    use gecko_engine::db::TransactionReader;
    use gecko_extension_api::{
        ActorId, DerivationMethod, EpisodeDraft, EpistemicError, EpistemicWriter, MemId,
        ProvenanceSource, RunContext,
    };
    use mem_gecko::MemWriter;
    use mem_gecko::reads::{self, BeliefCardView, KeyHint, ReadScope};

    use super::{Fixture, draft, run_ctx};

    async fn card(
        fx: &Fixture,
        actor: &str,
        id: &MemId,
        hints: &[KeyHint],
    ) -> Result<Option<BeliefCardView>, EpistemicError> {
        let handle = fx.shared.lock().await.graph_handle().await.unwrap();
        let reader = TransactionReader::open(handle).await.unwrap();
        let actor = ActorId::new(actor);
        let scope = ReadScope::new(&reader, &actor, chrono::Utc::now()).with_key_hints(hints);
        reads::belief_card(&scope, &id.0).await
    }

    async fn claim(fx: &Fixture) -> (MemWriter, MemId) {
        let w = MemWriter::without_embedder(Arc::new(fx.store()));
        let id = w
            .assert_belief(
                &run_ctx(),
                draft("a claim"),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .unwrap();
        (w, id)
    }

    async fn link(fx: &Fixture, b: &MemId, players: &str) {
        fx.raw_write(&format!(
            "match $b isa belief, has concept-id \"{}\";
             insert {players}",
            b.0
        ))
        .await;
    }

    async fn define(fx: &Fixture, schema: &str) {
        fx.shared.lock().await.apply_schema(schema).await.unwrap();
    }

    fn hint(relation: &str, role: &str, key: &str) -> KeyHint {
        KeyHint {
            relation: relation.into(),
            role: role.into(),
            key: key.into(),
        }
    }

    const SUBJECT_AND_TARGET: &str = r#"$s isa concept, has concept-id "s1", has title "S one",
                    has body "a whole document", has code-block "run()";
               $t isa probe-target, has concept-id "t1", has probe-ref "R1", has probe-tag "x";
               probe-link (probe-claim: $b, probe-subject: $s, probe-object: $t),
                 has probe-verdict "yes";"#;

    #[tokio::test]
    async fn card_shows_a_probe_edge_with_compact_player_fields() {
        let fx = Fixture::new().await;
        let (_w, b) = claim(&fx).await;
        link(&fx, &b, SUBJECT_AND_TARGET).await;

        let card = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        assert_eq!(card.domain_edges.len(), 1, "{:?}", card.domain_edges);
        let edge = &card.domain_edges[0];
        assert_eq!(edge.relation, "probe-link");
        assert_eq!(edge.belief_role, "probe-claim");
        assert_eq!(edge.attrs["probe-verdict"], serde_json::json!("yes"));
        let subject = &edge.players["probe-subject"][0];
        assert_eq!(subject.type_label, "concept");
        assert_eq!(subject.fields["concept-id"], serde_json::json!("s1"));
        assert_eq!(subject.fields["title"], serde_json::json!("S one"));
        assert!(!subject.fields.contains_key("body"));
        assert!(!subject.fields.contains_key("code-block"));
        let object = &edge.players["probe-object"][0];
        assert_eq!(object.type_label, "probe-target");
        assert!(!object.fields.contains_key("probe-ref"), "no hint, no key");
        assert!(!object.fields.contains_key("probe-tag"));

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn a_run_page_carries_each_beliefs_domain_edges() {
        let fx = Fixture::new().await;
        let w = MemWriter::without_embedder(Arc::new(fx.store()));
        let ctx = run_ctx();
        let mut beliefs = Vec::new();
        for text in ["first claim", "second claim"] {
            beliefs.push(
                w.assert_belief(&ctx, draft(text), &[], DerivationMethod::HumanAssertion)
                    .await
                    .unwrap(),
            );
        }
        link(&fx, &beliefs[0], SUBJECT_AND_TARGET).await;
        link(
            &fx,
            &beliefs[1],
            r#"$s isa concept, has concept-id "s2";
               $t isa probe-target, has concept-id "t2", has probe-ref "R2";
               probe-link (probe-claim: $b, probe-subject: $s, probe-object: $t),
                 has probe-verdict "no";"#,
        )
        .await;

        let hints = [hint("probe-link", "probe-object", "probe-ref")];
        let handle = fx.shared.lock().await.graph_handle().await.unwrap();
        let reader = TransactionReader::open(handle).await.unwrap();
        let actor = ActorId::new("agent-1");
        let scope = ReadScope::new(&reader, &actor, chrono::Utc::now()).with_key_hints(&hints);
        let page = reads::run_page(&scope, &ctx.run_id.to_string())
            .await
            .unwrap()
            .expect("the run is visible to its author");
        assert_eq!(page.beliefs.items.len(), 2);
        for b in &page.beliefs.items {
            let card = card(&fx, "agent-1", &MemId(b.row.id.clone()), &hints)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(b.domain_edges.len(), 1, "{}", b.row.id);
            assert_eq!(b.domain_edges, card.domain_edges, "{}", b.row.id);
        }

        drop(reader);
        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_key_hint_adds_the_declared_key() {
        let fx = Fixture::new().await;
        let (_w, b) = claim(&fx).await;
        link(&fx, &b, SUBJECT_AND_TARGET).await;

        let hints = [hint("probe-link", "probe-object", "probe-ref")];
        let card = card(&fx, "agent-1", &b, &hints).await.unwrap().unwrap();
        let object = &card.domain_edges[0].players["probe-object"][0];
        assert_eq!(object.fields["probe-ref"], serde_json::json!("R1"));
        assert!(!object.fields.contains_key("probe-tag"));

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_an_invalid_key_hint_is_skipped() {
        let fx = Fixture::new().await;
        let (_w, b) = claim(&fx).await;
        link(&fx, &b, SUBJECT_AND_TARGET).await;

        let hints = [
            hint("probe-link", "probe-object", "probe-ref; delete"),
            hint("probe-link", "probe-object", "probe-ref"),
        ];
        let card = card(&fx, "agent-1", &b, &hints).await.unwrap().unwrap();
        let object = &card.domain_edges[0].players["probe-object"][0];
        assert_eq!(
            object.fields["probe-ref"],
            serde_json::json!("R1"),
            "the valid hint applies"
        );
        assert_eq!(
            object.fields.len(),
            2,
            "only concept-id and probe-ref: {object:?}"
        );

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_shows_a_retired_player_without_its_optional_key() {
        let fx = Fixture::new().await;
        let (_w, b) = claim(&fx).await;
        link(
            &fx,
            &b,
            r#"$s isa concept, has concept-id "s1", has retired-at 2026-03-01T00:00:00;
               $t isa probe-target, has concept-id "t1";
               probe-link (probe-claim: $b, probe-subject: $s, probe-object: $t),
                 has probe-verdict "no";"#,
        )
        .await;

        let hints = [hint("probe-link", "probe-object", "probe-ref")];
        let card = card(&fx, "agent-1", &b, &hints).await.unwrap().unwrap();
        assert_eq!(card.domain_edges.len(), 1);
        let edge = &card.domain_edges[0];
        let subject = &edge.players["probe-subject"][0];
        assert!(subject.fields.contains_key("retired-at"));
        assert!(!subject.fields.contains_key("title"), "absent, not null");
        assert!(
            !edge.players["probe-object"][0]
                .fields
                .contains_key("probe-ref")
        );

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_keeps_both_players_of_a_role() {
        let fx = Fixture::new().await;
        define(
            &fx,
            r#"define
  relation probe-multi @doc("Test edge with a many-player role."),
      relates probe-many @card(0..) @doc("Many."),
      relates probe-claim @doc("The belief.");
  concept plays probe-multi:probe-many;
  belief plays probe-multi:probe-claim;
"#,
        )
        .await;
        let (_w, b) = claim(&fx).await;
        link(
            &fx,
            &b,
            r#"$x isa concept, has concept-id "x2"; $y isa concept, has concept-id "x1";
               probe-multi (probe-claim: $b, probe-many: $x, probe-many: $y);"#,
        )
        .await;

        let card = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        let many: Vec<_> = card.domain_edges[0].players["probe-many"]
            .iter()
            .map(|p| p.fields["concept-id"].clone())
            .collect();
        assert_eq!(many, vec![serde_json::json!("x1"), serde_json::json!("x2")]);

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_drops_an_edge_with_a_hidden_memory_item_player() {
        let fx = Fixture::new().await;
        define(
            &fx,
            r#"define
  relation probe-mem @doc("Test edge to an episode."),
      relates probe-ep @doc("The episode."),
      relates probe-claim @doc("The belief.");
  episode plays probe-mem:probe-ep;
  belief plays probe-mem:probe-claim;
"#,
        )
        .await;
        let (w, b) = claim(&fx).await;
        let now = chrono::Utc::now();
        let episode = |actor: &str| {
            let ctx = RunContext::new(ActorId::new(actor), ProvenanceSource::Manual, now);
            let w = &w;
            async move {
                w.observe(
                    &ctx,
                    EpisodeDraft {
                        text: "seen".into(),
                        event_time: now,
                        ingest_time: now,
                    },
                )
                .await
                .unwrap()
            }
        };
        let mine = episode("agent-1").await;
        let theirs = episode("agent-2").await;
        for ep in [&mine, &theirs] {
            fx.raw_write(&format!(
                "match $b isa belief, has concept-id \"{}\"; $e isa episode, has concept-id \"{}\";
                 insert probe-mem (probe-claim: $b, probe-ep: $e);",
                b.0, ep.0
            ))
            .await;
        }

        let card = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        let eps: Vec<_> = card
            .domain_edges
            .iter()
            .map(|e| e.players["probe-ep"][0].fields["concept-id"].clone())
            .collect();
        assert_eq!(eps, vec![serde_json::json!(mine.0)]);

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_survives_an_abstract_edge_relation() {
        let fx = Fixture::new().await;
        define(
            &fx,
            r#"define
  relation probe-base @abstract @doc("An abstract edge."),
      relates pclaim @doc("The belief."),
      relates pthing @doc("The thing.");
  relation probe-sub sub probe-base @doc("A concrete edge.");
  belief plays probe-base:pclaim;
  concept plays probe-base:pthing;
"#,
        )
        .await;
        let (w, b) = claim(&fx).await;
        link(
            &fx,
            &b,
            r#"$c isa concept, has concept-id "c1"; probe-sub (pclaim: $b, pthing: $c);"#,
        )
        .await;
        let unlinked = w
            .assert_belief(
                &run_ctx(),
                draft("no edges"),
                &[],
                DerivationMethod::HumanAssertion,
            )
            .await
            .unwrap();

        let linked = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        assert_eq!(linked.domain_edges.len(), 1, "{:?}", linked.domain_edges);
        assert_eq!(linked.domain_edges[0].relation, "probe-sub");
        assert_eq!(linked.domain_edges[0].belief_role, "pclaim");
        assert_eq!(
            linked.domain_edges[0].players["pthing"][0].fields["concept-id"],
            serde_json::json!("c1")
        );
        let plain = card(&fx, "agent-1", &unlinked, &[]).await.unwrap().unwrap();
        assert!(plain.domain_edges.is_empty());

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_shows_a_player_whose_type_owns_nothing() {
        let fx = Fixture::new().await;
        define(
            &fx,
            r#"define
  entity bare-thing @doc("Owns no attributes."), plays probe-bare:pbare;
  relation probe-bare @doc("An edge to a bare thing."),
      relates pclaim @doc("The belief."),
      relates pbare @doc("The bare thing.");
  belief plays probe-bare:pclaim;
"#,
        )
        .await;
        let (_w, b) = claim(&fx).await;
        link(
            &fx,
            &b,
            "$x isa bare-thing; probe-bare (pclaim: $b, pbare: $x);",
        )
        .await;

        let card = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        let bare = &card.domain_edges[0].players["pbare"][0];
        assert_eq!(bare.type_label, "bare-thing");
        assert!(bare.fields.is_empty());

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_shows_a_multi_valued_title() {
        let fx = Fixture::new().await;
        define(
            &fx,
            r#"define
  entity multi-thing @doc("Has many titles."), owns title @card(0..), plays probe-many-t:pm;
  relation probe-many-t @doc("An edge to a many-titled thing."),
      relates pclaim @doc("The belief."),
      relates pm @doc("The thing.");
  belief plays probe-many-t:pclaim;
"#,
        )
        .await;
        let (_w, b) = claim(&fx).await;
        link(
            &fx,
            &b,
            r#"$m isa multi-thing, has title "one", has title "two"; probe-many-t (pclaim: $b, pm: $m);"#,
        )
        .await;

        let card = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        let titles = card.domain_edges[0].players["pm"][0].fields["title"].clone();
        let mut titles: Vec<String> = serde_json::from_value(titles).unwrap();
        titles.sort();
        assert_eq!(titles, vec!["one", "two"]);

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_keeps_an_edge_with_no_other_player() {
        let fx = Fixture::new().await;
        define(
            &fx,
            r#"define
  relation probe-flag @doc("A flag on a belief alone."),
      owns probe-tag,
      relates pclaim @doc("The belief.");
  belief plays probe-flag:pclaim;
"#,
        )
        .await;
        let (_w, b) = claim(&fx).await;
        link(
            &fx,
            &b,
            r#"probe-flag (pclaim: $b), has probe-tag "flagged";"#,
        )
        .await;

        let card = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        assert_eq!(card.domain_edges.len(), 1, "{:?}", card.domain_edges);
        let edge = &card.domain_edges[0];
        assert_eq!(edge.relation, "probe-flag");
        assert_eq!(edge.belief_role, "pclaim");
        assert_eq!(edge.attrs["probe-tag"], serde_json::json!("flagged"));
        assert!(edge.players.is_empty());

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_keeps_an_edge_where_the_belief_plays_two_roles() {
        let fx = Fixture::new().await;
        define(
            &fx,
            r#"define
  relation probe-two @doc("A belief in two roles."),
      relates r-one @doc("First belief role."),
      relates r-two @doc("Second belief role."),
      relates r-target @doc("The target.");
  belief plays probe-two:r-one, plays probe-two:r-two;
  concept plays probe-two:r-target;
"#,
        )
        .await;
        let (_w, b) = claim(&fx).await;
        link(
            &fx,
            &b,
            r#"$c isa concept, has concept-id "c1"; probe-two (r-one: $b, r-two: $b, r-target: $c);"#,
        )
        .await;

        let card = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        assert!(!card.domain_edges.is_empty(), "the edge is not dropped");
        let roles: Vec<&str> = card
            .domain_edges
            .iter()
            .map(|e| e.belief_role.as_str())
            .collect();
        assert_eq!(
            roles,
            vec!["r-one", "r-two"],
            "one edge per role the belief plays"
        );
        for edge in &card.domain_edges {
            assert_eq!(edge.players["r-target"].len(), 1, "{edge:?}");
            assert_eq!(
                edge.players["r-target"][0].fields["concept-id"],
                serde_json::json!("c1")
            );
        }

        fx.drop_db().await;
    }

    #[tokio::test]
    async fn card_skips_cut_leftover_relations() {
        let fx = Fixture::new().await;
        define(
            &fx,
            r#"define
  relation support @doc("A cut leftover."),
      relates supported @doc("Supported."),
      relates supporter @doc("Supporter.");
  belief plays support:supported;
  concept plays support:supporter;
"#,
        )
        .await;
        let (_w, b) = claim(&fx).await;
        link(
            &fx,
            &b,
            r#"$c isa concept, has concept-id "c1"; support (supported: $b, supporter: $c);"#,
        )
        .await;

        let card = card(&fx, "agent-1", &b, &[]).await.unwrap().unwrap();
        assert!(card.domain_edges.is_empty(), "{:?}", card.domain_edges);

        fx.drop_db().await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_supersede_of_an_edged_belief_is_refused() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let claim = w
        .assert_belief_with_edges(
            &ctx,
            BeliefDraft {
                visibility: Some(Visibility::Team),
                ..draft("a team claim")
            },
            &[],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "t1", "yes")],
        )
        .await
        .expect("the claim commits");

    let err = MemWriter::without_embedder(Arc::new(fx.store()))
        .supersede(
            &ctx,
            claim.clone(),
            draft("the revised claim"),
            "revised",
            SupersedeMode::Correction,
        )
        .await
        .expect_err("a plain supersede would drop the claim's edge");

    let m = invalid_input(err);
    assert!(m.contains("`probe-link`"), "{m}");
    assert!(m.contains("retract"), "{m}");
    assert_eq!(states_of(&fx, &claim).await, ["asserted"]);
    assert_eq!(beliefs_titled(&fx, "the revised claim").await, 0);
    fx.drop_db().await;
}

/// A belief that plays in several instances of one relation, domain and mem alike,
/// reads each relation label once.
#[tokio::test(flavor = "multi_thread")]
async fn relation_labels_read_once_per_label() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let mw = Arc::new(
        MemWriter::without_embedder(Arc::new(fx.store()))
            .with_belief_edges(registry(PROBE_SCHEMA, &DECL_BY_REF)),
    );
    let w = mw.edge_writer_for("probe-ext").expect("probe-ext binds");
    let ctx = run_ctx();
    let mut evidence = Vec::new();
    for text in ["evidence one", "evidence two", "evidence three"] {
        evidence.push(
            mw.assert_belief(&ctx, draft(text), &[], DerivationMethod::HumanAssertion)
                .await
                .expect("evidence commits"),
        );
    }
    let claim = w
        .assert_belief_with_edges(
            &ctx,
            draft("a claim with many relations"),
            &evidence,
            DerivationMethod::LlmSynthesis,
            &[
                edge("probe-object", "t1", "yes"),
                edge("probe-object", "t2", "no"),
            ],
        )
        .await
        .expect("the claim commits");

    let labels = mw
        .relation_labels_for_test(&claim, &ctx.actor)
        .await
        .expect("the labels read");
    let mut unique = labels.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(labels.len(), unique.len(), "one row per label: {labels:?}");
    assert!(labels.iter().any(|l| l == "probe-link"), "{labels:?}");
    assert!(
        labels.len() > 1,
        "the claim's mem relations read too: {labels:?}"
    );
    fx.drop_db().await;
}

/// Regression check: a belief with no domain edge supersedes as before.
#[tokio::test(flavor = "multi_thread")]
async fn plain_supersede_of_an_edge_free_belief_is_unchanged() {
    let fx = Fixture::new().await;
    let ctx = run_ctx();
    let mw = MemWriter::without_embedder(Arc::new(fx.store()));
    let old = mw
        .assert_belief(
            &ctx,
            draft("an edge-free belief"),
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect("the belief commits");

    let new = mw
        .supersede(
            &ctx,
            old.clone(),
            draft("its successor"),
            "revised",
            SupersedeMode::Correction,
        )
        .await
        .expect("an edge-free belief may be superseded")
        .id;

    assert_eq!(states_of(&fx, &old).await, ["superseded"]);
    assert_eq!(states_of(&fx, &new).await, ["asserted"]);
    fx.drop_db().await;
}

/// A belief that no longer holds gets the usual refusal, never the edge refusal.
#[tokio::test(flavor = "multi_thread")]
async fn an_already_superseded_edged_belief_gets_the_usual_refusal() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let old = edged_claim(&w, &ctx, "superseded claim").await;
    w.supersede_belief_with_edges(
        &ctx,
        old.clone(),
        draft("its edged successor"),
        "re-checked",
        SupersedeMode::Correction,
        DerivationMethod::LlmSynthesis,
        &[],
        &[edge("probe-object", "t2", "no")],
        &[],
        Carry::default(),
    )
    .await
    .expect("the primitive commits");

    let err = MemWriter::without_embedder(Arc::new(fx.store()))
        .supersede(
            &ctx,
            old.clone(),
            draft("a late successor"),
            "late",
            SupersedeMode::Correction,
        )
        .await
        .expect_err("a superseded belief cannot be superseded again");

    let EpistemicError::Refused { message: m, .. } = &err else {
        panic!("expected the usual refusal, got {err:?}");
    };
    assert!(m.contains("superseded"), "{m}");
    assert!(!m.contains("probe-link"), "{m}");
    assert_eq!(beliefs_titled(&fx, "a late successor").await, 0);
    fx.drop_db().await;
}

/// A belief the caller cannot see gets the not-visible refusal, which never reveals
/// whether it carries an edge.
#[tokio::test(flavor = "multi_thread")]
async fn a_hidden_edged_belief_gets_the_not_visible_refusal() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let owner = RunContext::new(
        ActorId::new("agent-2"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    );
    let hidden = w
        .assert_belief_with_edges(
            &owner,
            BeliefDraft {
                visibility: Some(Visibility::Private),
                ..draft("a private claim")
            },
            &[],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "t1", "yes")],
        )
        .await
        .expect("the private claim commits");

    let err = MemWriter::without_embedder(Arc::new(fx.store()))
        .supersede(
            &run_ctx(),
            hidden.clone(),
            draft("an outsider's successor"),
            "outsider",
            SupersedeMode::Correction,
        )
        .await
        .expect_err("another actor's private belief cannot be superseded");

    let EpistemicError::NotFound { message: m, .. } = &err else {
        panic!("expected the usual refusal, got {err:?}");
    };
    assert!(m.contains("not a current belief visible"), "{m}");
    assert!(!m.contains("probe-link"), "{m}");
    assert_eq!(states_of(&fx, &hidden).await, ["asserted"]);
    fx.drop_db().await;
}

// ── The supersede-with-edges primitive ────────────────────────────────────────

/// A second probe extension's schema: one relation linking a belief to a concept.
const OTHER_SCHEMA: &str = r#"define
  relation other-link @doc("Second test belief edge."),
      relates other-subject @doc("Subject."),
      relates other-claim @doc("The belief.");
  concept plays other-link:other-subject;
  belief plays other-link:other-claim;
"#;

static OTHER_DECL: [BeliefEdgeDecl; 1] = [BeliefEdgeDecl {
    relation: "other-link",
    belief_role: "other-claim",
    roles: &[RoleDecl {
        role: "other-subject",
        player: "concept",
        key: "concept-id",
    }],
    owned_attrs: &[],
    scope: EdgeScope::EVERYWHERE,
}];

/// [`registry`] with a second extension, `other-ext`, declaring `other-link`.
fn registry_with_other(
    schema: &'static str,
    decls: &'static [BeliefEdgeDecl],
) -> BeliefEdgeRegistry {
    BeliefEdgeRegistry::build(
        CORE_SCHEMA,
        mem_gecko::MemGecko::new().schema(),
        &[
            ExtensionFragment {
                name: "probe-ext",
                schema,
                decls,
            },
            ExtensionFragment {
                name: "other-ext",
                schema: OTHER_SCHEMA,
                decls: &OTHER_DECL,
            },
        ],
    )
    .expect("registry builds")
}

/// An edge under [`DECL_MISSING`], whose role the applied schema never defines, so
/// its live check fails.
fn ghost_edge() -> BeliefEdge {
    BeliefEdge {
        relation: "probe-link".to_string(),
        players: vec![("probe-missing".to_string(), GraphValue::from("s1"))],
        attrs: vec![],
    }
}

fn plain_writer(fx: &Fixture) -> MemWriter {
    MemWriter::without_embedder(Arc::new(fx.store()))
}

/// The `belief-state` of each belief with concept id `id`.
async fn states_of(fx: &Fixture, id: &MemId) -> Vec<String> {
    fx.raw_fetch(&format!(
        r#"match $b isa belief, has concept-id "{}", has belief-state $s;
           fetch {{ "s": $s }};"#,
        id.0
    ))
    .await
    .iter()
    .map(|d| d["s"].as_str().unwrap().to_string())
    .collect()
}

/// The concept ids of the `probe-object` players of `id`'s probe-links.
async fn probe_objects_of(fx: &Fixture, id: &MemId) -> Vec<String> {
    let mut out: Vec<String> = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{}";
                 $l isa probe-link, links (probe-claim: $b, probe-object: $o);
                 $o has concept-id $oid;
               fetch {{ "o": $oid }};"#,
            id.0
        ))
        .await
        .iter()
        .map(|d| d["o"].as_str().unwrap().to_string())
        .collect();
    out.sort();
    out
}

/// Asserts a belief titled `text` carrying one `probe-link` to `t1`.
async fn edged_claim(
    w: &Arc<dyn gecko_extension_api::BeliefEdgeWriter>,
    ctx: &RunContext,
    text: &str,
) -> MemId {
    w.assert_belief_with_edges(
        ctx,
        draft(text),
        &[],
        DerivationMethod::LlmSynthesis,
        &[edge("probe-object", "t1", "yes")],
    )
    .await
    .expect("the edged claim commits")
}

fn invalid_input(e: EpistemicError) -> String {
    match e {
        EpistemicError::InvalidInput(m) => m,
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn primitive_commits_successor_edge_and_lineage() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let old = edged_claim(&w, &ctx, "primitive old").await;

    let new = w
        .supersede_belief_with_edges(
            &ctx,
            old.clone(),
            draft("primitive new"),
            "re-checked",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[],
            &[edge("probe-object", "t2", "no")],
            &[],
            Carry::default(),
        )
        .await
        .expect("the primitive commits")
        .id;

    assert_eq!(states_of(&fx, &new).await, ["asserted"]);
    assert_eq!(probe_objects_of(&fx, &new).await, ["t2"]);
    assert_eq!(states_of(&fx, &old).await, ["superseded"]);
    let lineage = fx
        .raw_fetch(&format!(
            r#"match
                 $o isa belief, has concept-id "{}";
                 $n isa belief, has concept-id "{}";
                 $s isa supersession, links (superseded: $o, superseding: $n);
               fetch {{ "r": $s.supersession-reason }};"#,
            old.0, new.0
        ))
        .await;
    assert_eq!(lineage.len(), 1, "{lineage:?}");
    assert_eq!(lineage[0]["r"], "re-checked");

    fx.drop_db().await;
}

/// The pin that a team claim's successor stays team when its draft names no
/// visibility.
#[tokio::test(flavor = "multi_thread")]
async fn primitive_successor_inherits_team_visibility() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let claim = w
        .assert_belief_with_edges(
            &ctx,
            BeliefDraft {
                visibility: Some(Visibility::Team),
                ..draft("a team claim")
            },
            &[],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "t1", "yes")],
        )
        .await
        .expect("the claim commits");

    let successor = w
        .supersede_belief_with_edges(
            &ctx,
            claim,
            draft("the revised claim"),
            "revised",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[],
            &[edge("probe-object", "t1", "yes")],
            &[],
            Carry::default(),
        )
        .await
        .expect("a team claim may be superseded")
        .id;

    let vis = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
                 $o isa ownership, links (owned: $b), has visibility $v;
               fetch {{ "v": $v }};"#,
            successor.0
        ))
        .await;
    assert_eq!(vis.len(), 1, "{vis:?}");
    assert_eq!(vis[0]["v"], "team");
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn primitive_correction_keeps_held_since() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let since = chrono::Utc::now() - chrono::Duration::days(30);
    let old = w
        .assert_belief_with_edges(
            &ctx,
            BeliefDraft {
                valid_from: Some(since),
                ..draft("held a while")
            },
            &[],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "t1", "yes")],
        )
        .await
        .expect("the claim commits");

    let new = w
        .supersede_belief_with_edges(
            &ctx,
            old,
            draft("held a while, corrected"),
            "typo",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[],
            &[edge("probe-object", "t1", "yes")],
            &[],
            Carry::default(),
        )
        .await
        .expect("the correction commits")
        .id;

    let rows = plain_writer(&fx)
        .current_rows_for_test(&new, &ctx.actor)
        .await
        .expect("rows read");
    let earliest = rows.iter().map(|&(vf, _)| vf).min().expect("a row");
    assert_eq!(
        earliest.timestamp_micros(),
        since.timestamp_micros(),
        "{rows:?}"
    );
    assert_eq!(rows.len(), 1, "the successor has only old's row: {rows:?}");
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn primitive_failing_edge_commits_nothing() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let old = edged_claim(&w, &ctx, "atomic old").await;

    let err = w
        .supersede_belief_with_edges(
            &ctx,
            old.clone(),
            draft("atomic new"),
            "bad target",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[],
            &[edge("probe-object", "nope", "yes")],
            &[],
            Carry::default(),
        )
        .await
        .expect_err("a missing target commits nothing");
    let EpistemicError::Storage(msg) = &err else {
        panic!("expected Storage, got {err:?}");
    };
    assert!(msg.contains("probe-link"), "{msg}");
    assert!(msg.contains("probe-object probe-ref=nope"), "{msg}");
    assert_eq!(states_of(&fx, &old).await, ["asserted"]);
    assert_eq!(beliefs_titled(&fx, "atomic new").await, 0);
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn primitive_refuses_an_unsupplied_edge() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let old = edged_claim(&w, &ctx, "covered old").await;

    let err = w
        .supersede_belief_with_edges(
            &ctx,
            old.clone(),
            draft("covered new"),
            "drops it silently",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[],
            &[],
            &[],
            Carry::default(),
        )
        .await
        .expect_err("an edge neither supplied nor dropped is refused");
    let msg = invalid_input(err);
    assert!(msg.contains("`probe-link`"), "{msg}");
    assert_eq!(states_of(&fx, &old).await, ["asserted"]);
    assert_eq!(beliefs_titled(&fx, "covered new").await, 0);
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn primitive_drops_a_named_edge_at_a_world_time() {
    use gecko_extension_api::EpistemicReader;

    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let start = chrono::Utc::now() - chrono::Duration::days(30);
    let eff = chrono::Utc::now() - chrono::Duration::days(10);
    let old = w
        .assert_belief_with_edges(
            &ctx,
            BeliefDraft {
                valid_from: Some(start),
                ..draft("detects until eff")
            },
            &[],
            DerivationMethod::LlmSynthesis,
            &[edge("probe-object", "t1", "yes")],
        )
        .await
        .expect("the claim commits");

    let s = w
        .supersede_belief_with_edges(
            &ctx,
            old.clone(),
            BeliefDraft {
                valid_from: Some(eff),
                ..draft("no longer detects")
            },
            "stopped",
            SupersedeMode::WorldChange,
            DerivationMethod::LlmSynthesis,
            &[],
            &[],
            &["probe-link"],
            Carry::default(),
        )
        .await
        .expect("a named drop commits");
    assert_eq!(s.mode, SupersedeMode::WorldChange);
    assert!(probe_objects_of(&fx, &s.id).await.is_empty());
    assert_eq!(
        probe_objects_of(&fx, &old).await,
        ["t1"],
        "old keeps its edge"
    );

    let reader = plain_writer(&fx);
    let before = reader
        .believed_at(&ctx, eff - chrono::Duration::seconds(1))
        .await
        .expect("read before eff");
    assert!(before.contains(&old), "{before:?}");
    assert!(!before.contains(&s.id), "{before:?}");
    let after = reader
        .believed_at(&ctx, eff + chrono::Duration::seconds(1))
        .await
        .expect("read after eff");
    assert!(!after.contains(&old), "{after:?}");
    assert!(after.contains(&s.id), "{after:?}");
    fx.drop_db().await;
}

/// Each bad `dropped` is refused before any graph read or live check: the edge is
/// one whose live check fails, so a late check would refuse with that instead.
#[tokio::test(flavor = "multi_thread")]
async fn primitive_refuses_bad_dropped_before_any_read() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry_with_other(GHOST_SCHEMA, &DECL_MISSING));
    let ctx = run_ctx();
    let old = plain_writer(&fx)
        .assert_belief(
            &ctx,
            draft("dropped old"),
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect("old commits");

    let cases: [(&str, &[&str], &str); 4] = [
        (
            "another extension's relation",
            &["other-link"],
            "registered to extension `other-ext`",
        ),
        (
            "an undeclared relation",
            &["no-such-rel"],
            "no extension declares",
        ),
        (
            "a duplicate",
            &["probe-link", "probe-link"],
            "more than once",
        ),
        ("a supplied relation", &["probe-link"], "also supplied"),
    ];
    for (name, dropped, want) in cases {
        let err = w
            .supersede_belief_with_edges(
                &ctx,
                old.clone(),
                draft("dropped new"),
                "bad dropped",
                SupersedeMode::Correction,
                DerivationMethod::LlmSynthesis,
                &[],
                &[ghost_edge()],
                dropped,
                Carry::default(),
            )
            .await
            .expect_err(name);
        let msg = invalid_input(err);
        assert!(msg.contains(want), "{name}: {msg}");
        assert!(!msg.contains("database schema"), "{name}: {msg}");
    }
    assert_eq!(states_of(&fx, &old).await, ["asserted"]);
    assert_eq!(beliefs_titled(&fx, "dropped new").await, 0);
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn primitive_refuses_duplicate_evidence_before_io() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(GHOST_SCHEMA, &DECL_MISSING));
    let ctx = run_ctx();
    let old = plain_writer(&fx)
        .assert_belief(&ctx, draft("dup old"), &[], DerivationMethod::LlmSynthesis)
        .await
        .expect("old commits");
    let e = MemId::new("mem/ep/dup");

    let err = w
        .supersede_belief_with_edges(
            &ctx,
            old.clone(),
            draft("dup new"),
            "dup",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[e.clone(), e],
            &[ghost_edge()],
            &[],
            Carry::default(),
        )
        .await
        .expect_err("duplicate evidence is refused");
    let msg = invalid_input(err);
    assert!(msg.contains("supersede"), "{msg}");
    assert!(
        msg.contains("mem/ep/dup") && msg.contains("more than once"),
        "{msg}"
    );
    assert_eq!(states_of(&fx, &old).await, ["asserted"]);
    assert_eq!(beliefs_titled(&fx, "dup new").await, 0);
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_belief_written_with_edges_carries_the_embedding_pair() {
    use gecko_extension_api::Embedder;
    use gecko_semantic_index::StubEmbedder;

    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(1024));
    let model = embedder.model_id().to_string();
    let mw = Arc::new(
        MemWriter::new(Arc::new(fx.store()), Some(embedder))
            .with_belief_edges(registry(PROBE_SCHEMA, &DECL_BY_REF)),
    );
    let w = mw.edge_writer_for("probe-ext").expect("probe-ext binds");
    let id = edged_claim(&w, &run_ctx(), "embedded with its edges").await;

    let rows = fx
        .raw_fetch(&format!(
            r#"match $b isa belief, has concept-id "{}";
               fetch {{ "e": $b.belief-embedding, "m": $b.embedding-model }};"#,
            id.0
        ))
        .await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["m"], model);
    assert_eq!(rows[0]["e"].as_array().map(Vec::len), Some(1024));
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn primitive_links_evidence_to_a_recall() {
    use gecko_extension_api::{ContextBudget, Embedder, EpistemicReader, RecallQuery};
    use gecko_semantic_index::StubEmbedder;

    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let embedder: Arc<dyn Embedder> = Arc::new(StubEmbedder::new(1024));
    let mw = Arc::new(
        MemWriter::new(Arc::new(fx.store()), Some(embedder))
            .with_retrieval_provenance(true)
            .with_belief_edges(registry(PROBE_SCHEMA, &DECL_BY_REF)),
    );
    let w = mw.edge_writer_for("probe-ext").expect("probe-ext binds");
    let ctx = run_ctx();

    let evidence = mw
        .assert_belief(
            &ctx,
            draft("smb lateral movement observed"),
            &[],
            DerivationMethod::HumanAssertion,
        )
        .await
        .expect("evidence commits");
    let old = edged_claim(&w, &ctx, "host is suspicious").await;
    let chunks = mw
        .recall(
            &ctx,
            RecallQuery::now("lateral movement"),
            ContextBudget { max_chunks: 10 },
        )
        .await
        .expect("recall");
    assert!(chunks.iter().any(|c| c.id == evidence), "{chunks:?}");

    let new = w
        .supersede_belief_with_edges(
            &ctx,
            old,
            draft("host is compromised via smb"),
            "evidence",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            std::slice::from_ref(&evidence),
            &[edge("probe-object", "t1", "yes")],
            &[],
            Carry::default(),
        )
        .await
        .expect("the primitive commits")
        .id;

    let link = fx
        .raw_fetch(&format!(
            r#"match
                 $b isa belief, has concept-id "{}";
                 $re isa retrieval-event;
                 informs-synthesis (retrieval: $re, synthesized: $b);
                 surfaced (surfacer: $re, item: $ev), has was-used $u;
                 $ev has concept-id "{}";
               fetch {{ "u": $u }};"#,
            new.0, evidence.0
        ))
        .await;
    assert_eq!(link.len(), 1, "{link:?}");
    assert_eq!(link[0]["u"], true);
    fx.drop_db().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn primitive_refuses_a_downgrade() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let old = w
        .assert_belief_with_edges(
            &ctx,
            draft("stated by a human"),
            &[],
            DerivationMethod::HumanAssertion,
            &[edge("probe-object", "t1", "yes")],
        )
        .await
        .expect("the claim commits");

    let err = w
        .supersede_belief_with_edges(
            &ctx,
            old.clone(),
            draft("an llm disagrees"),
            "downgrade",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[],
            &[edge("probe-object", "t1", "no")],
            &[],
            Carry::default(),
        )
        .await
        .expect_err("invariant 7 refuses a downgrade");
    assert!(
        matches!(err, EpistemicError::EntrenchmentViolation(_)),
        "{err:?}"
    );
    assert_eq!(states_of(&fx, &old).await, ["asserted"]);
    assert_eq!(beliefs_titled(&fx, "an llm disagrees").await, 0);
    fx.drop_db().await;
}

/// A caller who cannot see `old` gets the usual not-visible refusal: the coverage
/// check reads no edge for a hidden belief, so it never reveals one.
#[tokio::test(flavor = "multi_thread")]
async fn primitive_on_a_hidden_belief_gets_the_not_visible_refusal() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let old = edged_claim(&w, &run_ctx(), "private to agent-1").await;
    let other = RunContext::new(
        ActorId::new("agent-2"),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    );

    let err = w
        .supersede_belief_with_edges(
            &other,
            old.clone(),
            draft("agent-2's take"),
            "hidden",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[],
            &[],
            &[],
            Carry::default(),
        )
        .await
        .expect_err("a hidden belief cannot be superseded");
    let EpistemicError::NotFound { message: msg, .. } = &err else {
        panic!("expected NotFound, got {err:?}");
    };
    assert!(msg.contains("not a current belief visible"), "{msg}");
    assert!(!msg.contains("probe-link"), "{msg}");
    assert_eq!(states_of(&fx, &old).await, ["asserted"]);
    assert_eq!(beliefs_titled(&fx, "agent-2's take").await, 0);
    fx.drop_db().await;
}

/// A relation in `dropped` that `old` does not carry has no effect.
#[tokio::test(flavor = "multi_thread")]
async fn primitive_dropping_a_relation_old_lacks_is_a_no_op() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = run_ctx();
    let old = plain_writer(&fx)
        .assert_belief(
            &ctx,
            draft("edge-free old"),
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect("old commits");

    let new = w
        .supersede_belief_with_edges(
            &ctx,
            old.clone(),
            draft("edge-free new"),
            "nothing to drop",
            SupersedeMode::Correction,
            DerivationMethod::LlmSynthesis,
            &[],
            &[],
            &["probe-link"],
            Carry::default(),
        )
        .await
        .expect("dropping an absent relation commits")
        .id;

    assert_eq!(states_of(&fx, &new).await, ["asserted"]);
    assert_eq!(states_of(&fx, &old).await, ["superseded"]);
    fx.drop_db().await;
}

// ── Carrying `rests-on` assumptions to the successor ─────────────────────────

fn ctx_as(actor: &str) -> RunContext {
    RunContext::new(
        ActorId::new(actor),
        ProvenanceSource::Manual,
        chrono::Utc::now(),
    )
}

fn draft_vis(text: &str, visibility: Visibility) -> BeliefDraft {
    BeliefDraft {
        visibility: Some(visibility),
        ..draft(text)
    }
}

/// Asserts a belief of `ctx`'s actor with no edge.
async fn plain_belief(fx: &Fixture, ctx: &RunContext, text: &str, vis: Visibility) -> MemId {
    plain_writer(fx)
        .assert_belief(
            ctx,
            draft_vis(text, vis),
            &[],
            DerivationMethod::LlmSynthesis,
        )
        .await
        .expect("the belief commits")
}

/// Asserts a team belief carrying one `probe-link` to `t1`.
async fn edged_team_claim(w: &Arc<dyn BeliefEdgeWriter>, ctx: &RunContext) -> MemId {
    w.assert_belief_with_edges(
        ctx,
        draft_vis("the old claim", Visibility::Team),
        &[],
        DerivationMethod::LlmSynthesis,
        &[edge("probe-object", "t1", "yes")],
    )
    .await
    .expect("the edged claim commits")
}

/// Supersedes `old` as `ctx`'s actor, re-supplying its probe-link, with `carry`.
async fn supersede_carrying(
    w: &Arc<dyn BeliefEdgeWriter>,
    ctx: &RunContext,
    old: &MemId,
    carry: Carry,
) -> Result<MemId, EpistemicError> {
    w.supersede_belief_with_edges(
        ctx,
        old.clone(),
        draft("the new claim"),
        "re-checked",
        SupersedeMode::Correction,
        DerivationMethod::LlmSynthesis,
        &[],
        &[edge("probe-object", "t1", "no")],
        &[],
        carry,
    )
    .await
    .map(|s| s.id)
}

/// Every `rests-on` link of `id`: its assumption, declarer, run and created-at, sorted.
/// The relation is named, so a duplicate link is a row of its own.
async fn assumptions_of(fx: &Fixture, id: &MemId) -> Vec<[String; 4]> {
    let mut out: Vec<[String; 4]> = fx
        .raw_fetch(&format!(
            r#"match
                 $r isa belief, has concept-id "{}";
                 $e isa rests-on, links (resting: $r, assumption: $a, declarer: $ag, run: $run),
                   has created-at $ca;
                 $a has concept-id $aid; $ag has agent-id $by; $run has run-id $rid;
               fetch {{ "a": $aid, "by": $by, "rid": $rid, "ca": $ca }};"#,
            id.0
        ))
        .await
        .iter()
        .map(|d| ["a", "by", "rid", "ca"].map(|k| d[k].as_str().unwrap().to_string()))
        .collect();
    out.sort();
    out
}

/// A carry copies each assumption the actor may see to the successor once, whatever
/// the assumption's state or type and however the old links were grouped. The copies
/// are the superseding actor's, in its run and at the batch's stamp, and the old
/// belief keeps its own links.
#[tokio::test(flavor = "multi_thread")]
async fn a_carry_copies_each_visible_assumption_once() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let mem = plain_writer(&fx);
    let (author, helper) = (ctx_as("agent-1"), ctx_as("agent-2"));
    let old = edged_team_claim(&w, &author).await;
    let gone = plain_belief(&fx, &author, "later retracted", Visibility::Team).await;
    let hidden = plain_belief(&fx, &author, "agent-1's own", Visibility::Private).await;
    let mine = plain_belief(&fx, &helper, "agent-2's own", Visibility::Private).await;
    let at = chrono::Utc::now();
    let ep = mem
        .observe(
            &helper,
            EpisodeDraft {
                text: "agent-2 looked".to_string(),
                event_time: at,
                ingest_time: at,
            },
        )
        .await
        .expect("the episode commits");
    mem.rests_on(&author, old.clone(), &[gone.clone(), hidden])
        .await
        .expect("agent-1 links");
    mem.rests_on(
        &helper,
        old.clone(),
        &[gone.clone(), mine.clone(), ep.clone()],
    )
    .await
    .expect("agent-2 links");
    mem.retract(&author, gone.clone(), Some("withdrawn"))
        .await
        .expect("the retraction commits");
    let before = assumptions_of(&fx, &old).await;

    let revising = ctx_as("agent-2");
    let new = supersede_carrying(
        &w,
        &revising,
        &old,
        Carry {
            assumptions: true,
            ..Carry::default()
        },
    )
    .await
    .expect("the supersede commits");

    let lineage = fx
        .raw_fetch(&format!(
            r#"match
                 $n isa belief, has concept-id "{}";
                 $s isa supersession, links (superseding: $n), has created-at $ca;
               fetch {{ "ca": $ca }};"#,
            new.0
        ))
        .await;
    let stamp = lineage[0]["ca"].as_str().unwrap();
    let run = revising.run_id.to_string();
    let mut want =
        [gone, mine, ep].map(|a| [a.0, "agent-2".to_string(), run.clone(), stamp.to_string()]);
    want.sort();
    assert_eq!(assumptions_of(&fx, &new).await, want);
    assert_eq!(assumptions_of(&fx, &old).await, before);
    fx.drop_db().await;
}

/// A belief whose every assumption is hidden from the actor is still superseded, by
/// one that rests on nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_carry_with_no_visible_assumption_commits() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let author = ctx_as("agent-1");
    let old = edged_team_claim(&w, &author).await;
    let hidden = plain_belief(&fx, &author, "agent-1's own", Visibility::Private).await;
    plain_writer(&fx)
        .rests_on(&author, old.clone(), &[hidden])
        .await
        .expect("agent-1 links");

    let new = supersede_carrying(
        &w,
        &ctx_as("agent-2"),
        &old,
        Carry {
            assumptions: true,
            ..Carry::default()
        },
    )
    .await
    .expect("the supersede commits");

    assert_eq!(states_of(&fx, &new).await, ["asserted"]);
    assert!(assumptions_of(&fx, &new).await.is_empty());
    fx.drop_db().await;
}

/// The default [`Carry`] leaves the successor resting on nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_supersede_carries_nothing_by_default() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ctx = ctx_as("agent-1");
    let old = edged_team_claim(&w, &ctx).await;
    let assumption = plain_belief(&fx, &ctx, "an assumption", Visibility::Team).await;
    plain_writer(&fx)
        .rests_on(&ctx, old.clone(), &[assumption])
        .await
        .expect("the link commits");

    let new = supersede_carrying(&w, &ctx, &old, Carry::default())
        .await
        .expect("the supersede commits");

    assert!(assumptions_of(&fx, &new).await.is_empty());
    fx.drop_db().await;
}

/// A belief the caller cannot see is blamed before the evidence, whatever the write
/// policy; evidence is blamed before a visible belief that ended.
///
/// catches: a precedence that depends on the tier cap, or one reversed in the write.
#[tokio::test(flavor = "multi_thread")]
async fn bad_evidence_and_a_bad_old_belief() {
    let fx = Fixture::new().await;
    seed_probe(&fx).await;
    let w = writer_with(&fx, registry(PROBE_SCHEMA, &DECL_BY_REF));
    let ended = edged_claim(&w, &run_ctx(), "ended").await;
    MemWriter::without_embedder(Arc::new(fx.store()))
        .retract(&run_ctx(), ended.clone(), None)
        .await
        .expect("the claim is retracted");
    let missing = MemId::new("mem/bel/does-not-exist");

    for policy in [WritePolicy::Unrestricted, WritePolicy::Agent] {
        let w = Arc::new(
            MemWriter::without_embedder(Arc::new(fx.store()))
                .with_belief_edges(registry(PROBE_SCHEMA, &DECL_BY_REF))
                .with_write_policy(policy),
        )
        .edge_writer_for("probe-ext")
        .expect("probe-ext declares belief edges");
        for (old, blamed) in [(&missing, "old"), (&ended, "evidence")] {
            let err = w
                .supersede_belief_with_edges(
                    &run_ctx(),
                    old.clone(),
                    draft("a revision"),
                    "revised",
                    SupersedeMode::Correction,
                    DerivationMethod::LlmSynthesis,
                    &[MemId::new("mem/ep/does-not-exist")],
                    &[edge("probe-object", "t1", "no")],
                    &[],
                    Carry::default(),
                )
                .await
                .expect_err("neither input can be used");
            let EpistemicError::NotFound { field, .. } = err else {
                panic!("{policy:?} {blamed}: expected NotFound, got {err:?}");
            };
            assert_eq!(field, blamed, "{policy:?}");
        }
    }
    assert_eq!(beliefs_titled(&fx, "a revision").await, 0);
    fx.drop_db().await;
}
