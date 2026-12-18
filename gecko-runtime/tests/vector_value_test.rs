//! A `vector(N, "float32")` value through the graph seam and the runtime's query
//! encoders, against the live TypeDB on `127.0.0.1:1729`. Each test uses a
//! throwaway database and deletes it.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use gecko_engine::db::RouterGraphStore;
use gecko_engine::db::router::{DbConfig, SharedConnection, TlsMode};
use gecko_extension_api::{GraphReader, GraphStore, GraphValue, GraphWrite};
use gecko_runtime::{
    ConceptValue, ConnectionOpts, GeckoConfig, GeckoRuntime, QueryOpts, QueryPayload,
};
use serde_json::json;

const LIVE: &str = "127.0.0.1:1729";

const SCHEMA: &str = r#"define
  attribute name, value string;
  attribute emb, value vector(4, "float32") @index(hnsw:cosine);
  entity thing, owns name @key, owns emb;
"#;

const STORED: [f32; 4] = [0.5, -0.25, 1.0, 0.125];

fn unique(prefix: &str) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    format!("{prefix}_{ts}_{}", std::process::id())
}

fn server() -> DbConfig {
    DbConfig {
        address: LIVE.to_string(),
        database: String::new(),
        username: "admin".to_string(),
        password: "password".to_string(),
        tls: TlsMode::Disabled,
    }
}

/// Deletes the database `0` when dropped, so a failing test leaves none behind.
struct Cleanup(String);

impl Drop for Cleanup {
    fn drop(&mut self) {
        let name = self.0.clone();
        let _ = std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().expect("runtime");
            runtime.block_on(async {
                let conn = Arc::new(SharedConnection::new(server()));
                let _ = conn.router(&name).delete_database(&name).await;
            });
        })
        .join();
    }
}

/// A fresh database holding the vector schema, and a store over it.
async fn store(name: &str) -> RouterGraphStore {
    let conn = Arc::new(SharedConnection::new(server()));
    let mut router = conn.router(name);
    router.apply_schema(SCHEMA).await.expect("vector schema");
    RouterGraphStore::from_handle(router.graph_handle().await.expect("handle"))
}

/// Inserts one `thing` owning [`STORED`], bound through a `given` vector.
async fn insert(store: &RouterGraphStore) {
    store
        .write(&[GraphWrite {
            query: "given $n: string, $v: vector(4, \"float32\");\n\
                    insert $t isa thing, has name == $n, has emb == $v;"
                .to_string(),
            vars: vec!["n".into(), "v".into()],
            rows: vec![vec![
                GraphValue::from("a"),
                GraphValue::Vector(STORED.to_vec()),
            ]],
            expect_rows: Some(1),
        }])
        .await
        .expect("vector write");
}

/// Characterization: a vector written through a `given` row reads back by `fetch`
/// component for component.
#[tokio::test(flavor = "multi_thread")]
async fn a_vector_written_through_given_reads_back_exactly() {
    let name = unique("vec_rt");
    let _cleanup = Cleanup(name.clone());
    let store = store(&name).await;
    insert(&store).await;

    let docs = store
        .read(
            "match $t isa thing, has emb $e; fetch { \"e\": $e };",
            &[],
            &[],
        )
        .await
        .expect("fetch");
    assert_eq!(docs, vec![json!({ "e": [0.5, -0.25, 1.0, 0.125] })]);
}

/// Characterization: the server refuses a zero-norm query vector (`COR33`) over a
/// populated index, which is where the spike observed it.
#[tokio::test(flavor = "multi_thread")]
async fn a_zero_query_vector_is_refused_by_the_server() {
    let name = unique("vec_zero");
    let _cleanup = Cleanup(name.clone());
    let store = store(&name).await;
    insert(&store).await;

    let err = store
        .read(
            "given $q: vector(4, \"float32\");\n\
             match let $e, $s in cosine_similarity_search(emb, $q, 0.0);\n\
             fetch { \"s\": $s };",
            &["q".to_string()],
            &[GraphValue::Vector(vec![0.0; 4])],
        )
        .await
        .expect_err("a zero query vector is refused");
    assert!(err.to_string().contains("COR33"), "{err}");
}

/// Characterization: the runtime's row and document paths encode a stored vector
/// as the same JSON array.
#[tokio::test(flavor = "multi_thread")]
async fn runtime_rows_and_documents_agree_on_a_stored_vector() {
    let name = unique("vec_query");
    let _cleanup = Cleanup(name.clone());
    insert(&store(&name).await).await;

    let rt = GeckoRuntime::new(
        GeckoConfig::default(),
        ConnectionOpts {
            address: Some(LIVE.to_string()),
            username: "admin".into(),
            password: "password".into(),
            tls: TlsMode::Disabled,
        },
    );
    let db = rt.database(name.as_str());
    let expected = json!([0.5, -0.25, 1.0, 0.125]);

    let rows = db
        .query("match $t isa thing, has emb $e;", QueryOpts::default())
        .await
        .expect("row query");
    let QueryPayload::Rows { rows } = rows.payload else {
        panic!("a match returns rows: {:?}", rows.payload);
    };
    assert_eq!(rows.len(), 1);
    match &rows[0]["e"] {
        ConceptValue::Attribute { value, .. } => assert_eq!(*value, expected),
        other => panic!("`e` is an attribute: {other:?}"),
    }

    let docs = db
        .query(
            "match $t isa thing, has emb $e; fetch { \"e\": $e };",
            QueryOpts::default(),
        )
        .await
        .expect("fetch query");
    let QueryPayload::Documents { documents } = docs.payload else {
        panic!("a fetch returns documents: {:?}", docs.payload);
    };
    assert_eq!(documents, vec![json!({ "e": expected })]);
}

const V2: [f32; 4] = [-1.0, 0.5, 0.25, 2.0];

/// Runs one `given`-bound write over rows of `(name, vector)`.
async fn write_with(store: &RouterGraphStore, query: &str, vector: [f32; 4]) {
    store
        .write(&[GraphWrite {
            query: query.to_string(),
            vars: vec!["n".into(), "v".into()],
            rows: vec![vec![
                GraphValue::from("a"),
                GraphValue::Vector(vector.to_vec()),
            ]],
            expect_rows: Some(1),
        }])
        .await
        .expect("vector write");
}

/// The rows of a bare search (no owner join) for `query` at cosine `threshold`.
async fn bare_hits(store: &RouterGraphStore, query: [f32; 4], threshold: f64) -> usize {
    store
        .read(
            &format!(
                "given $q: vector(4, \"float32\");\n\
                 match let $e, $s in cosine_similarity_search(emb, $q, {threshold:?});\n\
                 fetch {{ \"s\": $s }};"
            ),
            &["q".to_string()],
            &[GraphValue::Vector(query.to_vec())],
        )
        .await
        .expect("bare search")
        .len()
}

/// The names of the `thing`s whose `emb` matches `query` at cosine `threshold`.
async fn searched(store: &RouterGraphStore, query: [f32; 4], threshold: f64) -> Vec<String> {
    let docs = store
        .read(
            &format!(
                "given $q: vector(4, \"float32\");\n\
                 match let $e, $s in cosine_similarity_search(emb, $q, {threshold:?});\n\
                 $t isa thing, has emb $e, has name $n;\n\
                 fetch {{ \"n\": $n }};"
            ),
            &["q".to_string()],
            &[GraphValue::Vector(query.to_vec())],
        )
        .await
        .expect("search");
    docs.iter()
        .map(|d| d["n"].as_str().expect("name").to_string())
        .collect()
}

/// Characterization: `update $x has emb == $v` replaces an indexed vector in
/// place. The new value reads back and the index finds it; the old value no longer
/// matches.
#[tokio::test(flavor = "multi_thread")]
async fn a_stored_vector_can_be_replaced() {
    let name = unique("vec_upd");
    let _cleanup = Cleanup(name.clone());
    let store = store(&name).await;
    insert(&store).await;

    write_with(
        &store,
        "given $n: string, $v: vector(4, \"float32\");\n\
         match $x isa thing, has name == $n;\n\
         update $x has emb == $v;",
        V2,
    )
    .await;

    let docs = store
        .read(
            "match $t isa thing, has emb $e; fetch { \"e\": $e };",
            &[],
            &[],
        )
        .await
        .expect("fetch");
    assert_eq!(docs, vec![json!({ "e": [-1.0, 0.5, 0.25, 2.0] })]);
    assert_eq!(searched(&store, V2, 0.99).await, vec!["a".to_string()]);
    assert!(
        searched(&store, STORED, 0.99).await.is_empty(),
        "the replaced vector no longer matches its old value"
    );
    assert_eq!(bare_hits(&store, STORED, 0.99).await, 0);
    assert_eq!(bare_hits(&store, V2, 0.99).await, 1);
}

/// Characterization: deleting `has $e of $x` removes the vector from the owner and
/// from the index: a bare search with no owner join returns no rows.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_vector_leaves_the_search() {
    let name = unique("vec_del");
    let _cleanup = Cleanup(name.clone());
    let store = store(&name).await;
    insert(&store).await;
    assert_eq!(searched(&store, STORED, 0.99).await, vec!["a".to_string()]);
    assert_eq!(bare_hits(&store, STORED, -1.0).await, 1);

    store
        .write(&[GraphWrite {
            query: "given $n: string;\n\
                    match $x isa thing, has name == $n, has emb $e;\n\
                    delete has $e of $x;"
                .to_string(),
            vars: vec!["n".into()],
            rows: vec![vec![GraphValue::from("a")]],
            expect_rows: Some(1),
        }])
        .await
        .expect("delete vector");

    let owned = store
        .read(
            "match $t isa thing, has emb $e; fetch { \"e\": $e };",
            &[],
            &[],
        )
        .await
        .expect("fetch");
    assert!(
        owned.is_empty(),
        "the owner no longer has a vector: {owned:?}"
    );
    assert!(
        searched(&store, STORED, 0.99).await.is_empty(),
        "an owner-joined search finds nothing"
    );

    assert_eq!(
        bare_hits(&store, STORED, -1.0).await,
        0,
        "no index entry remains for the deleted vector"
    );
}

/// Characterization: a vector attribute and its `owns` can be defined on a type
/// that already holds entities, and a vector then writes and searches.
#[tokio::test(flavor = "multi_thread")]
async fn defining_a_vector_attribute_on_a_populated_type_succeeds() {
    let name = unique("vec_pop");
    let _cleanup = Cleanup(name.clone());
    let conn = Arc::new(SharedConnection::new(server()));
    let mut router = conn.router(&name);
    router
        .apply_schema("define attribute name, value string; entity thing, owns name @key;")
        .await
        .expect("base schema");
    let store = RouterGraphStore::from_handle(router.graph_handle().await.expect("handle"));
    for n in ["a", "b", "c"] {
        store
            .write(&[GraphWrite {
                query: "given $n: string;\ninsert $t isa thing, has name == $n;".to_string(),
                vars: vec!["n".into()],
                rows: vec![vec![GraphValue::from(n)]],
                expect_rows: Some(1),
            }])
            .await
            .expect("populate");
    }

    router
        .apply_schema(
            "define attribute emb, value vector(4, \"float32\") @index(hnsw:cosine); \
             thing owns emb;",
        )
        .await
        .expect("define the vector attribute on a populated type");

    write_with(
        &store,
        "given $n: string, $v: vector(4, \"float32\");\n\
         match $x isa thing, has name == $n;\n\
         insert $x has emb == $v;",
        STORED,
    )
    .await;
    assert_eq!(searched(&store, STORED, 0.99).await, vec!["a".to_string()]);
    assert_eq!(
        searched(&store, STORED, -1.0).await,
        vec!["a".to_string()],
        "the entities that own no vector are absent from the results"
    );
}

/// Characterization: applying the same vector `define` a second time commits and
/// leaves the stored vector searchable.
#[tokio::test(flavor = "multi_thread")]
async fn redefining_an_identical_vector_attribute_is_idempotent() {
    let name = unique("vec_redef");
    let _cleanup = Cleanup(name.clone());
    let conn = Arc::new(SharedConnection::new(server()));
    let mut router = conn.router(&name);
    router.apply_schema(SCHEMA).await.expect("first define");
    let store = RouterGraphStore::from_handle(router.graph_handle().await.expect("handle"));
    insert(&store).await;

    router.apply_schema(SCHEMA).await.expect("second define");
    assert_eq!(searched(&store, STORED, 0.99).await, vec!["a".to_string()]);
}
