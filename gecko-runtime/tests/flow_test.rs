//! Attack Flows in the sources, against live TypeDB (`localhost:1729`). Each test uses a
//! throwaway database.
#![cfg(feature = "cyber")]

mod common;

use common::attack::Attack;
use common::flows::before_flows;
use common::schema_of;
use common::sources::{object, removed};
use gecko_runtime::ErrorCode;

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
