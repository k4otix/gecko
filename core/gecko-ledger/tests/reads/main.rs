//! The ledger's reads against a live TypeDB on `localhost:1729`, over raw rows.

#[allow(dead_code, reason = "the comparisons here use a part of the answers")]
#[path = "../ledger_oracle/answers.rs"]
mod answers;
#[path = "../common/mod.rs"]
mod common;
#[allow(dead_code, reason = "the comparisons here use a part of the model")]
#[path = "../ledger_oracle/model.rs"]
mod model;
#[allow(dead_code, reason = "the comparisons here use a part of the generator")]
#[path = "../ledger_oracle/ops.rs"]
mod ops;

mod anomalies;
mod believed;
mod blast;
mod card;
mod diff;
mod domain_edges;
mod linked;
mod list;
mod preview;
mod provenance;
mod recall;
mod receipts;
mod runs;
mod statuses;
mod timeline;
mod views;
mod watermark;
