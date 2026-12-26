//! The ledger's reads against a live TypeDB on `localhost:1729`, over raw rows.

#[path = "../common/mod.rs"]
mod common;

mod believed;
mod blast;
mod card;
mod domain_edges;
mod linked;
mod list;
mod provenance;
mod recall;
mod receipts;
mod runs;
mod statuses;
mod views;
