//! Writer/reader acceptance tests (live TypeDB).
//!
//! These drive the **real** [`MemWriter`] over a [`RouterGraphStore`] against a
//! live server (`localhost:1729`, admin/password): every write is a real TypeDB
//! write; every read invokes the persisted substrate functions. Each test
//! provisions its own throwaway database, applies core + mem schema, and drops it.
//! The real `gecko` database is never touched.
//!
//! Requires a running TypeDB service (CI provides one).

#[path = "../common/mod.rs"]
mod common;
#[path = "../common/provenance.rs"]
mod provenance;
mod support;

mod believed_at;
mod concurrency;
mod derivation_provenance;
mod embedding_write;
mod entrenchment;
mod fixture_functions;
mod gate_visibility;
mod interval_reads;
mod intervals;
mod reads_anomalies;
mod reads_blast;
mod reads_card;
mod reads_diff;
mod reads_linked;
mod reads_list;
mod reads_provenance;
mod reads_runs;
mod reads_snapshot;
mod reads_timeline;
mod recall;
mod rests_on;
mod retract;
mod run_facts;
mod supersede;
mod vector_recall;
mod watermark;
