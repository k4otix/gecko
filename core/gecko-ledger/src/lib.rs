//! The run ledger: a memory store whose beliefs are written once and never changed.
//!
//! A belief stops holding when an ending names it, and holds again when that ending is
//! withdrawn. `verification/ledger/SPEC.md` defines every operation and read.
