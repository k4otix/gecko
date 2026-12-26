//! The head: the one node that every batch changing what is believed moves.

use gecko_extension_api::{DateTime, GraphWrite};

use super::{Params, Read};

/// The key of the one head.
const KEY: &str = "head";

/// Reads the head's `stamp`; no document when there is no head.
pub(crate) fn read() -> Read {
    Params::default().read("match $h isa ledger-head, has last-stamp $l;\nfetch { \"stamp\": $l };")
}

/// Moves the head from exactly `from` to the batch's stamp. When it is elsewhere the op
/// matches no row, which fails the batch.
pub(crate) fn move_op(from: DateTime) -> GraphWrite {
    Params::default()
        .datetime("from", from)
        .stamp("to")
        .write(
            "match $h isa ledger-head, has last-stamp $l; $l == $from;
             update $h has last-stamp == $to;",
        )
        .expecting(1)
}

/// Writes the head at `at`. The key refuses a second one.
pub(crate) fn create_op(at: DateTime) -> GraphWrite {
    Params::default()
        .string("key", KEY)
        .datetime("at", at)
        .write("insert $h isa ledger-head, has head-key == $key, has last-stamp == $at;")
        .expecting(1)
}
