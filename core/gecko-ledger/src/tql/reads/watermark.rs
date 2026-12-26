//! Counts and latest stamps over everything that is knowledge.

use crate::tql::{Params, Read};

/// What the watermark covers: a name, the type counted, and the attribute with its stamp.
/// An observation is an episode, and a retrieval event is not.
const MEASURED: [(&str, &str, &str); 7] = [
    ("beliefs", "belief", "created-at"),
    ("endings", "ending", "created-at"),
    ("withdrawals", "withdrawal", "created-at"),
    ("rests_on", "rests-on", "created-at"),
    ("anomalies", "anomaly", "created-at"),
    ("episodes", "episode", "created-at"),
    ("bundles", "bundle", "synced-at"),
];

/// Reads one document, on an empty graph too: for each name of [`MEASURED`] its `count` and
/// its `latest` stamp, null without any.
pub(crate) fn watermark_read() -> Read {
    let mut functions = String::new();
    let mut fields = Vec::new();
    for (name, label, stamp) in MEASURED {
        functions.push_str(&format!(
            "with fun wm-count-{label}() -> integer: match $x isa {label}; return count($x);
with fun wm-latest-{label}() -> datetime?: match $x isa {label}, has {stamp} $at; return max($at);
"
        ));
        fields.push(format!(
            "\"{name}\": {{ \"count\": wm-count-{label}(), \"latest\": wm-latest-{label}() }}"
        ));
    }
    Params::default().read(&format!(
        "{functions}match let $one = 1;\nfetch {{ {} }};",
        fields.join(",\n  ")
    ))
}
