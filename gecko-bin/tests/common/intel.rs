//! What the database holds of the intel sources, for tests that compare it whole.
//! Included with `#[path = "common/intel.rs"] mod intel;`.

use std::collections::BTreeMap;

use gecko_extension_api::GraphReader;
use serde_json::Value;

/// Each instance of an `intel-*` type with every attribute it owns, under a key that names
/// it and its role players, sorted. An instance stored twice is two entries. A source's time
/// of import and hash differ from run to run, so they are left out.
pub async fn rows(graph: &dyn GraphReader) -> Vec<(String, Value)> {
    let queries = [
        (
            "source",
            "match $x isa intel-source, has concept-id $a; fetch { \"a\": $a, \"has\": { $x.* } };",
        ),
        (
            "record",
            "match $x isa intel-record, has record-key $a; fetch { \"a\": $a, \"has\": { $x.* } };",
        ),
        (
            "content",
            "match $x isa intel-content, links (source: $s, record: $r); \
             $s has concept-id $a; $r has record-key $b; \
             fetch { \"a\": $a, \"b\": $b, \"has\": { $x.* } };",
        ),
        (
            "statement",
            "match $x isa intel-statement, links (subject: $r, object: $o, stated-by: $s); \
             $r has record-key $a; $o has record-key $b; $s has concept-id $c; \
             fetch { \"a\": $a, \"b\": $b, \"c\": $c, \"has\": { $x.* } };",
        ),
        (
            "mention",
            "match $x isa intel-mention, links (naming: $r, named: $o); \
             $r has record-key $a; $o has record-key $b; \
             fetch { \"a\": $a, \"b\": $b, \"has\": { $x.* } };",
        ),
        (
            "next",
            "match $x isa intel-next, links (before: $r, after: $o); \
             $r has record-key $a; $o has record-key $b; \
             fetch { \"a\": $a, \"b\": $b, \"has\": { $x.* } };",
        ),
    ];
    let mut out = Vec::new();
    for (what, query) in queries {
        for row in graph.read(query, &[], &[]).await.expect(what) {
            let key: Vec<&str> = ["a", "b", "c"]
                .iter()
                .filter_map(|part| row.get(*part)?.as_str())
                .collect();
            let mut has: BTreeMap<String, Value> =
                serde_json::from_value(row["has"].clone()).expect("attributes");
            has.remove("timestamp");
            has.remove("file-hash");
            for value in has.values_mut() {
                if let Value::Array(values) = value {
                    values.sort_by_key(Value::to_string);
                }
            }
            let has = serde_json::to_value(has).expect("attributes");
            out.push((format!("{what} {}", key.join(" | ")), has));
        }
    }
    out.sort_by_key(|(key, has)| (key.clone(), has.to_string()));
    out
}
