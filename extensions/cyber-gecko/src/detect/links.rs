//! Who says that two things are linked, and the sources that a reply names.

use std::collections::BTreeSet;

use gecko_extension_api::GraphReader;
use serde_json::Value;

use super::matrix::stored_stix_if_any;
use super::{DetectError, Link, LoadedCollection, ReplySource, Said, field, live, read};

/// The source of whatever `sync-stix` loaded. An intelligence source's id begins with
/// `intel/`.
pub(super) const ATTACK: &str = "attack";

/// A link that ATT&CK alone has.
pub(super) fn by_attack() -> Link {
    Link {
        said: vec![Said {
            source: ATTACK.into(),
            quote: None,
            confidence: None,
            from: None,
            until: None,
            given_as: None,
        }],
        more: 0,
    }
}

/// ATT&CK as a source, with every live STIX collection of the database.
pub(super) async fn attack_source(graph: &dyn GraphReader) -> Result<ReplySource, DetectError> {
    let query = format!(
        "match $m isa cyber-object, has concept-type \"x-mitre-collection\", has concept-id $c; {} \
               containment (container: $b, member: $m); $b isa bundle, has bundle-name $n; \
         fetch {{ \"concept_id\": $c, \"bundle\": $n, \"metadata\": $m.metadata-json }};",
        live("m")
    );
    let mut collections = BTreeSet::new();
    for row in read(graph, &query, &[], &[]).await? {
        let stix = stored_stix_if_any(&row)?.unwrap_or_default();
        let text = |name: &str| stix.get(name).and_then(Value::as_str).map(str::to_string);
        // One without a name says nothing about what was loaded.
        if let Some(name) = text("name") {
            collections.insert(LoadedCollection {
                bundle: field(&row, "bundle")?,
                name,
                version: text("x_mitre_version"),
            });
        }
    }
    Ok(ReplySource {
        id: ATTACK.into(),
        marking: None,
        imported_at: None,
        collections: collections.into_iter().collect(),
    })
}
