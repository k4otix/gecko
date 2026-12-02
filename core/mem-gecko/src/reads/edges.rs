//! The domain edges on a belief card: relations other extensions define that the
//! belief plays a role in.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One relation instance the belief plays a role in.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainEdge {
    pub relation: String,
    /// The role the belief plays.
    pub belief_role: String,
    /// Every attribute the relation owns.
    pub attrs: BTreeMap<String, serde_json::Value>,
    /// The other players, by role.
    pub players: BTreeMap<String, Vec<DomainEdgePlayer>>,
}

/// One other player of a domain edge, by its identifying fields only.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DomainEdgePlayer {
    pub type_label: String,
    pub fields: BTreeMap<String, serde_json::Value>,
}
