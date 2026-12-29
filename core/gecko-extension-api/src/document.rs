//! What an extension says about the OKF documents it defines the type of.

use crate::okf::TypedAttribute;

/// A document an extension recognizes as one of its own types: all that it may change
/// about it. The document's program and scopes stay as its file declares them.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TypedDocument {
    /// The `concept` subtype of the extension's schema the document is stored as.
    pub type_hint: String,
    /// The attributes stored with it, each owned by that subtype.
    pub typed_attributes: Vec<TypedAttribute>,
    /// What its author should look at; the host adds the file's name to each.
    pub warnings: Vec<String>,
}

/// What an extension found when it checked a bundle's documents against the graph. Each
/// message names the file and the field it is about.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DocumentCheck {
    /// Why the bundle cannot be synced. One is enough for nothing to be written.
    pub refusals: Vec<String>,
    /// What its author should look at; the sync goes on.
    pub warnings: Vec<String>,
}
