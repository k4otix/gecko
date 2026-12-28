//! Beliefs as the graph holds them, with what the checks of `end` and `withdraw` need to
//! know of each.

use std::collections::BTreeSet;

use gecko_extension_api::ledger::{Audience, Method};
use gecko_extension_api::{
    ActorId, DateTime, EdgeId, EpistemicError, GraphReader, MemId, RunContext,
};
use serde_json::Value;

use crate::draft::Window;
use crate::{Result, row, schema, tql};

/// A stored belief that the caller can see.
#[derive(Debug)]
pub(crate) struct StoredBelief {
    pub(crate) id: MemId,
    pub(crate) text: String,
    pub(crate) method: Method,
    pub(crate) visibility: Audience,
    pub(crate) window: Window,
    /// The model of its embedding pair.
    pub(crate) model: Option<String>,
    /// Its ending in force, also one whose effective time is still to come.
    pub(crate) ending: Option<EndingInForce>,
    /// The relations it plays a role in that are not the ledger's own.
    pub(crate) extension_relations: BTreeSet<String>,
}

/// How a belief ended.
#[derive(Debug)]
pub(crate) struct EndingInForce {
    pub(crate) edge: EdgeId,
    /// Whether it names a successor.
    pub(crate) replaced: bool,
    /// The successor it names, when the caller can see it.
    pub(crate) successor: Option<MemId>,
    /// When it takes effect; `None` when the belief never held.
    pub(crate) effective_at: Option<DateTime>,
}

/// Reads those of the beliefs `ids`, all distinct, that `actor` can see, in no order.
pub(crate) async fn read(
    reader: &dyn GraphReader,
    actor: &ActorId,
    ids: &[MemId],
) -> Result<Vec<StoredBelief>> {
    tql::end::beliefs_read(actor, ids)
        .run(reader)
        .await?
        .iter()
        .map(StoredBelief::from_doc)
        .collect()
}

impl StoredBelief {
    fn from_doc(doc: &Value) -> Result<Self> {
        let mut extension_relations = BTreeSet::new();
        for relation in row::list(doc, "relations")? {
            let label = row::string(relation, "label")?;
            if !schema::is_own_relation(label) {
                extension_relations.insert(label.to_owned());
            }
        }
        Ok(Self {
            id: row::string(doc, "id")?.into(),
            text: row::string(doc, "text")?.to_owned(),
            method: row::parsed(doc, "method", Method::from_str)?,
            visibility: row::parsed(doc, "visibility", Audience::from_str)?,
            window: Window {
                from: row::datetime(doc, "from")?,
                to: row::optional(doc, "to", row::datetime)?,
            },
            model: row::optional(doc, "model", row::string)?.map(str::to_owned),
            ending: row::list(doc, "ending")?
                .first()
                .map(EndingInForce::from_doc)
                .transpose()?,
            extension_relations,
        })
    }
}

impl EndingInForce {
    fn from_doc(doc: &Value) -> Result<Self> {
        Ok(Self {
            edge: row::string(doc, "edge")?.into(),
            replaced: !row::list(doc, "replaced")?.is_empty(),
            successor: row::list(doc, "successor")?
                .first()
                .map(|successor| row::string(successor, "id").map(MemId::from))
                .transpose()?,
            effective_at: row::optional(doc, "effective", row::datetime)?,
        })
    }
}

/// Refuses belief `id`, which came about by `method`, when its tier is above what the class
/// of `ctx` may act on.
pub(crate) fn require_within_cap(ctx: &RunContext, id: &MemId, method: Method) -> Result<()> {
    let tier = method.tier();
    match ctx.class.cap() {
        Some(cap) if tier > cap => denied(format!(
            "`{id}` is {}, and an agent may act on {} at most",
            tier.as_str(),
            cap.as_str()
        )),
        _ => Ok(()),
    }
}

/// The refusal of a caller without the authority, for the reason `why`.
pub(crate) fn denied<T>(why: impl std::fmt::Display) -> Result<T> {
    Err(EpistemicError::EntrenchmentViolation(format!(
        "{why}; use `contest` to dispute a belief; nothing was written"
    )))
}

/// The refusal, over the input `field`, of what the caller can see but not do now, for the
/// reason `why`.
pub(crate) fn refused(field: &'static str, why: impl std::fmt::Display) -> EpistemicError {
    EpistemicError::Refused {
        field,
        message: format!("{why}; nothing was written"),
        ended: None,
    }
}
