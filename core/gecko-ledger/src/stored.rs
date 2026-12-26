//! Beliefs as the graph holds them, with what the checks of `end` and `withdraw` need to
//! know of each.

use gecko_extension_api::ledger::{Audience, Method};
use gecko_extension_api::{ActorId, EdgeId, EpistemicError, GraphReader, MemId, RunContext};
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
    /// Whether it plays a role in a relation that is not the ledger's own.
    pub(crate) extension_edge: bool,
}

/// How a belief ended.
#[derive(Debug)]
pub(crate) struct EndingInForce {
    pub(crate) edge: EdgeId,
    /// Whether it names a successor.
    pub(crate) replaced: bool,
    /// The successor it names, when the caller can see it.
    pub(crate) successor: Option<MemId>,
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
        let mut extension_edge = false;
        for relation in row::list(doc, "relations")? {
            extension_edge |= !schema::is_own_relation(row::string(relation, "label")?);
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
            extension_edge,
        })
    }

    /// Refuses a belief whose tier is above what the class of `ctx` may act on.
    pub(crate) fn require_within_cap(&self, ctx: &RunContext) -> Result<()> {
        let tier = self.method.tier();
        match ctx.class.cap() {
            Some(cap) if tier > cap => denied(format!(
                "`{}` is {}, and an agent may act on {} at most",
                self.id,
                tier.as_str(),
                cap.as_str()
            )),
            _ => Ok(()),
        }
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
        })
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
