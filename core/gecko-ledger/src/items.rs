//! Which of the ids a caller names it can use, and the one refusal of those it cannot.

use std::collections::HashSet;

use gecko_extension_api::{
    ActorId, EpistemicError, GraphReader, MemId, MissingIds, PendingObservation,
};

use crate::{Result, row, tql};

/// What the ids of one input must name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Kind {
    /// The schema types it covers, subtypes included.
    pub(crate) types: &'static [&'static str],
    /// The schema type a refusal names.
    resource: &'static str,
    /// The kind in words.
    noun: &'static str,
}

impl Kind {
    /// What a belief can cite or assume. An anomaly or a retrieval event is neither, so its
    /// id is refused as one that names nothing.
    pub(crate) const SUPPORT: Kind = Kind {
        types: &["belief", "episode"],
        resource: "memory-item",
        noun: "belief, episode or observation",
    };

    /// A belief.
    pub(crate) const BELIEF: Kind = Kind {
        types: &["belief"],
        resource: "belief",
        noun: "belief",
    };

    /// A recorded call.
    pub(crate) const OBSERVATION: Kind = Kind {
        types: &["observation"],
        resource: "observation",
        noun: "observation",
    };

    /// A run that wrote memory.
    pub(crate) const RUN: Kind = Kind {
        types: &["doc-run"],
        resource: "run",
        noun: "run",
    };

    /// An edge that can be withdrawn, named by its own id or by that of its anomaly.
    pub(crate) const EDGE: Kind = Kind {
        types: &["ending", "rests-on", "contradiction"],
        resource: "edge",
        noun: "ending, rests-on or contradiction",
    };
}

/// Which of `ids`, all distinct, name an item of `kind` that `actor` can see. An actor with
/// no node in the graph sees what is visible to a team.
pub(crate) async fn visible(
    reader: &dyn GraphReader,
    actor: &ActorId,
    kind: Kind,
    ids: &[MemId],
) -> Result<HashSet<MemId>> {
    tql::items::visible_read(actor, kind, ids)
        .run(reader)
        .await?
        .iter()
        .map(|doc| row::string(doc, "id").map(MemId::from))
        .collect()
}

/// Checks that each of `ids`, all distinct and given in the input `field`, can be cited or
/// assumed by `actor`: it is visible in `reader`, or the run holds it in `pending`. Returns
/// those of `pending` that `reader` does not show, which the batch has to write.
///
/// `pending` is what [`RunContext::observations`](gecko_extension_api::RunContext::observations)
/// returned before `reader`'s snapshot was opened. Asked later, it could lack an observation
/// that another call of the run has stored since, and that the snapshot does not show either.
pub(crate) async fn support(
    reader: &dyn GraphReader,
    actor: &ActorId,
    field: &'static str,
    ids: &[MemId],
    pending: &[PendingObservation],
) -> Result<Vec<PendingObservation>> {
    let stored = visible(reader, actor, Kind::SUPPORT, ids).await?;
    // One that is both is stored: another call of the run has just written it.
    let unwritten: Vec<PendingObservation> = pending
        .iter()
        .filter(|o| ids.contains(&o.id) && !stored.contains(&o.id))
        .cloned()
        .collect();
    require(field, Kind::SUPPORT, ids, |id| {
        stored.contains(id) || unwritten.iter().any(|o| o.id == *id)
    })?;
    Ok(unwritten)
}

/// Whether any of `ids` names an observation of a call that succeeded.
pub(crate) async fn any_succeeded(reader: &dyn GraphReader, ids: &[MemId]) -> Result<bool> {
    let succeeded = tql::items::succeeded_read(ids).run(reader).await?;
    Ok(!succeeded.is_empty())
}

/// Refuses `ids`, given in the input `field`, unless `usable` holds for each: `NotFound`,
/// naming every other one in the caller's order.
pub(crate) fn require(
    field: &'static str,
    kind: Kind,
    ids: &[MemId],
    usable: impl Fn(&MemId) -> bool,
) -> Result<()> {
    let missing = ids.iter().filter(|id| !usable(id)).cloned().collect();
    match MissingIds::from_ids(missing) {
        Some(missing) => Err(not_found(field, kind, missing)),
        None => Ok(()),
    }
}

/// The refusal of `ids`, given in the input `field`. A hidden id and a missing one are told
/// alike, because nothing here knows which it is.
pub(crate) fn not_found(field: &'static str, kind: Kind, ids: MissingIds) -> EpistemicError {
    let named: Vec<String> = ids.iter().map(|id| format!("`{id}`")).collect();
    EpistemicError::NotFound {
        field,
        resource: kind.resource,
        message: format!(
            "{field}: no {} visible to the caller has the id {}",
            kind.noun,
            named.join(", ")
        ),
        ids,
    }
}
