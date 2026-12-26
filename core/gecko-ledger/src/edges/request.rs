//! What a request says about extension edges: checked against the declarations first, which
//! reads nothing, and against the graph last.

use std::collections::HashSet;

use gecko_extension_api::ledger::EdgedEnd;
use gecko_extension_api::{
    BeliefEdge, BeliefEdgeDecl, EpistemicError, GraphReader, GraphValue, GraphWrite, MemId,
    MissingIds, RoleDecl,
};

use super::{BeliefEdgeRegistry, Edges};
use crate::draft::invalid;
use crate::stored::{StoredBelief, refused};
use crate::{Result, row, tql};

/// Edges to write with a new belief, each shown to fit its declaration.
pub(crate) struct NewEdges<'a> {
    edges: &'a Edges,
    written: Vec<(&'a BeliefEdgeDecl, &'a BeliefEdge)>,
}

impl<'a> NewEdges<'a> {
    pub(crate) fn none(edges: &'a Edges) -> Self {
        Self {
            edges,
            written: Vec::new(),
        }
    }

    /// Checks that `extension` declares each of `written` as it is given.
    pub(super) fn new(
        edges: &'a Edges,
        extension: &str,
        written: &'a [BeliefEdge],
    ) -> Result<Self> {
        let written = written
            .iter()
            .map(|edge| Ok((fitting(&edges.registry, extension, edge)?, edge)))
            .collect::<Result<_>>()?;
        Ok(Self { edges, written })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.written.is_empty()
    }

    fn has(&self, relation: &str) -> bool {
        self.written
            .iter()
            .any(|(decl, _)| decl.relation == relation)
    }

    /// Checks on `snapshot` that the schema is as declared and that each player exists.
    pub(crate) async fn check(&self, snapshot: &dyn GraphReader) -> Result<()> {
        if self.is_empty() {
            return Ok(());
        }
        for (decl, _) in &self.written {
            self.edges.confirm(snapshot, decl).await?;
        }
        let players: Vec<(&RoleDecl, &GraphValue)> = self
            .written
            .iter()
            .flat_map(|(decl, edge)| tql::edges::players(decl, edge))
            .collect();
        let found = tql::edges::players_read(&players).run(snapshot).await?;
        let found = found
            .first()
            .ok_or_else(|| EpistemicError::Storage("a read of players returned nothing".into()))?;
        let mut missing: Vec<(&RoleDecl, MemId)> = Vec::new();
        for (i, (role, key)) in players.into_iter().enumerate() {
            match row::list(found, &tql::edges::player_name(i))?.len() {
                0 => missing.push((role, MemId(shown(key)))),
                1 => {}
                several => {
                    return Err(refused(
                        "edges",
                        format!(
                            "{several} nodes of type `{}` have the {} `{}`, so the role `{}` is \
                             ambiguous",
                            role.player,
                            role.key,
                            shown(key),
                            role.role
                        ),
                    ));
                }
            }
        }
        require_players(missing)
    }

    /// The ops that write the edges of `belief`, which an earlier op of the batch writes.
    pub(crate) fn ops(&self, belief: &MemId) -> impl Iterator<Item = GraphWrite> {
        self.written
            .iter()
            .map(|(decl, edge)| tql::edges::edge_op(decl, belief, edge))
    }
}

/// Refuses the players nothing was found for. One refusal names one type of node: that of
/// the first.
fn require_players(missing: Vec<(&RoleDecl, MemId)>) -> Result<()> {
    let Some((first, _)) = missing.first() else {
        return Ok(());
    };
    let (resource, key) = (first.player, first.key);
    let mut ids: Vec<MemId> = Vec::new();
    for (role, id) in missing {
        if (role.player, role.key) == (resource, key) && !ids.contains(&id) {
            ids.push(id);
        }
    }
    let named: Vec<String> = ids.iter().map(|id| format!("`{id}`")).collect();
    let message = format!(
        "edges: no `{resource}` has the {key} {}; nothing was written",
        named.join(", ")
    );
    match MissingIds::from_ids(ids) {
        Some(ids) => Err(EpistemicError::NotFound {
            field: "edges",
            resource,
            message,
            ids,
        }),
        None => Ok(()),
    }
}

/// What the owning extension's form of `end` does with the edges and the assumptions of the
/// ended belief.
pub(crate) struct Handover<'a> {
    extension: &'a str,
    new: NewEdges<'a>,
    dropped: &'a [String],
    keep_others: bool,
    pub(crate) keep_assumptions: bool,
}

impl<'a> Handover<'a> {
    /// Checks everything about the edges of `req` that the request alone shows.
    pub(super) fn new(edges: &'a Edges, extension: &'a str, req: &'a EdgedEnd) -> Result<Self> {
        if req.end.successor.is_none() {
            return invalid(
                "an end with edges needs a successor to carry them; a plain end takes none",
            );
        }
        let new = NewEdges::new(edges, extension, &req.written)?;
        for (i, relation) in req.dropped.iter().enumerate() {
            let why = if edges.registry.decl(extension, relation).is_none() {
                unowned(&edges.registry, extension, relation)
            } else if req.dropped[..i].contains(relation) {
                "it is named more than once".to_owned()
            } else if new.has(relation) {
                "it is also written".to_owned()
            } else {
                continue;
            };
            return invalid(format!("dropped relation `{relation}`: {why}"));
        }
        Ok(Self {
            extension,
            new,
            dropped: &req.dropped,
            keep_others: req.keep_others,
            keep_assumptions: req.keep_assumptions,
        })
    }

    /// Checks that no edge of `old` is lost unsaid, then the edges to write, and returns
    /// the ops that give `successor` its edges.
    pub(crate) async fn ops(
        &self,
        snapshot: &dyn GraphReader,
        old: &StoredBelief,
        successor: &MemId,
    ) -> Result<Vec<GraphWrite>> {
        let (mut kept, mut lost) = (Vec::new(), Vec::new());
        for relation in &old.extension_relations {
            if self.new.has(relation) || self.dropped.contains(relation) {
                continue;
            }
            match self.new.edges.registry.decl(self.extension, relation) {
                Some(decl) if self.keep_others => kept.push(decl),
                _ => lost.push(relation),
            }
        }
        require_none_lost(old, lost.into_iter())?;
        self.new.check(snapshot).await?;

        let mut ops: Vec<GraphWrite> = self.new.ops(successor).collect();
        for decl in kept {
            let edges = tql::edges::edges_read(decl, &old.id).run(snapshot).await?;
            ops.push(tql::edges::copy_op(decl, &old.id, successor).expecting(edges.len()));
        }
        Ok(ops)
    }
}

/// Refuses to replace `old` when that would lose its edges of the relations `lost`.
pub(crate) fn require_none_lost<'a>(
    old: &StoredBelief,
    lost: impl Iterator<Item = &'a String>,
) -> Result<()> {
    let lost: Vec<String> = lost.map(|relation| format!("`{relation}`")).collect();
    if lost.is_empty() {
        return Ok(());
    }
    Err(refused(
        "id",
        format!(
            "`{}` carries extension edges that its successor would lose: {}; only the extension \
             that declares a relation can keep, rewrite or drop its edges",
            old.id,
            lost.join(", ")
        ),
    ))
}

impl Edges {
    /// Checks that the database schema matches `decl`, unless an earlier call found so. Only
    /// a match is remembered, since the schema may still be applied.
    async fn confirm(&self, snapshot: &dyn GraphReader, decl: &BeliefEdgeDecl) -> Result<()> {
        let confirmed = || self.confirmed.lock().unwrap_or_else(|e| e.into_inner());
        if confirmed().contains(decl.relation) {
            return Ok(());
        }
        for (condition, read) in tql::edges::schema_reads(decl) {
            if read.run(snapshot).await?.is_empty() {
                return Err(EpistemicError::SchemaMismatch {
                    label: None,
                    message: format!("the belief edge `{}` needs {condition}", decl.relation),
                });
            }
        }
        confirmed().insert(decl.relation);
        Ok(())
    }
}

/// Why `extension`, which does not declare `relation`, may not write or drop it.
fn unowned(registry: &BeliefEdgeRegistry, extension: &str, relation: &str) -> String {
    match registry.owner(relation) {
        Some(owner) => {
            format!("the relation belongs to extension `{owner}`, not to `{extension}`")
        }
        None => "no extension declares this relation".to_owned(),
    }
}

/// The declaration `edge` is written under: one of `extension`, with each role supplied once
/// and only declared attributes of the declared types.
fn fitting<'r>(
    registry: &'r BeliefEdgeRegistry,
    extension: &str,
    edge: &BeliefEdge,
) -> Result<&'r BeliefEdgeDecl> {
    let relation = edge.relation.as_str();
    let unfit = |why: String| invalid(format!("belief edge `{relation}`: {why}"));
    let Some(decl) = registry.decl(extension, relation) else {
        return unfit(unowned(registry, extension, relation));
    };

    let mut roles = HashSet::new();
    for (role, key) in &edge.players {
        if !decl.roles.iter().any(|declared| declared.role == role) {
            return unfit(format!("unknown role `{role}`"));
        }
        if matches!(key, GraphValue::Vector(_) | GraphValue::WriteStamp) {
            return unfit(format!(
                "the key of role `{role}` cannot be a vector or the write stamp"
            ));
        }
        if !roles.insert(role.as_str()) {
            return unfit(format!("role `{role}` is supplied more than once"));
        }
    }
    if let Some(missing) = decl.roles.iter().find(|r| !roles.contains(r.role)) {
        return unfit(format!("role `{}` is not supplied", missing.role));
    }

    let mut attrs = HashSet::new();
    for (attr, value) in &edge.attrs {
        let Some(declared) = decl.owned_attrs.iter().find(|a| a.attr == attr) else {
            return unfit(format!("unknown attribute `{attr}`"));
        };
        if !attrs.insert(attr.as_str()) {
            return unfit(format!("attribute `{attr}` is supplied more than once"));
        }
        if !declared.value.admits(value) {
            return unfit(format!(
                "attribute `{attr}` takes a value of type {}",
                declared.value.tql()
            ));
        }
    }
    let required = decl.owned_attrs.iter().filter(|a| a.required);
    for attr in required.map(|a| a.attr) {
        if !attrs.contains(attr) {
            return unfit(format!("required attribute `{attr}` is not supplied"));
        }
    }
    Ok(decl)
}

/// A player's key as a refusal shows it.
fn shown(key: &GraphValue) -> String {
    match key {
        GraphValue::String(key) => key.clone(),
        GraphValue::Datetime(key) => key.to_rfc3339(),
        GraphValue::Double(key) => key.to_string(),
        GraphValue::Long(key) => key.to_string(),
        GraphValue::Boolean(key) => key.to_string(),
        // `fitting` lets neither through.
        GraphValue::Vector(_) | GraphValue::WriteStamp => "<no key>".to_owned(),
    }
}
