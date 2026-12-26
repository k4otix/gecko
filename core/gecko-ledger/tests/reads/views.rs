//! What the tests of the views share: a history built edge by edge, and each view asked as
//! one actor over one snapshot.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

use gecko_extension_api::ledger::{Audience, CallOutcome, Method};
use gecko_extension_api::{ActorId, EpistemicError, GraphSnapshots, GraphWrite};
use gecko_ledger::reads::{
    self, BeliefCardView, BeliefListRow, BeliefPage, BeliefQuery, KeyHint, LinkedBeliefs, MAX_PAGE,
    ReadScope,
};

use crate::common::seed::{Belief, By, Row, by, mem};
use crate::common::{Db, RUN_TIME, at};

/// The actor most views are asked as. It owns only what a test says it does.
pub const READER: &str = "reader";

/// The rows of a history. Each edge gets an id of its own, `edge-0` on.
#[derive(Default)]
pub struct History {
    pub rows: Vec<Row<'static>>,
    edges: usize,
}

impl History {
    fn edge(&mut self) -> &'static str {
        self.edges += 1;
        format!("edge-{}", self.edges - 1).leak()
    }

    /// Team beliefs a human stated, holding from the time they were written on.
    pub fn beliefs(&mut self, ids: &[&'static str]) {
        for id in ids {
            self.belief(Belief {
                id,
                ..Belief::default()
            });
        }
    }

    pub fn belief(&mut self, belief: Belief<'static>) {
        self.rows.push(Row::Belief(belief));
    }

    /// A private belief of `owner`.
    pub fn private(&mut self, id: &'static str, owner: &'static str) {
        self.belief(Belief {
            id,
            by: by(owner),
            visibility: Audience::Private,
            ..Belief::default()
        });
    }

    pub fn windowed(&mut self, id: &'static str, from: &str, to: Option<&str>) {
        self.belief(Belief {
            id,
            from: at(from),
            to: to.map(at),
            ..Belief::default()
        });
    }

    pub fn by_method(&mut self, id: &'static str, method: Method) {
        self.belief(Belief {
            id,
            method,
            ..Belief::default()
        });
    }

    pub fn observation(&mut self, id: &'static str, owner: &'static str, outcome: CallOutcome) {
        self.rows.push(Row::Observation {
            id,
            by: by(owner),
            outcome,
        });
    }

    pub fn cites(&mut self, derived: &'static str, sources: &'static [&'static str]) {
        self.rows.push(Row::Derivation { derived, sources });
    }

    /// Ends a belief now, or in world time at `effective_at`, and returns the edge.
    pub fn end(&mut self, ended: &'static str, effective_at: Option<&str>) -> &'static str {
        self.ending(By::default(), ended, None, effective_at, false)
    }

    /// Replaces a belief by one that restates its claim, and returns the edge.
    pub fn restate(&mut self, ended: &'static str, successor: &'static str) -> &'static str {
        self.ending(By::default(), ended, Some(successor), None, true)
    }

    pub fn ending(
        &mut self,
        by: By<'static>,
        ended: &'static str,
        successor: Option<&'static str>,
        effective_at: Option<&str>,
        same_claim: bool,
    ) -> &'static str {
        let edge = self.edge();
        self.rows.push(Row::Ending {
            edge,
            by,
            ended,
            successor,
            effective_at: effective_at.map(at),
            same_claim,
        });
        edge
    }

    pub fn rests(&mut self, resting: &'static str, assumption: &'static str) -> &'static str {
        let edge = self.edge();
        self.rows.push(Row::RestsOn {
            edge,
            by: By::default(),
            resting,
            assumption,
        });
        edge
    }

    /// Contradicts `claims`; the anomaly has the id of the edge behind `anomaly-`.
    pub fn contradict(&mut self, by: By<'static>, claims: &'static [&'static str]) -> &'static str {
        let edge = self.edge();
        self.rows.push(Row::Contradiction {
            edge,
            by,
            anomaly: format!("anomaly-{edge}").leak(),
            claims,
        });
        edge
    }

    pub fn withdraw(&mut self, edge: &'static str) {
        self.withdraw_by(By::default(), edge);
    }

    pub fn withdraw_by(&mut self, by: By<'static>, edge: &'static str) {
        self.rows.push(Row::Withdrawal { edge, by });
    }
}

/// The list as `actor` sees it at [`RUN_TIME`].
pub async fn try_list(
    db: &Db,
    actor: &str,
    query: &BeliefQuery,
) -> Result<BeliefPage, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    reads::belief_list(&ReadScope::new(&*snapshot, &actor, at(RUN_TIME)), query).await
}

pub async fn list(db: &Db, actor: &str, query: &BeliefQuery) -> BeliefPage {
    try_list(db, actor, query).await.expect("a page")
}

/// A query for as many rows as a page may have.
pub fn whole_page() -> BeliefQuery {
    BeliefQuery {
        limit: NonZeroUsize::new(MAX_PAGE).unwrap(),
        ..BeliefQuery::default()
    }
}

/// The ids of a page, in its order.
pub fn ids(page: &BeliefPage) -> Vec<&str> {
    page.beliefs.iter().map(|b| b.row.id.as_str()).collect()
}

/// Every belief `actor` sees that matches `query`, by id. They must fit one page.
pub async fn by_id(db: &Db, actor: &str, query: &BeliefQuery) -> BTreeMap<String, BeliefListRow> {
    let page = list(db, actor, query).await;
    assert!(!page.has_more, "the rows fit one page");
    page.beliefs
        .into_iter()
        .map(|belief| (belief.row.id.clone(), belief))
        .collect()
}

pub async fn try_card(
    db: &Db,
    actor: &str,
    id: &str,
    hints: &[KeyHint],
) -> Result<BeliefCardView, EpistemicError> {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    let scope = ReadScope::new(&*snapshot, &actor, at(RUN_TIME)).with_key_hints(hints);
    reads::belief_card(&scope, &mem(id)).await
}

pub async fn card(db: &Db, actor: &str, id: &str) -> BeliefCardView {
    try_card(db, actor, id, &[]).await.expect("a card")
}

/// The beliefs linked to concept `concept` as `actor` sees them.
pub async fn linked(
    db: &Db,
    actor: &str,
    concept: &str,
    relations: &[&str],
    cap: usize,
) -> LinkedBeliefs {
    let snapshot = db.store.snapshot().await.expect("a snapshot");
    let actor = ActorId::new(actor);
    let relations: BTreeSet<String> = relations.iter().map(|&label| label.into()).collect();
    reads::linked_beliefs(
        &ReadScope::new(&*snapshot, &actor, at(RUN_TIME)),
        concept,
        &relations,
        NonZeroUsize::new(cap).unwrap(),
    )
    .await
    .expect("the linked beliefs")
}

/// Runs write query `query`, which must match exactly once.
pub async fn write(db: &Db, query: &str) {
    use gecko_extension_api::GraphStore;
    db.store
        .write(&[GraphWrite::plain(query).expecting(1)])
        .await
        .unwrap_or_else(|e| panic!("{e}\n{query}"));
}
