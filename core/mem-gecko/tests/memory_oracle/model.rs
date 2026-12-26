//! The reference model: bitemporal belief validity, visibility, entrenchment, lineage
//! and edges, as sets and half-open intervals. It predicts every write's outcome and
//! every read, and never calls into `mem_gecko`.
//!
//! Its rules are those of the N38a design's "The model" section, which cites the
//! bitemporal and N32 designs and the public doc comments of
//! `gecko_extension_api::{validation, write_policy, epistemic}`.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeZone, Utc};
pub use gecko_extension_api::{
    DerivationMethod, Entrenchment, KnowledgeChange, SupersedeMode, Visibility, WritePolicy,
};

pub type T = DateTime<Utc>;

/// [`Entrenchment`], named apart from [`Expected::Entrenchment`].
type Tier = Entrenchment;

/// The id of the actor that never commits a write.
pub const FRESH: &str = "oracle-fresh";

/// The base instant every generated time is an offset from. It lies in the past, so
/// a read that used the wall clock instead of the case's `now` would read far after
/// every row and disagree with the model.
pub fn base() -> T {
    Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap()
}

/// The instant `s` whole seconds after [`base`].
pub fn at(s: i64) -> T {
    base() + chrono::Duration::seconds(s)
}

/// One `belief-validity` row: world time `[valid_from, valid_to)` and system time
/// `[recorded_from, recorded_to)`; an unset end is open.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Interval {
    pub valid_from: T,
    pub valid_to: Option<T>,
    pub recorded_from: T,
    pub recorded_to: Option<T>,
}

impl Interval {
    fn open(valid_from: T, valid_to: Option<T>, t: T) -> Self {
        Interval {
            valid_from,
            valid_to,
            recorded_from: t,
            recorded_to: None,
        }
    }

    fn contains(&self, vt: T) -> bool {
        self.valid_from <= vt && self.valid_to.is_none_or(|end| vt < end)
    }

    fn recorded_at(&self, tt: T) -> bool {
        self.recorded_from <= tt && self.recorded_to.is_none_or(|end| tt < end)
    }
}

/// How a supersede was applied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    WorldChange { eff: T },
    Correction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lineage {
    Asserted,
    Superseded { by: usize, mode: Mode },
    Retracted,
}

/// A memory item by model index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ItemRef {
    Belief(usize),
    Episode(usize),
}

#[derive(Debug, Clone)]
pub struct ModelBelief {
    pub owner: String,
    pub visibility: Visibility,
    /// The two concept-pool indices a resolution belief resolves.
    pub resolves: Option<(usize, usize)>,
    pub tier: Entrenchment,
    pub confidence: Option<f64>,
    pub salience: f64,
    pub last_access: T,
    pub rows: Vec<Interval>,
    pub lineage: Lineage,
}

/// An op with its targets resolved to model indices; `None` names the one id that
/// was never written.
#[derive(Debug, Clone)]
pub enum ResolvedOp {
    Assert {
        actor: String,
        visibility: Visibility,
        method: DerivationMethod,
        tier: Option<Entrenchment>,
        confidence: Option<f64>,
        valid_from: Option<T>,
        valid_to: Option<T>,
        evidence: Vec<Option<ItemRef>>,
        policy: WritePolicy,
    },
    Supersede {
        actor: String,
        old: Option<usize>,
        mode: SupersedeMode,
        /// The draft's visibility; `None` keeps the replaced belief's.
        visibility: Option<Visibility>,
        confidence: Option<f64>,
        valid_from: Option<T>,
        valid_to: Option<T>,
        tier: Option<Entrenchment>,
        method: Option<DerivationMethod>,
        /// Keeps `old`'s visible assumptions and marks the supersession.
        same_claim: bool,
        policy: WritePolicy,
    },
    Retract {
        actor: String,
        target: Option<usize>,
        policy: WritePolicy,
    },
    Contest {
        actor: String,
        claims: Vec<Option<usize>>,
    },
    RestsOn {
        actor: String,
        resting: Option<usize>,
        assumptions: Vec<Option<ItemRef>>,
    },
    Observe {
        actor: String,
    },
    SeedMultiInterval {
        owner: String,
        visibility: Visibility,
        rows: Vec<(T, Option<T>)>,
    },
    SeedResolution {
        owner: String,
        records: (usize, usize),
        methods: Vec<DerivationMethod>,
    },
}

impl ResolvedOp {
    pub fn actor(&self) -> &str {
        match self {
            Self::Assert { actor, .. }
            | Self::Supersede { actor, .. }
            | Self::Retract { actor, .. }
            | Self::Contest { actor, .. }
            | Self::RestsOn { actor, .. }
            | Self::Observe { actor } => actor,
            Self::SeedMultiInterval { owner, .. } | Self::SeedResolution { owner, .. } => owner,
        }
    }
}

/// A refusal's kind, as a caller can tell it apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expected {
    InvalidInput,
    Entrenchment,
    /// The belief is absent or hidden.
    NotCurrent,
    Retracted,
    /// Its latest successor the caller can see, if any.
    Superseded(Option<usize>),
    Window,
    ClockSkew,
    MissingVisibleItem,
}

/// What a successful write did, in model indices.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Effect {
    pub belief: Option<usize>,
    pub episode: Option<usize>,
    pub anomaly: Option<usize>,
    /// A retract's returned blast radius.
    pub radius: BTreeSet<usize>,
    /// A supersede's applied mode.
    pub mode: Option<Mode>,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Ok(Effect),
    Refused(Expected),
    /// A write by the fresh actor that would succeed, which the harness never makes.
    Skipped,
}

#[derive(Debug, Clone, Default)]
pub struct Model {
    pub beliefs: Vec<ModelBelief>,
    /// Each episode's owner; an episode is visible to its owner only.
    pub episodes: Vec<String>,
    /// (source, derived belief, method).
    pub derivations: Vec<(ItemRef, usize, DerivationMethod)>,
    /// (resting belief, assumption, created-at).
    pub rests_on: Vec<(usize, ItemRef, T)>,
    /// The beliefs whose supersession is marked as the same claim.
    pub marked: BTreeSet<usize>,
    /// Each anomaly's claims and its stamp.
    pub anomalies: Vec<(Vec<usize>, T)>,
}

// ── the rule tables, restated from the design and the public doc comments ──

/// The tier a fresh belief derived by `m` takes: a human assertion is user-stated,
/// LLM synthesis `llm`, every other method tool-derived.
fn for_method(m: DerivationMethod) -> Entrenchment {
    match m {
        DerivationMethod::HumanAssertion => Entrenchment::UserStated,
        DerivationMethod::LlmSynthesis => Entrenchment::Llm,
        DerivationMethod::TypeJoin
        | DerivationMethod::Cardinality
        | DerivationMethod::FunctionalDependency
        | DerivationMethod::TypeDbFunction
        | DerivationMethod::ExternalTool => Entrenchment::ToolDerived,
    }
}

/// Entrenchment strength, `axiom` highest and `llm` lowest.
fn strength(e: Entrenchment) -> u8 {
    match e {
        Entrenchment::Axiom => 4,
        Entrenchment::UserStated => 3,
        Entrenchment::ToolDerived => 2,
        Entrenchment::Inferred => 1,
        Entrenchment::Llm => 0,
    }
}

/// An agent may claim only `llm-synthesis` or `external-tool`.
fn allows_method(p: WritePolicy, m: DerivationMethod) -> bool {
    p == WritePolicy::Unrestricted
        || matches!(
            m,
            DerivationMethod::LlmSynthesis | DerivationMethod::ExternalTool
        )
}

/// An agent neither writes nor retracts above `tool-derived`.
fn tier_cap(p: WritePolicy) -> Option<Entrenchment> {
    (p == WritePolicy::Agent).then_some(Entrenchment::ToolDerived)
}

/// Only LLM synthesis is forbidden full confidence by its method.
fn probabilistic(m: DerivationMethod) -> bool {
    m == DerivationMethod::LlmSynthesis
}

/// The provable derivation methods: those a resolution must carry to join records.
fn provable(m: DerivationMethod) -> bool {
    matches!(
        m,
        DerivationMethod::TypeJoin
            | DerivationMethod::Cardinality
            | DerivationMethod::FunctionalDependency
    )
}

fn has_duplicate<X: Ord>(xs: &[X]) -> bool {
    let mut seen = BTreeSet::new();
    xs.iter().any(|x| !seen.insert(x))
}

/// A confidence outside `[0, 1]`, or `1.0` where `full_refused`, is invalid input.
fn confidence_ok(c: Option<f64>, full_refused: bool) -> bool {
    match c {
        None => true,
        Some(c) => (0.0..=1.0).contains(&c) && !(full_refused && c >= 1.0),
    }
}

fn above(tier: Entrenchment, cap: Entrenchment) -> bool {
    strength(tier) > strength(cap)
}

impl Model {
    // ── reads ────────────────────────────────────────────────────────────────

    pub fn visible(&self, item: ItemRef, actor: &str) -> bool {
        match item {
            ItemRef::Belief(b) => self.beliefs.get(b).is_some_and(|b| {
                matches!(b.visibility, Visibility::Team | Visibility::Shared) || b.owner == actor
            }),
            ItemRef::Episode(e) => self.episodes.get(e).is_some_and(|o| o == actor),
        }
    }

    fn gated(&self, b: usize, actor: Option<&str>) -> bool {
        actor.is_none_or(|a| self.visible(ItemRef::Belief(b), a))
    }

    fn open_rows(&self, b: usize) -> impl Iterator<Item = &Interval> {
        self.beliefs[b]
            .rows
            .iter()
            .filter(|r| r.recorded_to.is_none())
    }

    pub fn holds_at(&self, b: usize, vt: T) -> bool {
        self.open_rows(b).any(|r| r.contains(vt))
    }

    pub fn held_as_of(&self, b: usize, vt: T, tt: T) -> bool {
        self.beliefs[b]
            .rows
            .iter()
            .any(|r| r.contains(vt) && r.recorded_at(tt))
    }

    pub fn held_since(&self, b: usize, vt: T) -> Option<T> {
        self.open_rows(b)
            .filter(|r| r.contains(vt))
            .map(|r| r.valid_from)
            .min()
    }

    pub fn held_since_as_of(&self, b: usize, vt: T, tt: T) -> Option<T> {
        self.beliefs[b]
            .rows
            .iter()
            .filter(|r| r.contains(vt) && r.recorded_at(tt))
            .map(|r| r.valid_from)
            .min()
    }

    /// The beliefs holding at `vt`, visible to `actor` when one is given.
    pub fn believed_at(&self, actor: Option<&str>, vt: T) -> BTreeSet<usize> {
        (0..self.beliefs.len())
            .filter(|&b| self.gated(b, actor) && self.holds_at(b, vt))
            .collect()
    }

    pub fn believed_as_of(&self, actor: Option<&str>, vt: T, tt: T) -> BTreeSet<usize> {
        (0..self.beliefs.len())
            .filter(|&b| self.gated(b, actor) && self.held_as_of(b, vt, tt))
            .collect()
    }

    /// `Dropped` if held at `vt` as recorded at `tt` but not now, `Added` the reverse.
    pub fn knowledge_diff(
        &self,
        actor: Option<&str>,
        vt: T,
        tt: T,
    ) -> BTreeMap<usize, KnowledgeChange> {
        (0..self.beliefs.len())
            .filter(|&b| self.gated(b, actor))
            .filter_map(
                |b| match (self.held_as_of(b, vt, tt), self.holds_at(b, vt)) {
                    (true, false) => Some((b, KnowledgeChange::Dropped)),
                    (false, true) => Some((b, KnowledgeChange::Added)),
                    _ => None,
                },
            )
            .collect()
    }

    /// The beliefs `gate` passes at `now` that `retrieval-score` scores: their
    /// `last-access` is at or before `now`.
    pub fn select_for_context(&self, actor: &str, now: T) -> BTreeSet<usize> {
        self.believed_at(Some(actor), now)
            .into_iter()
            .filter(|&b| self.beliefs[b].last_access <= now)
            .collect()
    }

    /// The items one edge downstream of `item`: those resting on it, and those
    /// derived from it.
    fn downstream(&self, item: ItemRef) -> Vec<ItemRef> {
        let resting = self
            .rests_on
            .iter()
            .filter(move |(_, a, _)| *a == item)
            .map(|(r, _, _)| ItemRef::Belief(*r));
        let derived = self
            .derivations
            .iter()
            .filter(move |(s, _, _)| *s == item)
            .map(|(_, d, _)| ItemRef::Belief(*d));
        resting.chain(derived).collect()
    }

    /// The beliefs `b` replaced through marked supersessions, nearest first.
    pub fn earlier_versions(&self, b: usize) -> Vec<usize> {
        let replaced = |n: usize| {
            self.marked.iter().copied().find(
                |&o| matches!(self.beliefs[o].lineage, Lineage::Superseded { by, .. } if by == n),
            )
        };
        std::iter::successors(replaced(b), |&n| replaced(n)).collect()
    }

    /// The beliefs that replaced `b` through marked supersessions, nearest first.
    fn later_versions(&self, b: usize) -> Vec<usize> {
        let replacing = |o: usize| match self.beliefs[o].lineage {
            Lineage::Superseded { by, .. } if self.marked.contains(&o) => Some(by),
            _ => None,
        };
        std::iter::successors(replacing(b), |&o| replacing(o)).collect()
    }

    /// The items downstream of `item` or of an earlier version of it, each with its later
    /// versions.
    fn undermined(&self, item: ItemRef) -> Vec<ItemRef> {
        let with = |item: ItemRef, versions: fn(&Self, usize) -> Vec<usize>| -> Vec<ItemRef> {
            let others = match item {
                ItemRef::Belief(b) => versions(self, b),
                ItemRef::Episode(_) => Vec::new(),
            };
            std::iter::once(item)
                .chain(others.into_iter().map(ItemRef::Belief))
                .collect()
        };
        with(item, Self::earlier_versions)
            .into_iter()
            .flat_map(|source| self.downstream(source))
            .flat_map(|d| with(d, Self::later_versions))
            .collect()
    }

    /// Everything retracting `item` undermines, in one or more steps; `item` itself only
    /// on a cycle.
    pub fn blast_radius(&self, item: ItemRef) -> BTreeSet<ItemRef> {
        let mut seen = BTreeSet::new();
        let mut frontier = self.undermined(item);
        while let Some(x) = frontier.pop() {
            if seen.insert(x) {
                frontier.extend(self.undermined(x));
            }
        }
        seen
    }

    /// The distinct assumptions of `b` that `actor` can see.
    pub fn visible_assumptions(&self, b: usize, actor: &str) -> BTreeSet<ItemRef> {
        self.rests_on
            .iter()
            .filter(|(r, a, _)| *r == b && self.visible(*a, actor))
            .map(|(_, a, _)| *a)
            .collect()
    }

    /// The transitive sources `b` was derived from.
    pub fn derivation_chain(&self, b: usize) -> BTreeSet<ItemRef> {
        let sources = |d: ItemRef| -> Vec<ItemRef> {
            self.derivations
                .iter()
                .filter(|(_, x, _)| ItemRef::Belief(*x) == d)
                .map(|(s, _, _)| *s)
                .collect()
        };
        let mut seen = BTreeSet::new();
        let mut frontier = sources(ItemRef::Belief(b));
        while let Some(x) = frontier.pop() {
            if seen.insert(x) {
                frontier.extend(sources(x));
            }
        }
        seen
    }

    /// The concept-pool indices reachable from `k` in one or more steps over provable
    /// resolutions holding at world time `vt`: currently believed when `tt` is
    /// `None`, else as recorded at `tt`.
    pub fn canonical(&self, k: usize, vt: T, tt: Option<T>) -> BTreeSet<usize> {
        let edges: Vec<(usize, usize)> = self
            .beliefs
            .iter()
            .enumerate()
            .filter_map(|(i, b)| b.resolves.map(|r| (i, r)))
            .filter(|&(i, _)| {
                self.derivations
                    .iter()
                    .any(|&(_, d, m)| d == i && provable(m))
            })
            .filter(|&(i, _)| match tt {
                None => self.holds_at(i, vt),
                Some(tt) => self.held_as_of(i, vt, tt),
            })
            .map(|(_, r)| r)
            .collect();
        let next = |x: usize| -> Vec<usize> {
            edges
                .iter()
                .flat_map(|&(a, b)| {
                    let mut out = Vec::new();
                    if a == x {
                        out.push(b);
                    }
                    if b == x {
                        out.push(a);
                    }
                    out
                })
                .collect()
        };
        let mut seen = BTreeSet::new();
        let mut frontier = next(k);
        while let Some(x) = frontier.pop() {
            if seen.insert(x) {
                frontier.extend(next(x));
            }
        }
        seen
    }

    fn successor(&self, b: usize) -> Option<usize> {
        match self.beliefs[b].lineage {
            Lineage::Superseded { by, .. } => Some(by),
            _ => None,
        }
    }

    /// The last belief reached from `b` along supersessions whose both ends `actor`
    /// can see.
    pub fn latest_visible_successor(&self, b: usize, actor: &str) -> Option<usize> {
        let mut latest = None;
        let mut at = b;
        while let Some(n) = self.successor(at) {
            if !(self.visible(ItemRef::Belief(at), actor)
                && self.visible(ItemRef::Belief(n), actor))
            {
                break;
            }
            latest = Some(n);
            at = n;
        }
        latest
    }

    /// Superseded or retracted.
    pub fn is_superseded(&self, b: usize) -> bool {
        self.beliefs[b].lineage != Lineage::Asserted
    }

    pub fn contradicts(&self, b1: usize, b2: usize) -> bool {
        b1 != b2
            && self
                .anomalies
                .iter()
                .any(|(c, _)| c.contains(&b1) && c.contains(&b2))
    }

    pub fn contested_as_of(&self, b: usize, tt: T) -> bool {
        self.anomalies
            .iter()
            .any(|(c, stamp)| c.contains(&b) && *stamp <= tt)
    }

    /// The anomalies with at least two distinct claims `actor` can see.
    pub fn anomalies_visible_to(&self, actor: &str) -> BTreeSet<usize> {
        (0..self.anomalies.len())
            .filter(|&a| {
                let seen: BTreeSet<usize> = self.anomalies[a]
                    .0
                    .iter()
                    .copied()
                    .filter(|&c| self.visible(ItemRef::Belief(c), actor))
                    .collect();
                seen.len() >= 2
            })
            .collect()
    }

    // ── writes ───────────────────────────────────────────────────────────────

    fn item_visible(&self, item: Option<ItemRef>, actor: &str) -> bool {
        item.is_some_and(|i| self.visible(i, actor))
    }

    fn readable_tier(&self, b: Option<usize>, actor: &str) -> Option<Entrenchment> {
        b.filter(|&b| self.visible(ItemRef::Belief(b), actor))
            .map(|b| self.beliefs[b].tier)
    }

    /// The refusal for a supersede or retract of `target` whose link matched nothing,
    /// or `None` when the link matches. `eff` is a requested world change's time.
    fn link_refusal(
        &self,
        target: Option<usize>,
        actor: &str,
        t: T,
        eff: Option<T>,
    ) -> Option<Expected> {
        let Some(b) = target.filter(|&b| self.visible(ItemRef::Belief(b), actor)) else {
            return Some(Expected::NotCurrent);
        };
        match self.beliefs[b].lineage {
            Lineage::Asserted => {}
            Lineage::Superseded { .. } => {
                return Some(Expected::Superseded(
                    self.latest_visible_successor(b, actor),
                ));
            }
            Lineage::Retracted => return Some(Expected::Retracted),
        }
        if let Some(eff) = eff
            && !self.holds_at(b, eff)
        {
            return Some(Expected::Window);
        }
        if self.open_rows(b).any(|r| r.recorded_from > t) {
            return Some(Expected::ClockSkew);
        }
        None
    }

    /// The outcome of `op` at stamp `t`, without changing the model.
    pub fn predict(&self, op: &ResolvedOp, t: T) -> Outcome {
        match self.refusal(op, t) {
            Err(e) => Outcome::Refused(e),
            Ok(()) if op.actor() == FRESH => Outcome::Skipped,
            Ok(()) => {
                let mut effect = Effect::default();
                self.clone().apply(op, t, &mut effect);
                Outcome::Ok(effect)
            }
        }
    }

    /// The refusal `op` at `t` meets, in the writer's stated order, if any.
    fn refusal(&self, op: &ResolvedOp, t: T) -> Result<(), Expected> {
        use Expected::*;
        let refuse = Err;
        let ok = Ok(());
        match op {
            ResolvedOp::Assert {
                actor,
                method,
                tier,
                confidence,
                valid_from,
                valid_to,
                evidence,
                policy,
                ..
            } => {
                if !allows_method(*policy, *method) {
                    return refuse(Entrenchment);
                }
                let tier = tier.unwrap_or(for_method(*method));
                let ceiling = if *method == DerivationMethod::HumanAssertion {
                    Tier::Axiom
                } else {
                    for_method(*method)
                };
                if above(tier, ceiling) {
                    return refuse(Entrenchment);
                }
                if tier_cap(*policy).is_some_and(|cap| above(tier, cap)) {
                    return refuse(Entrenchment);
                }
                let full_refused = probabilistic(*method) || tier == Tier::Llm;
                if !confidence_ok(*confidence, full_refused) || has_duplicate(evidence) {
                    return refuse(InvalidInput);
                }
                let vf = valid_from.unwrap_or(t);
                if valid_to.is_some_and(|vt| vt <= vf) {
                    return refuse(InvalidInput);
                }
                if !evidence.iter().all(|e| self.item_visible(*e, actor)) {
                    return refuse(MissingVisibleItem);
                }
                ok
            }
            ResolvedOp::Supersede {
                actor,
                old,
                mode,
                visibility,
                confidence,
                valid_from,
                valid_to,
                tier,
                method,
                same_claim,
                policy,
            } => {
                let mut draft_tier = *tier;
                if let Some(m) = method {
                    if !allows_method(*policy, *m) {
                        return refuse(Entrenchment);
                    }
                    let t_ = *draft_tier.get_or_insert(for_method(*m));
                    let ceiling = if *m == DerivationMethod::HumanAssertion {
                        Tier::Axiom
                    } else {
                        for_method(*m)
                    };
                    if above(t_, ceiling) {
                        return refuse(Entrenchment);
                    }
                }
                if *same_claim && *mode == SupersedeMode::WorldChange {
                    return refuse(InvalidInput);
                }
                if !confidence_ok(*confidence, false) {
                    return refuse(InvalidInput);
                }
                let explicit = valid_from.is_some() || valid_to.is_some();
                if !(*mode == SupersedeMode::Correction && !explicit) {
                    let vf = valid_from.unwrap_or(t);
                    if valid_to.is_some_and(|vt| vt <= vf) {
                        return refuse(InvalidInput);
                    }
                }
                let llm = Tier::Llm;
                let capped = tier_cap(*policy).map(|_| draft_tier.unwrap_or(llm));
                if let (Some(c), Some(cap)) = (capped, tier_cap(*policy)) {
                    if above(c, cap) {
                        return refuse(Entrenchment);
                    }
                    if c == llm && !confidence_ok(*confidence, true) {
                        return refuse(InvalidInput);
                    }
                }
                // A named `llm` tier is checked before the old belief is looked at.
                if draft_tier == Some(llm) && !confidence_ok(*confidence, true) {
                    return refuse(InvalidInput);
                }
                let Some(old_tier) = self.readable_tier(*old, actor) else {
                    return refuse(NotCurrent);
                };
                let new_tier = capped.or(draft_tier);
                let new_ent = new_tier.unwrap_or(old_tier);
                if capped.is_none() && new_ent == llm && !confidence_ok(*confidence, true) {
                    return refuse(InvalidInput);
                }
                if new_tier.is_some_and(|n| strength(n) < strength(old_tier)) {
                    return refuse(Entrenchment);
                }
                // A team or shared belief is never given a private successor.
                let old_vis = old
                    .filter(|b| self.visible(ItemRef::Belief(*b), actor))
                    .map(|b| self.beliefs[b].visibility);
                if matches!(old_vis, Some(Visibility::Team | Visibility::Shared))
                    && visibility.or(old_vis) == Some(Visibility::Private)
                {
                    return refuse(InvalidInput);
                }
                let eff = (*mode == SupersedeMode::WorldChange).then(|| valid_from.unwrap_or(t));
                self.link_refusal(*old, actor, t, eff).map_or(ok, refuse)
            }
            ResolvedOp::Retract {
                actor,
                target,
                policy,
            } => {
                if let Some(cap) = tier_cap(*policy) {
                    match self.readable_tier(*target, actor) {
                        None => return refuse(NotCurrent),
                        Some(tier) if above(tier, cap) => return refuse(Entrenchment),
                        Some(_) => {}
                    }
                }
                self.link_refusal(*target, actor, t, None)
                    .map_or(ok, refuse)
            }
            ResolvedOp::Contest { actor, claims } => {
                if claims.len() < 2 || has_duplicate(claims) {
                    return refuse(InvalidInput);
                }
                if !claims
                    .iter()
                    .all(|c| self.item_visible(c.map(ItemRef::Belief), actor))
                {
                    return refuse(MissingVisibleItem);
                }
                ok
            }
            ResolvedOp::RestsOn {
                actor,
                resting,
                assumptions,
            } => {
                let resting_item = resting.map(ItemRef::Belief);
                if assumptions.is_empty()
                    || has_duplicate(assumptions)
                    || assumptions.contains(&resting_item)
                {
                    return refuse(InvalidInput);
                }
                if !self.item_visible(resting_item, actor)
                    || !assumptions.iter().all(|a| self.item_visible(*a, actor))
                {
                    return refuse(MissingVisibleItem);
                }
                ok
            }
            ResolvedOp::Observe { .. }
            | ResolvedOp::SeedMultiInterval { .. }
            | ResolvedOp::SeedResolution { .. } => ok,
        }
    }

    /// Applies a successful `op` at `t` and fills in `outcome`'s effect; a refused or
    /// skipped op changes nothing.
    pub fn commit(&mut self, op: &ResolvedOp, t: T, outcome: &Outcome) {
        if let Outcome::Ok(_) = outcome {
            self.apply(op, t, &mut Effect::default());
        }
    }

    fn push_belief(&mut self, b: ModelBelief) -> usize {
        self.beliefs.push(b);
        self.beliefs.len() - 1
    }

    fn seed_episode(&mut self, owner: &str) -> usize {
        self.episodes.push(owner.to_string());
        self.episodes.len() - 1
    }

    fn apply(&mut self, op: &ResolvedOp, t: T, effect: &mut Effect) {
        let belief = |owner: &str, visibility, tier, confidence: Option<f64>, rows| ModelBelief {
            owner: owner.to_string(),
            visibility,
            resolves: None,
            tier,
            confidence,
            salience: confidence.unwrap_or(0.5),
            last_access: t,
            rows,
            lineage: Lineage::Asserted,
        };
        match op {
            ResolvedOp::Assert {
                actor,
                visibility,
                method,
                tier,
                confidence,
                valid_from,
                valid_to,
                evidence,
                ..
            } => {
                let tier = tier.unwrap_or(for_method(*method));
                let rows = vec![Interval::open(valid_from.unwrap_or(t), *valid_to, t)];
                let b = self.push_belief(belief(actor, *visibility, tier, *confidence, rows));
                for e in evidence.iter().flatten() {
                    self.derivations.push((*e, b, *method));
                }
                effect.belief = Some(b);
            }
            ResolvedOp::Supersede {
                actor,
                old,
                mode,
                visibility,
                confidence,
                valid_from,
                valid_to,
                tier,
                method,
                same_claim,
                policy,
            } => {
                let old = old.expect("a successful supersede names a belief");
                let draft_tier = tier.or(method.map(for_method));
                let new_ent = match tier_cap(*policy) {
                    Some(_) => draft_tier.unwrap_or(Entrenchment::Llm),
                    None => draft_tier.unwrap_or(self.beliefs[old].tier),
                };
                let explicit = valid_from.is_some() || valid_to.is_some();
                let open: Vec<Interval> = self.open_rows(old).cloned().collect();
                let (new_rows, applied) = match mode {
                    SupersedeMode::WorldChange => {
                        let eff = valid_from.unwrap_or(t);
                        let row = vec![Interval::open(eff, *valid_to, t)];
                        if open.iter().any(|r| r.valid_from < eff) {
                            (row, Mode::WorldChange { eff })
                        } else {
                            (row, Mode::Correction)
                        }
                    }
                    SupersedeMode::Correction if explicit => (
                        vec![Interval::open(valid_from.unwrap_or(t), *valid_to, t)],
                        Mode::Correction,
                    ),
                    SupersedeMode::Correction => (
                        open.iter()
                            .map(|r| Interval::open(r.valid_from, r.valid_to, t))
                            .collect(),
                        Mode::Correction,
                    ),
                };
                // Old's rows: a world change truncates each open row that starts
                // before `eff` and ends after it, leaves one ending by `eff`, and
                // closes the rest; a correction closes every open row.
                let mut added = Vec::new();
                for r in self.beliefs[old].rows.iter_mut() {
                    if r.recorded_to.is_some() {
                        continue;
                    }
                    match applied {
                        Mode::WorldChange { eff } if r.valid_from < eff => {
                            if r.valid_to.is_none_or(|end| end > eff) {
                                r.recorded_to = Some(t);
                                added.push(Interval::open(r.valid_from, Some(eff), t));
                            }
                        }
                        _ => r.recorded_to = Some(t),
                    }
                }
                self.beliefs[old].rows.extend(added);
                let vis = visibility.unwrap_or(self.beliefs[old].visibility);
                let n = self.push_belief(belief(actor, vis, new_ent, *confidence, new_rows));
                self.beliefs[old].lineage = Lineage::Superseded {
                    by: n,
                    mode: applied,
                };
                if *same_claim {
                    self.marked.insert(old);
                    for a in self.visible_assumptions(old, actor) {
                        self.rests_on.push((n, a, t));
                    }
                }
                effect.belief = Some(n);
                effect.mode = Some(applied);
            }
            ResolvedOp::Retract { actor, target, .. } => {
                let b = target.expect("a successful retract names a belief");
                self.beliefs[b].lineage = Lineage::Retracted;
                for r in self.beliefs[b].rows.iter_mut() {
                    if r.recorded_to.is_none() {
                        r.recorded_to = Some(t);
                    }
                }
                effect.radius = self
                    .blast_radius(ItemRef::Belief(b))
                    .into_iter()
                    .filter_map(|i| match i {
                        ItemRef::Belief(d) if d != b => Some(d),
                        _ => None,
                    })
                    .filter(|&d| self.visible(ItemRef::Belief(d), actor) && self.holds_at(d, t))
                    .collect();
            }
            ResolvedOp::Contest { claims, .. } => {
                self.anomalies
                    .push((claims.iter().flatten().copied().collect(), t));
                effect.anomaly = Some(self.anomalies.len() - 1);
            }
            ResolvedOp::RestsOn {
                resting,
                assumptions,
                ..
            } => {
                let r = resting.expect("a successful rests_on names a belief");
                for a in assumptions.iter().flatten() {
                    self.rests_on.push((r, *a, t));
                }
            }
            ResolvedOp::Observe { actor } => {
                effect.episode = Some(self.seed_episode(actor));
            }
            ResolvedOp::SeedMultiInterval {
                owner,
                visibility,
                rows,
            } => {
                let e = self.seed_episode(owner);
                let rows = rows
                    .iter()
                    .map(|&(f, to)| Interval::open(f, to, t))
                    .collect();
                let b = self.push_belief(belief(
                    owner,
                    *visibility,
                    Entrenchment::UserStated,
                    Some(SEED_CONFIDENCE),
                    rows,
                ));
                self.derivations
                    .push((ItemRef::Episode(e), b, DerivationMethod::HumanAssertion));
                effect.episode = Some(e);
                effect.belief = Some(b);
            }
            ResolvedOp::SeedResolution {
                owner,
                records,
                methods,
            } => {
                let e = self.seed_episode(owner);
                let rows = vec![Interval::open(t, None, t)];
                let mut r = belief(
                    owner,
                    Visibility::Team,
                    Entrenchment::ToolDerived,
                    Some(SEED_CONFIDENCE),
                    rows,
                );
                r.resolves = Some(*records);
                let b = self.push_belief(r);
                for m in methods {
                    self.derivations.push((ItemRef::Episode(e), b, *m));
                }
                effect.episode = Some(e);
                effect.belief = Some(b);
            }
        }
    }
}

/// The confidence every seeded belief carries.
pub const SEED_CONFIDENCE: f64 = 0.8;

#[cfg(test)]
mod tests {
    use super::*;
    use gecko_extension_api::{DerivationMethod as M, Entrenchment as E, Visibility as V};

    const W0: &str = "oracle-w0";
    const W1: &str = "oracle-w1";

    fn assert_op(actor: &str, vis: V, method: M, tier: Option<E>) -> ResolvedOp {
        ResolvedOp::Assert {
            actor: actor.into(),
            visibility: vis,
            method,
            tier,
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            evidence: vec![],
            policy: WritePolicy::Unrestricted,
        }
    }

    fn supersede_op(actor: &str, old: Option<usize>, mode: SupersedeMode) -> ResolvedOp {
        ResolvedOp::Supersede {
            actor: actor.into(),
            old,
            mode,
            visibility: Some(V::Team),
            confidence: Some(0.5),
            valid_from: None,
            valid_to: None,
            tier: None,
            method: None,
            same_claim: false,
            policy: WritePolicy::Unrestricted,
        }
    }

    /// Applies `op` at second `s`, returning its outcome.
    fn run(m: &mut Model, op: ResolvedOp, s: i64) -> Outcome {
        let out = m.predict(&op, at(s));
        m.commit(&op, at(s), &out);
        out
    }

    fn new_belief(out: &Outcome) -> usize {
        match out {
            Outcome::Ok(e) => e.belief.expect("a new belief"),
            other => panic!("expected success, got {other:?}"),
        }
    }

    fn refused(out: &Outcome) -> Expected {
        match out {
            Outcome::Refused(e) => e.clone(),
            other => panic!("expected a refusal, got {other:?}"),
        }
    }

    fn seed(m: &mut Model, owner: &str, vis: V, rows: &[(i64, Option<i64>)], s: i64) -> usize {
        let op = ResolvedOp::SeedMultiInterval {
            owner: owner.into(),
            visibility: vis,
            rows: rows.iter().map(|&(f, t)| (at(f), t.map(at))).collect(),
        };
        new_belief(&run(m, op, s))
    }

    fn open_windows(m: &Model, b: usize) -> Vec<(T, Option<T>)> {
        let mut w: Vec<_> = m.beliefs[b]
            .rows
            .iter()
            .filter(|r| r.recorded_to.is_none())
            .map(|r| (r.valid_from, r.valid_to))
            .collect();
        w.sort();
        w
    }

    #[test]
    fn half_open_windows() {
        let mut m = Model::default();
        let b = seed(&mut m, W0, V::Team, &[(10, Some(20))], 5);
        assert!(m.holds_at(b, at(10)) && m.holds_at(b, at(19)));
        assert!(!m.holds_at(b, at(20)));
        // Close the row at 15 by retracting it.
        run(
            &mut m,
            ResolvedOp::Retract {
                actor: W0.into(),
                target: Some(b),
                policy: WritePolicy::Unrestricted,
            },
            15,
        );
        assert!(m.held_as_of(b, at(12), at(5)) && m.held_as_of(b, at(12), at(14)));
        assert!(!m.held_as_of(b, at(12), at(15)));
        assert!(!m.held_as_of(b, at(12), at(4)));
    }

    #[test]
    fn world_change_keeps_earlier_rows() {
        let world_change_at = |eff: i64| {
            let mut m = Model::default();
            let b = seed(&mut m, W0, V::Team, &[(0, Some(10)), (20, Some(30))], 1);
            let mut op = supersede_op(W0, Some(b), SupersedeMode::WorldChange);
            if let ResolvedOp::Supersede { valid_from, .. } = &mut op {
                *valid_from = Some(at(eff));
            }
            let out = run(&mut m, op, 40);
            (m, b, out)
        };
        let (m, b, out) = world_change_at(20);
        assert_eq!(effect(&out).mode, Some(Mode::WorldChange { eff: at(20) }));
        assert_eq!(open_windows(&m, b), vec![(at(0), Some(at(10)))]);

        let (m, b, out) = world_change_at(0);
        assert_eq!(effect(&out).mode, Some(Mode::Correction));
        assert!(open_windows(&m, b).is_empty());

        let (m, b, out) = world_change_at(25);
        assert_eq!(effect(&out).mode, Some(Mode::WorldChange { eff: at(25) }));
        assert_eq!(
            open_windows(&m, b),
            vec![(at(0), Some(at(10))), (at(20), Some(at(25)))]
        );
        let closed = m.beliefs[b]
            .rows
            .iter()
            .filter(|r| r.recorded_to == Some(at(40)))
            .count();
        assert_eq!(closed, 1, "only [20,30) is closed");

        let (_, _, out) = world_change_at(15);
        assert_eq!(refused(&out), Expected::Window);
    }

    fn effect(out: &Outcome) -> &Effect {
        match out {
            Outcome::Ok(e) => e,
            other => panic!("expected success, got {other:?}"),
        }
    }

    #[test]
    fn a_future_effective_world_change_keeps_the_old_belief_until_eff() {
        let mut m = Model::default();
        let a = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            1,
        ));
        let mut wc = supersede_op(W0, Some(a), SupersedeMode::WorldChange);
        if let ResolvedOp::Supersede { valid_from, .. } = &mut wc {
            *valid_from = Some(at(50));
        }
        let o = run(&mut m, wc, 10);
        assert_eq!(effect(&o).mode, Some(Mode::WorldChange { eff: at(50) }));
        assert!(m.holds_at(a, at(49)) && !m.holds_at(a, at(50)));
    }

    #[test]
    fn list_validation() {
        let mut m = Model::default();
        let a = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            1,
        ));
        let contest = |claims: Vec<Option<usize>>| ResolvedOp::Contest {
            actor: W0.into(),
            claims,
        };
        assert_eq!(
            refused(&run(&mut m, contest(vec![Some(a)]), 2)),
            Expected::InvalidInput
        );
        assert_eq!(
            refused(&run(&mut m, contest(vec![Some(a), Some(a)]), 2)),
            Expected::InvalidInput
        );
        let rests =
            |resting: Option<usize>, assumptions: Vec<Option<ItemRef>>| ResolvedOp::RestsOn {
                actor: W0.into(),
                resting,
                assumptions,
            };
        let ia = Some(ItemRef::Belief(a));
        assert_eq!(
            refused(&run(&mut m, rests(Some(a), vec![]), 2)),
            Expected::InvalidInput
        );
        assert_eq!(
            refused(&run(&mut m, rests(Some(a), vec![ia]), 2)),
            Expected::InvalidInput
        );
        assert_eq!(
            refused(&run(&mut m, rests(None, vec![None, None]), 2)),
            Expected::InvalidInput
        );
        let mut dup = assert_op(W0, V::Team, M::HumanAssertion, None);
        if let ResolvedOp::Assert { evidence, .. } = &mut dup {
            *evidence = vec![None, None];
        }
        assert_eq!(refused(&run(&mut m, dup, 2)), Expected::InvalidInput);
    }

    #[test]
    fn assert_rules() {
        let mut m = Model::default();
        let agent = |mut op: ResolvedOp| {
            if let ResolvedOp::Assert { policy, .. } = &mut op {
                *policy = WritePolicy::Agent;
            }
            op
        };
        let o = run(
            &mut m,
            agent(assert_op(W0, V::Team, M::HumanAssertion, None)),
            1,
        );
        assert_eq!(refused(&o), Expected::Entrenchment);
        let o = run(
            &mut m,
            assert_op(W0, V::Team, M::LlmSynthesis, Some(E::Inferred)),
            1,
        );
        assert_eq!(refused(&o), Expected::Entrenchment);
        let o = run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, Some(E::Axiom)),
            1,
        );
        assert_eq!(m.beliefs[new_belief(&o)].tier, E::Axiom);
        let o = run(
            &mut m,
            agent(assert_op(W0, V::Team, M::ExternalTool, None)),
            1,
        );
        assert_eq!(m.beliefs[new_belief(&o)].tier, E::ToolDerived);
        let o = run(
            &mut m,
            agent(assert_op(W0, V::Team, M::ExternalTool, Some(E::UserStated))),
            1,
        );
        assert_eq!(refused(&o), Expected::Entrenchment);
        let mut full = assert_op(W0, V::Team, M::LlmSynthesis, None);
        if let ResolvedOp::Assert { confidence, .. } = &mut full {
            *confidence = Some(1.0);
        }
        assert_eq!(refused(&run(&mut m, full, 1)), Expected::InvalidInput);
        let mut empty = assert_op(W0, V::Team, M::HumanAssertion, None);
        if let ResolvedOp::Assert {
            valid_from,
            valid_to,
            ..
        } = &mut empty
        {
            *valid_from = Some(at(5));
            *valid_to = Some(at(5));
        }
        assert_eq!(refused(&run(&mut m, empty, 1)), Expected::InvalidInput);
        let hidden = new_belief(&run(
            &mut m,
            assert_op(W1, V::Private, M::HumanAssertion, None),
            1,
        ));
        let mut ev = assert_op(W0, V::Team, M::HumanAssertion, None);
        if let ResolvedOp::Assert { evidence, .. } = &mut ev {
            *evidence = vec![Some(ItemRef::Belief(hidden))];
        }
        assert_eq!(refused(&run(&mut m, ev, 1)), Expected::MissingVisibleItem);
    }

    #[test]
    fn supersede_rules() {
        let mut m = Model::default();
        let agent = |mut op: ResolvedOp| {
            if let ResolvedOp::Supersede { policy, .. } = &mut op {
                *policy = WritePolicy::Agent;
            }
            op
        };
        let missing = supersede_op(W0, None, SupersedeMode::Correction);
        assert_eq!(
            refused(&run(&mut m, agent(missing.clone()), 1)),
            Expected::NotCurrent
        );
        assert_eq!(refused(&run(&mut m, missing, 1)), Expected::NotCurrent);

        let a = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            1,
        ));
        let b = new_belief(&run(
            &mut m,
            supersede_op(W0, Some(a), SupersedeMode::Correction),
            2,
        ));
        let mut lower = supersede_op(W0, Some(a), SupersedeMode::Correction);
        if let ResolvedOp::Supersede { tier, .. } = &mut lower {
            *tier = Some(E::Llm);
        }
        assert_eq!(refused(&run(&mut m, lower, 3)), Expected::Entrenchment);
        let same = supersede_op(W1, Some(a), SupersedeMode::Correction);
        assert_eq!(
            refused(&run(&mut m, same, 3)),
            Expected::Superseded(Some(b))
        );

        // A team belief is never given a private successor, even by its owner.
        let c = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            4,
        ));
        let mut private = supersede_op(W0, Some(c), SupersedeMode::Correction);
        if let ResolvedOp::Supersede { visibility, .. } = &mut private {
            *visibility = Some(V::Private);
        }
        assert_eq!(refused(&run(&mut m, private, 5)), Expected::InvalidInput);

        // An open row recorded after the write's stamp.
        let d = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            20,
        ));
        let o = run(
            &mut m,
            supersede_op(W0, Some(d), SupersedeMode::Correction),
            10,
        );
        assert_eq!(refused(&o), Expected::ClockSkew);

        // An agent with no tier writes `llm`, which ranks below `tool-derived`.
        let tool = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::ExternalTool, None),
            30,
        ));
        let o = run(
            &mut m,
            agent(supersede_op(W0, Some(tool), SupersedeMode::Correction)),
            31,
        );
        assert_eq!(refused(&o), Expected::Entrenchment);

        let full = |op: ResolvedOp| match op {
            ResolvedOp::Supersede {
                actor,
                old,
                mode,
                visibility,
                valid_from,
                valid_to,
                tier,
                method,
                same_claim,
                policy,
                ..
            } => ResolvedOp::Supersede {
                actor,
                old,
                mode,
                visibility,
                confidence: Some(1.0),
                valid_from,
                valid_to,
                tier,
                method,
                same_claim,
                policy,
            },
            other => other,
        };
        // Inheriting an `llm` tier at 1.0 is refused; a method's probabilistic flag
        // alone is not consulted.
        let llm = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::LlmSynthesis, None),
            32,
        ));
        let o = run(
            &mut m,
            full(supersede_op(W0, Some(llm), SupersedeMode::Correction)),
            33,
        );
        assert_eq!(refused(&o), Expected::InvalidInput);
        let human = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            34,
        ));
        let mut with_method = full(supersede_op(W0, Some(human), SupersedeMode::Correction));
        if let ResolvedOp::Supersede { method, .. } = &mut with_method {
            *method = Some(M::HumanAssertion);
        }
        assert!(matches!(run(&mut m, with_method, 35), Outcome::Ok(_)));
        // Under `Agent`, the tier is `llm` without being named, so its confidence is
        // checked before the missing old belief; under `Unrestricted` nothing named it.
        let o = run(
            &mut m,
            agent(full(supersede_op(W0, None, SupersedeMode::Correction))),
            36,
        );
        assert_eq!(refused(&o), Expected::InvalidInput);
        let o = run(
            &mut m,
            full(supersede_op(W0, None, SupersedeMode::Correction)),
            36,
        );
        assert_eq!(refused(&o), Expected::NotCurrent);
    }

    #[test]
    fn retract_rules() {
        let mut m = Model::default();
        let retract = |actor: &str, target: Option<usize>, policy| ResolvedOp::Retract {
            actor: actor.into(),
            target,
            policy,
        };
        assert_eq!(
            refused(&run(&mut m, retract(W0, None, WritePolicy::Agent), 1)),
            Expected::NotCurrent
        );
        let hidden = new_belief(&run(
            &mut m,
            assert_op(W1, V::Private, M::ExternalTool, None),
            1,
        ));
        assert_eq!(
            refused(&run(
                &mut m,
                retract(W0, Some(hidden), WritePolicy::Agent),
                2
            )),
            Expected::NotCurrent
        );
        let human = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            2,
        ));
        assert_eq!(
            refused(&run(
                &mut m,
                retract(W0, Some(human), WritePolicy::Agent),
                3
            )),
            Expected::Entrenchment
        );

        // a ←rests-on– b ←derivation– c, with c private to W1.
        let a = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            4,
        ));
        let b = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            4,
        ));
        run(
            &mut m,
            ResolvedOp::RestsOn {
                actor: W0.into(),
                resting: Some(b),
                assumptions: vec![Some(ItemRef::Belief(a))],
            },
            5,
        );
        let mut derived = assert_op(W1, V::Private, M::HumanAssertion, None);
        if let ResolvedOp::Assert { evidence, .. } = &mut derived {
            *evidence = vec![Some(ItemRef::Belief(b))];
        }
        run(&mut m, derived, 5);
        let o = run(&mut m, retract(W0, Some(a), WritePolicy::Unrestricted), 6);
        assert_eq!(effect(&o).radius, BTreeSet::from([b]));

        // A dependent that no longer holds at the write's time is left out.
        let x = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            10,
        ));
        let mut short = assert_op(W0, V::Team, M::HumanAssertion, None);
        if let ResolvedOp::Assert {
            evidence,
            valid_from,
            valid_to,
            ..
        } = &mut short
        {
            *evidence = vec![Some(ItemRef::Belief(x))];
            *valid_from = Some(at(10));
            *valid_to = Some(at(11));
        }
        run(&mut m, short, 10);
        let o = run(&mut m, retract(W0, Some(x), WritePolicy::Unrestricted), 12);
        assert!(effect(&o).radius.is_empty());
    }

    #[test]
    fn canonical_follows_provable_resolutions() {
        let mut m = Model::default();
        let resolution = |m: &mut Model, records, methods: Vec<M>, s| {
            new_belief(&run(
                m,
                ResolvedOp::SeedResolution {
                    owner: W0.into(),
                    records,
                    methods,
                },
                s,
            ))
        };
        let r = resolution(&mut m, (0, 1), vec![M::TypeJoin], 1);
        resolution(&mut m, (2, 3), vec![M::LlmSynthesis, M::TypeDbFunction], 1);
        assert_eq!(m.canonical(0, at(5), None), BTreeSet::from([0, 1]));
        assert!(m.canonical(2, at(5), None).is_empty());

        let mut wc = supersede_op(W0, Some(r), SupersedeMode::WorldChange);
        if let ResolvedOp::Supersede { valid_from, .. } = &mut wc {
            *valid_from = Some(at(50));
        }
        run(&mut m, wc, 10);
        assert_eq!(m.canonical(0, at(49), None), BTreeSet::from([0, 1]));
        assert!(m.canonical(0, at(50), None).is_empty());
        assert_eq!(m.canonical(0, at(60), Some(at(9))), BTreeSet::from([0, 1]));

        let r2 = resolution(&mut m, (1, 2), vec![M::Cardinality], 20);
        // (0,1) still holds at 25: its world change takes effect at 50.
        assert_eq!(m.canonical(2, at(25), None), BTreeSet::from([0, 1, 2]));
        run(
            &mut m,
            ResolvedOp::Retract {
                actor: W0.into(),
                target: Some(r2),
                policy: WritePolicy::Unrestricted,
            },
            30,
        );
        assert!(m.canonical(2, at(35), None).is_empty());
    }

    #[test]
    fn knowledge_diff_dropped_and_added() {
        let mut m = Model::default();
        let a = new_belief(&run(
            &mut m,
            assert_op(W0, V::Team, M::HumanAssertion, None),
            1,
        ));
        let mut late = assert_op(W0, V::Private, M::HumanAssertion, None);
        if let ResolvedOp::Assert { valid_from, .. } = &mut late {
            *valid_from = Some(at(1));
        }
        let b = new_belief(&run(&mut m, late, 10));
        run(
            &mut m,
            ResolvedOp::Retract {
                actor: W0.into(),
                target: Some(a),
                policy: WritePolicy::Unrestricted,
            },
            20,
        );
        let diff = m.knowledge_diff(None, at(5), at(5));
        assert_eq!(
            diff,
            BTreeMap::from([(a, KnowledgeChange::Dropped), (b, KnowledgeChange::Added)])
        );
        assert_eq!(
            m.knowledge_diff(Some(W1), at(5), at(5)),
            BTreeMap::from([(a, KnowledgeChange::Dropped)])
        );
    }
}
