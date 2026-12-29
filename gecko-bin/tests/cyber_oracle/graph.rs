//! The generated detection graph: index pools only, never live ids, so a graph is
//! `Clone + Debug`, shrinks, and reproduces from the oracle's seed.

use cyber_gecko::detect::DetectionVerdict;
use gecko_extension_api::ledger::Audience;
use proptest::prelude::*;

/// The platforms a graph uses, matched exactly by both implementations.
pub const PLATFORMS: [&str; 3] = ["windows", "linux", "macos"];

/// Log-source keys, each with two spellings whose trimmed lowercase is the key.
pub const KEYS: [(&str, [&str; 2]); 4] = [
    (
        "wineventlog:security",
        ["WinEventLog:Security", "WINEVENTLOG:SECURITY"],
    ),
    ("auditd:syscall", ["auditd:SYSCALL", "Auditd:Syscall"]),
    ("nsm:flow", ["NSM:Flow", "nsm:flow"]),
    ("linux:syslog", ["linux:syslog", "Linux:Syslog"]),
];

/// Log-source channels a requirement may name.
pub const CHANNELS: [&str; 3] = ["4688", "EventCode=1", "execve"];

/// Data-component titles; a component's key is its title lowercased.
pub const COMPONENTS: [&str; 3] = [
    "Process Creation",
    "Command Execution",
    "Network Connection Creation",
];

/// Fallback component names that match no data component.
pub const STALE: [&str; 2] = ["Registry Key Access", "Kernel Module Load"];

/// The actors that write claims.
pub const WRITERS: [&str; 2] = ["oracle-w0", "oracle-w1"];

/// The actor that never writes.
pub const FRESH: &str = "oracle-fresh";

/// Whether an item is live, and if not, how it died.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Live,
    RetiredAt,
    Revoked,
    Deprecated,
}

impl Liveness {
    pub fn is_live(self) -> bool {
        self == Liveness::Live
    }
}

/// The ATT&CK flag that retires a technique.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeadFlag {
    Revoked,
    Deprecated,
}

/// A technique's liveness and attack-id, as ingest leaves them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifecycle {
    /// Live, with an attack-id or without one.
    Live { has_attack_id: bool },
    /// `retired-at` by bundle GC, keeping its attack-id if it had one.
    RetiredAt { has_attack_id: bool },
    /// Revoked or deprecated when synced: no attack-id, and a `retired-attack-id` or
    /// nothing.
    DeadFromStart {
        flag: DeadFlag,
        has_retired_id: bool,
    },
    /// Live with an attack-id when the claims are written, then revoked or deprecated
    /// by a re-sync: its attack-id becomes its `retired-attack-id`.
    RetireAfterClaims { flag: DeadFlag },
}

impl Lifecycle {
    /// Whether a claim edge can find the technique by attack-id when claims are
    /// written.
    pub fn claimable(self) -> bool {
        match self {
            Lifecycle::Live { has_attack_id } | Lifecycle::RetiredAt { has_attack_id } => {
                has_attack_id
            }
            Lifecycle::DeadFromStart { .. } => false,
            Lifecycle::RetireAfterClaims { .. } => true,
        }
    }

    /// Whether the technique is live when the reads run.
    pub fn is_live(self) -> bool {
        matches!(self, Lifecycle::Live { .. })
    }

    /// Whether the technique holds an attack-id when the reads run.
    pub fn final_attack_id(self) -> bool {
        matches!(
            self,
            Lifecycle::Live {
                has_attack_id: true
            } | Lifecycle::RetiredAt {
                has_attack_id: true
            }
        )
    }

    /// Whether the technique holds a `retired-attack-id` when the reads run.
    pub fn retired_id(self) -> bool {
        matches!(
            self,
            Lifecycle::DeadFromStart {
                has_retired_id: true,
                ..
            } | Lifecycle::RetireAfterClaims { .. }
        )
    }
}

/// What a `revoked-by` edge points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Replacement {
    Technique(usize),
    /// A live malware with an attack-id: a replacement need not be a technique.
    Malware(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenTechnique {
    pub lifecycle: Lifecycle,
    /// The parent technique, at a lower index.
    pub parent: Option<usize>,
    /// What this technique is `revoked-by`.
    pub revoked_by: Option<Replacement>,
    pub tactics: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenTactic {
    pub liveness: Liveness,
    pub has_title: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenComponent {
    pub liveness: Liveness,
    pub has_key: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenStrategy {
    pub liveness: Liveness,
    pub detects: Vec<usize>,
}

/// A log source an analytic reads for a data component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenRequirement {
    pub component: usize,
    pub key: usize,
    pub spelling: usize,
    pub channels: Vec<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenAnalytic {
    pub liveness: Liveness,
    pub has_attack_id: bool,
    pub strategies: Vec<usize>,
    pub platforms: Vec<usize>,
    pub requirements: Vec<GenRequirement>,
}

/// How a sensor file spells a fallback component's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameCase {
    Title,
    Lower,
    Upper,
}

/// A data component a sensor declares it covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fallback {
    /// The component's title, spelled in `case`.
    Component { component: usize, case: NameCase },
    /// A name that matches no data component.
    Stale(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenSensor {
    pub liveness: Liveness,
    pub platforms: Vec<usize>,
    /// (key, spelling) pairs.
    pub keys: Vec<(usize, usize)>,
    pub fallbacks: Vec<Fallback>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenEnvironment {
    pub liveness: Liveness,
    pub platforms: Vec<usize>,
}

/// What happened to a claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClaimState {
    Holding {
        bounded: bool,
    },
    Future,
    Expired,
    Retracted,
    Corrected,
    WorldChangePast,
    WorldChangeFuture,
    /// [`ClaimState::Retracted`], and then the retraction withdrawn.
    RetractionWithdrawn,
    /// [`ClaimState::Corrected`], and then the correction withdrawn.
    CorrectionWithdrawn,
    /// [`ClaimState::WorldChangePast`], and then the change withdrawn.
    WorldChangeWithdrawn,
}

/// How many procedures every graph holds.
pub const PROCEDURES: usize = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenClaim {
    /// An index into [`WRITERS`].
    pub writer: usize,
    pub logic: usize,
    pub technique: usize,
    /// The procedure it names, of [`PROCEDURES`]. No read of coverage depends on it, so the
    /// model does not look at it.
    pub procedure: Option<usize>,
    pub visibility: Audience,
    pub state: ClaimState,
}

impl GenClaim {
    pub fn is_visible_to(&self, actor: &str) -> bool {
        self.visibility == Audience::Team || WRITERS[self.writer] == actor
    }
}

/// What happened to a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VerdictState {
    Holding,
    /// Holding since before the precision window.
    Old,
    Future,
    Retracted,
    /// Retracted, and then the retraction withdrawn.
    RetractionWithdrawn,
}

/// A claim a verdict was declared to rest on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GenAssumption {
    /// The claim's index.
    pub claim: usize,
    /// Whether the declaration was withdrawn.
    pub withdrawn: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenVerdict {
    /// An index into [`WRITERS`].
    pub writer: usize,
    pub logic: usize,
    pub visibility: Audience,
    pub verdict: DetectionVerdict,
    pub state: VerdictState,
    /// Claims the writer sees, each once.
    pub assumptions: Vec<GenAssumption>,
}

/// A templated shape spliced into every case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Motif {
    BlindBesideCovered,
    ReplacementChain,
    ReplacementDeadEnd,
    ReplacementCycle,
    StaleFallback,
    NoLiveEnvironment,
    OnlyDeadStrategies,
    RatioTie,
    FallbackOnly,
    SubTechniques,
    DeadInputs,
}

impl Motif {
    pub const ALL: [Motif; 11] = [
        Motif::BlindBesideCovered,
        Motif::ReplacementChain,
        Motif::ReplacementDeadEnd,
        Motif::ReplacementCycle,
        Motif::StaleFallback,
        Motif::NoLiveEnvironment,
        Motif::OnlyDeadStrategies,
        Motif::RatioTie,
        Motif::FallbackOnly,
        Motif::SubTechniques,
        Motif::DeadInputs,
    ];
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenGraph {
    pub techniques: Vec<GenTechnique>,
    pub tactics: Vec<GenTactic>,
    pub components: Vec<GenComponent>,
    pub strategies: Vec<GenStrategy>,
    pub analytics: Vec<GenAnalytic>,
    pub sensors: Vec<GenSensor>,
    pub environments: Vec<GenEnvironment>,
    /// The number of detection-logic concepts.
    pub logics: usize,
    pub claims: Vec<GenClaim>,
    pub verdicts: Vec<GenVerdict>,
    pub motif: Motif,
    /// Whether every flag an item does not set true is written `false`, as STIX ingest
    /// writes `revoked: false` and `x_mitre_deprecated: false`.
    pub explicit_false: bool,
    /// The number of live malware a `revoked-by` edge may point at.
    pub malware: usize,
}

/// A graph with nothing in it.
pub fn empty_graph() -> GenGraph {
    GenGraph {
        techniques: vec![],
        tactics: vec![],
        components: vec![],
        strategies: vec![],
        analytics: vec![],
        sensors: vec![],
        environments: vec![],
        logics: 0,
        claims: vec![],
        verdicts: vec![],
        motif: Motif::StaleFallback,
        explicit_false: false,
        malware: 0,
    }
}

// ── ids ─────────────────────────────────────────────────────────────────────────

/// The concept id of item `i` of `kind`.
pub fn concept_id(kind: &str, i: usize) -> String {
    format!("oracle/{kind}/{i}")
}

pub fn technique_attack_id(i: usize) -> String {
    format!("T{i:04}")
}

pub fn malware_attack_id(i: usize) -> String {
    format!("S{i:04}")
}

pub fn tactic_attack_id(i: usize) -> String {
    format!("TA{i:04}")
}

pub fn analytic_attack_id(i: usize) -> String {
    format!("AN{i:04}")
}

/// The platforms technique `i` lists, as indices: of every five, two list all three, one
/// all but the last, one a single platform and one none.
pub fn technique_platforms(i: usize) -> Vec<usize> {
    match i % 5 {
        2 => vec![0, 1],
        3 => vec![(i / 5) % PLATFORMS.len()],
        4 => vec![],
        _ => (0..PLATFORMS.len()).collect(),
    }
}

/// The platform, as an index, that the telemetry map of `g` is read on at a past point.
pub fn past_platform(g: &GenGraph) -> usize {
    (g.techniques.len() + g.claims.len()) % PLATFORMS.len()
}

/// Whether a read may be narrowed to platform `p`: a live environment declares it or a
/// live technique lists it.
pub fn is_known_platform(g: &GenGraph, p: usize) -> bool {
    let mut environments = g.environments.iter().filter(|e| e.liveness.is_live());
    environments.any(|e| e.platforms.contains(&p))
        || (0..g.techniques.len())
            .any(|t| g.techniques[t].lifecycle.is_live() && technique_platforms(t).contains(&p))
}

/// A technique's concept id: one without an attack-id sorts among the attack-ids.
pub fn technique_concept_id(g: &GenGraph, i: usize) -> String {
    match g.techniques[i].lifecycle {
        Lifecycle::Live {
            has_attack_id: false,
        }
        | Lifecycle::RetiredAt {
            has_attack_id: false,
        } => format!("{}~c", technique_attack_id(i)),
        _ => concept_id("technique", i),
    }
}

/// An analytic's concept id: one without an attack-id sorts among the attack-ids.
pub fn analytic_concept_id(g: &GenGraph, i: usize) -> String {
    if g.analytics[i].has_attack_id {
        concept_id("analytic", i)
    } else {
        format!("{}~c", analytic_attack_id(i))
    }
}

pub fn tactic_shortname(i: usize) -> String {
    format!("tactic-{i}")
}

/// A tactic's title, when it has one.
pub fn tactic_title(i: usize) -> String {
    format!("Tactic {i}")
}

pub fn sensor_title(i: usize) -> String {
    format!("sensor-{i}")
}

/// A component's title.
pub fn component_title(i: usize) -> &'static str {
    COMPONENTS[i % COMPONENTS.len()]
}

/// A component's `component-key`, when it has one.
pub fn component_key(g: &GenGraph, i: usize) -> Option<String> {
    g.components[i]
        .has_key
        .then(|| component_title(i).to_lowercase())
}

/// A fallback's name as the sensor file spells it.
pub fn fallback_name(f: &Fallback) -> String {
    match f {
        Fallback::Component { component, case } => {
            let title = component_title(*component);
            match case {
                NameCase::Title => title.to_string(),
                NameCase::Lower => title.to_lowercase(),
                NameCase::Upper => title.to_uppercase(),
            }
        }
        Fallback::Stale(i) => STALE[i % STALE.len()].to_string(),
    }
}

// ── strategies ──────────────────────────────────────────────────────────────────

fn liveness() -> impl Strategy<Value = Liveness> {
    prop_oneof![
        7 => Just(Liveness::Live),
        1 => Just(Liveness::RetiredAt),
        1 => Just(Liveness::Revoked),
        1 => Just(Liveness::Deprecated),
    ]
}

fn dead_flag() -> impl Strategy<Value = DeadFlag> {
    prop_oneof![Just(DeadFlag::Revoked), Just(DeadFlag::Deprecated)]
}

fn lifecycle() -> impl Strategy<Value = Lifecycle> {
    prop_oneof![
        8 => any::<u8>().prop_map(|b| Lifecycle::Live { has_attack_id: b % 6 != 0 }),
        1 => any::<bool>().prop_map(|has_attack_id| Lifecycle::RetiredAt { has_attack_id }),
        1 => (dead_flag(), any::<bool>())
            .prop_map(|(flag, has_retired_id)| Lifecycle::DeadFromStart { flag, has_retired_id }),
        1 => dead_flag().prop_map(|flag| Lifecycle::RetireAfterClaims { flag }),
    ]
}

fn index() -> impl Strategy<Value = usize> {
    0..8usize
}

fn some_indices(max: usize) -> impl Strategy<Value = Vec<usize>> {
    proptest::collection::vec(index(), 0..=max)
}

fn platforms() -> impl Strategy<Value = Vec<usize>> {
    proptest::sample::subsequence(vec![0usize, 1, 2], 1..=3)
}

fn visibility() -> impl Strategy<Value = Audience> {
    prop_oneof![
        1 => Just(Audience::Private),
        2 => Just(Audience::Team),
    ]
}

fn claim_state() -> impl Strategy<Value = ClaimState> {
    prop_oneof![
        4 => any::<bool>().prop_map(|bounded| ClaimState::Holding { bounded }),
        1 => Just(ClaimState::Future),
        1 => Just(ClaimState::Expired),
        1 => Just(ClaimState::Retracted),
        1 => Just(ClaimState::Corrected),
        1 => Just(ClaimState::WorldChangePast),
        1 => Just(ClaimState::WorldChangeFuture),
        1 => Just(ClaimState::RetractionWithdrawn),
        1 => Just(ClaimState::CorrectionWithdrawn),
        1 => Just(ClaimState::WorldChangeWithdrawn),
    ]
}

fn verdict() -> impl Strategy<Value = GenVerdict> {
    let state = prop_oneof![
        3 => Just(VerdictState::Holding),
        1 => Just(VerdictState::Old),
        1 => Just(VerdictState::Future),
        1 => Just(VerdictState::Retracted),
        1 => Just(VerdictState::RetractionWithdrawn),
    ];
    let assumption =
        (index(), any::<bool>()).prop_map(|(claim, withdrawn)| GenAssumption { claim, withdrawn });
    (
        0..2usize,
        index(),
        // Mostly the team's, so that some rest on a claim only their writer sees.
        prop_oneof![1 => Just(Audience::Private), 4 => Just(Audience::Team)],
        proptest::sample::select(DetectionVerdict::ALL.to_vec()),
        state,
        proptest::collection::vec(assumption, 1..=3),
    )
        .prop_map(
            |(writer, logic, visibility, verdict, state, assumptions)| GenVerdict {
                writer,
                logic,
                visibility,
                verdict,
                state,
                assumptions,
            },
        )
}

fn requirement() -> impl Strategy<Value = GenRequirement> {
    (index(), 0..KEYS.len(), 0..2usize, some_indices(2)).prop_map(
        |(component, key, spelling, channels)| GenRequirement {
            component,
            key,
            spelling,
            channels,
        },
    )
}

fn name_case() -> impl Strategy<Value = NameCase> {
    prop_oneof![
        Just(NameCase::Title),
        Just(NameCase::Lower),
        Just(NameCase::Upper)
    ]
}

fn fallback() -> impl Strategy<Value = Fallback> {
    prop_oneof![
        4 => (index(), name_case()).prop_map(|(component, case)| Fallback::Component { component, case }),
        1 => (0..STALE.len()).prop_map(Fallback::Stale),
    ]
}

fn random_graph() -> impl Strategy<Value = GenGraph> {
    let technique = (
        lifecycle(),
        proptest::option::weighted(0.3, index()),
        proptest::option::weighted(0.15, index()),
        some_indices(2),
    )
        .prop_map(|(lifecycle, parent, revoked_by, tactics)| GenTechnique {
            lifecycle,
            parent,
            revoked_by: revoked_by.map(Replacement::Technique),
            tactics,
        });
    let tactic = (liveness(), any::<bool>()).prop_map(|(liveness, has_title)| GenTactic {
        liveness,
        has_title,
    });
    let component = (liveness(), any::<u8>()).prop_map(|(liveness, b)| GenComponent {
        liveness,
        has_key: b % 5 != 0,
    });
    let strategy = (liveness(), proptest::collection::vec(index(), 1..=2))
        .prop_map(|(liveness, detects)| GenStrategy { liveness, detects });
    let analytic = (
        liveness(),
        any::<u8>(),
        proptest::collection::vec(index(), 1..=2),
        platforms(),
        proptest::collection::vec(requirement(), 0..=3),
    )
        .prop_map(
            |(liveness, b, strategies, platforms, requirements)| GenAnalytic {
                liveness,
                has_attack_id: b % 5 != 0,
                strategies,
                platforms,
                requirements,
            },
        );
    let sensor = (
        liveness(),
        platforms(),
        proptest::collection::vec((0..KEYS.len(), 0..2usize), 0..=3),
        proptest::collection::vec(fallback(), 0..=2),
    )
        .prop_map(|(liveness, platforms, keys, fallbacks)| GenSensor {
            liveness,
            platforms,
            keys,
            fallbacks,
        });
    let environment = (liveness(), platforms()).prop_map(|(liveness, platforms)| GenEnvironment {
        liveness,
        platforms,
    });
    let claim = (0..2usize, index(), index(), visibility(), claim_state()).prop_map(
        |(writer, logic, technique, visibility, state)| GenClaim {
            writer,
            logic,
            technique,
            procedure: None,
            visibility,
            state,
        },
    );
    (
        proptest::collection::vec(technique, 1..=5),
        proptest::collection::vec(tactic, 0..=3),
        proptest::collection::vec(component, 0..=3),
        proptest::collection::vec(strategy, 0..=4),
        proptest::collection::vec(analytic, 0..=8),
        proptest::collection::vec(sensor, 0..=4),
        proptest::collection::vec(environment, 0..=2),
        1..=3usize,
        proptest::collection::vec(claim, 0..=7),
        any::<bool>(),
        proptest::collection::vec(verdict(), 0..=4),
    )
        .prop_map(
            |(
                techniques,
                tactics,
                components,
                strategies,
                analytics,
                sensors,
                environments,
                logics,
                claims,
                explicit_false,
                verdicts,
            )| {
                GenGraph {
                    techniques,
                    tactics,
                    components,
                    strategies,
                    analytics,
                    sensors,
                    environments,
                    logics,
                    claims,
                    verdicts,
                    motif: Motif::StaleFallback,
                    explicit_false,
                    malware: 0,
                }
            },
        )
}

/// Random parameters a motif draws from.
#[derive(Debug, Clone)]
pub struct MotifParams {
    pub platform: usize,
    pub keys: [usize; 3],
    pub writer: usize,
    pub visibility: Audience,
    pub flag: DeadFlag,
    pub case: NameCase,
    pub component: usize,
}

fn motif_params() -> impl Strategy<Value = MotifParams> {
    (
        0..PLATFORMS.len(),
        proptest::sample::subsequence((0..KEYS.len()).collect::<Vec<_>>(), 3),
        0..2usize,
        Just(Audience::Team),
        dead_flag(),
        name_case(),
        0..COMPONENTS.len(),
    )
        .prop_map(
            |(platform, keys, writer, visibility, flag, case, component)| MotifParams {
                platform,
                keys: [keys[0], keys[1], keys[2]],
                writer,
                visibility,
                flag,
                case,
                component,
            },
        )
}

/// Every case: a normalised random graph with one motif spliced in, so no random link
/// reaches the motif's items.
pub fn case() -> impl Strategy<Value = GenGraph> {
    (
        random_graph(),
        // The no-live-environment motif refuses `blinded` and `recommend_sources`
        // whole, and is drawn twice as often so its counter stays met.
        proptest::sample::select(
            Motif::ALL
                .iter()
                .copied()
                .chain([Motif::NoLiveEnvironment])
                .collect::<Vec<_>>(),
        ),
        motif_params(),
    )
        .prop_map(|(g, m, p)| name_procedures(normalise(splice(normalise(g), m, &p))))
}

/// `g` with its claims naming no procedure, the first and the second in turn. It follows from
/// a claim's position, so that it takes nothing from the random stream the graphs come from.
fn name_procedures(mut g: GenGraph) -> GenGraph {
    for (i, c) in g.claims.iter_mut().enumerate() {
        c.procedure = (i % (PROCEDURES + 1)).checked_sub(1);
    }
    g
}

const LIVE_TECHNIQUE: Lifecycle = Lifecycle::Live {
    has_attack_id: true,
};

impl GenGraph {
    fn push_technique(&mut self, lifecycle: Lifecycle) -> usize {
        self.techniques.push(GenTechnique {
            lifecycle,
            parent: None,
            revoked_by: None,
            tactics: vec![],
        });
        self.techniques.len() - 1
    }

    fn push_component(&mut self, p: &MotifParams) -> usize {
        // The title cycles with the index, so pick an index with the drawn title.
        while self.components.len() % COMPONENTS.len() != p.component {
            self.components.push(GenComponent {
                liveness: Liveness::Live,
                has_key: true,
            });
        }
        self.components.push(GenComponent {
            liveness: Liveness::Live,
            has_key: true,
        });
        self.components.len() - 1
    }

    /// A component with `has_key` whose title is its index's, for a caller that
    /// needs no particular title.
    fn push_raw_component(&mut self, has_key: bool) -> usize {
        self.components.push(GenComponent {
            liveness: Liveness::Live,
            has_key,
        });
        self.components.len() - 1
    }

    /// A live strategy for technique `t` with one live analytic per requirement list
    /// in `analytics`, on `p.platform`; returns the analytics' indices.
    fn push_detection(
        &mut self,
        t: usize,
        p: &MotifParams,
        analytics: Vec<Vec<GenRequirement>>,
    ) -> Vec<usize> {
        self.strategies.push(GenStrategy {
            liveness: Liveness::Live,
            detects: vec![t],
        });
        let s = self.strategies.len() - 1;
        analytics
            .into_iter()
            .map(|requirements| {
                self.analytics.push(GenAnalytic {
                    liveness: Liveness::Live,
                    has_attack_id: true,
                    strategies: vec![s],
                    platforms: vec![p.platform],
                    requirements,
                });
                self.analytics.len() - 1
            })
            .collect()
    }

    fn push_environment(&mut self, p: &MotifParams) {
        self.environments.push(GenEnvironment {
            liveness: Liveness::Live,
            platforms: vec![p.platform],
        });
    }

    fn push_sensor(
        &mut self,
        p: &MotifParams,
        keys: Vec<(usize, usize)>,
        fallbacks: Vec<Fallback>,
    ) {
        self.sensors.push(GenSensor {
            liveness: Liveness::Live,
            platforms: vec![p.platform],
            keys,
            fallbacks,
        });
    }

    /// A holding claim on `t` by a fresh logic concept.
    fn push_claim(&mut self, t: usize, p: &MotifParams) {
        self.logics += 1;
        self.claims.push(GenClaim {
            writer: p.writer,
            logic: self.logics - 1,
            technique: t,
            procedure: None,
            visibility: p.visibility,
            state: ClaimState::Holding { bounded: false },
        });
    }
}

fn req(component: usize, key: usize) -> GenRequirement {
    GenRequirement {
        component,
        key,
        spelling: 0,
        channels: vec![key % CHANNELS.len()],
    }
}

/// `g` with motif `m` appended.
pub fn splice(mut g: GenGraph, m: Motif, p: &MotifParams) -> GenGraph {
    g.motif = m;
    let [k0, k1, k2] = p.keys;
    match m {
        Motif::BlindBesideCovered => {
            // One analytic reads the collected k0, the other the uncollected k1, of a
            // component no fallback can match. A second technique's only analytic
            // reads nothing: blind, and no log source can fix it.
            for s in &mut g.sensors {
                if s.platforms.contains(&p.platform) {
                    s.keys.retain(|k| k.0 != k1);
                }
            }
            let t = g.push_technique(LIVE_TECHNIQUE);
            let c = g.push_component(p);
            g.components[c].has_key = false;
            g.push_detection(t, p, vec![vec![req(c, k0)], vec![req(c, k1)]]);
            g.push_sensor(p, vec![(k0, 1)], vec![]);
            g.push_environment(p);
            g.push_claim(t, p);
            let z = g.push_technique(LIVE_TECHNIQUE);
            g.push_detection(z, p, vec![vec![]]);
            g.push_claim(z, p);
            // A third technique is blind on k1 alone, missing it under both spellings
            // through two components.
            let c2 = g.push_raw_component(false);
            let spelled = |component, spelling| GenRequirement {
                spelling,
                ..req(component, k1)
            };
            let y = g.push_technique(LIVE_TECHNIQUE);
            g.push_detection(y, p, vec![vec![spelled(c, 1), spelled(c2, 0)]]);
            g.push_claim(y, p);
        }
        Motif::FallbackOnly => {
            let t = g.push_technique(LIVE_TECHNIQUE);
            let c = g.push_component(p);
            g.push_detection(t, p, vec![vec![req(c, k0)]]);
            g.push_sensor(
                p,
                vec![],
                vec![Fallback::Component {
                    component: c,
                    case: p.case,
                }],
            );
            g.push_environment(p);
            g.push_claim(t, p);
        }
        Motif::ReplacementChain | Motif::ReplacementDeadEnd | Motif::ReplacementCycle => {
            // The claimed technique keeps a live detection on the platform, so only
            // its own liveness keeps it unassessed.
            let flag = match m {
                Motif::ReplacementChain => DeadFlag::Revoked,
                Motif::ReplacementDeadEnd => DeadFlag::Deprecated,
                _ => p.flag,
            };
            let t = g.push_technique(Lifecycle::RetireAfterClaims { flag });
            g.push_detection(t, p, vec![vec![]]);
            let mid = g.push_technique(Lifecycle::DeadFromStart {
                flag: DeadFlag::Revoked,
                has_retired_id: true,
            });
            g.techniques[t].revoked_by = Some(Replacement::Technique(mid));
            match m {
                // The chain ends at a live technique; a second claimed technique's
                // chain ends at a live malware.
                Motif::ReplacementChain => {
                    let end = g.push_technique(LIVE_TECHNIQUE);
                    g.techniques[mid].revoked_by = Some(Replacement::Technique(end));
                    let t2 = g.push_technique(Lifecycle::RetireAfterClaims { flag: p.flag });
                    g.push_detection(t2, p, vec![vec![]]);
                    let mid2 = g.push_technique(Lifecycle::DeadFromStart {
                        flag: DeadFlag::Deprecated,
                        has_retired_id: false,
                    });
                    g.techniques[t2].revoked_by = Some(Replacement::Technique(mid2));
                    g.malware += 1;
                    g.techniques[mid2].revoked_by = Some(Replacement::Malware(g.malware - 1));
                    g.push_claim(t2, p);
                }
                Motif::ReplacementCycle => {
                    g.techniques[mid].revoked_by = Some(Replacement::Technique(t))
                }
                _ => {}
            }
            g.push_environment(p);
            g.push_claim(t, p);
        }
        Motif::StaleFallback => {
            g.push_sensor(p, vec![], vec![Fallback::Stale(p.component % STALE.len())]);
            g.push_environment(p);
        }
        Motif::NoLiveEnvironment => {
            for e in &mut g.environments {
                e.liveness = Liveness::RetiredAt;
            }
            let t = g.push_technique(LIVE_TECHNIQUE);
            g.push_claim(t, p);
        }
        Motif::OnlyDeadStrategies => {
            let t = g.push_technique(LIVE_TECHNIQUE);
            let c = g.push_component(p);
            g.push_detection(t, p, vec![vec![req(c, k0)]]);
            for s in &mut g.strategies {
                if s.liveness.is_live() {
                    s.liveness = Liveness::Deprecated;
                }
            }
            g.push_environment(p);
            g.push_claim(t, p);
        }
        Motif::RatioTie => {
            // Two pairs, each missing its own key, with nothing else able to cover
            // them: no random sensor collects either key on the platform, and the
            // component has no key for a fallback to match.
            for s in &mut g.sensors {
                if s.platforms.contains(&p.platform) {
                    s.keys.retain(|k| k.0 != k1 && k.0 != k2);
                }
            }
            let c = g.push_component(p);
            g.components[c].has_key = false;
            let t0 = g.push_technique(LIVE_TECHNIQUE);
            g.push_detection(t0, p, vec![vec![req(c, k1)]]);
            let t1 = g.push_technique(LIVE_TECHNIQUE);
            // A deprecated, requirement-free second analytic: live, it would be listed
            // on the blind pair.
            let dead = g.push_detection(t1, p, vec![vec![req(c, k2)], vec![]])[1];
            g.analytics[dead].liveness = Liveness::Deprecated;
            g.push_environment(p);
            g.push_claim(t0, p);
            g.push_claim(t1, p);
        }
        Motif::DeadInputs => {
            // For each way to die: a covered analytic that also reads a dead
            // component (the dead requirement must not count as a gap), and a
            // technique whose only analytic is dead (it must stay unassessed). The
            // live requirements read key k0, which a sensor collects; the dead
            // component's requirement reads k1, which nothing collects.
            for s in &mut g.sensors {
                if s.platforms.contains(&p.platform) {
                    s.keys.retain(|k| k.0 != k1 && k.0 != k2);
                }
            }
            // No fallback can match a keyless component, so only collected keys count.
            let c = g.push_raw_component(false);
            g.push_sensor(p, vec![(k0, 0)], vec![]);
            g.push_environment(p);
            for dead in [Liveness::RetiredAt, Liveness::Revoked, Liveness::Deprecated] {
                // A technique whose only requirement, k2, only a dead sensor collects.
                let w = g.push_technique(LIVE_TECHNIQUE);
                g.push_detection(w, p, vec![vec![req(c, k2)]]);
                g.push_sensor(p, vec![(k2, 0)], vec![]);
                let last = g.sensors.len() - 1;
                g.sensors[last].liveness = dead;
                g.push_claim(w, p);
                let cd = g.push_raw_component(false);
                g.components[cd].liveness = dead;
                let t = g.push_technique(LIVE_TECHNIQUE);
                g.push_detection(t, p, vec![vec![req(c, k0), req(cd, k1)]]);
                g.push_claim(t, p);
                let u = g.push_technique(LIVE_TECHNIQUE);
                let a = g.push_detection(u, p, vec![vec![req(c, k0)]])[0];
                g.analytics[a].liveness = dead;
                g.push_claim(u, p);
            }
        }
        Motif::SubTechniques => {
            let parent = g.push_technique(LIVE_TECHNIQUE);
            let claimed = g.push_technique(LIVE_TECHNIQUE);
            let dead = g.push_technique(Lifecycle::RetiredAt {
                has_attack_id: true,
            });
            let live = g.push_technique(LIVE_TECHNIQUE);
            for sub in [claimed, dead, live] {
                g.techniques[sub].parent = Some(parent);
            }
            g.push_environment(p);
            g.push_claim(claimed, p);
            g.push_claim(dead, p);
        }
    }
    g
}

/// `g` with every reference in range and every schema invariant restored; total on
/// any input.
pub fn normalise(mut g: GenGraph) -> GenGraph {
    fn wrap(i: usize, len: usize) -> Option<usize> {
        (len > 0).then(|| i % len)
    }
    fn wrap_all(v: &mut Vec<usize>, len: usize) {
        let mut out: Vec<usize> = v.iter().filter_map(|&i| wrap(i, len)).collect();
        out.sort_unstable();
        out.dedup();
        *v = out;
    }
    let (nt, nta, nc, ns) = (
        g.techniques.len(),
        g.tactics.len(),
        g.components.len(),
        g.strategies.len(),
    );
    for (i, t) in g.techniques.iter_mut().enumerate() {
        t.parent = t.parent.and_then(|p| wrap(p, i));
        t.revoked_by = match t.revoked_by {
            Some(Replacement::Technique(r)) => {
                wrap(r, nt).filter(|&r| r != i).map(Replacement::Technique)
            }
            Some(Replacement::Malware(m)) => wrap(m, g.malware).map(Replacement::Malware),
            None => None,
        };
        wrap_all(&mut t.tactics, nta);
    }
    for s in &mut g.strategies {
        wrap_all(&mut s.detects, nt);
    }
    for a in &mut g.analytics {
        wrap_all(&mut a.strategies, ns);
        wrap_all(&mut a.platforms, PLATFORMS.len());
        if a.platforms.is_empty() {
            a.platforms = vec![0];
        }
        a.requirements.retain_mut(|r| match wrap(r.component, nc) {
            Some(c) => {
                r.component = c;
                r.key %= KEYS.len();
                r.spelling %= 2;
                wrap_all(&mut r.channels, CHANNELS.len());
                true
            }
            None => false,
        });
    }
    for s in &mut g.sensors {
        wrap_all(&mut s.platforms, PLATFORMS.len());
        if s.platforms.is_empty() {
            s.platforms = vec![0];
        }
        for k in &mut s.keys {
            *k = (k.0 % KEYS.len(), k.1 % 2);
        }
        s.keys.sort_unstable();
        s.keys.dedup();
        s.fallbacks.retain_mut(|f| match f {
            Fallback::Component { component, .. } => match wrap(*component, nc) {
                Some(c) => {
                    *component = c;
                    true
                }
                None => false,
            },
            Fallback::Stale(i) => {
                *i %= STALE.len();
                true
            }
        });
    }
    for e in &mut g.environments {
        wrap_all(&mut e.platforms, PLATFORMS.len());
        if e.platforms.is_empty() {
            e.platforms = vec![0];
        }
    }
    let logics = g.logics;
    let techniques = &g.techniques;
    g.claims.retain_mut(|c| {
        let (Some(logic), Some(t)) = (wrap(c.logic, logics), wrap(c.technique, nt)) else {
            return false;
        };
        c.writer %= WRITERS.len();
        c.logic = logic;
        c.technique = t;
        techniques[t].lifecycle.claimable()
    });
    let claims = &g.claims;
    g.verdicts.retain_mut(|v| {
        let Some(logic) = wrap(v.logic, logics) else {
            return false;
        };
        v.writer %= WRITERS.len();
        v.logic = logic;
        let mut named = std::collections::BTreeSet::new();
        let writer = v.writer;
        v.assumptions
            .retain_mut(|a| match wrap(a.claim, claims.len()) {
                Some(c) => {
                    a.claim = c;
                    claims[c].is_visible_to(WRITERS[writer]) && named.insert(c)
                }
                None => false,
            });
        true
    });
    g
}

/// Every way `g` breaks a schema rule or a generator invariant.
pub fn schema_violations(g: &GenGraph) -> Vec<String> {
    fn has_dups<T: Ord>(xs: &[T]) -> bool {
        xs.iter().collect::<std::collections::BTreeSet<_>>().len() != xs.len()
    }
    let mut v = Vec::new();
    let mut dup = |what: String, bad: bool| {
        if bad {
            v.push(format!("{what}: a repeated entry"));
        }
    };
    for (i, t) in g.techniques.iter().enumerate() {
        dup(format!("technique {i} tactics"), has_dups(&t.tactics));
    }
    for (i, s) in g.strategies.iter().enumerate() {
        dup(format!("strategy {i} detects"), has_dups(&s.detects));
    }
    for (i, a) in g.analytics.iter().enumerate() {
        dup(format!("analytic {i} strategies"), has_dups(&a.strategies));
        dup(format!("analytic {i} platforms"), has_dups(&a.platforms));
        for r in &a.requirements {
            dup(format!("analytic {i} channels"), has_dups(&r.channels));
        }
    }
    for (i, s) in g.sensors.iter().enumerate() {
        dup(format!("sensor {i} platforms"), has_dups(&s.platforms));
        dup(format!("sensor {i} keys"), has_dups(&s.keys));
    }
    for (i, e) in g.environments.iter().enumerate() {
        dup(format!("environment {i} platforms"), has_dups(&e.platforms));
    }
    let (nt, nta, nc, ns) = (
        g.techniques.len(),
        g.tactics.len(),
        g.components.len(),
        g.strategies.len(),
    );
    for (i, t) in g.techniques.iter().enumerate() {
        if t.parent.is_some_and(|p| p >= i) {
            v.push(format!("technique {i}: parent {:?} not below it", t.parent));
        }
        if match t.revoked_by {
            Some(Replacement::Technique(r)) => r >= nt || r == i,
            Some(Replacement::Malware(m)) => m >= g.malware,
            None => false,
        } {
            v.push(format!("technique {i}: revoked_by {:?}", t.revoked_by));
        }
        if t.tactics.iter().any(|&x| x >= nta) {
            v.push(format!("technique {i}: tactic out of range"));
        }
    }
    for (i, s) in g.strategies.iter().enumerate() {
        if s.detects.iter().any(|&t| t >= nt) {
            v.push(format!("strategy {i}: technique out of range"));
        }
    }
    for (i, a) in g.analytics.iter().enumerate() {
        if a.strategies.iter().any(|&s| s >= ns) {
            v.push(format!("analytic {i}: strategy out of range"));
        }
        if a.platforms.is_empty() || a.platforms.iter().any(|&p| p >= PLATFORMS.len()) {
            v.push(format!("analytic {i}: platforms {:?}", a.platforms));
        }
        for r in &a.requirements {
            if r.component >= nc || r.key >= KEYS.len() || r.spelling >= 2 {
                v.push(format!("analytic {i}: requirement {r:?}"));
            }
            if r.channels.iter().any(|&c| c >= CHANNELS.len()) {
                v.push(format!("analytic {i}: channel out of range"));
            }
        }
    }
    for (i, s) in g.sensors.iter().enumerate() {
        if s.platforms.is_empty() || s.platforms.iter().any(|&p| p >= PLATFORMS.len()) {
            v.push(format!("sensor {i}: platforms {:?}", s.platforms));
        }
        if s.keys.iter().any(|&(k, sp)| k >= KEYS.len() || sp >= 2) {
            v.push(format!("sensor {i}: key out of range"));
        }
        for f in &s.fallbacks {
            match f {
                Fallback::Component { component, .. } if *component >= nc => {
                    v.push(format!("sensor {i}: fallback component out of range"))
                }
                Fallback::Stale(x) if *x >= STALE.len() => {
                    v.push(format!("sensor {i}: stale name out of range"))
                }
                _ => {}
            }
        }
    }
    for (i, e) in g.environments.iter().enumerate() {
        if e.platforms.is_empty() || e.platforms.iter().any(|&p| p >= PLATFORMS.len()) {
            v.push(format!("environment {i}: platforms {:?}", e.platforms));
        }
    }
    for (i, c) in g.claims.iter().enumerate() {
        if c.writer >= WRITERS.len() || c.logic >= g.logics || c.technique >= nt {
            v.push(format!("claim {i}: out of range {c:?}"));
        } else if !g.techniques[c.technique].lifecycle.claimable() {
            v.push(format!(
                "claim {i}: technique {} is not claimable",
                c.technique
            ));
        }
    }
    for (i, x) in g.verdicts.iter().enumerate() {
        if x.writer >= WRITERS.len() || x.logic >= g.logics {
            v.push(format!("verdict {i}: out of range {x:?}"));
        }
        let named: Vec<usize> = x.assumptions.iter().map(|a| a.claim).collect();
        if has_dups(&named) {
            v.push(format!("verdict {i}: a repeated assumption"));
        }
        if !named.iter().all(|&c| {
            g.claims
                .get(c)
                .is_some_and(|c| c.is_visible_to(WRITERS[x.writer]))
        }) {
            v.push(format!("verdict {i}: an assumption its writer cannot see"));
        }
    }
    v
}

#[cfg(test)]
mod tests {
    use proptest::strategy::{Strategy, ValueTree};
    use proptest::test_runner::TestRunner;

    use super::*;

    #[test]
    fn generated_graphs_are_schema_valid() {
        let mut runner = TestRunner::new(crate::oracle_config(512));
        let strategy = case();
        for _ in 0..512 {
            let mut tree = strategy.new_tree(&mut runner).expect("a graph");
            let v = schema_violations(&tree.current());
            assert!(v.is_empty(), "{v:?} in {:?}", tree.current());
            for _ in 0..8 {
                if !tree.simplify() {
                    break;
                }
                let v = schema_violations(&tree.current());
                assert!(
                    v.is_empty(),
                    "after a shrink: {v:?} in {:?}",
                    tree.current()
                );
            }
        }
    }

    #[test]
    fn normalise_is_total() {
        let empty = GenGraph {
            techniques: vec![],
            tactics: vec![],
            components: vec![],
            strategies: vec![],
            analytics: vec![GenAnalytic {
                liveness: Liveness::Live,
                has_attack_id: true,
                strategies: vec![7],
                platforms: vec![],
                requirements: vec![GenRequirement {
                    component: 5,
                    key: 9,
                    spelling: 4,
                    channels: vec![8],
                }],
            }],
            sensors: vec![GenSensor {
                liveness: Liveness::Live,
                platforms: vec![],
                keys: vec![(9, 9)],
                fallbacks: vec![Fallback::Component {
                    component: 3,
                    case: NameCase::Upper,
                }],
            }],
            environments: vec![GenEnvironment {
                liveness: Liveness::Live,
                platforms: vec![],
            }],
            logics: 0,
            claims: vec![GenClaim {
                writer: 5,
                logic: 4,
                technique: 3,
                procedure: None,
                visibility: Audience::Team,
                state: ClaimState::Future,
            }],
            verdicts: vec![GenVerdict {
                writer: 5,
                logic: 4,
                visibility: Audience::Team,
                verdict: DetectionVerdict::BenignTrue,
                state: VerdictState::Holding,
                assumptions: vec![GenAssumption {
                    claim: 3,
                    withdrawn: false,
                }],
            }],
            motif: Motif::StaleFallback,
            explicit_false: false,
            malware: 0,
        };
        let g = normalise(empty);
        assert!(schema_violations(&g).is_empty(), "{g:?}");
        assert!(g.claims.is_empty());
        assert!(g.verdicts.is_empty());

        let dangling = GenGraph {
            techniques: vec![
                GenTechnique {
                    lifecycle: Lifecycle::DeadFromStart {
                        flag: DeadFlag::Revoked,
                        has_retired_id: true,
                    },
                    parent: Some(0),
                    revoked_by: Some(Replacement::Technique(0)),
                    tactics: vec![4],
                },
                GenTechnique {
                    lifecycle: Lifecycle::Live {
                        has_attack_id: false,
                    },
                    parent: Some(6),
                    revoked_by: Some(Replacement::Technique(9)),
                    tactics: vec![],
                },
            ],
            claims: vec![
                GenClaim {
                    writer: 0,
                    logic: 0,
                    technique: 0,
                    procedure: None,
                    visibility: Audience::Private,
                    state: ClaimState::Expired,
                },
                GenClaim {
                    writer: 1,
                    logic: 0,
                    technique: 1,
                    procedure: None,
                    visibility: Audience::Team,
                    state: ClaimState::Retracted,
                },
            ],
            logics: 1,
            ..empty_graph()
        };
        let g = normalise(dangling);
        assert!(schema_violations(&g).is_empty(), "{g:?}");
        assert!(g.claims.is_empty(), "neither technique is claimable");
        assert_eq!(g.techniques[0].parent, None);
        assert_eq!(g.techniques[0].revoked_by, None, "no self-replacement");
    }

    #[test]
    fn duplicate_list_entries_are_violations() {
        let mut g = normalise(crate::hand_graph());
        assert!(schema_violations(&g).is_empty());
        g.environments[0].platforms = vec![0, 0];
        g.analytics[0].requirements[0].channels = vec![2, 2];
        let v = schema_violations(&g);
        assert_eq!(v.len(), 2, "{v:?}");
    }

    #[test]
    fn every_motif_is_generated() {
        let mut runner = TestRunner::new(crate::oracle_config(512));
        let strategy = case();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..512 {
            seen.insert(
                strategy
                    .new_tree(&mut runner)
                    .expect("a graph")
                    .current()
                    .motif,
            );
        }
        assert_eq!(seen.len(), Motif::ALL.len(), "{seen:?}");
    }
}
