//! Counters for the trigger classes the oracle must reach, so a generator change that
//! makes one unreachable fails the run instead of passing quietly.

use std::collections::BTreeMap;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trigger {
    SameStampCorrectionOfBounded,
    FutureEffectiveWorldChange,
    WorldChangeAppliedAsCorrection,
    WorldChangeOverMultiInterval,
    FreshSupersededSuccessor,
    HiddenSuccessorNotCurrent,
    Window,
    ClockSkew,
    AgentEntrenchmentRefusal,
    AssertTierCeiling,
    LlmFullConfidence,
    FutureSupersededResolution,
    RetractedOrExpiredProvableResolution,
    FreshSawTeamOrShared,
    PrivateDiffForNonOwner,
    IndexedRecallGatedOut,
    IndexedRecallTruncatedWithProvenance,
    IndexedRecallRankTie,
    ZeroChunkRecall,
    StepBackExcusedProbe,
    FreshWriteSkipped,
}

impl Trigger {
    pub const ALL: [Trigger; 21] = [
        Trigger::SameStampCorrectionOfBounded,
        Trigger::FutureEffectiveWorldChange,
        Trigger::WorldChangeAppliedAsCorrection,
        Trigger::WorldChangeOverMultiInterval,
        Trigger::FreshSupersededSuccessor,
        Trigger::HiddenSuccessorNotCurrent,
        Trigger::Window,
        Trigger::ClockSkew,
        Trigger::AgentEntrenchmentRefusal,
        Trigger::AssertTierCeiling,
        Trigger::LlmFullConfidence,
        Trigger::FutureSupersededResolution,
        Trigger::RetractedOrExpiredProvableResolution,
        Trigger::FreshSawTeamOrShared,
        Trigger::PrivateDiffForNonOwner,
        Trigger::IndexedRecallGatedOut,
        Trigger::IndexedRecallTruncatedWithProvenance,
        Trigger::IndexedRecallRankTie,
        Trigger::ZeroChunkRecall,
        Trigger::StepBackExcusedProbe,
        Trigger::FreshWriteSkipped,
    ];
}

static COUNTS: Mutex<BTreeMap<Trigger, u32>> = Mutex::new(BTreeMap::new());

/// Counts one occurrence of `t`.
pub fn hit(t: Trigger) {
    *COUNTS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .entry(t)
        .or_default() += 1;
}

/// Every trigger's count, zeros included.
pub fn counts() -> BTreeMap<Trigger, u32> {
    let seen = COUNTS.lock().unwrap_or_else(|e| e.into_inner());
    Trigger::ALL
        .iter()
        .map(|t| (*t, seen.get(t).copied().unwrap_or(0)))
        .collect()
}

/// The triggers never reached.
pub fn unreached() -> Vec<Trigger> {
    counts()
        .into_iter()
        .filter(|(_, n)| *n == 0)
        .map(|(t, _)| t)
        .collect()
}
