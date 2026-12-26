//! The instants at which a comparison reads a state.

use std::collections::BTreeSet;

use crate::cases::Taken;
use crate::model::{Boundaries, Model, T};

/// The instants a state is read at.
pub struct Instants {
    pub world: BTreeSet<T>,
    /// A world time and a recorded one.
    pub pairs: Vec<(T, T)>,
    /// The times the blast radii are read at.
    pub now: Vec<T>,
}

impl Instants {
    /// The instants at which `taken`, which led to `after`, can have changed an answer:
    /// every world time as of the recorded times it added, and every recorded time at the
    /// world times it added.
    pub fn after(taken: &Taken, after: &Model) -> Self {
        let Boundaries { world, recorded } = after.boundaries();
        let earlier = taken.before.boundaries();
        let mut pairs = BTreeSet::new();
        for c in recorded.difference(&earlier.recorded) {
            pairs.extend(world.iter().map(|t| (*t, *c)));
        }
        for t in world.difference(&earlier.world) {
            pairs.extend(recorded.iter().map(|c| (*t, *c)));
        }
        Self {
            world: after.boundaries().all(),
            pairs: pairs.into_iter().collect(),
            now: vec![taken.step.time],
        }
    }

    /// Every instant of the state `model`, with at most `most` pairs.
    pub fn all(model: &Model, time: T, most: usize) -> Self {
        let boundaries = model.boundaries();
        let all = boundaries.all();
        let pairs: Vec<(T, T)> = all
            .iter()
            .flat_map(|t| all.iter().map(|c| (*t, *c)))
            .collect();
        // Sharing no factor with the length of an axis, the stride visits all of both.
        let mut stride = pairs.len().div_ceil(most).max(1);
        while common_factor(stride, all.len()) > 1 {
            stride += 1;
        }
        let world = Vec::from_iter(&boundaries.world);
        let stride_now = world.len().div_ceil(8).max(1);
        let now = world.iter().step_by(stride_now).map(|t| **t);
        Self {
            pairs: pairs.iter().step_by(stride).copied().collect(),
            now: now.chain([time]).collect(),
            world: all,
        }
    }
}

fn common_factor(a: usize, b: usize) -> usize {
    if b == 0 { a } else { common_factor(b, a % b) }
}
