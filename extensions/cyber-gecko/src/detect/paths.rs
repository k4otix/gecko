//! The order of a flow's steps, and what the ways through it meet first.
//!
//! Steps are indexes, in the order of their ids, and `next` has the steps that each leads to.
//! A file may have a chain of thousands, so no walk here recurses.

use std::collections::BTreeSet;

/// Every step once, in the order in which a reply numbers them, and how many of them, the
/// first, a start leads to. An arrow goes to a later step, unless it closes a loop or leads
/// from a step that no start leads to, to one that a start does.
pub(super) fn order(starts: &[usize], next: &[Vec<usize>]) -> (Vec<usize>, usize) {
    // A step comes after all that it leads to in the order in which a depth-first walk leaves
    // them, so that order is reversed. Each choice is made from the last, to put the first ids
    // first.
    let mut seen = vec![false; next.len()];
    let mut walk = |roots: &[usize]| {
        let mut left = Vec::new();
        for &root in roots.iter().rev() {
            let mut way = Vec::new();
            if !std::mem::replace(&mut seen[root], true) {
                way.push((root, next[root].len()));
            }
            while let Some((step, untried)) = way.last_mut() {
                if *untried == 0 {
                    left.push(*step);
                    way.pop();
                    continue;
                }
                *untried -= 1;
                let after = next[*step][*untried];
                if !std::mem::replace(&mut seen[after], true) {
                    way.push((after, next[after].len()));
                }
            }
        }
        left.reverse();
        left
    };
    let mut order = walk(starts);
    let reached = order.len();
    // One walk for all the rest, since they may lead to one another. What nothing leads to is
    // tried first, so what is left after it is in a loop, or after one.
    let led_to: BTreeSet<usize> = next.iter().flatten().copied().collect();
    let (after, first): (Vec<usize>, Vec<usize>) =
        (0..next.len()).partition(|step| led_to.contains(step));
    order.extend(walk(&[after, first].concat()));
    (order, reached)
}

/// What the ways from the starts of a flow meet, up to the first step that is visible.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Unseen {
    /// The visible steps that a way reaches before any other visible one.
    pub first_visible: BTreeSet<usize>,
    /// The steps that lead nowhere and that a way reaches past no visible one.
    pub ends: BTreeSet<usize>,
    /// Whether a way can go around for ever past no visible step.
    pub loops: bool,
}

pub(super) fn unseen(starts: &[usize], next: &[Vec<usize>], visible: &[bool]) -> Unseen {
    #[derive(Clone, Copy, PartialEq)]
    enum Walk {
        New,
        OnTheWay,
        Left,
    }
    let mut found = Unseen::default();
    let mut walked = vec![Walk::New; next.len()];
    for &start in starts {
        let mut way: Vec<(usize, usize)> = Vec::new();
        let mut at = Some(start);
        loop {
            if let Some(step) = at.take() {
                match walked[step] {
                    Walk::OnTheWay => found.loops = true,
                    Walk::Left => {}
                    Walk::New if visible[step] => {
                        found.first_visible.insert(step);
                        walked[step] = Walk::Left;
                    }
                    Walk::New => {
                        if next[step].is_empty() {
                            found.ends.insert(step);
                        }
                        walked[step] = Walk::OnTheWay;
                        way.push((step, 0));
                    }
                }
            }
            let Some((step, tried)) = way.last_mut() else {
                break;
            };
            at = next[*step].get(*tried).copied();
            *tried += 1;
            if at.is_none() {
                walked[*step] = Walk::Left;
                way.pop();
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::prop::prop_config;

    /// catches: each shape of the published flows numbered wrong, or its first visible step or
    /// unseen end missed; a loop said to end, or not said at all when nothing unseen ends.
    #[test]
    fn paths() {
        struct Case {
            what: &'static str,
            starts: &'static [usize],
            next: &'static [&'static [usize]],
            visible: &'static [usize],
            order: &'static [usize],
            reached: usize,
            first_visible: &'static [usize],
            ends: &'static [usize],
            loops: bool,
        }
        let case = |what, starts, next, visible| Case {
            what,
            starts,
            next,
            visible,
            order: &[],
            reached: 0,
            first_visible: &[],
            ends: &[],
            loops: false,
        };
        let cases = [
            Case {
                order: &[2, 1, 0],
                reached: 3,
                first_visible: &[1],
                ..case("a chain", &[2], &[&[], &[0], &[1]], &[1, 0])
            },
            Case {
                order: &[0, 1, 2],
                reached: 3,
                first_visible: &[1],
                ends: &[2],
                ..case("a branch", &[0], &[&[1, 2], &[], &[]], &[1])
            },
            Case {
                order: &[0, 1, 2, 3],
                reached: 4,
                first_visible: &[1],
                ends: &[3],
                ..case("a join", &[0], &[&[1, 2], &[3], &[3], &[]], &[1])
            },
            Case {
                order: &[0, 1, 2, 3],
                reached: 4,
                ends: &[3],
                loops: true,
                ..case(
                    "a loop with a way out",
                    &[0],
                    &[&[1], &[2], &[1, 3], &[]],
                    &[],
                )
            },
            Case {
                order: &[0, 1, 2],
                reached: 3,
                loops: true,
                ..case("a loop without one", &[0], &[&[1], &[2], &[1]], &[])
            },
            Case {
                order: &[0, 1, 2],
                reached: 3,
                first_visible: &[1],
                ..case("a visible step in a loop", &[0], &[&[1], &[2], &[1]], &[1])
            },
            Case {
                order: &[0],
                reached: 1,
                loops: true,
                ..case("a step that leads to itself", &[0], &[&[0]], &[])
            },
            Case {
                order: &[0, 1, 2],
                reached: 3,
                first_visible: &[0, 2],
                ..case(
                    "a visible start, and another",
                    &[0, 1],
                    &[&[2], &[2], &[]],
                    &[0, 2],
                )
            },
            Case {
                order: &[0, 2, 1],
                reached: 1,
                ends: &[0],
                ..case(
                    "steps that no start leads to, the later id first",
                    &[0],
                    &[&[], &[0], &[1]],
                    &[1],
                )
            },
            Case {
                order: &[1, 0, 2],
                ..case("no start, and a loop", &[], &[&[1], &[0], &[]], &[])
            },
        ];
        for c in cases {
            let next: Vec<Vec<usize>> = c.next.iter().map(|n| n.to_vec()).collect();
            let visible: Vec<bool> = (0..next.len()).map(|n| c.visible.contains(&n)).collect();
            let want = (c.order.to_vec(), c.reached);
            assert_eq!(order(c.starts, &next), want, "{}", c.what);
            let want = Unseen {
                first_visible: c.first_visible.iter().copied().collect(),
                ends: c.ends.iter().copied().collect(),
                loops: c.loops,
            };
            assert_eq!(unseen(c.starts, &next, &visible), want, "{}", c.what);
        }
    }

    /// catches: a walk that recurses, which a file can make overflow the stack.
    #[test]
    fn a_long_chain() {
        const LENGTH: usize = 100_000;
        let walk = || {
            let mut next: Vec<Vec<usize>> = (1..LENGTH).map(|n| vec![n]).collect();
            next.push(vec![]);
            let in_order: Vec<usize> = (0..LENGTH).collect();
            assert!(order(&[0], &next) == (in_order, LENGTH));
            let found = unseen(&[0], &next, &vec![false; LENGTH]);
            assert_eq!(found.ends, [LENGTH - 1].into());
        };
        let thread = std::thread::Builder::new().stack_size(256 * 1024);
        thread.spawn(walk).expect("a thread").join().expect("walks");
    }

    /// Starts, arrows and which steps are visible, of a flow of at most `max` steps.
    fn flows(max: usize) -> impl Strategy<Value = (Vec<usize>, Vec<Vec<usize>>, Vec<bool>)> {
        (1..=max).prop_flat_map(|count| {
            let some = move |most| proptest::collection::btree_set(0..count, 0..=most);
            let next = proptest::collection::vec(some(3.min(count)), count);
            let visible = proptest::collection::vec(proptest::bool::weighted(0.3), count);
            (some(2.min(count)), next, visible).prop_map(|(starts, next, visible)| {
                let list = |set: BTreeSet<usize>| set.into_iter().collect::<Vec<_>>();
                (list(starts), next.into_iter().map(list).collect(), visible)
            })
        })
    }

    /// The steps that `from` leads to, itself left out unless a loop leads back to it.
    fn led_to(from: &[usize], next: &[Vec<usize>]) -> BTreeSet<usize> {
        let mut found = BTreeSet::new();
        loop {
            let mut more: BTreeSet<usize> = from.iter().flat_map(|n| &next[*n]).copied().collect();
            more.extend(found.iter().flat_map(|n: &usize| &next[*n]));
            more.extend(&found);
            if more == found {
                return found;
            }
            found = more;
        }
    }

    /// Adds every way from the end of `way` that meets no step twice.
    fn ways(way: &[usize], next: &[Vec<usize>], all: &mut Vec<Vec<usize>>) {
        all.push(way.to_vec());
        for step in &next[way[way.len() - 1]] {
            if !way.contains(step) {
                ways(&[way, &[*step]].concat(), next, all);
            }
        }
    }

    proptest! {
        #![proptest_config(prop_config(512))]

        /// catches: two walks' orders joined where one is meant; a step lost or numbered twice.
        #[test]
        fn every_arrow_goes_up_but_for_two_kinds((starts, next, _) in flows(12)) {
            let (order, reached) = order(&starts, &next);
            let every: BTreeSet<usize> = order.iter().copied().collect();
            prop_assert_eq!(order.len(), next.len());
            prop_assert_eq!(every.len(), next.len());
            let mut from_start = led_to(&starts, &next);
            from_start.extend(&starts);
            let first: BTreeSet<usize> = order[..reached].iter().copied().collect();
            prop_assert_eq!(&first, &from_start);
            let place = |step: usize| order.iter().position(|s| *s == step);
            for (from, to) in (0..).zip(&next).flat_map(|(n, to)| to.iter().map(move |t| (n, *t))) {
                let closes_a_loop = from == to || led_to(&[to], &next).contains(&from);
                let joins = !first.contains(&from) && first.contains(&to);
                prop_assert!(place(from) < place(to) || closes_a_loop || joins, "{from} to {to}");
            }
        }

        /// catches: a first visible step or an unseen end that no way has, or one that is missed.
        #[test]
        fn paths_agree_with_an_enumeration((starts, next, visible) in flows(7)) {
            let mut all = Vec::new();
            for start in &starts {
                ways(&[*start], &next, &mut all);
            }
            let mut want = Unseen::default();
            for way in &all {
                let (last, before) = way.split_last().expect("a step");
                if before.iter().any(|step| visible[*step]) {
                    continue;
                }
                if visible[*last] {
                    want.first_visible.insert(*last);
                } else if next[*last].is_empty() {
                    want.ends.insert(*last);
                } else {
                    want.loops |= next[*last].iter().any(|step| way.contains(step));
                }
            }
            prop_assert_eq!(unseen(&starts, &next, &visible), want);
        }
    }
}
