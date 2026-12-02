//! Circuit ORAM's eviction (Wang, Chan and Shi, CCS 2015), made doubly oblivious.
//!
//! After an access, the access path is written back with the accessed block removed (it went to the stash). Then two
//! evictions run on paths in reverse-lexicographic order. Each treats the stash as position 0 and the path's levels
//! as positions `1..=L+1`, and makes two metadata passes (`prepare_deepest`, `prepare_target`) and one data pass
//! that carries at most one block downwards. Every control variable is selected in constant time and every bucket
//! is scanned in full, so the pattern depends only on the public eviction leaf.
#![deny(clippy::indexing_slicing)]

use subtle::Choice;

use crate::block::Slot;
use crate::config::{OramConfig, OramParams};
use crate::engine::{EvictCtx, Eviction};
use crate::error::{OramError, Result};
use crate::oblivious::{Secret, eq, gt, select};
use crate::stash::insert_first_empty;
use crate::storage::Storage;
use crate::tree::{deepest_common_level, reverse_lexicographic_leaf};

/// "No position": the ⊥ of the paper's metadata arrays.
const NONE: u64 = u64::MAX;

/// Evictions per access.
const EVICTIONS: usize = 2;

/// Circuit ORAM's eviction: two reverse-lexicographic evictions per access, carrying one block at a time.
#[derive(Clone, Copy, Debug, Default)]
pub struct CircuitEviction {
    count: u64,
}

impl Eviction for CircuitEviction {
    const PATHS_PER_ACCESS: usize = 1 + EVICTIONS;

    fn is_random_path(k: usize) -> bool {
        k == 0
    }

    fn params(num_blocks: u64, block_size: usize) -> OramParams {
        OramParams {
            num_blocks,
            block_size,
            bucket_size: 3,
            stash_capacity: 32,
        }
    }

    fn check(config: &OramConfig) -> Result<()> {
        if config.bucket_size() < 2 {
            return Err(OramError::Config(
                "Circuit ORAM needs at least 2 slots per bucket".into(),
            ));
        }
        Ok(())
    }

    fn evict<S: Storage>(
        &mut self,
        ctx: &mut EvictCtx<'_, S>,
        access_path: Secret<Slot>,
    ) -> Result<()> {
        ctx.write_path(ctx.access_leaf, access_path)?;
        for _ in 0..EVICTIONS {
            let leaf = reverse_lexicographic_leaf(ctx.config.depth(), self.count);
            self.count = self.count.wrapping_add(1);
            let mut path = ctx.read_path(leaf)?;
            evict_once(ctx.config, ctx.stash.slots_mut(), &mut path, leaf);
            ctx.write_path(leaf, path)?;
        }
        Ok(())
    }
}

/// A position's slots: the stash at position 0, path level `p - 1` at position `p`.
struct Positions<'a> {
    stash: &'a mut Secret<Slot>,
    path: &'a mut Secret<Slot>,
    z: usize,
}

impl Positions<'_> {
    fn with<R>(
        &mut self,
        position: usize,
        run: impl FnOnce(&mut Secret<Slot>, std::ops::Range<usize>) -> R,
    ) -> R {
        if position == 0 {
            let len = self.stash.len();
            run(self.stash, 0..len)
        } else {
            let start = (position - 1) * self.z;
            run(self.path, start..start + self.z)
        }
    }
}

/// How deep along the eviction path a slot's block may go, as a position (`deepest level + 1`), or 0 for a dummy.
fn reach(slot: &Slot, depth: u32, leaf: u64) -> u64 {
    select(
        slot.is_real(),
        u64::from(deepest_common_level(depth, slot.leaf, leaf)) + 1,
        0,
    )
}

/// The deepest reach of any block in the slots of `range`, and whether any slot of `range` is empty.
fn summarise(
    slots: &mut Secret<Slot>,
    range: std::ops::Range<usize>,
    depth: u32,
    leaf: u64,
) -> (u64, Choice) {
    let (mut deepest, mut has_empty) = (0, Choice::from(0));
    slots.scan_range_mut(range, |slot| {
        let r = reach(slot, depth, leaf);
        deepest = select(gt(r, deepest), r, deepest);
        has_empty |= !slot.is_real();
    });
    (deepest, has_empty)
}

fn evict_once(config: &OramConfig, stash: &mut Secret<Slot>, path: &mut Secret<Slot>, leaf: u64) {
    let depth = config.depth();
    let positions = depth as usize + 2;
    let mut at = Positions {
        stash,
        path,
        z: config.bucket_size(),
    };
    let summaries: Vec<(u64, Choice)> = (0..positions)
        .map(|p| at.with(p, |slots, range| summarise(slots, range, depth, leaf)))
        .collect();

    let mut deepest_src = vec![NONE; positions];
    let (stash_reach, _) = summaries.first().copied().unwrap_or((0, Choice::from(0)));
    let mut goal = stash_reach;
    let mut src = select(gt(stash_reach, 0), 0, NONE);
    for (p, (&(reach_here, _), cell)) in summaries
        .iter()
        .zip(deepest_src.iter_mut())
        .enumerate()
        .skip(1)
    {
        let p = p as u64;
        *cell = select(!gt(p, goal), src, NONE);
        let better = gt(reach_here, goal);
        goal = select(better, reach_here, goal);
        src = select(better, p, src);
    }

    let mut target = vec![NONE; positions];
    let (mut dest, mut src) = (NONE, NONE);
    for (p, ((&(_, has_empty), &deepest_here), cell)) in summaries
        .iter()
        .zip(&deepest_src)
        .zip(target.iter_mut())
        .enumerate()
        .rev()
    {
        let p = p as u64;
        let at_src = eq(p, src);
        *cell = select(at_src, dest, *cell);
        dest = select(at_src, NONE, dest);
        src = select(at_src, NONE, src);
        let can_receive = (eq(dest, NONE) & has_empty) | !eq(*cell, NONE);
        let start = can_receive & !eq(deepest_here, NONE);
        src = select(start, deepest_here, src);
        dest = select(start, p, dest);
    }

    let block_size = config.block_size();
    let dummy = Slot::dummy(block_size);
    let mut hold = Slot::dummy(block_size);
    let mut hold_dest = NONE;
    for (p, &target_here) in target.iter().enumerate() {
        let position = p as u64;
        let drop_here = !eq(hold_dest, NONE) & eq(position, hold_dest);
        let mut to_write = Slot::dummy(block_size);
        to_write.cmov(drop_here, &hold);
        hold.cmov(drop_here, &dummy);
        hold_dest = select(drop_here, NONE, hold_dest);

        let pick = !eq(target_here, NONE);
        at.with(p, |slots, range| {
            let (deepest, _) = summarise(slots, range.clone(), depth, leaf);
            let mut pending = pick;
            slots.scan_range_mut(range.clone(), |slot| {
                let take = pending & slot.is_real() & eq(reach(slot, depth, leaf), deepest);
                hold.cmov(take, slot);
                slot.cmov(take, &dummy);
                pending &= !take;
            });
            let _ = insert_first_empty(slots, range, &to_write);
        });
        hold_dest = select(pick, target_here, hold_dest);
    }
}
