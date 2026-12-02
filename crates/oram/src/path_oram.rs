//! Path ORAM's eviction (Stefanov et al., CCS 2013), made doubly oblivious.
//!
//! Every block in the stash and on the access path is put back as deep on that path as it can go, the rest stay in
//! the stash. Placement is decided on metadata and the data routed by oblivious sorts, so the memory pattern
//! depends only on the stash and path sizes:
//! 1. Each real block's deepest legal level against the access leaf.
//! 2. Sort deepest first, then one greedy pass with a running (level, count) assigns path slots; blocks with no room
//!    stay for the stash.
//! 3. Add one filler per path slot. Key placed blocks `2 * slot`, fillers `2 * slot + 1`, stash-bound blocks after
//!    every slot, empties last; sort. A filler right after a block of its own slot is surplus.
//! 4. Re-key (each slot's block or filler, then stash-bound, then surplus and empties) and sort: the first
//!    `Z (L + 1)` items are the path in slot order, the next `S + 1` the new stash.
#![deny(clippy::indexing_slicing)]

use subtle::{Choice, ConditionallySelectable};

use crate::block::Slot;
use crate::config::{OramConfig, OramParams};
use crate::engine::{EvictCtx, Eviction};
use crate::error::{OramError, Result};
use crate::oblivious::{Region, Secret, eq, gt, select};
use crate::storage::Storage;
use crate::tree::deepest_common_level;

/// Path ORAM's eviction: everything on the access path and in the stash is written back to the access path.
#[derive(Clone, Copy, Debug, Default)]
pub struct PathEviction;

#[derive(Clone, Debug)]
struct Item {
    slot: Slot,
    real: u64,
    filler: u64,
    filler_slot: u64,
    deepest: u64,
    placed: u64,
    target: u64,
    surplus: u64,
    key: u64,
}

impl Item {
    fn new(slot: Slot, filler_slot: Option<u64>) -> Self {
        let real = u64::from(slot.is_real().unwrap_u8());
        Self {
            slot,
            real,
            filler: u64::from(filler_slot.is_some()),
            filler_slot: filler_slot.unwrap_or(0),
            deepest: 0,
            placed: 0,
            target: 0,
            surplus: 0,
            key: 0,
        }
    }

    fn swap(choice: Choice, a: &mut Self, b: &mut Self) {
        Slot::cswap(choice, &mut a.slot, &mut b.slot);
        for (x, y) in [
            (&mut a.real, &mut b.real),
            (&mut a.filler, &mut b.filler),
            (&mut a.filler_slot, &mut b.filler_slot),
            (&mut a.deepest, &mut b.deepest),
            (&mut a.placed, &mut b.placed),
            (&mut a.target, &mut b.target),
            (&mut a.surplus, &mut b.surplus),
            (&mut a.key, &mut b.key),
        ] {
            u64::conditional_swap(x, y, choice);
        }
    }
}

fn flag(value: u64) -> Choice {
    !eq(value, 0)
}

impl Eviction for PathEviction {
    const PATHS_PER_ACCESS: usize = 1;

    fn is_random_path(_k: usize) -> bool {
        true
    }

    fn params(num_blocks: u64, block_size: usize) -> OramParams {
        OramParams {
            num_blocks,
            block_size,
            bucket_size: 4,
            stash_capacity: 64,
        }
    }

    fn check(config: &OramConfig) -> Result<()> {
        if config.bucket_size() < 2 {
            return Err(OramError::Config(
                "Path ORAM needs at least 2 slots per bucket".into(),
            ));
        }
        Ok(())
    }

    fn evict<S: Storage>(
        &mut self,
        ctx: &mut EvictCtx<'_, S>,
        access_path: Secret<Slot>,
    ) -> Result<()> {
        let config = *ctx.config;
        let (depth, z) = (u64::from(config.depth()), config.bucket_size() as u64);
        let path_slots = config.path_slots() as u64;
        let block_size = config.block_size();
        let leaf = ctx.access_leaf;

        let stash_len = ctx.stash.slots_mut().len();
        let stash = std::mem::replace(
            ctx.stash.slots_mut(),
            Secret::new(Vec::new(), Region::Stash),
        )
        .into_inner();
        let path = access_path.into_inner();
        let mut items: Vec<Item> = stash
            .into_iter()
            .chain(path)
            .map(|slot| Item::new(slot, None))
            .collect();
        items.extend((0..path_slots).map(|s| Item::new(Slot::dummy(block_size), Some(s))));
        let mut items = Secret::new(items, Region::Eviction);

        items.scan_mut(|item| {
            let deepest = u64::from(deepest_common_level(config.depth(), item.slot.leaf, leaf));
            item.deepest = deepest;
            item.key = select(flag(item.real), depth - deepest, u64::MAX);
        });
        items.sort_by_key(|item| item.key, Item::swap);

        let (mut level, mut count, mut exhausted) = (depth + 1, 0u64, Choice::from(0));
        items.scan_mut(|item| {
            let real = flag(item.real);
            let jump = real & gt(level, item.deepest);
            level = select(jump, item.deepest, level);
            count = select(jump, 0, count);
            let full = real & eq(count, z);
            let at_root = eq(level, 0);
            exhausted |= full & at_root;
            level = select(full & !at_root, level.wrapping_sub(1), level);
            count = select(full, 0, count);
            let placed = real & !exhausted;
            item.placed = u64::from(placed.unwrap_u8());
            item.target = select(placed, level * z + count, 0);
            count = select(placed, count + 1, count);
        });

        items.scan_mut(|item| {
            let (real, placed, filler) = (flag(item.real), flag(item.placed), flag(item.filler));
            let mut key = 2 * path_slots + 1;
            key = select(real & !placed, 2 * path_slots, key);
            key = select(filler, 2 * item.filler_slot + 1, key);
            item.key = select(placed, 2 * item.target, key);
        });
        items.sort_by_key(|item| item.key, Item::swap);

        items.scan_pairs_mut(|previous, current| {
            let follows_own_block = flag(previous.placed) & eq(previous.key + 1, current.key);
            current.surplus = u64::from((flag(current.filler) & follows_own_block).unwrap_u8());
        });

        items.scan_mut(|item| {
            let (real, placed) = (flag(item.real), flag(item.placed));
            let kept_filler = flag(item.filler) & !flag(item.surplus);
            let mut key = path_slots + 1;
            key = select(real & !placed, path_slots, key);
            key = select(kept_filler, item.filler_slot, key);
            item.key = select(placed, item.target, key);
        });
        items.sort_by_key(|item| item.key, Item::swap);

        let mut slots = items.into_inner().into_iter().map(|item| item.slot);
        let path: Vec<Slot> = slots.by_ref().take(config.path_slots()).collect();
        let stash: Vec<Slot> = slots.take(stash_len).collect();
        ctx.stash.replace(Secret::new(stash, Region::Stash));
        ctx.write_path(leaf, Secret::new(path, Region::Path))
    }
}
