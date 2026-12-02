//! The position map: each block's current leaf, read and remapped once per access without revealing which block.
//!
//! Small stores scan a linear array in full. Larger stores keep the map in a smaller ORAM of the same scheme
//! (recursively, until it is small enough to scan): entry `id` lives in block `id / PACK` at offset `id % PACK`, and
//! the whole block is scanned obliviously. Recursive entries store `leaf + 1`, so a never-written entry (all zeros)
//! is recognised in constant time and replaced by a fresh random leaf: a block's first access reads a random path,
//! like every other access.
#![deny(clippy::indexing_slicing)]

use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};

use crate::config::OramConfig;
use crate::engine::{Eviction, Oram};
use crate::error::Result;
use crate::oblivious::{Region, Secret, eq, select, touch};
use crate::storage::MemStorage;

/// Leaves per block of a recursive position map (4 bytes each).
pub const PACK: u64 = 64;

/// Bytes per block of a recursive position map.
#[expect(clippy::cast_possible_truncation, reason = "PACK is 64")]
const PACK_BYTES: usize = 4 * PACK as usize;

/// Block id to leaf.
pub enum PositionMap<E: Eviction> {
    /// A linear array, scanned in full on every access.
    Linear(Secret<u64>),
    /// Entries packed `PACK` per block in an ORAM of the same scheme.
    Recursive(Box<Oram<E, MemStorage>>),
}

impl<E: Eviction> std::fmt::Debug for PositionMap<E> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Linear(leaves) => f.debug_tuple("Linear").field(&leaves.len()).finish(),
            Self::Recursive(inner) => f.debug_tuple("Recursive").field(inner).finish(),
        }
    }
}

impl<E: Eviction> PositionMap<E> {
    /// A map for `config`'s blocks: linear when the config asks for it, recursive otherwise.
    ///
    /// # Errors
    /// Building an inner ORAM can fail only on configuration errors.
    pub fn new(config: &OramConfig, rng: &mut StdRng) -> Result<Self> {
        if config.linear_position_map() {
            let leaves = (0..config.num_blocks())
                .map(|_| rng.random_range(0..config.num_leaves()))
                .collect();
            return Ok(Self::Linear(Secret::new(leaves, Region::PosMap)));
        }
        let inner_blocks = config.num_blocks().div_ceil(PACK);
        let inner_config = OramConfig::new(E::params(inner_blocks, PACK_BYTES))?;
        let inner = Oram::<E, MemStorage>::new(
            inner_config,
            |buckets, row_len| Ok(MemStorage::new(buckets, row_len)),
            StdRng::from_rng(rng),
        )?;
        Ok(Self::Recursive(Box::new(inner)))
    }

    /// Returns the leaf of `id` and remaps it to `new_leaf` (`< num_leaves`), touching the same memory whatever `id`.
    ///
    /// # Errors
    /// Failures of a recursive map's inner ORAM.
    pub fn get_and_set(
        &mut self,
        id: u64,
        new_leaf: u64,
        num_leaves: u64,
        rng: &mut impl Rng,
    ) -> Result<u64> {
        match self {
            Self::Linear(leaves) => {
                let (mut old, mut index) = (0, 0u64);
                leaves.scan_mut(|leaf| {
                    let here = eq(index, id);
                    old = select(here, *leaf, old);
                    *leaf = select(here, new_leaf, *leaf);
                    index += 1;
                });
                Ok(old)
            }
            Self::Recursive(inner) => {
                let fresh = rng.random_range(0..num_leaves);
                let offset = id % PACK;
                let mut stored = 0u64;
                inner.update(id / PACK, |block| {
                    let (entries, _) = block.as_chunks_mut::<4>();
                    for (j, entry) in (0u64..).zip(entries) {
                        touch(Region::PosMap, usize::try_from(j).unwrap_or(usize::MAX));
                        let value = u64::from(u32::from_le_bytes(*entry));
                        let here = eq(j, offset);
                        stored = select(here, value, stored);
                        let updated = u32::try_from(select(here, new_leaf + 1, value)).unwrap_or(0);
                        *entry = updated.to_le_bytes();
                    }
                })?;
                Ok(select(eq(stored, 0), fresh, stored.wrapping_sub(1)))
            }
        }
    }
}
