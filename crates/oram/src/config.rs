//! A validated, frozen ORAM configuration: if an [`OramConfig`] exists, its parameters are consistent.

use crate::error::{OramError, Result};

/// The largest block count: bucket indices must fit in the 32 bits the cipher's nonce gives them.
pub const MAX_BLOCKS: u64 = 1 << 30;

/// Stores up to this many blocks scan a linear position map; larger ones keep it in a recursive ORAM.
pub const LINEAR_POSITION_MAP_MAX: u64 = 1 << 12;

/// The parameters an [`OramConfig`] is built from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OramParams {
    /// How many blocks the store holds; ids are `0..num_blocks`.
    pub num_blocks: u64,
    /// The size of every block in bytes.
    pub block_size: usize,
    /// Slots per bucket (Z).
    pub bucket_size: usize,
    /// Blocks the stash may hold after an eviction.
    pub stash_capacity: usize,
}

/// A validated configuration, with the tree shape derived from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OramConfig {
    params: OramParams,
    depth: u32,
    linear_position_map: bool,
}

impl OramConfig {
    /// Validates `params`.
    ///
    /// # Errors
    /// [`OramError::Config`] if any count or size is zero or `num_blocks` exceeds [`MAX_BLOCKS`].
    pub fn new(params: OramParams) -> Result<Self> {
        if params.num_blocks == 0 || params.num_blocks > MAX_BLOCKS {
            return Err(OramError::Config(format!(
                "num_blocks must be in 1..={MAX_BLOCKS}"
            )));
        }
        if params.block_size == 0 || params.bucket_size == 0 || params.stash_capacity == 0 {
            return Err(OramError::Config(
                "block_size, bucket_size and stash_capacity must be positive".into(),
            ));
        }
        let row_len = params
            .block_size
            .checked_add(16)
            .and_then(|slot| slot.checked_mul(params.bucket_size))
            .and_then(|bucket| bucket.checked_add(16));
        let stash_slots = params.stash_capacity.checked_add(1);
        let depth = params.num_blocks.next_power_of_two().trailing_zeros();
        let num_buckets = (1u64 << (depth + 1)) - 1;
        let storage = row_len
            .and_then(|len| u64::try_from(len).ok())
            .and_then(|len| len.checked_mul(num_buckets));
        if storage.is_none() || stash_slots.is_none() {
            return Err(OramError::Config(
                "block_size, bucket_size or stash_capacity is too large".into(),
            ));
        }
        let linear_position_map = params.num_blocks <= LINEAR_POSITION_MAP_MAX;
        Ok(Self {
            params,
            depth,
            linear_position_map,
        })
    }

    /// The block count.
    #[must_use]
    pub fn num_blocks(&self) -> u64 {
        self.params.num_blocks
    }

    /// The block size in bytes.
    #[must_use]
    pub fn block_size(&self) -> usize {
        self.params.block_size
    }

    /// Slots per bucket (Z).
    #[must_use]
    pub fn bucket_size(&self) -> usize {
        self.params.bucket_size
    }

    /// Blocks the stash may hold after an eviction.
    #[must_use]
    pub fn stash_capacity(&self) -> usize {
        self.params.stash_capacity
    }

    /// Levels below the root: leaves are at level `depth`, and there are `2^depth >= num_blocks` of them.
    #[must_use]
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// The number of leaves.
    #[must_use]
    pub fn num_leaves(&self) -> u64 {
        1 << self.depth
    }

    /// The number of buckets in the tree.
    #[must_use]
    pub fn num_buckets(&self) -> u64 {
        (1 << (self.depth + 1)) - 1
    }

    /// Whether the position map is a linear array (otherwise a recursive ORAM).
    #[must_use]
    pub fn linear_position_map(&self) -> bool {
        self.linear_position_map
    }

    /// This config with a linear position map whatever the size: for comparing against the recursive map.
    #[must_use]
    pub fn with_linear_position_map(mut self) -> Self {
        self.linear_position_map = true;
        self
    }

    /// Slots on one root-to-leaf path.
    #[must_use]
    pub fn path_slots(&self) -> usize {
        self.params.bucket_size * (self.depth as usize + 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(num_blocks: u64) -> OramParams {
        OramParams {
            num_blocks,
            block_size: 16,
            bucket_size: 4,
            stash_capacity: 8,
        }
    }

    #[test]
    fn derives_the_smallest_tree_with_a_leaf_per_block() {
        let config = OramConfig::new(params(5)).unwrap();
        assert_eq!(
            (
                config.depth(),
                config.num_leaves(),
                config.num_buckets(),
                config.path_slots()
            ),
            (3, 8, 15, 16)
        );
        assert_eq!(OramConfig::new(params(1)).unwrap().depth(), 0);
    }

    #[test]
    fn rejects_sizes_whose_rows_or_storage_would_overflow() {
        assert!(
            OramConfig::new(OramParams {
                block_size: usize::MAX - 8,
                ..params(4)
            })
            .is_err()
        );
        assert!(
            OramConfig::new(OramParams {
                bucket_size: usize::MAX / 2,
                ..params(4)
            })
            .is_err()
        );
        assert!(
            OramConfig::new(OramParams {
                stash_capacity: usize::MAX,
                ..params(4)
            })
            .is_err()
        );
        assert!(
            OramConfig::new(OramParams {
                block_size: 1 << 40,
                ..params(MAX_BLOCKS)
            })
            .is_err()
        );
    }

    #[test]
    fn rejects_empty_or_oversized_stores() {
        assert!(OramConfig::new(params(0)).is_err());
        assert!(OramConfig::new(params(MAX_BLOCKS + 1)).is_err());
        assert!(
            OramConfig::new(OramParams {
                block_size: 0,
                ..params(4)
            })
            .is_err()
        );
    }
}
