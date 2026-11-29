//! The position map: each block's current leaf, kept in the VM and read and remapped by one full scan per access.
#![deny(clippy::indexing_slicing)]

use rand::{Rng, RngExt};

use crate::oblivious::{Region, Secret, eq, select};

/// Block id to leaf, accessed only by full oblivious scans.
#[derive(Clone, Debug)]
pub struct PositionMap {
    leaves: Secret<u64>,
}

impl PositionMap {
    /// Maps each of `num_blocks` ids to a uniformly random leaf.
    pub fn new(num_blocks: u64, num_leaves: u64, rng: &mut impl Rng) -> Self {
        let leaves = (0..num_blocks)
            .map(|_| rng.random_range(0..num_leaves))
            .collect();
        Self {
            leaves: Secret::new(leaves, Region::PosMap),
        }
    }

    /// Returns the leaf of `id` and remaps it to `new_leaf`, touching every entry.
    pub fn get_and_set(&mut self, id: u64, new_leaf: u64) -> u64 {
        let mut old = 0;
        let mut index = 0u64;
        self.leaves.scan_mut(|leaf| {
            let here = eq(index, id);
            old = select(here, *leaf, old);
            *leaf = select(here, new_leaf, *leaf);
            index += 1;
        });
        old
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    #[test]
    fn returns_the_old_leaf_and_stores_the_new_one() {
        let mut map = PositionMap::new(5, 8, &mut StdRng::seed_from_u64(0));
        let first = map.get_and_set(3, 6);
        assert!(first < 8);
        assert_eq!(map.get_and_set(3, 1), 6);
        assert_eq!(map.get_and_set(3, 1), 1);
    }
}
