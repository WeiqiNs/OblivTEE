//! Tree geometry: a complete binary tree of `depth + 1` levels (the root is level 0, leaves are level `depth`),
//! buckets numbered in heap order. Pure functions of public values; nothing here touches secret data.
#![deny(clippy::indexing_slicing)]

/// A bucket's position in heap order: the root is 0, the children of `i` are `2i + 1` and `2i + 2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BucketIndex(pub u64);

/// The buckets on the path from the root to `leaf`, root first.
#[must_use]
pub fn path(depth: u32, leaf: u64) -> Vec<BucketIndex> {
    (0..=depth)
        .map(|level| bucket_at(depth, leaf, level))
        .collect()
}

/// The bucket at `level` on the path to `leaf`.
#[must_use]
pub fn bucket_at(depth: u32, leaf: u64, level: u32) -> BucketIndex {
    BucketIndex((1u64 << level) - 1 + (leaf >> (depth - level)))
}

/// The deepest level shared by the paths to `a` and `b` (`depth` when `a == b`). Branch-free in its inputs, so it
/// can be applied to secret leaves.
#[must_use]
pub fn deepest_common_level(depth: u32, a: u64, b: u64) -> u32 {
    let differing = (a ^ b).bit_width();
    depth - differing
}

/// The leaf of the `count`-th eviction in reverse-lexicographic order (Gentry et al.; Circuit ORAM): the bits of
/// `count mod 2^depth` reversed, so consecutive evictions spread evenly over the tree.
#[must_use]
pub fn reverse_lexicographic_leaf(depth: u32, count: u64) -> u64 {
    if depth == 0 {
        return 0;
    }
    let low = count & ((1u64 << depth) - 1);
    low.reverse_bits() >> (u64::BITS - depth)
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "tests index fixed-size fixtures")]
mod tests {
    use super::*;

    #[test]
    fn paths_run_from_the_root_to_the_leaf_in_heap_order() {
        assert_eq!(path(2, 0), [BucketIndex(0), BucketIndex(1), BucketIndex(3)]);
        assert_eq!(path(2, 3), [BucketIndex(0), BucketIndex(2), BucketIndex(6)]);
        for leaf in 0..8 {
            let p = path(3, leaf);
            for pair in p.windows(2) {
                let (parent, child) = (pair[0].0, pair[1].0);
                assert!(child == 2 * parent + 1 || child == 2 * parent + 2);
            }
        }
    }

    #[test]
    fn deepest_common_level_matches_the_shared_path_prefix() {
        let depth = 4;
        for a in 0..16 {
            for b in 0..16 {
                let shared = path(depth, a)
                    .iter()
                    .zip(path(depth, b))
                    .take_while(|(x, y)| **x == *y)
                    .count();
                assert_eq!(deepest_common_level(depth, a, b) as usize, shared - 1);
            }
        }
    }

    #[test]
    fn reverse_lexicographic_order_visits_every_leaf_once_per_cycle() {
        let depth = 3;
        let order: Vec<u64> = (0..8)
            .map(|g| reverse_lexicographic_leaf(depth, g))
            .collect();
        assert_eq!(order, [0, 4, 2, 6, 1, 5, 3, 7]);
        assert_eq!(reverse_lexicographic_leaf(depth, 8), 0);
        assert_eq!(reverse_lexicographic_leaf(0, 5), 0);
    }
}
