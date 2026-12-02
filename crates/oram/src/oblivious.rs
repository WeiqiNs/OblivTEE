//! Data-independent memory access: every operation here touches the same locations in the same order whatever
//! the secret inputs, and selects with `subtle`'s constant-time primitives instead of branching.
//!
//! Every element access goes through [`touch`], which the `trace` feature records so tests can compare the
//! in-VM access trace of two different secret inputs.
#![deny(clippy::indexing_slicing)]

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq, ConstantTimeGreater};

/// The in-VM data structure an access belongs to, as recorded by the `trace` feature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Region {
    /// The position map.
    PosMap,
    /// The stash.
    Stash,
    /// The working set of buckets fetched from storage.
    Path,
    /// Path ORAM's eviction working array.
    Eviction,
}

/// An array whose indices may be secret. It has no `Index` implementation: elements are reached only by full scans,
/// public ranges and the oblivious sort, every access through [`touch`], so secret-dependent indexing cannot be
/// written by accident.
#[derive(Clone, Debug)]
pub struct Secret<T> {
    items: Vec<T>,
    region: Region,
}

impl<T> Secret<T> {
    /// Wraps `items`, recording accesses under `region`.
    #[must_use]
    pub fn new(items: Vec<T>, region: Region) -> Self {
        Self { items, region }
    }

    /// The number of elements (public).
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Whether the array is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Visits every element in order.
    pub fn scan(&self, mut visit: impl FnMut(&T)) {
        for (i, item) in self.items.iter().enumerate() {
            touch(self.region, i);
            visit(item);
        }
    }

    /// Visits every element in order, mutably.
    pub fn scan_mut(&mut self, visit: impl FnMut(&mut T)) {
        let len = self.items.len();
        self.scan_range_mut(0..len, visit);
    }

    /// Visits the elements in the public `range`, in order, mutably.
    pub fn scan_range_mut(&mut self, range: std::ops::Range<usize>, mut visit: impl FnMut(&mut T)) {
        for (i, item) in self
            .items
            .iter_mut()
            .enumerate()
            .skip(range.start)
            .take(range.len())
        {
            touch(self.region, i);
            visit(item);
        }
    }

    /// Visits every adjacent pair `(previous, current)` in order.
    pub fn scan_pairs_mut(&mut self, mut visit: impl FnMut(&T, &mut T)) {
        for i in 1..self.items.len() {
            let (before, after) = self.items.split_at_mut(i);
            if let (Some(previous), Some(current)) = (before.last(), after.first_mut()) {
                touch(self.region, i - 1);
                touch(self.region, i);
                visit(previous, current);
            }
        }
    }

    /// Sorts ascending by `key` with the oblivious network; see [`bitonic_sort_by_key`].
    pub fn sort_by_key(
        &mut self,
        key: impl Fn(&T) -> u64,
        swap: impl FnMut(Choice, &mut T, &mut T),
    ) {
        bitonic_sort_by_key(&mut self.items, key, swap, self.region);
    }

    /// Unwraps the elements; the caller takes responsibility for how it indexes them.
    #[must_use]
    pub fn into_inner(self) -> Vec<T> {
        self.items
    }
}

#[cfg(feature = "trace")]
thread_local! {
    static TRACE: std::cell::RefCell<Vec<(Region, usize)>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Records an access to element `index` of `region` when the `trace` feature is on; compiles to nothing otherwise.
#[inline]
pub fn touch(region: Region, index: usize) {
    #[cfg(feature = "trace")]
    TRACE.with(|trace| trace.borrow_mut().push((region, index)));
    #[cfg(not(feature = "trace"))]
    let _ = (region, index);
}

/// Returns and clears this thread's recorded trace.
#[cfg(feature = "trace")]
#[must_use]
pub fn take_trace() -> Vec<(Region, usize)> {
    TRACE.with(|trace| std::mem::take(&mut *trace.borrow_mut()))
}

/// `a == b` as a constant-time choice.
#[inline]
#[must_use]
pub fn eq(a: u64, b: u64) -> Choice {
    a.ct_eq(&b)
}

/// `a > b` as a constant-time choice.
#[inline]
#[must_use]
pub fn gt(a: u64, b: u64) -> Choice {
    a.ct_gt(&b)
}

/// `if choice { a } else { b }`, without a branch.
#[inline]
#[must_use]
pub fn select(choice: Choice, a: u64, b: u64) -> u64 {
    u64::conditional_select(&b, &a, choice)
}

/// Overwrites `dst` with `src` when `choice` is set; reads and writes every byte either way.
///
/// # Panics
/// If the slices differ in length (a caller bug: block sizes are fixed by the config).
pub fn cmov_bytes(choice: Choice, dst: &mut [u8], src: &[u8]) {
    assert_eq!(dst.len(), src.len(), "cmov_bytes needs equal lengths");
    for (d, s) in dst.iter_mut().zip(src) {
        d.conditional_assign(s, choice);
    }
}

/// Swaps `a` and `b` when `choice` is set; reads and writes every byte of both either way.
///
/// # Panics
/// If the slices differ in length.
pub fn cswap_bytes(choice: Choice, a: &mut [u8], b: &mut [u8]) {
    assert_eq!(a.len(), b.len(), "cswap_bytes needs equal lengths");
    for (x, y) in a.iter_mut().zip(b.iter_mut()) {
        u8::conditional_swap(x, y, choice);
    }
}

/// Sorts `items` ascending by `key` with a bitonic network for any length, calling `swap(choice, a, b)` at every
/// comparator: the sequence of compared index pairs depends only on `items.len()`.
pub fn bitonic_sort_by_key<T>(
    items: &mut [T],
    key: impl Fn(&T) -> u64,
    mut swap: impl FnMut(Choice, &mut T, &mut T),
    region: Region,
) {
    let mut compare = |items: &mut [T], i: usize, j: usize, ascending: bool| {
        touch(region, i);
        touch(region, j);
        let (left, right) = items.split_at_mut(j);
        if let (Some(a), Some(b)) = (left.get_mut(i), right.first_mut()) {
            let out_of_order = if ascending {
                gt(key(a), key(b))
            } else {
                gt(key(b), key(a))
            };
            swap(out_of_order, a, b);
        }
    };
    sort(items, 0, items.len(), true, &mut compare);
}

fn sort<T>(
    items: &mut [T],
    lo: usize,
    n: usize,
    ascending: bool,
    compare: &mut impl FnMut(&mut [T], usize, usize, bool),
) {
    if n > 1 {
        let half = n / 2;
        sort(items, lo, half, !ascending, compare);
        sort(items, lo + half, n - half, ascending, compare);
        merge(items, lo, n, ascending, compare);
    }
}

fn merge<T>(
    items: &mut [T],
    lo: usize,
    n: usize,
    ascending: bool,
    compare: &mut impl FnMut(&mut [T], usize, usize, bool),
) {
    if n > 1 {
        let m = 1 << (n - 1).ilog2();
        for i in lo..lo + n - m {
            compare(items, i, i + m, ascending);
        }
        merge(items, lo, m, ascending, compare);
        merge(items, lo + m, n - m, ascending, compare);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn swap_u64(choice: Choice, a: &mut u64, b: &mut u64) {
        u64::conditional_swap(a, b, choice);
    }

    #[test]
    fn selects_and_moves_bytes_only_when_chosen() {
        assert_eq!(select(Choice::from(1), 7, 9), 7);
        assert_eq!(select(Choice::from(0), 7, 9), 9);
        let (mut dst, src) = ([1u8, 2, 3], [9u8, 8, 7]);
        cmov_bytes(Choice::from(0), &mut dst, &src);
        assert_eq!(dst, [1, 2, 3]);
        cmov_bytes(Choice::from(1), &mut dst, &src);
        assert_eq!(dst, [9, 8, 7]);
        let (mut a, mut b) = ([1u8, 2], [3u8, 4]);
        cswap_bytes(Choice::from(1), &mut a, &mut b);
        assert_eq!((a, b), ([3, 4], [1, 2]));
        assert!(bool::from(gt(5, 4)) && !bool::from(gt(4, 4)) && bool::from(eq(4, 4)));
    }

    proptest! {
        #[test]
        fn bitonic_sort_sorts_any_length(mut values in proptest::collection::vec(any::<u64>(), 0..70)) {
            let mut expected = values.clone();
            expected.sort_unstable();
            bitonic_sort_by_key(&mut values, |v| *v, swap_u64, Region::Path);
            prop_assert_eq!(values, expected);
        }
    }

    #[cfg(feature = "trace")]
    #[test]
    fn bitonic_sort_compares_the_same_indices_whatever_the_data() {
        let _ = take_trace();
        let mut first: Vec<u64> = (0..37).collect();
        bitonic_sort_by_key(&mut first, |v| *v, swap_u64, Region::Path);
        let a = take_trace();
        let mut second: Vec<u64> = (0..37).rev().map(|v| v * 1_000_003 % 97).collect();
        bitonic_sort_by_key(&mut second, |v| *v, swap_u64, Region::Path);
        assert_eq!(a, take_trace());
        assert!(a.len() > 37);
    }
}
