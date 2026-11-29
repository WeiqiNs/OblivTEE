//! The stash: a fixed array of slots in the VM, every operation a full oblivious scan. It has one slot more than
//! the configured capacity, for the accessed block between its removal and the eviction; the engine checks after
//! each eviction that at most `capacity` remain.
#![deny(clippy::indexing_slicing)]

use subtle::Choice;

use crate::block::Slot;
use crate::oblivious::{Region, Secret, eq};

/// Fixed-capacity slots, scanned in full on every operation.
#[derive(Clone, Debug)]
pub struct Stash {
    slots: Secret<Slot>,
    capacity: usize,
}

impl Stash {
    /// An empty stash that may hold `capacity` blocks after an eviction.
    #[must_use]
    pub fn new(capacity: usize, block_size: usize) -> Self {
        Self {
            slots: Secret::new(vec![Slot::dummy(block_size); capacity + 1], Region::Stash),
            capacity,
        }
    }

    /// Blocks the stash may hold after an eviction.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// The slots, for an eviction to scan and rewrite.
    pub fn slots_mut(&mut self) -> &mut Secret<Slot> {
        &mut self.slots
    }

    /// Replaces the slots (Path ORAM's eviction rebuilds them); `slots` must have the stash's length.
    pub fn replace(&mut self, slots: Secret<Slot>) {
        debug_assert_eq!(slots.len(), self.capacity + 1);
        self.slots = slots;
    }

    /// Inserts `slot` into the first empty slot; returns whether there was one.
    pub fn insert(&mut self, slot: &Slot) -> Choice {
        let len = self.slots.len();
        insert_first_empty(&mut self.slots, 0..len, slot)
    }

    /// Real blocks held. Secret: used only to detect overflow (a failure, after which the store is poisoned) and
    /// for local metrics, never in a branch that the host could observe before then.
    #[must_use]
    pub fn occupancy(&self) -> usize {
        let mut count = 0;
        self.slots
            .scan(|slot| count += usize::from(slot.is_real().unwrap_u8()));
        count
    }
}

/// Moves the block with `id` out of `slots` into `found` (leaving a dummy), touching every slot. `found` is left
/// unchanged if no slot holds `id`.
pub fn take_matching(slots: &mut Secret<Slot>, id: u64, found: &mut Slot) {
    let block_size = found.data.len();
    let dummy = Slot::dummy(block_size);
    slots.scan_mut(|slot| {
        let here = eq(slot.id, id);
        found.cmov(here, slot);
        slot.cmov(here, &dummy);
    });
}

/// Writes `slot` into the first empty slot of the public `range` when it is real; returns whether it was placed
/// (always true for a dummy `slot`). Touches every slot of the range.
pub fn insert_first_empty(
    slots: &mut Secret<Slot>,
    range: std::ops::Range<usize>,
    slot: &Slot,
) -> Choice {
    let mut pending = slot.is_real();
    slots.scan_range_mut(range, |target| {
        let here = pending & !target.is_real();
        target.cmov(here, slot);
        pending &= !here;
    });
    !pending
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(id: u64) -> Slot {
        Slot {
            id,
            leaf: 0,
            data: vec![u8::try_from(id).unwrap(); 2],
        }
    }

    #[test]
    fn inserts_takes_and_counts() {
        let mut stash = Stash::new(2, 2);
        assert!(bool::from(stash.insert(&block(1))) && bool::from(stash.insert(&block(2))));
        assert!(bool::from(stash.insert(&block(3))));
        assert!(!bool::from(stash.insert(&block(4))));
        assert_eq!(stash.occupancy(), 3);
        let mut found = Slot::dummy(2);
        take_matching(stash.slots_mut(), 2, &mut found);
        assert_eq!(found, block(2));
        assert_eq!(stash.occupancy(), 2);
        let mut missing = Slot::dummy(2);
        take_matching(stash.slots_mut(), 9, &mut missing);
        assert_eq!(missing, Slot::dummy(2));
    }
}
