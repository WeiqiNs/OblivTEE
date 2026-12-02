//! Slots and their fixed-width encoding. A slot is a block id, the leaf it is mapped to, and `block_size` bytes;
//! an empty slot carries the id [`DUMMY`]. Every slot of a store has the same width, so rows reveal nothing.
#![deny(clippy::indexing_slicing)]

use subtle::{Choice, ConditionallySelectable};

use crate::oblivious::{cmov_bytes, cswap_bytes, eq};

/// A block's identifier, in `0..num_blocks`.
pub type BlockId = u64;

/// The id of an empty slot.
pub const DUMMY: u64 = u64::MAX;

/// One slot of a bucket or the stash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Slot {
    /// The block id, or [`DUMMY`].
    pub id: u64,
    /// The leaf the block is mapped to (meaningless for a dummy).
    pub leaf: u64,
    /// The block's contents.
    pub data: Vec<u8>,
}

impl Slot {
    /// An empty slot for blocks of `block_size` bytes.
    #[must_use]
    pub fn dummy(block_size: usize) -> Self {
        Self {
            id: DUMMY,
            leaf: 0,
            data: vec![0; block_size],
        }
    }

    /// Whether this slot holds a real block, as a constant-time choice.
    #[must_use]
    pub fn is_real(&self) -> Choice {
        !eq(self.id, DUMMY)
    }

    /// Overwrites `self` with `other` when `choice` is set, touching every byte either way.
    pub fn cmov(&mut self, choice: Choice, other: &Self) {
        self.id.conditional_assign(&other.id, choice);
        self.leaf.conditional_assign(&other.leaf, choice);
        cmov_bytes(choice, &mut self.data, &other.data);
    }

    /// Swaps `a` and `b` when `choice` is set, touching every byte of both either way.
    pub fn cswap(choice: Choice, a: &mut Self, b: &mut Self) {
        u64::conditional_swap(&mut a.id, &mut b.id, choice);
        u64::conditional_swap(&mut a.leaf, &mut b.leaf, choice);
        cswap_bytes(choice, &mut a.data, &mut b.data);
    }

    /// Bytes this slot occupies in a row.
    #[must_use]
    pub fn encoded_len(block_size: usize) -> usize {
        16 + block_size
    }

    /// Appends the fixed-width encoding: id, leaf (little-endian), then the data.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.leaf.to_le_bytes());
        out.extend_from_slice(&self.data);
    }

    /// Decodes one slot from exactly [`Slot::encoded_len`] bytes.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Self {
        let (id, rest) = bytes.split_at(8);
        let (leaf, data) = rest.split_at(8);
        Self {
            id: u64_le(id),
            leaf: u64_le(leaf),
            data: data.to_vec(),
        }
    }
}

fn u64_le(bytes: &[u8]) -> u64 {
    let mut word = [0u8; 8];
    word.copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_round_trips_at_a_fixed_width() {
        let slot = Slot {
            id: 7,
            leaf: 3,
            data: vec![1, 2, 3],
        };
        let mut out = Vec::new();
        slot.encode_into(&mut out);
        assert_eq!(out.len(), Slot::encoded_len(3));
        assert_eq!(Slot::decode(&out), slot);
        assert!(!bool::from(Slot::dummy(3).is_real()) && bool::from(slot.is_real()));
    }
}
