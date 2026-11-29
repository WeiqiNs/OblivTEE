//! Sealing buckets into rows: the only module that knows the row format.
//!
//! Each bucket's Z slots are encoded into one fixed-width row and sealed with AES-256-GCM. The nonce is
//! (bucket index, version), unique by construction; the version also goes into the associated data, so a row
//! moved to another bucket or replayed from an older version fails authentication. Versions live only in the VM and
//! are indexed by bucket index, which is public (it is the host-visible path), so this array is the one deliberately
//! non-oblivious index. Version 0 means "never written": such a row decodes as an empty bucket without decryption.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::Rng;

use crate::block::Slot;
use crate::config::OramConfig;
use crate::error::{OramError, Result};
use crate::storage::Row;
use crate::tree::BucketIndex;

/// Bytes the AES-GCM tag adds to each row.
const TAG_LEN: usize = 16;

/// Seals and opens buckets for one store, under a key generated for it and never persisted.
pub struct BucketCipher {
    aead: Aes256Gcm,
    versions: Vec<u64>,
    bucket_size: usize,
    block_size: usize,
}

impl std::fmt::Debug for BucketCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BucketCipher")
            .field("buckets", &self.versions.len())
            .finish_non_exhaustive()
    }
}

impl BucketCipher {
    /// A cipher with a fresh random key for the buckets of `config`.
    pub fn new(config: &OramConfig, rng: &mut impl Rng) -> Self {
        let mut key = [0u8; 32];
        rng.fill_bytes(&mut key);
        let aead = Aes256Gcm::new(&key.into());
        let num_buckets = usize::try_from(config.num_buckets()).unwrap_or(usize::MAX);
        Self {
            aead,
            versions: vec![0; num_buckets],
            bucket_size: config.bucket_size(),
            block_size: config.block_size(),
        }
    }

    /// The length of every row this cipher produces.
    #[must_use]
    pub fn row_len(&self) -> usize {
        self.bucket_size * Slot::encoded_len(self.block_size) + TAG_LEN
    }

    fn version(&self, bucket: BucketIndex) -> u64 {
        usize::try_from(bucket.0)
            .ok()
            .and_then(|i| self.versions.get(i))
            .copied()
            .unwrap_or(0)
    }

    fn nonce_and_aad(bucket: BucketIndex, version: u64) -> ([u8; 12], [u8; 12]) {
        let mut bytes = [0u8; 12];
        let index = u32::try_from(bucket.0).unwrap_or(u32::MAX);
        bytes[..4].copy_from_slice(&index.to_le_bytes());
        bytes[4..].copy_from_slice(&version.to_le_bytes());
        (bytes, bytes)
    }

    /// Decodes the slots of `bucket` from `row`.
    ///
    /// # Errors
    /// [`OramError::Integrity`] if the row does not authenticate as the bucket's current version.
    pub fn open(&self, bucket: BucketIndex, row: &[u8]) -> Result<Vec<Slot>> {
        let version = self.version(bucket);
        if version == 0 {
            return Ok(vec![Slot::dummy(self.block_size); self.bucket_size]);
        }
        let (nonce, aad) = Self::nonce_and_aad(bucket, version);
        let plain = self
            .aead
            .decrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: row,
                    aad: &aad,
                },
            )
            .map_err(|_| OramError::Integrity(bucket))?;
        Ok(plain
            .chunks_exact(Slot::encoded_len(self.block_size))
            .map(Slot::decode)
            .collect())
    }

    /// Seals `slots` as the next version of `bucket`.
    ///
    /// # Panics
    /// If `slots` is not exactly one bucket (an internal bug) or the bucket is outside the tree.
    #[must_use]
    #[expect(
        clippy::expect_used,
        reason = "both expects are invariants: buckets come from tree::path, and AES-GCM on a Vec cannot fail"
    )]
    pub fn seal(&mut self, bucket: BucketIndex, slots: &[Slot]) -> Row {
        assert_eq!(
            slots.len(),
            self.bucket_size,
            "a bucket has exactly Z slots"
        );
        let version = {
            let index = usize::try_from(bucket.0).unwrap_or(usize::MAX);
            let cell = self
                .versions
                .get_mut(index)
                .expect("sealed buckets are inside the tree");
            *cell += 1;
            *cell
        };
        let mut plain = Vec::with_capacity(self.row_len());
        for slot in slots {
            slot.encode_into(&mut plain);
        }
        let (nonce, aad) = Self::nonce_and_aad(bucket, version);
        self.aead
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .expect("AES-GCM encryption of an in-memory buffer cannot fail")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::OramParams;
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    fn cipher() -> BucketCipher {
        let config = OramConfig::new(OramParams {
            num_blocks: 4,
            block_size: 3,
            bucket_size: 2,
            stash_capacity: 4,
        })
        .unwrap();
        BucketCipher::new(&config, &mut StdRng::seed_from_u64(1))
    }

    fn slots(tag: u8) -> Vec<Slot> {
        vec![
            Slot {
                id: 1,
                leaf: 2,
                data: vec![tag; 3],
            },
            Slot::dummy(3),
        ]
    }

    #[test]
    fn unwritten_buckets_open_empty_and_sealed_ones_round_trip() {
        let mut cipher = cipher();
        assert_eq!(
            cipher.open(BucketIndex(0), &[0; 8]).unwrap(),
            vec![Slot::dummy(3); 2]
        );
        let row = cipher.seal(BucketIndex(0), &slots(9));
        assert_eq!(row.len(), cipher.row_len());
        assert_eq!(cipher.open(BucketIndex(0), &row).unwrap(), slots(9));
    }

    #[test]
    fn moved_replayed_or_altered_rows_fail_authentication() {
        let mut cipher = cipher();
        let old = cipher.seal(BucketIndex(1), &slots(1));
        let new = cipher.seal(BucketIndex(1), &slots(2));
        let _ = cipher.seal(BucketIndex(2), &slots(3));
        assert!(matches!(
            cipher.open(BucketIndex(1), &old),
            Err(OramError::Integrity(_))
        ));
        assert!(matches!(
            cipher.open(BucketIndex(2), &new),
            Err(OramError::Integrity(_))
        ));
        let mut altered = new.clone();
        altered[0] ^= 1;
        assert!(matches!(
            cipher.open(BucketIndex(1), &altered),
            Err(OramError::Integrity(_))
        ));
        assert_eq!(cipher.open(BucketIndex(1), &new).unwrap(), slots(2));
    }
}
