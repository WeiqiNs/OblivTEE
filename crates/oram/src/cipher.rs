//! Sealing buckets into rows: the only module that knows the row format.
//!
//! Each bucket's Z slots are encoded into one fixed-width row and sealed with AES-256-GCM. The nonce is
//! (bucket index, version), unique by construction; the version also goes into the associated data, so a row
//! moved to another bucket or replayed from an older version fails authentication. Versions live only in the VM and
//! are indexed by bucket index, which is public (it is the host-visible path), so this array is the one deliberately
//! non-oblivious index. Version 0 means "never written": such a row decodes as an empty bucket without decryption.
#![deny(clippy::indexing_slicing)]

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

    fn version(&self, bucket: BucketIndex) -> Result<u64> {
        usize::try_from(bucket.0)
            .ok()
            .and_then(|i| self.versions.get(i))
            .copied()
            .ok_or(OramError::BadBucket {
                bucket,
                reason: "the bucket is outside the tree",
            })
    }

    fn nonce_and_aad(bucket: BucketIndex, version: u64) -> ([u8; 12], [u8; 12]) {
        let mut bytes = [0u8; 12];
        let (index, rest) = bytes.split_at_mut(4);
        index.copy_from_slice(&u32::try_from(bucket.0).unwrap_or(u32::MAX).to_le_bytes());
        rest.copy_from_slice(&version.to_le_bytes());
        (bytes, bytes)
    }

    /// Decodes the slots of `bucket` from `row`.
    ///
    /// # Errors
    /// [`OramError::Integrity`] if the row does not authenticate as the bucket's current version;
    /// [`OramError::BadBucket`] if the bucket is outside the tree.
    pub fn open(&self, bucket: BucketIndex, row: &[u8]) -> Result<Vec<Slot>> {
        let version = self.version(bucket)?;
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
    /// # Errors
    /// [`OramError::BadBucket`] if `slots` is not exactly Z slots of `block_size` bytes or `bucket` is outside the
    /// tree; nothing changes.
    ///
    /// # Panics
    /// Never in practice: AES-GCM encryption of an in-memory buffer cannot fail.
    #[expect(
        clippy::expect_used,
        reason = "AES-GCM encryption of an in-memory buffer cannot fail"
    )]
    pub fn seal(&mut self, bucket: BucketIndex, slots: &[Slot]) -> Result<Row> {
        if slots.len() != self.bucket_size
            || slots.iter().any(|slot| slot.data.len() != self.block_size)
        {
            return Err(OramError::BadBucket {
                bucket,
                reason: "a bucket holds exactly Z slots of block_size bytes",
            });
        }
        let cell = usize::try_from(bucket.0)
            .ok()
            .and_then(|index| self.versions.get_mut(index))
            .ok_or(OramError::BadBucket {
                bucket,
                reason: "the bucket is outside the tree",
            })?;
        *cell += 1;
        let version = *cell;
        let mut plain = Vec::with_capacity(self.row_len());
        for slot in slots {
            slot.encode_into(&mut plain);
        }
        let (nonce, aad) = Self::nonce_and_aad(bucket, version);
        Ok(self
            .aead
            .encrypt(
                &Nonce::from(nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .expect("AES-GCM encryption of an in-memory buffer cannot fail"))
    }
}

#[cfg(test)]
#[expect(clippy::indexing_slicing, reason = "tests index fixed-size fixtures")]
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
        let row = cipher.seal(BucketIndex(0), &slots(9)).unwrap();
        assert_eq!(row.len(), cipher.row_len());
        assert_eq!(cipher.open(BucketIndex(0), &row).unwrap(), slots(9));
    }

    #[test]
    fn moved_replayed_or_altered_rows_fail_authentication() {
        let mut cipher = cipher();
        let old = cipher.seal(BucketIndex(1), &slots(1)).unwrap();
        let new = cipher.seal(BucketIndex(1), &slots(2)).unwrap();
        let _ = cipher.seal(BucketIndex(2), &slots(3)).unwrap();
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

    #[test]
    fn a_row_moved_to_another_bucket_at_the_same_version_fails_authentication() {
        // Both buckets are at version 1, so only the bucket index in the nonce and AAD tells the rows apart.
        let mut cipher = cipher();
        let first = cipher.seal(BucketIndex(1), &slots(1)).unwrap();
        let second = cipher.seal(BucketIndex(2), &slots(2)).unwrap();
        assert!(matches!(
            cipher.open(BucketIndex(2), &first),
            Err(OramError::Integrity(_))
        ));
        assert!(matches!(
            cipher.open(BucketIndex(1), &second),
            Err(OramError::Integrity(_))
        ));
    }

    #[test]
    fn malformed_or_out_of_range_buckets_are_refused_without_changing_state() {
        let mut cipher = cipher();
        let row = cipher.seal(BucketIndex(0), &slots(4)).unwrap();
        let mut short = slots(5);
        short.pop();
        let mut wrong_width = slots(5);
        wrong_width[0].data.push(0);
        for (bucket, bad) in [
            (BucketIndex(0), short),
            (BucketIndex(0), wrong_width),
            (BucketIndex(1_000), slots(5)),
        ] {
            assert!(matches!(
                cipher.seal(bucket, &bad),
                Err(OramError::BadBucket { .. })
            ));
        }
        assert_eq!(cipher.open(BucketIndex(0), &row).unwrap(), slots(4));
    }
}
