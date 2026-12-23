//! Non-oblivious encrypted stores: what "encrypt the records and keep them on the host's disk" gives you. Each record
//! is one sealed row, re-encrypted on every access, so contents and read-versus-write are hidden; only its location
//! is not. [`Layout::Identity`] keeps record `i` at row `i`; [`Layout::Permuted`] at a secret random row.

use std::time::Instant;

use oram::cipher::BucketCipher;
use oram::{
    BlockId, BucketIndex, Choice, Metrics, Op, OramConfig, OramError, OramParams, RecordStore,
    Result, Storage,
};
use rand::SeedableRng;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;

/// Where each record lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Record `i` at row `i`.
    Identity,
    /// Records at a secret uniformly random permutation of the rows, fixed at creation.
    Permuted,
}

/// An encrypted store that hides contents but not which record is accessed.
pub struct EncryptedStore<S> {
    cipher: BucketCipher,
    storage: S,
    location: Vec<u64>,
    block_size: usize,
    metrics: Metrics,
}

impl<S: Storage> EncryptedStore<S> {
    /// Builds a store of `num_blocks` records of `block_size` bytes; `make_storage(num_rows, row_len)` creates its
    /// storage. `seed` fixes the key and permutation (tests and reproducible benchmarks).
    ///
    /// # Errors
    /// Invalid sizes, or any error creating the storage.
    pub fn new(
        layout: Layout,
        num_blocks: u64,
        block_size: usize,
        make_storage: impl FnOnce(u64, usize) -> std::io::Result<S>,
        seed: u64,
    ) -> Result<Self> {
        let config = OramConfig::new(OramParams {
            num_blocks,
            block_size,
            bucket_size: 1,
            stash_capacity: 1,
        })?;
        let mut rng = StdRng::seed_from_u64(seed);
        let cipher = BucketCipher::new(&config, &mut rng);
        let storage = make_storage(config.num_buckets(), cipher.row_len())?;
        let mut location: Vec<u64> = (0..num_blocks).collect();
        if layout == Layout::Permuted {
            location.shuffle(&mut rng);
        }
        Ok(Self {
            cipher,
            storage,
            location,
            block_size,
            metrics: Metrics::default(),
        })
    }
}

impl<S: Storage> RecordStore for EncryptedStore<S> {
    fn num_blocks(&self) -> u64 {
        self.location.len() as u64
    }

    fn access(&mut self, id: BlockId, op: Op) -> Result<Vec<u8>> {
        let num_blocks = self.num_blocks();
        let bucket = usize::try_from(id)
            .ok()
            .and_then(|i| self.location.get(i))
            .map(|&row| BucketIndex(row))
            .ok_or(OramError::IdOutOfRange { id, num_blocks })?;
        if let Op::Write(data) = &op
            && data.len() != self.block_size
        {
            return Err(OramError::WrongBlockSize {
                expected: self.block_size,
                got: data.len(),
            });
        }
        let start = Instant::now();
        let rows = self.storage.read(&[bucket])?;
        let mut storage_time = start.elapsed();
        let row = rows.first().map_or(&[][..], Vec::as_slice);
        let mut slots = self.cipher.open(bucket, row)?;
        let slot = slots.first_mut().ok_or(OramError::Integrity(bucket))?;
        let previous = slot.data.clone();
        slot.id = id;
        if let Op::Write(data) = op {
            slot.data = data;
        }
        let sealed = self.cipher.seal(bucket, &slots)?;
        let len = sealed.len() as u64;
        let write_start = Instant::now();
        self.storage.write(&[(bucket, sealed)])?;
        storage_time += write_start.elapsed();
        self.metrics.storage_time += storage_time;
        self.metrics.accesses += 1;
        self.metrics.rows_read += 1;
        self.metrics.rows_written += 1;
        self.metrics.bytes_read += row.len() as u64;
        self.metrics.bytes_written += len;
        self.metrics.total_time += start.elapsed();
        Ok(previous)
    }

    fn access_select(&mut self, id: BlockId, is_write: Choice, data: &[u8]) -> Result<Vec<u8>> {
        let op = if bool::from(is_write) {
            Op::Write(data.to_vec())
        } else {
            Op::Read
        };
        self.access(id, op)
    }

    fn metrics(&self) -> Metrics {
        self.metrics
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oram::MemStorage;

    #[test]
    fn reads_back_writes_in_both_layouts() {
        for layout in [Layout::Identity, Layout::Permuted] {
            let mut store =
                EncryptedStore::new(layout, 16, 4, |b, r| Ok(MemStorage::new(b, r)), 1).unwrap();
            assert_eq!(store.access(3, Op::Write(vec![7; 4])).unwrap(), vec![0; 4]);
            assert_eq!(store.access(3, Op::Read).unwrap(), vec![7; 4]);
            assert!(matches!(
                store.access(16, Op::Read),
                Err(OramError::IdOutOfRange { .. })
            ));
            assert!(matches!(
                store.access(1, Op::Write(vec![1; 5])),
                Err(OramError::WrongBlockSize { .. })
            ));
        }
    }
}
