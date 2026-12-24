//! The access template shared by every scheme, and the [`Eviction`] seam the schemes implement.
//!
//! An access: check the contract, normalise the request, remap the block in the position map, read the path to its
//! old leaf, move the block out of the path and stash into a register, apply the update, put the block (now mapped
//! to its new leaf) into the stash, and hand the still-held path to the scheme's eviction, which owns every
//! write-back. The same memory and storage pattern runs for reads and writes, and for ids never written.
#![deny(clippy::indexing_slicing)]

use std::time::Instant;

use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use subtle::Choice;

use crate::block::{BlockId, Slot};
use crate::cipher::BucketCipher;
use crate::config::{OramConfig, OramParams};
use crate::error::{OramError, Result};
use crate::metrics::Metrics;
use crate::oblivious::{Region, Secret, cmov_bytes};
use crate::posmap::PositionMap;
use crate::stash::{Stash, take_matching};
use crate::storage::{MemStorage, Storage};
use crate::tree;

/// A request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// Read the block.
    Read,
    /// Replace the block with these bytes (exactly `block_size` of them).
    Write(Vec<u8>),
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for crate::PathEviction {}
    impl Sealed for crate::CircuitEviction {}
}

/// How a scheme writes blocks back to the tree. Implemented by [`crate::PathEviction`] and
/// [`crate::CircuitEviction`]; sealed, because an eviction needs the engine's crate-private stash and path I/O.
pub trait Eviction: sealed::Sealed + Default {
    /// Paths each access reads and writes, access path first.
    const PATHS_PER_ACCESS: usize;

    /// Whether the `k`-th path of an access (0-based) is chosen at random; the others are deterministic.
    fn is_random_path(k: usize) -> bool;

    /// Default parameters for this scheme.
    fn params(num_blocks: u64, block_size: usize) -> OramParams;

    /// Checks scheme-specific constraints on `config`.
    ///
    /// # Errors
    /// [`OramError::Config`] if the config cannot work with this scheme.
    fn check(config: &OramConfig) -> Result<()>;

    /// Writes `access_path` (root bucket first, Z slots per level) back, and performs the scheme's eviction.
    ///
    /// # Errors
    /// Storage or integrity failures.
    fn evict<S: Storage>(
        &mut self,
        ctx: &mut EvictCtx<'_, S>,
        access_path: Secret<Slot>,
    ) -> Result<()>;
}

/// What an eviction may use: the stash, the access leaf, and path I/O.
pub struct EvictCtx<'a, S> {
    pub(crate) config: &'a OramConfig,
    pub(crate) stash: &'a mut Stash,
    pub(crate) access_leaf: u64,
    cipher: &'a mut BucketCipher,
    storage: &'a mut S,
    metrics: &'a mut Metrics,
}

impl<S: Storage> EvictCtx<'_, S> {
    pub(crate) fn read_path(&mut self, leaf: u64) -> Result<Secret<Slot>> {
        read_path(self.config, self.cipher, self.storage, self.metrics, leaf)
    }

    pub(crate) fn write_path(&mut self, leaf: u64, path: Secret<Slot>) -> Result<()> {
        write_path(
            self.config,
            self.cipher,
            self.storage,
            self.metrics,
            leaf,
            path,
        )
    }
}

fn read_path<S: Storage>(
    config: &OramConfig,
    cipher: &BucketCipher,
    storage: &mut S,
    metrics: &mut Metrics,
    leaf: u64,
) -> Result<Secret<Slot>> {
    let buckets = tree::path(config.depth(), leaf);
    let start = Instant::now();
    let rows = storage.read(&buckets)?;
    metrics.storage_time += start.elapsed();
    metrics.rows_read += rows.len() as u64;
    metrics.bytes_read += rows.iter().map(|row| row.len() as u64).sum::<u64>();
    let mut slots = Vec::with_capacity(config.path_slots());
    for (bucket, row) in buckets.into_iter().zip(&rows) {
        slots.extend(cipher.open(bucket, row)?);
    }
    Ok(Secret::new(slots, Region::Path))
}

fn write_path<S: Storage>(
    config: &OramConfig,
    cipher: &mut BucketCipher,
    storage: &mut S,
    metrics: &mut Metrics,
    leaf: u64,
    path: Secret<Slot>,
) -> Result<()> {
    let buckets = tree::path(config.depth(), leaf);
    let slots = path.into_inner();
    if slots.len() != config.path_slots() {
        return Err(OramError::BadBucket {
            bucket: tree::BucketIndex(0),
            reason: "a path holds exactly Z (depth + 1) slots",
        });
    }
    let rows: Vec<_> = buckets
        .into_iter()
        .zip(slots.chunks(config.bucket_size()))
        .map(|(b, s)| cipher.seal(b, s).map(|row| (b, row)))
        .collect::<Result<_>>()?;
    metrics.rows_written += rows.len() as u64;
    metrics.bytes_written += rows.iter().map(|(_, row)| row.len() as u64).sum::<u64>();
    let start = Instant::now();
    storage.write(&rows)?;
    metrics.storage_time += start.elapsed();
    Ok(())
}

/// A doubly oblivious tree ORAM with eviction scheme `E` over storage `S`.
pub struct Oram<E: Eviction, S: Storage> {
    config: OramConfig,
    posmap: PositionMap<E>,
    stash: Stash,
    cipher: BucketCipher,
    storage: S,
    rng: StdRng,
    metrics: Metrics,
    eviction: E,
    poisoned: bool,
}

impl<E: Eviction, S: Storage> std::fmt::Debug for Oram<E, S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Oram")
            .field("config", &self.config)
            .field("poisoned", &self.poisoned)
            .finish_non_exhaustive()
    }
}

impl<E: Eviction> Oram<E, MemStorage> {
    /// A store in memory with this scheme's default parameters and an OS-seeded RNG.
    ///
    /// # Errors
    /// [`OramError::Config`] for invalid parameters.
    pub fn in_memory(num_blocks: u64, block_size: usize) -> Result<Self> {
        let config = OramConfig::new(E::params(num_blocks, block_size))?;
        Self::new(
            config,
            |buckets, row_len| Ok(MemStorage::new(buckets, row_len)),
            rand::make_rng(),
        )
    }
}

impl<E: Eviction, S: Storage> Oram<E, S> {
    /// Builds a store: `make_storage(num_buckets, row_len)` creates its storage, and `rng` drives every random
    /// choice (seed it from the OS outside tests).
    ///
    /// # Errors
    /// [`OramError::Config`] if `E` rejects the config; any error creating the storage.
    pub fn new(
        config: OramConfig,
        make_storage: impl FnOnce(u64, usize) -> std::io::Result<S>,
        mut rng: StdRng,
    ) -> Result<Self> {
        E::check(&config)?;
        let cipher = BucketCipher::new(&config, &mut rng);
        let storage = make_storage(config.num_buckets(), cipher.row_len())?;
        let posmap = PositionMap::new(&config, &mut rng)?;
        let stash = Stash::new(config.stash_capacity(), config.block_size());
        Ok(Self {
            config,
            posmap,
            stash,
            cipher,
            storage,
            rng,
            metrics: Metrics::default(),
            eviction: E::default(),
            poisoned: false,
        })
    }

    /// A store seeded deterministically, for tests and reproducible benchmarks only.
    ///
    /// # Errors
    /// As [`Oram::new`].
    pub fn seeded(
        config: OramConfig,
        make_storage: impl FnOnce(u64, usize) -> std::io::Result<S>,
        seed: u64,
    ) -> Result<Self> {
        Self::new(config, make_storage, StdRng::seed_from_u64(seed))
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &OramConfig {
        &self.config
    }

    /// The counters so far.
    #[must_use]
    pub fn metrics(&self) -> Metrics {
        self.metrics
    }

    /// Reads block `id`, writing `op`'s bytes if it is a write, and returns the previous contents (all zeros for a
    /// block never written). Unpacking `op` branches on its kind; where that must stay hidden from the host, call
    /// [`Oram::access_select`].
    ///
    /// # Errors
    /// As [`Oram::access_select`].
    pub fn access(&mut self, id: BlockId, op: Op) -> Result<Vec<u8>> {
        let (is_write, data) = match op {
            Op::Read => (Choice::from(0), vec![0; self.config.block_size()]),
            Op::Write(data) => (Choice::from(1), data),
        };
        self.access_select(id, is_write, &data)
    }

    /// Reads block `id`, replaces it with `data` when `is_write` is set, and returns the previous contents. `data` is
    /// `block_size` bytes either way (ignored for a read), so reads and writes run the same code on the same memory.
    ///
    /// # Errors
    /// Contract errors ([`OramError::IdOutOfRange`], [`OramError::WrongBlockSize`]) before any state changes;
    /// failures, which poison the store; [`OramError::Poisoned`] after a failure.
    pub fn access_select(&mut self, id: BlockId, is_write: Choice, data: &[u8]) -> Result<Vec<u8>> {
        if self.poisoned {
            return Err(OramError::Poisoned);
        }
        let num_blocks = self.config.num_blocks();
        if id >= num_blocks {
            return Err(OramError::IdOutOfRange { id, num_blocks });
        }
        let block_size = self.config.block_size();
        if data.len() != block_size {
            return Err(OramError::WrongBlockSize {
                expected: block_size,
                got: data.len(),
            });
        }
        self.guarded(id, |block| cmov_bytes(is_write, block, data))
    }

    /// Applies `update` to block `id` inside one access and returns its previous contents. `update` must touch the
    /// same memory whatever the block holds (the recursive position map uses it).
    pub(crate) fn update(
        &mut self,
        id: BlockId,
        update: impl FnOnce(&mut [u8]),
    ) -> Result<Vec<u8>> {
        if self.poisoned {
            return Err(OramError::Poisoned);
        }
        self.guarded(id, update)
    }

    fn guarded(&mut self, id: BlockId, update: impl FnOnce(&mut [u8])) -> Result<Vec<u8>> {
        let result = self.access_unchecked(id, update);
        if let Err(error) = &result
            && error.is_failure()
        {
            self.poisoned = true;
        }
        result
    }

    fn access_unchecked(&mut self, id: BlockId, update: impl FnOnce(&mut [u8])) -> Result<Vec<u8>> {
        let start = Instant::now();
        let new_leaf = self.rng.random_range(0..self.config.num_leaves());
        let num_leaves = self.config.num_leaves();
        let old_leaf = self
            .posmap
            .get_and_set(id, new_leaf, num_leaves, &mut self.rng)?;
        let mut path = read_path(
            &self.config,
            &self.cipher,
            &mut self.storage,
            &mut self.metrics,
            old_leaf,
        )?;
        let mut block = Slot::dummy(self.config.block_size());
        take_matching(&mut path, id, &mut block);
        take_matching(self.stash.slots_mut(), id, &mut block);
        let previous = block.data.clone();
        update(&mut block.data);
        block.id = id;
        block.leaf = new_leaf;
        let _ = self.stash.insert(&block);
        let mut ctx = EvictCtx {
            config: &self.config,
            stash: &mut self.stash,
            access_leaf: old_leaf,
            cipher: &mut self.cipher,
            storage: &mut self.storage,
            metrics: &mut self.metrics,
        };
        self.eviction.evict(&mut ctx, path)?;
        let occupancy = self.stash.occupancy();
        if occupancy > self.stash.capacity() {
            return Err(OramError::StashOverflow);
        }
        self.metrics.max_stash = self.metrics.max_stash.max(occupancy);
        self.metrics.accesses += 1;
        self.metrics.total_time += start.elapsed();
        Ok(previous)
    }

    /// Every real slot in the tree and stash, for tests of the no-block-held-twice invariant.
    ///
    /// # Errors
    /// Storage or integrity failures.
    #[doc(hidden)]
    pub fn debug_blocks(&mut self) -> Result<Vec<Slot>> {
        let mut found = Vec::new();
        let buckets: Vec<_> = (0..self.config.num_buckets())
            .map(tree::BucketIndex)
            .collect();
        for (bucket, row) in buckets.iter().zip(self.storage.read(&buckets)?) {
            found.extend(
                self.cipher
                    .open(*bucket, &row)?
                    .into_iter()
                    .filter(|s| bool::from(s.is_real())),
            );
        }
        found.extend(
            self.stash
                .slots_mut()
                .clone()
                .into_inner()
                .into_iter()
                .filter(|s| bool::from(s.is_real())),
        );
        Ok(found)
    }
}
