//! Doubly oblivious Path ORAM and Circuit ORAM over untrusted storage.
//!
//! A store is an [`Oram`] with an eviction scheme: [`PathOram`] or [`CircuitOram`]. Every host interaction goes
//! through a [`Storage`]; see `docs/architecture.md` for the design and `THREAT_MODEL.md` for what is protected.

pub mod block;
pub mod cipher;
mod circuit_oram;
pub mod config;
mod engine;
pub mod error;
pub mod metrics;
pub mod oblivious;
mod path_oram;
mod posmap;
mod stash;
pub mod storage;
pub mod tree;

pub use block::{BlockId, Slot};
pub use circuit_oram::CircuitEviction;
pub use config::{OramConfig, OramParams};
pub use engine::{EvictCtx, Eviction, Op, Oram};
pub use error::{OramError, Result};
pub use metrics::Metrics;
pub use path_oram::PathEviction;
pub use storage::{Event, FileStorage, MemStorage, Row, Storage, TraceLog, Traced};
pub use tree::BucketIndex;

/// Path ORAM over storage `S`.
pub type PathOram<S = MemStorage> = Oram<PathEviction, S>;

/// Circuit ORAM over storage `S`.
pub type CircuitOram<S = MemStorage> = Oram<CircuitEviction, S>;

/// A store driven by benchmarks and workloads: the ORAMs and the non-oblivious baselines.
pub trait RecordStore {
    /// The number of blocks; ids are `0..num_blocks`.
    fn num_blocks(&self) -> u64;

    /// Reads block `id`, writing `op`'s bytes if it is a write, and returns the previous contents.
    ///
    /// # Errors
    /// The store's contract errors and failures.
    fn access(&mut self, id: BlockId, op: Op) -> Result<Vec<u8>>;

    /// The store's counters so far.
    fn metrics(&self) -> Metrics;
}

impl<E: Eviction, S: Storage> RecordStore for Oram<E, S> {
    fn num_blocks(&self) -> u64 {
        self.config().num_blocks()
    }

    fn access(&mut self, id: BlockId, op: Op) -> Result<Vec<u8>> {
        Oram::access(self, id, op)
    }

    fn metrics(&self) -> Metrics {
        Oram::metrics(self)
    }
}

/// The README's Rust examples, compiled and run as doc tests so they cannot drift from the API.
#[cfg(doctest)]
#[doc = include_str!("../../../README.md")]
struct ReadmeDoctests;
