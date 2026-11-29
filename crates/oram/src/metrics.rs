//! Cumulative counters for one store, counted where each event happens: storage traffic around the storage calls,
//! time in the engine. Local measurements only; the stash peak in particular is secret-dependent and must never be
//! sent to the host.

use std::time::Duration;

/// A snapshot of one store's counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Metrics {
    /// Completed accesses.
    pub accesses: u64,
    /// Rows read from storage.
    pub rows_read: u64,
    /// Rows written to storage.
    pub rows_written: u64,
    /// Bytes read from storage.
    pub bytes_read: u64,
    /// Bytes written to storage.
    pub bytes_written: u64,
    /// Wall time inside storage calls.
    pub storage_time: Duration,
    /// Wall time of whole accesses (storage included).
    pub total_time: Duration,
    /// The most blocks the stash held after any eviction.
    pub max_stash: usize,
}

impl Metrics {
    /// Wall time spent in the VM: sealing, opening and the oblivious work.
    #[must_use]
    pub fn in_vm_time(&self) -> Duration {
        self.total_time.saturating_sub(self.storage_time)
    }
}
