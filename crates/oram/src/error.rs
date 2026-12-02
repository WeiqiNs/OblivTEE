//! Errors. Contract errors are raised before any state changes, so the call can be retried; failures leave the
//! store poisoned, and every later call returns [`OramError::Poisoned`].

use crate::tree::BucketIndex;

/// Everything an ORAM operation can fail with.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum OramError {
    /// The configuration is invalid; nothing was built.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// The block id is not below `num_blocks`.
    #[error("block id {id} is out of range for {num_blocks} blocks")]
    IdOutOfRange {
        /// The id requested.
        id: u64,
        /// The store's block count.
        num_blocks: u64,
    },
    /// A write supplied a block of the wrong length.
    #[error("expected a block of {expected} bytes, got {got}")]
    WrongBlockSize {
        /// The configured block size.
        expected: usize,
        /// The length supplied.
        got: usize,
    },
    /// More blocks were left over after eviction than the stash holds.
    #[error("the stash overflowed")]
    StashOverflow,
    /// A bucket was malformed or outside the tree. [`crate::cipher::BucketCipher`] changes nothing when it refuses one;
    /// inside a store it means an internal bug mid-access, so it is a failure and poisons the store.
    #[error("cannot seal bucket {}: {reason}", .bucket.0)]
    BadBucket {
        /// The bucket.
        bucket: BucketIndex,
        /// What was wrong.
        reason: &'static str,
    },
    /// A bucket failed authentication: the host altered, moved or replayed it.
    #[error("bucket {} failed authentication", .0.0)]
    Integrity(BucketIndex),
    /// The storage backend failed.
    #[error("storage failed: {0}")]
    Storage(#[from] std::io::Error),
    /// An earlier failure left the store undefined; rebuild it.
    #[error("the store is poisoned by an earlier failure")]
    Poisoned,
}

impl OramError {
    /// Whether this error leaves the store undefined (and so poisons it).
    #[must_use]
    pub fn is_failure(&self) -> bool {
        match self {
            Self::StashOverflow
            | Self::Integrity(_)
            | Self::Storage(_)
            | Self::BadBucket { .. } => true,
            Self::Config(_)
            | Self::IdOutOfRange { .. }
            | Self::WrongBlockSize { .. }
            | Self::Poisoned => false,
        }
    }
}

/// Shorthand for results in this crate.
pub type Result<T> = std::result::Result<T, OramError>;
