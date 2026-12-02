//! Baselines, the access-pattern attack, and the experiments behind `OblivTEE`'s results.

pub mod attack;
pub mod baseline;
pub mod workload;

use oram::{
    CircuitEviction, Eviction, MemStorage, Op, Oram, OramConfig, PathEviction, RecordStore, Result,
    TraceLog, Traced,
};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::Serialize;

use crate::attack::{Observe, accuracy, frequency_match, locations};
use crate::baseline::{EncryptedStore, Layout};
use crate::workload::Zipf;

/// The stores compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, clap::ValueEnum)]
pub enum StoreKind {
    /// Encrypted records at fixed, public rows.
    Encrypted,
    /// Encrypted records at a secret fixed permutation of the rows.
    Permuted,
    /// Doubly oblivious Path ORAM.
    PathOram,
    /// Doubly oblivious Circuit ORAM.
    CircuitOram,
}

impl StoreKind {
    /// Every store, baselines first.
    pub const ALL: [Self; 4] = [
        Self::Encrypted,
        Self::Permuted,
        Self::PathOram,
        Self::CircuitOram,
    ];
}

/// A store with a host-trace log, and how the attacker reads it.
pub struct Instrumented {
    /// The store.
    pub store: Box<dyn RecordStore>,
    /// The host's view.
    pub log: TraceLog,
    /// How each query's location is read off the log.
    pub observe: Observe,
}

fn traced(
    log: &mut Option<TraceLog>,
) -> impl FnOnce(u64, usize) -> std::io::Result<Traced<MemStorage>> + '_ {
    |buckets, row_len| {
        let (storage, handle) = Traced::new(MemStorage::new(buckets, row_len));
        *log = Some(handle);
        Ok(storage)
    }
}

fn instrumented_oram<E: Eviction + 'static>(
    num_blocks: u64,
    block_size: usize,
    seed: u64,
) -> Result<Instrumented> {
    let config = OramConfig::new(E::params(num_blocks, block_size))?;
    let mut log = None;
    let oram = Oram::<E, _>::seeded(config, traced(&mut log), seed)?;
    let observe = Observe::AccessPath {
        depth: config.depth(),
        paths_per_access: E::PATHS_PER_ACCESS,
    };
    Ok(Instrumented {
        store: Box::new(oram),
        log: log.unwrap_or_default(),
        observe,
    })
}

/// Builds `kind` with `num_blocks` blocks of `block_size` bytes over traced in-memory storage.
///
/// # Errors
/// Invalid sizes.
pub fn instrumented(
    kind: StoreKind,
    num_blocks: u64,
    block_size: usize,
    seed: u64,
) -> Result<Instrumented> {
    match kind {
        StoreKind::Encrypted | StoreKind::Permuted => {
            let layout = if kind == StoreKind::Encrypted {
                Layout::Identity
            } else {
                Layout::Permuted
            };
            let mut log = None;
            let store =
                EncryptedStore::new(layout, num_blocks, block_size, traced(&mut log), seed)?;
            Ok(Instrumented {
                store: Box::new(store),
                log: log.unwrap_or_default(),
                observe: Observe::Row,
            })
        }
        StoreKind::PathOram => instrumented_oram::<PathEviction>(num_blocks, block_size, seed),
        StoreKind::CircuitOram => {
            instrumented_oram::<CircuitEviction>(num_blocks, block_size, seed)
        }
    }
}

/// One store's result under the attack.
#[derive(Clone, Debug, Serialize)]
pub struct AttackResult {
    /// The store attacked.
    pub store: StoreKind,
    /// Records in the store.
    pub num_blocks: u64,
    /// Queries observed.
    pub queries: u64,
    /// Fraction of queries whose record the attacker named.
    pub accuracy: f64,
    /// The accuracy of guessing the most popular record every time, without the trace.
    pub no_trace_accuracy: f64,
}

/// Runs `queries` queries drawn from a Zipf distribution with exponent `zipf_s` (half reads, half writes) against `kind` and attacks its host trace. The
/// attacker knows the popularity order; against [`StoreKind::Encrypted`] it also knows the public layout (row `i` is
/// record `i`), and against the rest it matches location frequencies to popularity.
///
/// # Errors
/// Invalid sizes or a store failure.
///
/// # Panics
/// If the trace does not split into exactly one observed location per query.
pub fn attack(
    kind: StoreKind,
    num_blocks: u64,
    queries: u64,
    zipf_s: f64,
    seed: u64,
) -> Result<AttackResult> {
    let mut target = instrumented(kind, num_blocks, 8, seed)?;
    let zipf = Zipf::new(num_blocks, zipf_s);
    let mut rng = StdRng::seed_from_u64(seed.wrapping_add(1));
    let mut truth = Vec::new();
    for _ in 0..queries {
        let id = zipf.sample(&mut rng);
        let op = if rng.random_bool(0.5) {
            Op::Read
        } else {
            Op::Write(id.to_le_bytes().to_vec())
        };
        let _ = target.store.access(id, op)?;
        truth.push(id);
    }
    let observed = locations(&target.log.take(), target.observe);
    // A trace that no longer splits into one location per query would push accuracy toward chance for the wrong
    // reason, so refuse it rather than report it.
    assert_eq!(
        observed.len(),
        truth.len(),
        "the trace does not align with the queries"
    );
    let guesses = if kind == StoreKind::Encrypted {
        observed
    } else {
        frequency_match(&observed)
    };
    Ok(AttackResult {
        store: kind,
        num_blocks,
        queries,
        accuracy: accuracy(&guesses, &truth),
        no_trace_accuracy: zipf.probability(0),
    })
}

#[cfg(test)]
#[expect(
    clippy::cast_precision_loss,
    reason = "a binomial bound over a few thousand queries"
)]
mod tests {
    use super::*;

    #[test]
    fn the_attack_breaks_the_baselines_and_not_the_orams() {
        let results: Vec<AttackResult> = StoreKind::ALL
            .iter()
            .map(|&kind| attack(kind, 256, 4000, 1.0, 3).unwrap())
            .collect();
        let [encrypted, permuted, path, circuit] =
            [&results[0], &results[1], &results[2], &results[3]];
        assert!((encrypted.accuracy - 1.0).abs() < f64::EPSILON);
        assert!(
            permuted.accuracy > 0.4,
            "permutation alone should fail: {permuted:?}"
        );
        for oram in [path, circuit] {
            let p = oram.no_trace_accuracy;
            let sd = (p * (1.0 - p) / oram.queries as f64).sqrt();
            assert!(
                oram.accuracy < p + 4.0 * sd,
                "the trace must not beat guessing without it: {oram:?}"
            );
        }
    }
}
