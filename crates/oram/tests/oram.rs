//! Correctness and obliviousness tests, generic over the eviction scheme so Path and Circuit ORAM pass the same
//! suite.
#![expect(
    clippy::unwrap_used,
    clippy::cast_precision_loss,
    clippy::cast_possible_truncation,
    reason = "integration tests: a panic is a failure, and the statistics run on small counts"
)]

use std::collections::HashMap;

use oram::{
    BucketIndex, CircuitEviction, Event, Eviction, MemStorage, Op, Oram, OramConfig, OramError,
    OramParams, PathEviction, Row, Storage, TraceLog, Traced,
};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

const BLOCK: usize = 8;

fn config<E: Eviction>(num_blocks: u64) -> OramConfig {
    OramConfig::new(E::params(num_blocks, BLOCK)).unwrap()
}

fn traced<E: Eviction>(num_blocks: u64, seed: u64) -> (Oram<E, Traced<MemStorage>>, TraceLog) {
    let mut log = None;
    let oram = Oram::seeded(
        config::<E>(num_blocks),
        |buckets, row_len| {
            let (storage, handle) = Traced::new(MemStorage::new(buckets, row_len));
            log = Some(handle);
            Ok(storage)
        },
        seed,
    )
    .unwrap();
    (oram, log.unwrap())
}

fn block(value: u64) -> Vec<u8> {
    value.to_le_bytes().to_vec()
}

fn matches_a_model_and_never_holds_a_block_twice<E: Eviction>() {
    let mut oram =
        Oram::<E, _>::seeded(config::<E>(64), |b, r| Ok(MemStorage::new(b, r)), 7).unwrap();
    let mut model: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut rng = StdRng::seed_from_u64(1);
    for step in 0..1500u64 {
        let id = rng.random_range(0..64);
        let expected = model.get(&id).cloned().unwrap_or_else(|| vec![0; BLOCK]);
        let got = if rng.random_bool(0.5) {
            model.insert(id, block(step));
            oram.access(id, Op::Write(block(step))).unwrap()
        } else {
            oram.access(id, Op::Read).unwrap()
        };
        assert_eq!(got, expected, "step {step}, id {id}");
    }
    assert_no_block_held_twice(&mut oram);
    // Measured peaks are 2 (Path ORAM) and 0 (Circuit ORAM); a weakened eviction leaves far more behind.
    assert!(
        oram.metrics().max_stash <= 6,
        "stash peaked at {}",
        oram.metrics().max_stash
    );
}

fn assert_no_block_held_twice<E: Eviction>(oram: &mut Oram<E, MemStorage>) {
    let mut ids: Vec<u64> = oram
        .debug_blocks()
        .unwrap()
        .iter()
        .map(|slot| slot.id)
        .collect();
    ids.sort_unstable();
    let before = ids.len();
    ids.dedup();
    assert_eq!(ids.len(), before, "a block is held twice");
}

#[test]
fn path_oram_matches_a_model() {
    matches_a_model_and_never_holds_a_block_twice::<PathEviction>();
}

#[test]
fn circuit_oram_matches_a_model() {
    matches_a_model_and_never_holds_a_block_twice::<CircuitEviction>();
}

fn contract_errors_change_nothing<E: Eviction>() {
    let mut oram =
        Oram::<E, _>::seeded(config::<E>(8), |b, r| Ok(MemStorage::new(b, r)), 3).unwrap();
    let _ = oram.access(2, Op::Write(block(5))).unwrap();
    assert!(matches!(
        oram.access(8, Op::Read),
        Err(OramError::IdOutOfRange { .. })
    ));
    assert!(matches!(
        oram.access(2, Op::Write(vec![1; BLOCK + 1])),
        Err(OramError::WrongBlockSize { .. })
    ));
    assert_eq!(oram.access(2, Op::Read).unwrap(), block(5));
    assert_eq!(oram.metrics().accesses, 2);
}

#[test]
fn contract_errors_change_nothing_in_either_scheme() {
    contract_errors_change_nothing::<PathEviction>();
    contract_errors_change_nothing::<CircuitEviction>();
}

/// Splits a host trace into the paths of each access: every access reads then writes `PATHS_PER_ACCESS` paths of
/// `depth + 1` buckets. Returns the leaf of each path read, per access.
fn path_leaves<E: Eviction>(events: &[Event], depth: u32) -> Vec<Vec<u64>> {
    let per_path = depth as usize + 1;
    let first_leaf = (1u64 << depth) - 1;
    let reads: Vec<BucketIndex> = events
        .iter()
        .filter_map(|e| {
            if let Event::Read(b) = e {
                Some(*b)
            } else {
                None
            }
        })
        .collect();
    let writes = events
        .iter()
        .filter(|e| matches!(e, Event::Write(_)))
        .count();
    assert_eq!(reads.len(), writes, "every bucket read is written back");
    reads
        .chunks(per_path * E::PATHS_PER_ACCESS)
        .map(|access| {
            assert_eq!(access.len(), per_path * E::PATHS_PER_ACCESS);
            access
                .chunks(per_path)
                .map(|path| path[depth as usize].0 - first_leaf)
                .collect()
        })
        .collect()
}

fn chi_square(counts: &[u64]) -> f64 {
    let total: u64 = counts.iter().sum();
    let expected = total as f64 / counts.len() as f64;
    counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum()
}

/// The chi-square value a uniform sample exceeds with probability about 0.001 (Wilson–Hilferty).
fn chi_square_bound(df: f64) -> f64 {
    let k = 2.0 / (9.0 * df);
    df * (1.0 - k + 3.09 * k.sqrt()).powi(3)
}

fn host_trace_reveals_only_random_and_public_paths<E: Eviction>() {
    let num_blocks = 64;
    let depth = config::<E>(num_blocks).depth();
    let leaves = 1usize << depth;
    let accesses = 6000u64;
    let mut runs = Vec::new();
    for workload in ["sequential", "repeated"] {
        let (mut oram, log) = traced::<E>(num_blocks, 11);
        for i in 0..accesses {
            let id = if workload == "sequential" {
                i % num_blocks
            } else {
                5
            };
            let _ = oram.access(id, Op::Read).unwrap();
        }
        runs.push(path_leaves::<E>(&log.take(), depth));
    }
    for run in &runs {
        let mut counts = vec![0u64; leaves];
        for access in run {
            counts[access[0] as usize] += 1;
        }
        assert!(
            chi_square(&counts) < chi_square_bound((leaves - 1) as f64),
            "access-path leaves are not uniform"
        );
    }
    let mut pairs = vec![0u64; leaves * leaves];
    for window in runs[1].windows(2) {
        pairs[window[0][0] as usize * leaves + window[1][0] as usize] += 1;
    }
    assert!(
        chi_square(&pairs) < chi_square_bound((leaves * leaves - 1) as f64),
        "consecutive leaves are dependent"
    );
    for k in (0..E::PATHS_PER_ACCESS).filter(|&k| !E::is_random_path(k)) {
        let a: Vec<u64> = runs[0].iter().map(|access| access[k]).collect();
        let b: Vec<u64> = runs[1].iter().map(|access| access[k]).collect();
        assert_eq!(a, b, "deterministic eviction paths depend on the workload");
    }
}

#[test]
fn path_oram_host_trace_is_oblivious() {
    host_trace_reveals_only_random_and_public_paths::<PathEviction>();
}

#[test]
fn circuit_oram_host_trace_is_oblivious() {
    host_trace_reveals_only_random_and_public_paths::<CircuitEviction>();
}

#[cfg(feature = "trace")]
fn in_vm_trace_is_identical_across_workloads<E: Eviction>() {
    let mut traces = Vec::new();
    for (seed, ids) in [(1, [0u64, 0, 0, 0, 0, 0]), (2, [9, 3, 31, 3, 0, 17])] {
        let (mut oram, _) = traced::<E>(32, seed);
        let _ = oram::oblivious::take_trace();
        for (i, id) in ids.into_iter().enumerate() {
            let op = if (i + seed as usize).is_multiple_of(2) {
                Op::Read
            } else {
                Op::Write(block(id))
            };
            let _ = oram.access(id, op).unwrap();
        }
        traces.push(oram::oblivious::take_trace());
    }
    assert_ne!(traces[0].len(), 0);
    assert_eq!(
        traces[0], traces[1],
        "the in-VM access pattern depends on the data"
    );
}

#[cfg(feature = "trace")]
#[test]
fn in_vm_traces_are_identical_for_both_schemes() {
    in_vm_trace_is_identical_across_workloads::<PathEviction>();
    in_vm_trace_is_identical_across_workloads::<CircuitEviction>();
}

/// Storage whose host flips a byte in every row it returns once `tamper` is set.
struct Tampering {
    inner: MemStorage,
    tamper: std::rc::Rc<std::cell::Cell<bool>>,
}

impl Storage for Tampering {
    fn read(&mut self, buckets: &[BucketIndex]) -> std::io::Result<Vec<Row>> {
        let mut rows = self.inner.read(buckets)?;
        if self.tamper.get() {
            for row in &mut rows {
                if let Some(byte) = row.first_mut() {
                    *byte ^= 1;
                }
            }
        }
        Ok(rows)
    }

    fn write(&mut self, rows: &[(BucketIndex, Row)]) -> std::io::Result<()> {
        self.inner.write(rows)
    }
}

fn tampering_is_detected_and_poisons<E: Eviction>() {
    let tamper = std::rc::Rc::new(std::cell::Cell::new(false));
    let switch = tamper.clone();
    let mut oram = Oram::<E, _>::seeded(
        config::<E>(16),
        |b, r| {
            Ok(Tampering {
                inner: MemStorage::new(b, r),
                tamper: switch,
            })
        },
        5,
    )
    .unwrap();
    for id in 0..16 {
        let _ = oram.access(id, Op::Write(block(id))).unwrap();
    }
    tamper.set(true);
    assert!(matches!(
        oram.access(3, Op::Read),
        Err(OramError::Integrity(_))
    ));
    tamper.set(false);
    assert!(matches!(oram.access(3, Op::Read), Err(OramError::Poisoned)));
}

#[test]
fn tampering_is_detected_in_either_scheme() {
    tampering_is_detected_and_poisons::<PathEviction>();
    tampering_is_detected_and_poisons::<CircuitEviction>();
}

fn a_tiny_stash_overflows_and_poisons<E: Eviction>() {
    let params = OramParams {
        num_blocks: 64,
        block_size: BLOCK,
        bucket_size: 2,
        stash_capacity: 1,
    };
    let mut oram = Oram::<E, _>::seeded(
        OramConfig::new(params).unwrap(),
        |b, r| Ok(MemStorage::new(b, r)),
        9,
    )
    .unwrap();
    let mut rng = StdRng::seed_from_u64(4);
    let failure = (0..20_000)
        .map(|_| {
            let id = rng.random_range(0..64);
            oram.access(id, Op::Write(block(id)))
        })
        .find_map(Result::err);
    assert!(
        matches!(failure, Some(OramError::StashOverflow)),
        "{failure:?}"
    );
    assert!(matches!(oram.access(0, Op::Read), Err(OramError::Poisoned)));
}

/// The overflow check and poisoning live in the shared engine, so one scheme exercises them. Path ORAM is the one
/// that can be driven to overflow: Circuit ORAM's two evictions per access keep its stash at one block or fewer at
/// every valid bucket size here, so no valid config overflows it.
#[test]
fn a_tiny_stash_overflows_and_poisons_the_store() {
    a_tiny_stash_overflows_and_poisons::<PathEviction>();
}

#[test]
fn circuit_oram_keeps_a_near_empty_stash_where_path_oram_overflows() {
    let params = OramParams {
        num_blocks: 64,
        block_size: BLOCK,
        bucket_size: 2,
        stash_capacity: 1,
    };
    let mut oram = Oram::<CircuitEviction, _>::seeded(
        OramConfig::new(params).unwrap(),
        |b, r| Ok(MemStorage::new(b, r)),
        9,
    )
    .unwrap();
    let mut rng = StdRng::seed_from_u64(4);
    for _ in 0..5000 {
        let id = rng.random_range(0..64);
        let _ = oram.access(id, Op::Write(block(id))).unwrap();
    }
    assert!(oram.metrics().max_stash <= 1);
}

const RECURSIVE_BLOCKS: u64 = 8192;

fn recursive_store_matches_a_model<E: Eviction>() {
    let config = config::<E>(RECURSIVE_BLOCKS);
    assert!(
        !config.linear_position_map(),
        "8192 blocks should use the recursive position map"
    );
    let mut oram = Oram::<E, _>::seeded(config, |b, r| Ok(MemStorage::new(b, r)), 21).unwrap();
    let mut model: HashMap<u64, Vec<u8>> = HashMap::new();
    let mut rng = StdRng::seed_from_u64(2);
    for step in 0..1500u64 {
        let id = if step % 3 == 0 {
            rng.random_range(0..64)
        } else {
            rng.random_range(0..RECURSIVE_BLOCKS)
        };
        let expected = model.get(&id).cloned().unwrap_or_else(|| vec![0; BLOCK]);
        let got = if rng.random_bool(0.5) {
            model.insert(id, block(step));
            oram.access(id, Op::Write(block(step))).unwrap()
        } else {
            oram.access(id, Op::Read).unwrap()
        };
        assert_eq!(got, expected, "step {step}, id {id}");
    }
    assert_no_block_held_twice(&mut oram);
}

#[test]
fn recursive_position_maps_match_a_model_in_both_schemes() {
    recursive_store_matches_a_model::<PathEviction>();
    recursive_store_matches_a_model::<CircuitEviction>();
}

fn first_accesses_read_uniform_paths<E: Eviction>() {
    let (mut oram, log) = traced::<E>(RECURSIVE_BLOCKS, 13);
    let depth = config::<E>(RECURSIVE_BLOCKS).depth();
    for id in 0..4096 {
        let _ = oram.access(id, Op::Read).unwrap();
    }
    let bins = 64usize;
    let mut counts = vec![0u64; bins];
    for access in path_leaves::<E>(&log.take(), depth) {
        counts[(access[0] >> (depth - 6)) as usize] += 1;
    }
    assert!(
        chi_square(&counts) < chi_square_bound((bins - 1) as f64),
        "first accesses are not uniform: {counts:?}"
    );
}

#[test]
fn first_accesses_through_a_recursive_map_read_uniform_paths() {
    first_accesses_read_uniform_paths::<PathEviction>();
    first_accesses_read_uniform_paths::<CircuitEviction>();
}

#[cfg(feature = "trace")]
fn recursive_in_vm_trace_is_identical<E: Eviction>() {
    let mut traces = Vec::new();
    for (seed, ids) in [(1, [0u64, 0, 0, 0]), (2, [8191, 3, 4096, 3])] {
        let (mut oram, _) = traced::<E>(RECURSIVE_BLOCKS, seed);
        let _ = oram::oblivious::take_trace();
        for (i, id) in ids.into_iter().enumerate() {
            let op = if (i + seed as usize).is_multiple_of(2) {
                Op::Read
            } else {
                Op::Write(block(id))
            };
            let _ = oram.access(id, op).unwrap();
        }
        traces.push(oram::oblivious::take_trace());
    }
    assert_eq!(
        traces[0], traces[1],
        "the recursive in-VM access pattern depends on the data"
    );
}

#[cfg(feature = "trace")]
#[test]
fn recursive_in_vm_traces_are_identical_for_both_schemes() {
    recursive_in_vm_trace_is_identical::<PathEviction>();
    recursive_in_vm_trace_is_identical::<CircuitEviction>();
}

#[test]
fn both_schemes_reject_buckets_with_fewer_than_two_slots() {
    let params = OramParams {
        num_blocks: 16,
        block_size: BLOCK,
        bucket_size: 1,
        stash_capacity: 8,
    };
    let config = OramConfig::new(params).unwrap();
    let path = Oram::<PathEviction, _>::seeded(config, |b, r| Ok(MemStorage::new(b, r)), 1);
    let circuit = Oram::<CircuitEviction, _>::seeded(config, |b, r| Ok(MemStorage::new(b, r)), 1);
    assert!(matches!(path, Err(OramError::Config(_))));
    assert!(matches!(circuit, Err(OramError::Config(_))));
}
