//! `oblivtee-bench`: the attack experiment and the latency benchmarks, each writing JSON for `scripts/plots.py`.
#![expect(
    clippy::cast_precision_loss,
    reason = "per-access averages over counts far below 2^52"
)]

use std::path::PathBuf;
use std::time::Duration;

use anyhow_free::Context;
use bench::baseline::{EncryptedStore, Layout};
use bench::{StoreKind, attack};
use clap::{Parser, Subcommand, ValueEnum};
use oram::{
    CircuitEviction, Eviction, FileStorage, MemStorage, Op, Oram, OramConfig, PathEviction,
    RecordStore, Storage,
};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use serde::Serialize;

/// Minimal error context for a binary without extra dependencies.
mod anyhow_free {
    pub trait Context<T> {
        fn context(self, what: &str) -> Result<T, String>;
    }

    impl<T, E: std::fmt::Display> Context<T> for Result<T, E> {
        fn context(self, what: &str) -> Result<T, String> {
            self.map_err(|e| format!("{what}: {e}"))
        }
    }
}

#[derive(Parser)]
#[command(
    name = "oblivtee-bench",
    about = "OblivTEE attack experiment and benchmarks"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Attack every store's host trace under a Zipf workload.
    Attack {
        /// Records per store.
        #[arg(long, default_value_t = 1024)]
        blocks: u64,
        /// Queries observed.
        #[arg(long, default_value_t = 20_000)]
        queries: u64,
        /// Zipf exponent of the workload.
        #[arg(long, default_value_t = 1.0)]
        zipf: f64,
        /// Seeds (one run per seed).
        #[arg(long, value_delimiter = ',', default_value = "1,2,3")]
        seeds: Vec<u64>,
        /// Output JSON file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Time accesses for every store across store sizes and block sizes.
    Latency {
        /// log2 of the record counts.
        #[arg(long, value_delimiter = ',', default_value = "10,12,14,16")]
        log_sizes: Vec<u32>,
        /// Block sizes in bytes.
        #[arg(long, value_delimiter = ',', default_value = "64,1024,4096")]
        block_sizes: Vec<usize>,
        /// Timed accesses per configuration (after as many warm-up accesses).
        #[arg(long, default_value_t = 500)]
        accesses: u64,
        /// Where rows live.
        #[arg(long, value_enum, default_value_t = Backend::File)]
        storage: Backend,
        /// Directory for file storage; each run uses, then removes, its own fresh subdirectory.
        #[arg(long, default_value = "target/bench-storage")]
        dir: PathBuf,
        /// Force the linear position map at every size (default: recursive above 4096 records).
        #[arg(long)]
        linear_position_map: bool,
        /// Only these stores (default: all).
        #[arg(long, value_enum, value_delimiter = ',')]
        stores: Vec<StoreKind>,
        /// Output JSON file.
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum Backend {
    Memory,
    File,
}

#[derive(Serialize)]
struct LatencyResult {
    store: StoreKind,
    position_map: &'static str,
    num_blocks: u64,
    block_size: usize,
    accesses: u64,
    mean_us: f64,
    storage_us: f64,
    in_vm_us: f64,
    bytes_per_access: f64,
    max_stash: usize,
}

fn per_access(total: Duration, accesses: u64) -> f64 {
    total.as_secs_f64() * 1e6 / accesses as f64
}

fn build_oram<E: Eviction + 'static, S: Storage + 'static>(
    num_blocks: u64,
    block_size: usize,
    linear_position_map: bool,
    make: impl FnOnce(u64, usize) -> std::io::Result<S>,
) -> Result<Box<dyn RecordStore>, String> {
    let mut config = OramConfig::new(E::params(num_blocks, block_size)).context("config")?;
    if linear_position_map {
        config = config.with_linear_position_map();
    }
    Ok(Box::new(
        Oram::<E, S>::seeded(config, make, 7).context("building the ORAM")?,
    ))
}

fn build<S: Storage + 'static>(
    kind: StoreKind,
    num_blocks: u64,
    block_size: usize,
    linear_position_map: bool,
    make: impl FnOnce(u64, usize) -> std::io::Result<S>,
) -> Result<Box<dyn RecordStore>, String> {
    match kind {
        StoreKind::Encrypted | StoreKind::Permuted => {
            let layout = if kind == StoreKind::Encrypted {
                Layout::Identity
            } else {
                Layout::Permuted
            };
            Ok(Box::new(
                EncryptedStore::new(layout, num_blocks, block_size, make, 7)
                    .context("building the baseline")?,
            ))
        }
        StoreKind::PathOram => {
            build_oram::<PathEviction, S>(num_blocks, block_size, linear_position_map, make)
        }
        StoreKind::CircuitOram => {
            build_oram::<CircuitEviction, S>(num_blocks, block_size, linear_position_map, make)
        }
    }
}

fn time_store(
    mut store: Box<dyn RecordStore>,
    kind: StoreKind,
    position_map: &'static str,
    block_size: usize,
    accesses: u64,
) -> Result<LatencyResult, String> {
    let num_blocks = store.num_blocks();
    if matches!(kind, StoreKind::Encrypted | StoreKind::Permuted) {
        // Write every record once so the baseline decrypts on every read, as it would in steady state; a row never
        // written is skipped without decryption, which would understate the baseline on large, fresh stores.
        for id in 0..num_blocks {
            let _ = store
                .access(id, Op::Write(vec![1; block_size]))
                .context("prefill")?;
        }
    }
    let mut rng = StdRng::seed_from_u64(11);
    let mut run = |store: &mut Box<dyn RecordStore>| -> Result<(), String> {
        for _ in 0..accesses {
            let id = rng.random_range(0..num_blocks);
            let op = if rng.random_bool(0.5) {
                Op::Read
            } else {
                Op::Write(vec![1; block_size])
            };
            let _ = store.access(id, op).context("access")?;
        }
        Ok(())
    };
    run(&mut store)?;
    let before = store.metrics();
    run(&mut store)?;
    let after = store.metrics();
    let total = after.total_time.saturating_sub(before.total_time);
    let storage = after.storage_time.saturating_sub(before.storage_time);
    let bytes =
        (after.bytes_read - before.bytes_read) + (after.bytes_written - before.bytes_written);
    Ok(LatencyResult {
        store: kind,
        position_map,
        num_blocks,
        block_size,
        accesses,
        mean_us: per_access(total, accesses),
        storage_us: per_access(storage, accesses),
        in_vm_us: per_access(total.saturating_sub(storage), accesses),
        bytes_per_access: bytes as f64 / accesses as f64,
        max_stash: after.max_stash,
    })
}

fn write_json(out: &PathBuf, value: &impl Serialize) -> Result<(), String> {
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).context("creating the output directory")?;
    }
    std::fs::write(
        out,
        serde_json::to_string_pretty(value).context("encoding JSON")?,
    )
    .context("writing the output")
}

fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Attack {
            blocks,
            queries,
            zipf,
            seeds,
            out,
        } => {
            let mut results = Vec::new();
            for seed in seeds {
                for kind in StoreKind::ALL {
                    let result = attack(kind, blocks, queries, zipf, seed).context("attack")?;
                    eprintln!("{kind:?} seed {seed}: accuracy {:.4}", result.accuracy);
                    results.push(result);
                }
            }
            write_json(&out, &results)
        }
        Command::Latency {
            log_sizes,
            block_sizes,
            accesses,
            storage,
            dir,
            linear_position_map,
            stores,
            out,
        } => {
            let dir = dir.join(format!("run-{}", std::process::id()));
            std::fs::create_dir_all(&dir).context("creating the storage directory")?;
            let mut results = Vec::new();
            for &log_size in &log_sizes {
                for &block_size in &block_sizes {
                    for kind in StoreKind::ALL {
                        if !stores.is_empty() && !stores.contains(&kind) {
                            continue;
                        }
                        let num_blocks = 1u64 << log_size;
                        let store = match storage {
                            Backend::Memory => {
                                build(kind, num_blocks, block_size, linear_position_map, |b, r| {
                                    Ok(MemStorage::new(b, r))
                                })?
                            }
                            Backend::File => {
                                let path =
                                    dir.join(format!("{kind:?}-{log_size}-{block_size}.rows"));
                                build(kind, num_blocks, block_size, linear_position_map, |b, r| {
                                    FileStorage::create(&path, b, r)
                                })?
                            }
                        };
                        let position_map =
                            if matches!(kind, StoreKind::Encrypted | StoreKind::Permuted) {
                                "none"
                            } else if linear_position_map
                                || num_blocks <= oram::config::LINEAR_POSITION_MAP_MAX
                            {
                                "linear"
                            } else {
                                "recursive"
                            };
                        let result = time_store(store, kind, position_map, block_size, accesses)?;
                        eprintln!(
                            "{kind:?} 2^{log_size} x {block_size} B: {:.1} us/access ({:.1} storage, max stash {})",
                            result.mean_us, result.storage_us, result.max_stash
                        );
                        results.push(result);
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&dir);
            write_json(&out, &results)
        }
    }
}

fn main() -> std::process::ExitCode {
    match run(Cli::parse()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
