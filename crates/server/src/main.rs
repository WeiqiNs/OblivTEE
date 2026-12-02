//! `oblivtee-server`: serves an oblivious store. With `--attester confidential-space` it fetches tokens from the
//! Confidential Space launcher; with the simulated attester it writes that attester's test root where a local client
//! can pin it.

use std::path::PathBuf;
use std::sync::Arc;

use attest::{Attester, ConfidentialSpace, Simulated};
use clap::{Parser, ValueEnum};
use oram::{CircuitEviction, Eviction, MemStorage, Oram, OramConfig, PathEviction, RecordStore};
use server::{AppState, router};

#[derive(Clone, Copy, ValueEnum)]
enum AttesterKind {
    /// Tokens from a local test root: proves nothing about hardware.
    Simulated,
    /// Tokens from the Confidential Space launcher (only inside a Confidential Space VM).
    ConfidentialSpace,
}

#[derive(Clone, Copy, ValueEnum)]
enum Scheme {
    Path,
    Circuit,
}

#[derive(Parser)]
#[command(
    name = "oblivtee-server",
    about = "An oblivious record store behind attestation and HPKE"
)]
struct Cli {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    /// The ORAM scheme.
    #[arg(long, value_enum, default_value_t = Scheme::Circuit)]
    scheme: Scheme,
    /// Records in the store.
    #[arg(long, default_value_t = 1 << 16)]
    blocks: u64,
    /// Bytes per record.
    #[arg(long, default_value_t = 256)]
    block_size: usize,
    /// Where attestation tokens come from.
    #[arg(long, value_enum, default_value_t = AttesterKind::Simulated)]
    attester: AttesterKind,
    /// The audience tokens are issued for.
    #[arg(long, default_value = "oblivtee-client")]
    audience: String,
    /// The image digest the simulated attester claims.
    #[arg(
        long,
        default_value = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
    )]
    image_digest: String,
    /// Where to write the simulated attester's root certificate (DER) for local clients to pin.
    #[arg(long, default_value = "target/simulated-root.der")]
    write_test_root: PathBuf,
}

fn store<E: Eviction + Send + 'static>(
    blocks: u64,
    block_size: usize,
) -> Result<Box<dyn RecordStore + Send>, String> {
    let config = OramConfig::new(E::params(blocks, block_size)).map_err(|e| e.to_string())?;
    let oram = Oram::<E, _>::new(config, |b, r| Ok(MemStorage::new(b, r)), rand::make_rng())
        .map_err(|e| e.to_string())?;
    Ok(Box::new(oram))
}

async fn run(cli: Cli) -> Result<(), String> {
    let store = match cli.scheme {
        Scheme::Path => store::<PathEviction>(cli.blocks, cli.block_size)?,
        Scheme::Circuit => store::<CircuitEviction>(cli.blocks, cli.block_size)?,
    };
    let attester: Box<dyn Attester + Send + Sync> = match cli.attester {
        AttesterKind::ConfidentialSpace => {
            eprintln!("attestation: Confidential Space launcher");
            Box::new(ConfidentialSpace::default())
        }
        AttesterKind::Simulated => {
            let simulated =
                Simulated::new(&cli.image_digest, "GCP_INTEL_TDX").map_err(|e| e.to_string())?;
            if let Some(parent) = cli.write_test_root.parent() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            std::fs::write(&cli.write_test_root, simulated.root_der())
                .map_err(|e| e.to_string())?;
            eprintln!(
                "SIMULATED attestation: proves nothing about hardware. Test root written to {}",
                cli.write_test_root.display()
            );
            Box::new(simulated)
        }
    };
    let state = Arc::new(AppState::new(
        store,
        cli.block_size,
        attester,
        &cli.audience,
    ));
    let listener = tokio::net::TcpListener::bind(&cli.listen)
        .await
        .map_err(|e| e.to_string())?;
    eprintln!("listening on {}", cli.listen);
    axum::serve(listener, router(state))
        .await
        .map_err(|e| e.to_string())
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    match run(Cli::parse()).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
