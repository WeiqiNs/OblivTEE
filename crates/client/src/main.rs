//! `oblivtee-client`: verify a server's attestation, then read or write one record.

use std::path::PathBuf;
use std::time::Duration;

use attest::{GOOGLE_ISSUER, Policy};
use clap::{Parser, Subcommand};
use client::Session;
use oram::Op;

#[derive(Parser)]
#[command(
    name = "oblivtee-client",
    about = "Query an OblivTEE server after verifying its attestation"
)]
struct Cli {
    /// The server's base URL.
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    url: String,
    /// The pinned root certificate (DER).
    #[arg(long, default_value = "target/simulated-root.der")]
    root: PathBuf,
    /// An accepted image digest (repeatable).
    #[arg(long = "image-digest", required = true)]
    image_digests: Vec<String>,
    /// An accepted hardware model (repeatable).
    #[arg(long = "hardware", default_value = "GCP_INTEL_TDX")]
    hardware: Vec<String>,
    /// The audience to require.
    #[arg(long, default_value = "oblivtee-client")]
    audience: String,
    /// Bytes per record (must match the server).
    #[arg(long, default_value_t = 256)]
    block_size: usize,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read a record and print it as text, up to its first zero byte.
    Read {
        /// The record id.
        id: u64,
    },
    /// Write a record from a UTF-8 string, zero-padded to the block size.
    Write {
        /// The record id.
        id: u64,
        /// The contents.
        text: String,
    },
}

fn run(cli: Cli) -> Result<(), String> {
    let policy = Policy {
        root_der: std::fs::read(&cli.root)
            .map_err(|e| format!("reading {}: {e}", cli.root.display()))?,
        issuer: GOOGLE_ISSUER.to_owned(),
        audience: cli.audience,
        hardware: cli.hardware,
        image_digests: cli.image_digests,
        require_stable: true,
        clock_skew: Duration::from_secs(60),
    };
    let session = Session::connect(&cli.url, &policy, cli.block_size).map_err(|e| e.to_string())?;
    let claims = &session.claims().claims;
    eprintln!(
        "verified: {} on {}",
        claims.submods.container.image_digest, claims.hwmodel
    );
    let (id, op) = match cli.command {
        Command::Read { id } => (id, Op::Read),
        Command::Write { id, text } => {
            let mut block = text.into_bytes();
            if block.len() > cli.block_size {
                return Err(format!(
                    "the text is longer than the {}-byte block",
                    cli.block_size
                ));
            }
            block.resize(cli.block_size, 0);
            (id, Op::Write(block))
        }
    };
    let previous = session.access(id, &op).map_err(|e| e.to_string())?;
    println!(
        "{}",
        String::from_utf8_lossy(previous.split(|&b| b == 0).next().unwrap_or_default())
    );
    Ok(())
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
