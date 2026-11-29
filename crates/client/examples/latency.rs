//! Verifies a server once, then times sequential queries in that session.
//! Usage: `cargo run --release -p client --example latency -- URL ROOT_DER IMAGE_DIGEST HWMODEL BLOCK_SIZE QUERIES`

use std::time::{Duration, Instant};

use attest::{GOOGLE_ISSUER, Policy};
use client::Session;
use oram::Op;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [url, root, digest, hardware, block_size, queries] = args.as_slice() else {
        return Err("usage: URL ROOT_DER IMAGE_DIGEST HWMODEL BLOCK_SIZE QUERIES".into());
    };
    let block_size: usize = block_size.parse()?;
    let policy = Policy {
        root_der: std::fs::read(root)?,
        issuer: GOOGLE_ISSUER.to_owned(),
        audience: "oblivtee-client".to_owned(),
        hardware: vec![hardware.clone()],
        image_digests: vec![digest.clone()],
        require_stable: true,
        clock_skew: Duration::from_secs(60),
    };
    let start = Instant::now();
    let session = Session::connect(url, &policy, block_size)?;
    println!(
        "connect+verify: {:.1} ms",
        start.elapsed().as_secs_f64() * 1e3
    );
    let mut times = Vec::new();
    for i in 0..queries.parse::<u64>()? {
        let op = if i % 2 == 0 {
            Op::Read
        } else {
            Op::Write(vec![1; block_size])
        };
        let start = Instant::now();
        let _ = session.access(i % 1000, &op)?;
        times.push(start.elapsed().as_secs_f64() * 1e3);
    }
    times.sort_by(f64::total_cmp);
    let pick = |percent: usize| times[(times.len() - 1) * percent / 100];
    println!(
        "queries: {}  p50 {:.1} ms  p90 {:.1} ms  p99 {:.1} ms",
        times.len(),
        pick(50),
        pick(90),
        pick(99)
    );
    Ok(())
}
