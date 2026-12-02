# OblivTEE

[![CI](https://github.com/WeiqiNs/OblivTEE/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WeiqiNs/OblivTEE/actions/workflows/ci.yml)
[![Release](https://github.com/WeiqiNs/OblivTEE/actions/workflows/release.yml/badge.svg)](https://github.com/WeiqiNs/OblivTEE/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

A record store whose host learns neither what is stored nor which record each query touches. Records live in a
**doubly oblivious ORAM** (Path ORAM and Circuit ORAM, measured head to head) inside an **attested confidential VM**;
it has run, verified end to end, on **Intel TDX in Google Cloud Confidential Space**.

Encryption hides contents and a confidential VM hides memory contents, but neither hides the **access pattern**: the
cloud host still sees which disk rows and memory pages each query touches, and that is enough to recover the queries.
ORAM hides the pattern on disk; making the ORAM's own bookkeeping oblivious hides it in the VM's memory too.

- **The attack:** from the storage trace alone, a host identifies 100% of queries against encrypted records, 44.8%
  with a secret permutation, and 0.12% against either ORAM (chance is 0.10%).
- **Real hardware:** the client verified Google's attestation token from an Intel TDX VM (hardware, debug state, TDX
  firmware level, exact image digest) before sending a query, then queried over end-to-end encryption.
- **Verifiable builds:** the server image builds bit for bit reproducibly, and its provenance is signed and logged
  with Sigstore, so the attested digest traces back to a tagged commit.

```mermaid
flowchart LR
    A[tagged source] --> B[reproducible build]
    B --> C[Sigstore-logged provenance]
    C --> D[image digest]
    D --> E[TDX attestation by Google]
    E --> F[client policy check]
    F --> G[HPKE query to the attested key]
    G --> H[doubly oblivious ORAM]
```

**Status: research prototype.** Not independently audited. Resistance to side channels below page granularity
(cache lines, timing) is a mitigation, not a guarantee; see [`THREAT_MODEL.md`](THREAT_MODEL.md).

## What the host learns from the storage trace

![Queries identified from the storage trace](figures/attack.png)

A host watches the rows touched while 20,000 queries run against 1,024 records. Queries follow a Zipf distribution
whose popularity order the attacker knows. Mean of three seeds:

| store | queries the host identifies |
|---|---|
| encrypted records at fixed rows | **100%** (the row is the record) |
| encrypted records at a secret random permutation | **44.8%** (41.2 to 48.4%), by matching row frequency to popularity |
| doubly oblivious ORAM (Path or Circuit) | **0.12%**, against 0.10% for a uniform guess and 13.3% for always guessing the most popular record |

The attacker reads each query's access-path leaf, which comes from the position-map remap the two schemes share, so
Path and Circuit ORAM give the same number by construction; this attack tests the remap, not the evictions (those
are covered by the in-VM trace tests).

## Cost

![Latency per access](figures/latency.png)

Per access, file-backed storage, mean of 1,000 timed accesses after 1,000 warm-up accesses, on an AMD Ryzen 7
9800X3D. The baseline writes every record once before timing, so each read decrypts:

| records | block | Path ORAM | Circuit ORAM | encrypted baseline |
|---|---|---|---|---|
| 1,024 | 64 B | 103 µs | 48 µs | 1.2 µs |
| 1,024 | 4 KiB | 899 µs | 360 µs | 3.7 µs |
| 1,048,576 | 64 B | 438 µs | 183 µs | 1.5 µs |
| 1,048,576 | 4 KiB | 1.96 ms | 959 µs | 23 µs (a 4 GiB file: page-cache bound, 15 to 23 µs across runs) |

- **Circuit ORAM is 1.7 to 2.6 times as fast as Path ORAM at every size**, though it touches three paths per access to
  Path ORAM's one: its eviction moves at most one block per level, while Path ORAM's doubly oblivious eviction needs
  three oblivious sorts.
- **The position map is recursive above 4,096 records**, which makes a million-record access up to 8× faster than a
  linear scan. Details, the crossover and a time breakdown are in
  [`docs/architecture.md`](docs/architecture.md#measurements).

## On real hardware: Intel TDX in Google Cloud Confidential Space

The released image ran in a TDX confidential VM. The client checked Google's token against Google's pinned root:
TDX, the production image, an up-to-date TDX TCB and the exact reproducible image digest. It then wrote and read
records over HPKE. Policies naming another image, AMD SEV or a test root were refused, and the recorded token is a
test fixture. From the client, about 51 ms away:

| step | time |
|---|---|
| fetch a fresh token and verify it (Google issues it on demand) | 0.77 s |
| one verified query, steady state (measured with a new TCP connection per query; the client now reuses connections) | 107 ms p50, 111 ms p99 |

The store's own work at this size is well under a millisecond, so a query costs about two network round trips.

## Verifiable builds

For the v0.1.0 tag, two clean builds on a workstation and one on GitHub's runner produced the same linux/amd64 digest,
`sha256:66b763ec...` (each later commit that changes the server has its own digest). The tag-triggered [release
workflow](.github/workflows/release.yml) checks that, pushes the image, signs it keylessly with Sigstore and records
SLSA build provenance in Rekor. `scripts/policy-from-sigstore.sh v0.1.0` verifies that provenance came from this
repository's release workflow on a tag, and prints the digest the TDX attestation names, for the client's policy.

## Design

- **`oram`:** one access engine and two eviction schemes; the stash, position map and eviction touch memory in a fixed
  pattern through an index-free `Secret` array, and buckets are sealed with AES-256-GCM under (bucket, version)
  nonces that also detect rollback ([`docs/architecture.md`](docs/architecture.md)).
- **`attest`:** verifies Confidential Space PKI tokens offline against a pinned root; a simulated attester issues
  tokens in the same format for local runs ([`docs/attestation.md`](docs/attestation.md)).
- **`protocol`, `server`, `client`:** the client verifies the token, which binds its fresh nonce and the server's HPKE
  key, before sending anything; queries and replies are fixed-size, so reads look like writes.
- **`bench`:** the baselines, the access-pattern attack and the benchmarks.

## What is tested

The `oram` tests run against both schemes through one generic suite: correctness against a model, no block held
twice, uniform and independent access paths (also when one record is queried repeatedly), **identical in-VM memory
traces** for different workloads, tamper and rollback detection, and overflow. The attestation tests refuse forged,
tampered, expired and replayed tokens, untrusted chains and every policy claim, and accept the real TDX token; the
end-to-end tests run hostile servers and check that no query ever reaches them.

## Usage

```rust
use oram::{CircuitOram, Op, OramError};

fn main() -> Result<(), OramError> {
    let mut store = CircuitOram::in_memory(1024, 64)?;
    store.access(7, Op::Write(vec![1; 64]))?;
    assert_eq!(store.access(7, Op::Read)?, vec![1; 64]);
    Ok(())
}
```

Server and client, locally with the simulated attester:

```sh
cargo run --release -p server -- --listen 127.0.0.1:8080 --blocks 1024 --block-size 64
cargo run --release -p client -- --image-digest sha256:0000000000000000000000000000000000000000000000000000000000000000 \
    --block-size 64 write 42 "hello"
```

## Reproducing

```sh
cargo test --workspace --all-features            # every test, including in-VM traces and the simulated attester
cargo build --release -p bench
./target/release/oblivtee-bench attack --blocks 1024 --queries 20000 --seeds 1,2,3 --out results/attack.json
./target/release/oblivtee-bench latency --log-sizes 10,12,14,16,18,20 --block-sizes 64,1024,4096 \
    --accesses 1000 --storage file --out results/latency.json
./target/release/oblivtee-bench latency --log-sizes 14,16,18,20 --block-sizes 64,1024,4096 \
    --accesses 1000 --storage file --linear-position-map --stores path-oram,circuit-oram \
    --out results/latency-linear.json
uv run --with matplotlib python scripts/plots.py results --out figures
scripts/check-reproducible.sh                    # two clean image builds, same digest (SOURCE_DATE_EPOCH=0, as released)
```

## Known limitations

- **No client authentication.** Anyone who can reach the server, the host included, can fetch its public key and
  send valid queries. The store hides contents and access patterns from someone who watches the disk and the wire,
  not from someone who uses the API.
- **No replay protection.** The reply key is derived from the request alone and seals under a fixed nonce, so a
  replayed request makes the server reuse that key and nonce: the host can recover a later reply to it and roll the
  record back. A random reply nonce plus a cache of seen requests would close this.

## Next

Client authentication and replay protection (above), enclave latency against a non-confidential VM, AMD SEV-SNP if
Confidential Space supports it, and an oblivious map over string keys.

## Prior work

Path ORAM (Stefanov et al., CCS 2013); Circuit ORAM (Wang, Chan and Shi, CCS 2015); doubly oblivious ORAM in
enclaves: ZeroTrace (Sasy, Gorbunov and Fletcher, NDSS 2018) and Oblix (Mishra et al., S&P 2018); Signal's private
contact discovery. This project contributes an implementation, its tests and measurements, not a new scheme.
