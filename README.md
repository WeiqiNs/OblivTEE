# OblivTEE

[![CI](https://github.com/WeiqiNs/OblivTEE/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WeiqiNs/OblivTEE/actions/workflows/ci.yml)
[![Release](https://github.com/WeiqiNs/OblivTEE/actions/workflows/release.yml/badge.svg)](https://github.com/WeiqiNs/OblivTEE/actions/workflows/release.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**A record store whose host learns neither what is stored nor which record each query touches.**

Encryption hides contents and a confidential VM hides memory, but the host still sees which disk rows and memory pages
each query touches, enough to recover the queries. OblivTEE keeps records in a **doubly oblivious ORAM** (Path ORAM
and Circuit ORAM) inside an **attested Intel TDX confidential VM**, so the access pattern gives nothing away either.

```mermaid
flowchart LR
    client(["Client"])
    subgraph vm ["Confidential VM (Intel TDX)"]
        server["Server"] --> oram["Doubly oblivious ORAM"]
    end
    disk[("Untrusted storage")]
    client -- "verify attestation,<br/>then encrypted queries" --> server
    oram -- "sealed buckets,<br/>a random path per access" --> disk
```

- **It stops the attack.** From the storage trace, a host identifies every query against encrypted records, 45%
  against a secret permutation, and 0.12% against ORAM; random guessing gets 0.10%.
- **It runs on real hardware.** The client verifies Google's TDX attestation (hardware, firmware level, exact image
  digest) before it sends a query.
- **Its builds are verifiable.** The server image builds bit for bit reproducibly, and its Sigstore-logged provenance
  ties the attested digest to a tagged commit.

> [!NOTE]
> Research prototype, not independently audited. Side channels finer than a memory page (cache lines, timing) are
> mitigated, not ruled out; see [`THREAT_MODEL.md`](THREAT_MODEL.md).

## What the host learns

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="figures/attack-dark.svg">
  <img alt="Queries the host identifies: 100% for encrypted fixed rows, 44.8% for a secret permutation, 0.12% for ORAM" src="figures/attack.svg">
</picture>

20,000 Zipf-distributed queries over 1,024 records; mean of three seeds. The attacker knows the popularity order, so
always naming the top record scores 13% without a trace. Both schemes take the path leaf it reads from the same
position map, so they score the same; the in-VM trace tests cover the evictions.

## What it costs

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="figures/latency-dark.svg">
  <img alt="Time per access against store size for Path ORAM, Circuit ORAM and an encrypted baseline" src="figures/latency.svg">
</picture>

Circuit ORAM takes 48 µs to 0.96 ms per access and is 1.7 to 2.6 times as fast as Path ORAM at every size. On the TDX
VM a verified query costs 107 ms at the median, about two round trips to a client 51 ms away. Full numbers:
[`docs/reproducing.md`](docs/reproducing.md).

## Quick start

```rust
use oram::{CircuitOram, Op, OramError};

fn main() -> Result<(), OramError> {
    let mut store = CircuitOram::in_memory(1024, 64)?;
    store.access(7, Op::Write(vec![1; 64]))?;
    assert_eq!(store.access(7, Op::Read)?, vec![1; 64]);
    Ok(())
}
```

A server (sealed buckets in memory) and client, with the simulated attester:

```sh
cargo run --release -p server -- --listen 127.0.0.1:8080 --blocks 1024 --block-size 64
cargo run --release -p client -- --image-digest sha256:0000000000000000000000000000000000000000000000000000000000000000 \
    --block-size 64 write 42 "hello"
```

## Crates

| crate | role |
|---|---|
| `oram` | Path and Circuit ORAM over one access engine; stash, position map and eviction touch memory in a fixed pattern |
| `attest` | verifies Confidential Space tokens offline against a pinned root; simulates them for local runs |
| `protocol`, `server`, `client` | attested HPKE channel with fixed-size queries, so reads look like writes |
| `bench` | baselines, the access-pattern attack and the benchmarks |

Further reading: [architecture](docs/architecture.md), [attestation](docs/attestation.md),
[threat model](THREAT_MODEL.md), [tests, benchmarks and builds](docs/reproducing.md).

## Known limitations

- **No client authentication.** Anyone who can reach the server, the host included, can send valid queries. The store
  hides contents and access patterns from someone who watches the disk and the wire, not from someone who uses the API.
- **No replay protection.** A replayed request makes the server reuse its reply key and nonce, so the host can recover
  a later reply and roll the record back. A random reply nonce plus a cache of seen requests would close this.

## Prior work

Path ORAM (Stefanov et al., CCS 2013); Circuit ORAM (Wang, Chan and Shi, CCS 2015); doubly oblivious ORAM in
enclaves: ZeroTrace (Sasy, Gorbunov and Fletcher, NDSS 2018) and Oblix (Mishra et al., S&P 2018); Signal's private
contact discovery. This project contributes an implementation, its tests and measurements, not a new scheme.
