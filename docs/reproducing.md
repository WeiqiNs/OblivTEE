# Testing, reproducing and verifying builds

## What is tested

The `oram` tests run against both schemes through one generic suite: correctness against a model, no block held
twice, uniform and independent access paths (also when one record is queried repeatedly), **identical in-VM memory
traces** for different workloads, tamper and rollback detection, and overflow. The attestation tests refuse forged,
tampered, expired and replayed tokens, untrusted chains and every policy claim, and accept the real TDX token; the
end-to-end tests run hostile servers and check that no query ever reaches them.

## Reproducing the results

```sh
cargo test --workspace --all-features            # every test, including in-VM traces and the simulated attester
cargo build --release -p bench
./target/release/oblivtee-bench attack --blocks 1024 --queries 20000 --seeds 1,2,3 --out results/attack.json
./target/release/oblivtee-bench latency --log-sizes 10,12,14,16,18,20 --block-sizes 64,1024,4096 \
    --accesses 1000 --storage file --out results/latency.json
./target/release/oblivtee-bench latency --log-sizes 14,16,18,20 --block-sizes 64,1024,4096 \
    --accesses 1000 --storage file --linear-position-map --stores path-oram,circuit-oram \
    --out results/latency-linear.json
uv run --with altair --with vl-convert-python python scripts/plots.py results --out figures
scripts/check-reproducible.sh                    # two clean image builds, same digest (SOURCE_DATE_EPOCH=0, as released)
```

Latency is the mean of 1,000 timed accesses after 1,000 warm-up accesses, file-backed storage, on an AMD Ryzen 7
9800X3D. Per-size numbers, the position-map crossover and a time breakdown are in
[`architecture.md`](architecture.md#measurements).

| records | block | Path ORAM | Circuit ORAM | encrypted baseline |
|---|---|---|---|---|
| 1,024 | 64 B | 103 µs | 48 µs | 1.2 µs |
| 1,024 | 4 KiB | 899 µs | 360 µs | 3.7 µs |
| 1,048,576 | 64 B | 438 µs | 183 µs | 1.5 µs |
| 1,048,576 | 4 KiB | 1.96 ms | 959 µs | 23 µs (a 4 GiB file: page-cache bound, 15 to 23 µs across runs) |

## Verifiable builds

For the v0.1.0 tag, two clean builds on a workstation and one on GitHub's runner produced the same linux/amd64 digest,
`sha256:66b763ec...` (each later commit that changes the server has its own digest). The tag-triggered [release
workflow](../.github/workflows/release.yml) checks that, pushes the image, signs it keylessly with Sigstore and records
SLSA build provenance in Rekor. `scripts/policy-from-sigstore.sh v0.1.0` verifies that provenance came from this
repository's release workflow on a tag, and prints the digest the TDX attestation names, for the client's policy.

## The run on Intel TDX

The released image ran in a TDX confidential VM in Google Cloud Confidential Space. The client checked Google's token
against Google's pinned root: TDX, the production image, an up-to-date TDX TCB and the exact reproducible image digest.
It then wrote and read records over HPKE. Policies naming another image, AMD SEV or a test root were refused, and the
recorded token is a test fixture. From the client, about 51 ms away:

| step | time |
|---|---|
| fetch a fresh token and verify it (Google issues it on demand) | 0.77 s |
| one verified query, steady state (measured with a new TCP connection per query; the client now reuses connections) | 107 ms p50, 111 ms p99 |

The store's own work at this size is well under a millisecond, so a query costs about two network round trips. More
in [`attestation.md`](attestation.md#confirmed-on-real-hardware-2026-11-29).
