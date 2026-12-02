# OblivTEE

A record store whose host learns neither what is stored nor which record each query touches. Records live in a
**doubly oblivious ORAM** (Path ORAM and Circuit ORAM, measured head to head) inside an **attested confidential VM**;
it has run, verified end to end, on **Intel TDX in Google Cloud Confidential Space**.

Encryption hides contents, and a confidential VM hides memory contents, but neither hides the **access pattern**:
the cloud host still sees which rows of the VM's disk, and which pages of its memory, each query touches. Those
patterns are enough to recover queries. ORAM hides them on disk; making the ORAM's own bookkeeping oblivious hides
them in the VM's memory too.

## Result: what the host learns from the storage trace

![Queries identified from the storage trace](figures/attack.png)

A host watches the rows touched while 20,000 queries run against 1,024 records. Queries follow a Zipf distribution
(a few records are asked for far more than the rest) whose popularity order the attacker knows. Mean of three seeds:

| store | queries the host identifies |
|---|---|
| encrypted records at fixed rows | **100%** (the row is the record) |
| encrypted records at a secret random permutation | **44.8%** (41.2 to 48.4%), by matching row frequency to popularity |
| doubly oblivious Path ORAM | **0.12%** |
| doubly oblivious Circuit ORAM | **0.12%** |

Against both ORAMs the same attacker does no better than chance over 1,024 records, and far worse than ignoring
the trace and always guessing the most popular record (13.3%). Encryption, and even a secret permutation, do not
hide what is being looked up.

## Cost

![Latency per access](figures/latency.png)

Per access, file-backed storage, mean of 1,000 timed accesses after 1,000 warm-up accesses, on an AMD Ryzen 7
9800X3D (not yet inside a confidential VM):

| records | block | Path ORAM | Circuit ORAM | encrypted baseline |
|---|---|---|---|---|
| 1,024 | 64 B | 100 µs | 48 µs | 2.0 µs |
| 1,024 | 4 KiB | 820 µs | 417 µs | 3.8 µs |
| 1,048,576 | 64 B | 422 µs | 183 µs | 2.5 µs |
| 1,048,576 | 4 KiB | 1.77 ms | 1.08 ms | 4.4 µs |

- **Circuit ORAM is about twice as fast as Path ORAM at every size**, although it reads and writes three paths per
  access to Path ORAM's one. Its eviction moves at most one block per level and makes two cheap metadata passes;
  Path ORAM's doubly oblivious eviction needs three oblivious sorts over the stash, the path and one filler per slot.
- **Circuit ORAM's stash stays empty or nearly so** (peak 0 at the default 3 slots per bucket, peak 1 even at 2);
  Path ORAM's peaked at 3 to 10 with 4 slots per bucket.
- **The position map is recursive above 4,096 records.** Scanning a linear map on every access dominated at a
  million records (about 1.5 ms for either scheme); keeping it in a smaller ORAM of the same scheme, 64 leaves per
  block, cuts a million-record access with 64-byte blocks from 1,486 to 422 µs (Path ORAM, 3.5x) and from 1,497 to
  183 µs (Circuit ORAM, 8.2x). Below about 65,000 records the extra small ORAM accesses cost Path ORAM up to 1.5x;
  Circuit ORAM gains from about 16,000 records with 1 KiB blocks. Never-written map entries yield a fresh random leaf,
  so a record's first access reads a random path like every other (tested).
- Circuit ORAM moves about 2.3 times the bytes per access (three paths), which matters more once storage is a real
  cloud disk.

![Position map: linear vs recursive](figures/position_map.png)

![Where the time goes](figures/breakdown.png)

## What is tested

The `oram` crate's tests run against both schemes through one generic suite:
- **Correctness:** 1,500 random reads and writes against a hash-map model; no block is ever held twice.
- **Host trace:** access-path leaves are uniform (chi-square), consecutive leaves independent, even when one record
  is queried over and over; Circuit ORAM's eviction paths do not depend on the workload.
- **In-VM trace:** with the `trace` feature, every access to the position map, stash, working path and eviction
  arrays is recorded; two different workloads produce **identical** traces.
- **Integrity:** tampered, moved and replayed rows are rejected, and the store is poisoned afterwards.
- **Overflow:** a too-small stash is detected and poisons the store.

`THREAT_MODEL.md` states what is and is not protected (cache-line side channels, query timing and denial of service
are not). `docs/architecture.md` describes the design, modelled on
[OblivLib](https://github.com/WeiqiNs/OblivLib).

## Usage

```rust
use oram::{CircuitOram, Op};

let mut store = CircuitOram::in_memory(1024, 64)?;
store.access(7, Op::Write(vec![1; 64]))?;
assert_eq!(store.access(7, Op::Read)?, vec![1; 64]);
# Ok::<(), oram::OramError>(())
```

## Reproducing

```sh
cargo test --workspace                          # both schemes, host-trace tests
cargo test -p oram --features trace             # adds the in-VM trace tests
cargo build --release -p bench
./target/release/oblivtee-bench attack --blocks 1024 --queries 20000 --seeds 1,2,3 --out results/attack.json
./target/release/oblivtee-bench latency --log-sizes 10,12,14,16,18,20 --block-sizes 64,1024,4096 \
    --accesses 1000 --storage file --out results/latency.json
./target/release/oblivtee-bench latency --log-sizes 14,16,18,20 --block-sizes 64,1024,4096 --accesses 1000 \
    --storage file --linear-position-map --stores PathOram,CircuitOram --out results/latency-linear.json
uv run --with matplotlib python scripts/plots.py results --out figures
```

## Verify before you query (Phase 2)

A client never sends a query to a server it has not verified. `GET /attestation?nonce=...` returns the server's
HPKE public key and a Confidential Space attestation token (`docs/attestation.md`); the client checks the token's
certificate chain against a pinned root, its RS256 signature, the hardware, debug state, image digest and audience,
and that the token carries both its own fresh nonce and the hash of the presented key. Only then does it seal
fixed-size queries to that key (RFC 9180 HPKE: X25519, HKDF-SHA256, ChaCha20-Poly1305); replies come back sealed
under a key exported from the same context.

```sh
cargo run --release -p server -- --listen 127.0.0.1:8080 --blocks 1024 --block-size 64
cargo run --release -p client -- --image-digest sha256:0000000000000000000000000000000000000000000000000000000000000000 \
    --block-size 64 write 42 "hello"
```

Locally the server uses a **simulated attester**: tokens in exactly the Confidential Space format under a test root,
which proves nothing about hardware. Tests cover forged, tampered, expired and replayed tokens, untrusted and
malformed chains, each policy claim, and hostile servers that present a different key, replay a token or chain to
another root; in every refused case the tests check that no query reached the server.

## On real hardware: Intel TDX in Google Cloud Confidential Space

The released server image ran in an Intel TDX confidential VM. The client verified Google's real attestation token
against Google's pinned root, checked TDX, the production image, an up-to-date TDX TCB and the exact image digest,
then wrote and read records over HPKE; policies naming a different image, AMD SEV, or the test root were refused.
The recorded token is a test fixture. From the client, about 51 ms away:

| step | time |
|---|---|
| fetch a fresh token and verify it (Google issues the token on demand) | 0.77 s |
| one verified query, steady state (a new TCP connection per query) | 107 ms p50, 111 ms p99 |

The store's own work at this size is well under a millisecond, so queries cost about two network round trips; the
oblivious part is not the bottleneck at the network's edge.

## Verifiable builds (Phase 3)

The server image builds reproducibly: two clean builds on this machine and one on GitHub's runner produced the same
linux/amd64 digest, `sha256:66b763ec...`. The tag-triggered release workflow checks that, pushes the image, signs it
keylessly with Sigstore and records SLSA build provenance in Rekor. `scripts/policy-from-sigstore.sh v0.1.0` checks
the provenance came from this repository's release workflow on a tag and prints that digest, the one the TDX
attestation names, for the client's policy:

**source tag → reproducible build → Sigstore-logged provenance → image digest → TDX attestation → client policy.**

## Status and roadmap

Done: the doubly oblivious store with a recursive position map, the attack and benchmarks (Phase 1); attestation
verification and the HPKE server and client (Phase 2); reproducible, Sigstore-logged releases (Phase 3); a verified
run in an Intel TDX Confidential Space VM (Phase 4). Possible next steps: connection reuse in the client, server-side
latency inside the VM against a non-confidential VM, AMD SEV-SNP if Confidential Space supports it, and an oblivious
map over string keys. Google's
documentation lists Intel TDX but no SEV-SNP hardware model for Confidential Space, so the hardware is a policy
setting and the first cloud session confirms what is available.

## Prior work

Path ORAM (Stefanov et al., CCS 2013); Circuit ORAM (Wang, Chan and Shi, CCS 2015); doubly oblivious ORAM in
enclaves: ZeroTrace (Sasy, Gorbunov and Fletcher, NDSS 2018) and Oblix (Mishra et al., S&P 2018); Signal's private
contact discovery. This project contributes an implementation, its tests and measurements, not a new scheme.
