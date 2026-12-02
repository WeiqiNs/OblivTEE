# Plan: OblivTEE

> Historical: the plan this project was built from. Some of it changed in the building (Intel TDX instead of
> AMD SEV-SNP, a recursive position map, a provenance-checking script instead of a client-side Rekor check); the
> README, `docs/architecture.md` and `docs/attestation.md` describe what exists.

Goal: a private record store whose host learns neither the contents nor the access pattern. Records live in a
doubly oblivious ORAM (Path ORAM and Circuit ORAM, measured head to head) inside an attested confidential VM. A client checks, before sending a query, that it is
talking to the exact published build running on genuine AMD SEV-SNP hardware, then sends the query end-to-end
encrypted into the VM. Headline result: an attacker who watches the host-visible storage trace recovers queries from
an encrypted (but non-oblivious) store with high accuracy, and is at chance against OblivTEE, at a measured cost.

Framing, stated in the README and as rules for every task:
- Threat model: the cloud host and operator are malicious and see the VM's disk I/O, page-level memory accesses,
  network traffic, and timing at page granularity. Not covered: cache-line and microarchitectural side channels,
  denial of service, and bugs in AMD's or Google's firmware. Written up in `THREAT_MODEL.md`.
- Trust anchors, said plainly: AMD's hardware root of trust, and (with Confidential Space) Google's attestation
  service, which signs the token naming the container image digest.
- The ORAM must be doubly oblivious: the stash, position map and eviction run inside the VM, where the host also
  sees page accesses, so they use branch-free, fixed-pattern scans (as in ZeroTrace and Oblix), not Path ORAM's
  textbook bookkeeping.
- Prior work is cited, not claimed: Signal's contact discovery, ZeroTrace (NDSS 2018), Oblix (S&P 2018), Snoopy
  (SOSP 2021). The contribution is a clean, tested, measured, attested implementation, not a new scheme.

Global constraints:
- Rust, edition 2024, one cargo workspace; clippy pedantic; `unsafe` forbidden outside one audited module if an
  oblivious primitive needs it (prefer the `subtle` crate's constant-time selects).
- Cloud spend comes from the GCP free trial only ($300, ends 2027-02-28; never upgrade the account). Every task that
  creates a cloud resource asks the user first, checks the remaining credit, and deletes the resource after. Target
  total spend: under $20.
- Everything except the cloud tasks runs and is tested locally and in CI without TEE hardware: attestation is behind
  a trait with a simulated implementation, and real attestation is tested offline against recorded fixtures.
- Delivered in phases; each phase ends publishable. Phase 1 needs no cloud at all.

### Task 0: confirm what Confidential Space attests (docs only, first: it decides the attestation design)
Produces: `docs/attestation.md`, answering from Google's and AMD's documentation, with links:
- which claims the Confidential Space token carries (image digest, hardware model, debug status, secure boot,
  nonces), how a workload binds its own data (our public key) into the token, and how the token is verified;
- whether the workload can also obtain the raw SEV-SNP report (via `/dev/sev-guest` or the vTPM) to verify against
  AMD's certificate chain independently of Google's service;
- the confidential machine types the free trial allows, and their hourly price.
Decision recorded: Confidential Space only, or Confidential Space plus independent raw SNP verification.
Proof: the document, reviewed by the user. No cloud resources.

## Phase 1: the oblivious store and the leakage demo (local only)

### Task 1: oblivious primitives and a trace recorder
Files: `crates/oram/src/{lib.rs,primitives.rs,trace.rs}`, tests.
Produces: `cmov`/`cswap` over fixed-size blocks built on `subtle::ConditionallySelectable`; `oblivious_scan_read`,
`oblivious_scan_write` over a slice (touch every element, select one); a `Trace` recorder that wraps any storage or
array and logs every index touched, compiled in under a `trace` feature only.
Proof: unit tests for each primitive; a test that `oblivious_scan_*` touch every index in the same order whatever
the target index.

### Task 2: doubly oblivious Path ORAM
Files: `crates/oram/src/path_oram.rs`, `crates/oram/src/storage.rs`, tests.
Consumes: Task 1.
Produces: `PathOram::new(n_blocks, block_size, bucket_size, storage, rng)`, `access(op, id, data) -> block` where
`op` is read or write. Position map and stash are scanned obliviously; eviction uses a fixed-pattern algorithm. The
untrusted `Storage` trait (`read_path`, `write_path` by leaf) is the host-visible interface; buckets are encrypted
with AES-GCM under a key held only in the VM, with fresh nonces on every write.
Behavior: correct reads and writes for any sequence (compared against a `HashMap` model, property-tested); stash
overflow probability matches Path ORAM's bound for the chosen bucket size (test fails the run above a stash cap).
Proof:
- Property test against a model over random operation sequences.
- Obliviousness tests with the trace recorder: (a) the host-visible storage trace is one uniformly random leaf per
  access (chi-square over leaves) and identical in shape for two different query sequences; (b) the in-VM trace of
  position-map and stash indices is identical for two different query sequences.
Assumes: Path ORAM's structure and parameters from OblivLib (`src/oblivlib/oram/path_oram.py`,
`tree_base_oram.py`); re-read before starting.

### Task 2b: doubly oblivious Circuit ORAM
Files: `crates/oram/src/circuit_oram.rs`, tests.
Consumes: Task 1, and the `Storage` trait, encryption and `RecordStore` interface of Task 2.
Produces: `CircuitOram` (Wang, Chan and Shi, CCS 2015) behind the same `RecordStore` trait as `PathOram`: the same
position map and stash handling, with Circuit ORAM's eviction (two metadata scans over one path, at most one block
moved per level, two eviction paths per access in reverse-lexicographic order).
Behavior: as Task 2: correct against the model, stash within its bound, host and in-VM traces independent of the
queried ids.
Proof: the same property and obliviousness tests as Task 2, run against both schemes through one generic test
module, so neither scheme can pass a weaker test.

### Task 3: baselines and the access-pattern attack
Files: `crates/oram/src/baseline.rs`, `crates/bench/src/{attack.rs,main.rs}`, tests.
Produces: two non-oblivious encrypted stores behind the same `RecordStore` trait as the ORAM:
`EncryptedStore` (record i at block i) and `PermutedStore` (records at a secret fixed permutation). The attack takes
a host-visible trace plus auxiliary knowledge of query frequencies (a Zipf workload, as in real lookups) and guesses
each query's record by frequency matching.
Behavior: recovery accuracy near 100% for `EncryptedStore`, high for `PermutedStore` (permutation alone fails under
frequency analysis), and at chance (1/N) for the ORAM.
Proof: tests on a small store assert the ordering and that the ORAM's accuracy is within a binomial interval of 1/N.

### Task 4: local benchmarks and Phase 1 write-up
Files: `crates/bench`, `scripts/plots.py`, `README.md`, `THREAT_MODEL.md`
Produces: latency and throughput per access against store size (2^10 to 2^20 blocks of 4 KiB) for Path ORAM,
Circuit ORAM and the two baselines; the cost split between storage I/O and in-VM oblivious work (position map,
stash, eviction), which is where the two schemes differ; maximum stash occupancy observed per scheme; the
attack-accuracy figure (the hero figure); the threat model.
Proof: `cargo bench` smoke run in CI; full numbers on the local machine in the README with the hardware stated.

## Phase 2: attestation and end-to-end encryption (local, simulated hardware)

### Task 5: attestation verifier
Files: `crates/attest/src/{lib.rs,confidential_space.rs,snp.rs?,policy.rs}`, `crates/attest/tests/fixtures/`
Produces: `Attester` trait (`evidence(nonce, key_binding) -> Evidence`) with `Simulated` and (Phase 4)
`ConfidentialSpace` implementations; `verify(evidence, policy, nonce) -> Result<VerifiedClaims>`, where `Policy`
fixes the expected image digests, hardware model, debug disabled, minimum TCB / secure-boot state, and token
issuer and audience. `VerifiedClaims` exposes the attested public key.
Behavior: every check in the policy is enforced; any failure is an error naming the check.
Proof: the negative-test suite, each a test that must be rejected: wrong or tampered signature, wrong issuer or
audience, expired token, replayed nonce, debug enabled, wrong hardware model, image digest not in policy, key binding
that does not match the presented key. Fixtures: Google's published token format and sample tokens where available,
then (Phase 4) real recorded tokens, plus deliberately corrupted copies of each.

### Task 6: server and client with HPKE
Files: `crates/server`, `crates/client`
Produces: the server generates an HPKE (RFC 9180) key pair at startup, binds its hash into the attestation, and
serves `GET /attestation?nonce=` and `POST /query` (HPKE-sealed request, sealed response). The client fetches and
verifies evidence with a fresh nonce, refuses on any failure, then seals its query to the attested key.
Proof: end-to-end test with the `Simulated` attester: honest server answers; a server presenting a different key, a
stale nonce or a non-policy digest is refused before any query bytes are sent (asserted by the test harness).

## Phase 3: verifiable builds

### Task 7: reproducible container and transparency log
Files: `Dockerfile` (pinned base image by digest, `--locked`, `SOURCE_DATE_EPOCH`), `.github/workflows/release.yml`
Produces: CI builds the server image twice and fails if the digests differ; on a tagged release, signs the image
with Sigstore keyless signing (cosign, GitHub OIDC identity) and records SLSA provenance in Rekor. The client's
policy loader accepts an image digest only if it has a Rekor entry signed by this repository's release workflow.
Proof: the double-build check in CI; a client test that accepts a logged digest and rejects an unlogged one and one
signed by a different identity (with recorded Rekor fixtures).

## Phase 4: real hardware (GCP free trial; ask the user before each session)

### Task 8: record real evidence
One short session: deploy the released image to Confidential Space on the cheapest allowed SEV-SNP machine type,
record real attestation tokens (and raw SNP reports if Task 0 found them reachable) as test fixtures, verify them
with our verifier and cross-check with Google's documented verification and AMD's `snpguest` tool. Delete
everything after. Budget: about one hour of a small VM.

### Task 9: end-to-end run and benchmarks on hardware
One or two sessions: the client verifies and queries the store in the confidential VM; benchmarks of both ORAM
schemes on the confidential VM against the same machine type without confidential computing; the attack demo on the real host-visible disk trace
as seen from the storage layer. README results with costs and what was spent.

## Review focus
- Doubly oblivious eviction and stash handling: the in-VM trace must not depend on the queried id (Tasks 2, 2b).
- Circuit ORAM's eviction metadata passes and its eviction-path order follow the paper exactly; its stash bound
  is checked empirically, not assumed (Task 2b).
- Fresh AES-GCM nonces on every bucket write; re-encryption on every access so the host cannot tell reads from
  writes or detect unchanged buckets (Task 2).
- The attestation key binding and nonce freshness: a valid token for one key must not authorise another (Task 5).
- The attack's auxiliary knowledge must be realistic and stated, so the baseline leakage is not overstated (Task 3).
- No cloud resource is created without the user's go-ahead, and every session ends with resources deleted (8, 9).

Not doing: GPU or model inference, multi-client concurrency with oblivious request batching (Snoopy), recursive
position-map ORAM (the linear-scan position map is fine to about 2^20 blocks; recursion is a stretch goal), an
oblivious map over arbitrary string keys (records are addressed by integer id; an OMAP is a stretch goal), Intel TDX.

Open questions for the user: the repo name; whether Phase 1 should be published on its own before the cloud work.
