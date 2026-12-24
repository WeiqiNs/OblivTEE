# Threat model

OblivTEE is a record store that runs inside a confidential VM (verified on Intel TDX in Google Cloud Confidential
Space) on someone else's cloud. This file
states what it protects, against whom, and what it does not.

## Adversary

The cloud host and operator, fully malicious. They:
- see every row the VM reads from and writes to its disk, and when;
- see the VM's memory accesses at page granularity (through page faults and nested page tables), and timing at that
  granularity;
- may alter, drop, reorder, move or replay any row on disk;
- see the VM's network traffic.

## What is protected

| Property | How | Tested by |
|---|---|---|
| Record contents | AES-256-GCM per bucket under a key generated in the VM and never persisted | `cipher` unit tests |
| Which record a query touched (disk) | Path or Circuit ORAM: each query reads a uniformly random path, plus public eviction paths | `*_host_trace_is_oblivious`: uniform access-path leaves, independent consecutive leaves, workload-independent eviction paths |
| Which record a query touched (VM memory) | Doubly oblivious engine: the position map, stash and eviction touch the same addresses in the same order whatever the query | `in_vm_traces_are_identical_for_both_schemes` (the `trace` feature records every in-VM access by region and index) |
| Read versus write | One code path for both once the request is decrypted: the operation is a mask, and the write is a constant-time select | the same in-VM trace test mixes reads and writes |
| Talking to the attested code | The client verifies the token (chain to a pinned root, RS256, hardware, debug state, an up-to-date TDX TCB, image digest, audience) and that it carries the client's fresh nonce and the hash of the server's HPKE key, before sending anything | `crates/attest/tests/verify.rs`, `crates/client/tests/end_to_end.rs` (hostile servers; no query reaches them) |
| Query confidentiality in transit | HPKE (X25519, HKDF-SHA256, ChaCha20-Poly1305) to the attested key; fixed-size requests and replies, reads padded like writes; refused queries cost one real access. Not yet: replay protection and client authentication (README, Known limitations) | `protocol` and `server` unit tests |
| Integrity and freshness of rows | GCM authentication with (bucket index, version) as nonce and associated data; versions kept in the VM | `moved_replayed_or_altered_rows_fail_authentication`, `tampering_is_detected_in_either_scheme` |

After any integrity, storage or stash-overflow failure the store is poisoned and refuses further queries.

## What is not protected

- **Cache-line and microarchitectural side channels** below page granularity (cache timing, branch predictors,
  speculative execution). The code avoids secret-dependent branches and indexing and uses `subtle`'s constant-time
  selects, but the compiler and CPU are not verified to preserve that; it is a mitigation, not a guarantee.
- **The number and timing of queries.** Each query costs the same, but the host sees how many there are and when.
- **Anyone who can use the API.** There is no client authentication, so whoever can reach the server, the host
  included, can read and write records through `POST /query`; and a replayed request is answered again, under the
  same reply key and nonce, which lets the host roll a record back and recover a later reply to it. Row integrity
  and freshness above hold for the disk, not for replayed queries. See the README's "Known limitations".
- **Who can cut a release.** Anyone with write access to the repository can push a `v*` tag, and the release
  workflow will build, sign and attest that commit; restricting tag creation is the repository owner's job.
- **Denial of service.** The host can stop, delete or corrupt everything; corruption is detected, not prevented.
- **Bugs in Intel's TDX module, AMD's or Google's firmware**, and the hardware root of trust itself.
- **Simulated attestation proves nothing.** Locally the server's tokens come from a simulated attester. With real
  Confidential Space tokens, the client trusts Google Cloud Attestation to have checked the hardware evidence (the
  raw TDX or SEV-SNP report is not verified independently; see `docs/attestation.md`), and the workload image it
  names. The image digest is trusted because the build is reproducible and its provenance is logged in Sigstore
  (`scripts/policy-from-sigstore.sh`); a reviewer can rebuild the tagged source and compare.

## Deliberately public

- Bucket indices of the paths read and written (they are the randomised ORAM access pattern).
- The per-bucket version counter, indexed by bucket index (it follows the public path).
- Store size, block size, bucket size and stash capacity.
- The eviction-path order of Circuit ORAM (deterministic by design).
