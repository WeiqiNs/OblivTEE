# OblivTEE architecture

Modelled on OblivLib: shared machinery separated from the schemes, one access template the schemes plug into,
every host interaction through one storage interface, fixed-width sealed rows, frozen validated configs, contract
checks before any state changes, metrics recorded where events happen, and a small public API.

## Workspace

| crate | phase | owns | depends on |
|---|---|---|---|
| `oram` | 1 | the oblivious store: primitives, tree geometry, sealed buckets, storage seam, engine, Path and Circuit ORAM | `subtle`, `aes-gcm`, `rand` |
| `bench` | 1 | baselines (non-oblivious encrypted stores), the access-pattern attack, benchmarks, the `oblivtee-bench` binary | `oram` |
| `attest` | 2 | evidence, policy, verification; the `Attester` seam (`Simulated`, `ConfidentialSpace`) | JWT / X.509 crates |
| `protocol` | 2 | the wire format and HPKE sealing shared by server and client | `attest`, `hpke` |
| `server` | 2 | the HTTP service inside the VM: store + attester + HPKE key | `oram`, `attest`, `protocol` |
| `client` | 2 | verify-then-query library and CLI | `attest`, `protocol` |

Crates were added as each was needed, not stubbed early.

## `oram` modules

| module | owns (the decision no other module knows) |
|---|---|
| `oblivious` | how memory is touched without leaking: `select`/`cmov_bytes`/`cswap_bytes`, the index-free `Secret<T>` array (full scans, public ranges, adjacent pairs) and `bitonic_sort_by_key` (oblivious sort for any length), all through one `touch(region, index)` probe that the `trace` feature records |
| `config` | `OramConfig::new(OramParams { num_blocks, block_size, bucket_size, stash_capacity })`, frozen afterwards; derived `depth`, `num_leaves`, `num_buckets`. Zero, oversized and overflowing sizes are rejected, so a config that exists is valid. In-VM memory grows with the tree (8 bytes of version per bucket) |
| `tree` | leaf and bucket geometry: `path(leaf) -> [BucketIndex; depth + 1]`, `deepest_common_level(leaf_a, leaf_b)`, reverse-lexicographic eviction order. Pure functions, no I/O |
| `block` | `Slot { id, leaf, data }` (fixed `block_size` bytes of data) with the dummy encoding (`id = DUMMY`); fixed-width row layout of a bucket |
| `cipher` | `BucketCipher`: encode a bucket's Z slots into one row and seal it with AES-256-GCM under nonce and AAD = (bucket index, version), unique by construction; buckets outside the tree or malformed are refused. Keeps a per-bucket version counter in the VM, so the host can neither move a bucket nor serve a stale one (rollback) without failing authentication. The only module that knows the row format |
| `storage` | the untrusted host: `trait Storage { fn read(&mut self, buckets: &[BucketIndex]) -> Result<Vec<Row>>; fn write(&mut self, rows: &[(BucketIndex, Row)]) -> Result<()>; }`, with `MemStorage`, `FileStorage` (rows on disk: what the cloud host sees), and `Traced<S>` (records the host-visible trace for tests and the attack) |
| `stash` | fixed-capacity stash of slots, every operation a full oblivious scan; overflow is an error |
| `posmap` | position map: `get_and_set(id, new_leaf) -> old_leaf`; a linear oblivious scan up to 4,096 blocks, a recursive ORAM of the same scheme above (see Measurements) |
| `engine` | `Oram<E: Eviction>`: the one access template (contract check, position-map lookup and remap, read the path into the working set, oblivious find-and-update, then `E::evict`, write back). Owns posmap, stash, cipher, storage, rng, metrics |
| `path_oram` | `PathEviction`: decide each block's target slot from metadata only (deepest legal level, then slot assignment by oblivious scans), then route the data once with an oblivious sort on target slot |
| `circuit_oram` | `CircuitEviction`: Circuit ORAM's two metadata passes (`prepare_deepest`, `prepare_target`) and one data pass holding at most one block, on two reverse-lexicographic paths per access |
| `metrics` | `Metrics` snapshot: storage rounds, rows and bytes read/written, time in storage vs in-VM oblivious work, maximum stash occupancy; counted by the engine and storage wrapper where each event happens |
| `error` | `OramError`: contract errors (`IdOutOfRange`, `WrongBlockSize`) raised before any state changes; failures (`StashOverflow`, `Integrity`, `Storage`) leave the store undefined, so it must be rebuilt, as in OblivLib |

Public API (`lib.rs` re-exports): `Oram`, `PathOram = Oram<PathEviction>`, `CircuitOram = Oram<CircuitEviction>`,
`OramConfig`, `Op`, `Block`, `BlockId`, `Storage`, `MemStorage`, `FileStorage`, `Traced`, `Row`, `BucketIndex`,
`Metrics`, `OramError`, and the `RecordStore` trait. Everything else is crate-private.

## Two interfaces designed twice

**How Path and Circuit ORAM share code.**
- A: two independent structs, each with its own access logic, behind a `RecordStore` trait.
- B (chosen): one engine `Oram<E: Eviction>` with the access template, and an `Eviction` trait the scheme
  implements: `fn evict(&mut self, ctx: &mut EvictCtx<'_>, accessed_leaf: Leaf) -> Result<()>`, where `EvictCtx`
  lends the stash, the working path and a `read_path`/`write_path` capability (Circuit ORAM reads two extra paths).
- Why B: the position map, stash, sealing, contract and metrics are identical and security-critical, so they get one
  owner and one test suite; the schemes differ only in eviction, which is exactly what B exposes (as OblivLib's
  `TreeBaseOram` exposes one hook). Runner-up A would duplicate the oblivious find-and-update in two places.

**The access call.**
- A: `read(id)` and `write(id, block)`.
- B (chosen): `access(&mut self, id: BlockId, op: Op) -> Result<Block>`, with `Op::Read` or `Op::Write(Block)`,
  returning the previous value. The engine performs the same memory and storage pattern for both, selecting the
  write with `cmov`, so reads and writes are indistinguishable by construction. Two methods invite two code paths.

`RecordStore` (in `oram`, implemented by `Oram<_>` and by `bench`'s baselines) is `access(id, op)` plus
`num_blocks()` and `metrics()`: the seam the attack and benchmarks run against, with four real implementations.

## Rules

- Contract checks (`id < num_blocks`, block length) run before any state changes; internal invariants are
  `debug_assert!`s.
- No `unsafe`; constant-time selection comes from `subtle`. Secret-dependent branches and indexing are forbidden in
  `oblivious`, `stash`, `posmap`, `engine` and the eviction modules; secret-independent loop bounds only.
- Tests are generic over `Eviction`, so every correctness and obliviousness test runs against both schemes.
- Obliviousness is tested, not asserted: with the `trace` feature, the in-VM probe trace and the host-visible
  storage trace for two different query sequences must be identical (in-VM) or identically distributed (host: one
  uniformly random leaf per access, chi-square tested).
- Not covered by design: cache-line and timing side channels below page granularity, and the compiler's freedom to
  reintroduce branches; `subtle`'s barriers are the mitigation, stated in `THREAT_MODEL.md`, not a guarantee.

## Revisions after review

These override the sections above where they differ.

1. **Access template.** The engine owns only: contract check, normalising the request, position-map remap, reading
   the access path into the working set, oblivious extract of the block from working set and stash, the update, and
   inserting the block into the stash. `Eviction::evict(&mut self, ctx, access_path)` receives the access path by value and owns
   every write-back: Path ORAM places stash and path blocks back onto that path; Circuit ORAM writes that path back
   (the block now removed), then reads, evicts into and writes its two reverse-lexicographic paths, keeping its own
   eviction counter. `evict` takes no leaf argument.
2. **Expected host trace per scheme.** `Eviction::PATHS_PER_ACCESS` (1 for Path ORAM, 3 for Circuit ORAM) and
   `Eviction::is_random_path(k)` (only the access path is random; Circuit's eviction paths are deterministic). The
   generic tests and the attack use these.
3. **Path ORAM eviction, fully specified.** Items: stash, working path, plus one filler per path slot.
   (a) Metadata: each real block's deepest legal level against the access leaf. (b) Bitonic sort by deepest level,
   deepest first, then a single oblivious greedy pass assigning (level, slot) with a running level and count, so
   blocks with no room stay in the stash. (c) Key every placed block `2 * slot`, every filler `2 * slot + 1`,
   stash-bound blocks after all slots, empties last; sort. (d) One pass marks each filler that follows a block of the
   same slot as surplus. (e) Re-key (slots, then stash-bound, then surplus and empties) and sort again: the first
   `Z(L+1)` items are the path in slot order, the next `S + 1` the new stash (the stash holds one slot beyond its capacity for the accessed block). Overflow is detected only after the whole
   fixed pattern runs. The sort network is the arbitrary-length bitonic sort in `oblivious` (already tested on every
   length to 69).
4. **Secret arrays have no indexing.** `oblivious::Secret<T>` wraps every secret-indexed array (stash, position map,
   working set) and exposes only full scans and the sort; it implements no `Index`. Modules that handle secrets
   deny `clippy::indexing_slicing`. `tree`, `block` and the cipher's decode join the no-secret-branch list
   (`deepest_common_level` runs on secret leaves; it is `bit_width`, a single branch-free instruction on x86-64).
5. **What the in-VM trace test asserts.** The probe records (region, index within the region): stash slot, position
   map entry, working-set slot, sort comparator. These never depend on bucket numbers, so the in-VM trace must be
   **identical** for any two workloads of the same length. Bucket indices and the per-bucket version array are
   public (they follow the host-visible path) and are not probed: the version array is the one deliberately
   non-oblivious index, documented as such.
6. **Host trace tests.** Besides chi-square on access-path leaves: a repeated-same-id workload (leaves must stay
   uniform and independent across consecutive accesses) and a two-workload comparison (sequential ids vs one id
   repeated: same leaf distribution).
7. **Nonces.** AES-256-GCM nonce = bucket index (32 bits) ‖ version (64 bits): unique by construction, no random
   nonce limit. The key is generated per instance and never persisted; `FileStorage` only creates a fresh file
   (truncating), so a store cannot be reopened with reset versions.
8. **Requests are normalised.** The server decodes a request straight into (`is_write: Choice`, block) and calls
   `access_select`, so it never branches on the operation. `access(id, Op)` unpacks an `Op` into the same call, with
   an all-zero block for reads. Both return the previous value; an id never written reads as all zeros (no `Option`).
   The wire format (`protocol`) pads every request to the same size.
9. **Lazy initialisation.** No tree is built up front: version 0 means never written, and decodes as an all-dummy
   bucket without decryption (the version is public). `FileStorage` uses a sparse file. Every access still reads
   and writes full paths, so the host trace is unchanged.
10. **Config.** `OramConfig` has no `scheme` field. `OramConfig::new` validates every field; each `Eviction`'s
    `check` adds its own constraint (both schemes need at least 2 slots per bucket) and `E::params(num_blocks,
    block_size)` supplies its defaults (Path ORAM Z = 4, stash 64; Circuit ORAM Z = 3, stash 32), used by
    `Oram::<E, _>::in_memory`. The `Eviction` trait is sealed.
11. **Seams.** `RecordStore` is the workload seam (benchmarks drive every store through it). The attack consumes
    `Traced`'s log, a cloneable handle; `Traced` is always compiled, and baselines store through the same `Storage`
    trait. Only the in-VM probe sits behind the `trace` feature, which `bench` never enables.
12. **Failures poison the store.** After `StashOverflow`, `Integrity` or `Storage`, every later call returns
    `OramError::Poisoned`. Model tests also check that no id is ever held twice across tree and stash.

## Measurements

Local benchmarks (`results/`, `scripts/plots.py`), file-backed storage, AMD Ryzen 7 9800X3D. The file is sparse and
never synced, so storage time is page-cache time. Above 4,096 records the recursive position map's inner ORAMs live in
memory: their time counts as in-VM work and their bytes are not in the storage counts. The encrypted baseline writes
every record once before timing, so each read decrypts.

**Recursive position map.** Above 4,096 records the position map lives in a smaller ORAM of the same scheme, 64 leaves
per block, recursively. Scanning a linear map on every access dominated at a million records (1.4 to 1.5 ms for either
scheme); the recursive map cuts a million-record access with 64-byte blocks from 1,409 to 438 µs for Path ORAM (3.2×)
and from 1,504 to 183 µs for Circuit ORAM (8.2×). Below about 65,000 records the extra small ORAM accesses cost Path
ORAM up to 1.5×; Circuit ORAM gains from about 16,000 records with 4 KiB blocks and at every block size from about
65,000. Never-written map entries yield a fresh random leaf, so a record's first access reads a random path like every
other (tested).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../figures/position_map-dark.svg">
  <img alt="Linear against recursive position map" src="../figures/position_map.svg">
</picture>

**Where the time goes.** At a million records about 90% of Path ORAM's time is in-VM oblivious work (its three oblivious
sorts); Circuit ORAM spends far less there and, touching three paths per access, moves about 2.3 times the bytes, so
storage I/O becomes about half its time with 4 KiB blocks. On a real cloud disk that share grows.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../figures/breakdown-dark.svg">
  <img alt="Storage I/O against in-VM work" src="../figures/breakdown.svg">
</picture>

**Stash.** Peak stash occupancy over the 2,000 accesses of each benchmark run: Circuit ORAM 0 at its default 3 slots
per bucket, Path ORAM 3 to 10 with 4 slots per bucket. Only the runs with 1,024 and 4,096 records touch a large share
of the store (about 86% and 39% of records); at larger sizes the tree stays mostly empty, so those peaks say little
about a full store. On a full store, the model tests hold the stash to at most 6 over 1,500 accesses to 64 records.
