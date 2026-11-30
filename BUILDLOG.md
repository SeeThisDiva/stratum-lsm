# Engineering Build Log: stratum-lsm

This log tracks architectural decisions, technical trade-offs, survey discoveries, and deep bug root causes throughout the lifecycle of the `stratum-lsm` storage engine.

---

## 1. Build Log Protocol & Template

Per `AGENT_GUIDE.md` §10:
- For every technical issue or bug that costs more than one hour of engineering investigation, a dedicated post-mortem entry must be recorded.
- Each entry must capture:
  1. **Symptoms & Suspected Cause**: What behavior was initially observed and what was hypothesized.
  2. **Actual Root Cause**: What was physically or logically wrong in the implementation or environment.
  3. **Method of Discovery**: The specific diagnostic commands, traces, or test cases that isolated the root cause.
  4. **Remediation**: The permanent design or code fix applied.
- All entries are submitted for human architect (Dev) review.

---

## 2. Phase 1 Architectural Design Decisions & Survey Findings

### Entry 2026-11-04-01: Host Environment Survey & WSL2 Strategy
- **Context:** `AGENT_GUIDE.md` specifies that development and testing must target Linux ext4 inside WSL2, explicitly warning against Windows NTFS and `/mnt/c/`.
- **Observation:** Probing the development host via `wsl -l -v` returned error code 1:
  ```text
  The Windows Subsystem for Linux is not installed. You can install by running 'wsl.exe --install'.
  ```
  Inspection of the process security token confirmed that the agent process does not have administrative elevation (`denyonlysid` on `S-1-5-32-544`), ruling out automated headless WSL installation without interactive user elevation and machine reboot.
  Simultaneously, inspecting the native toolchain confirmed:
  ```text
  cargo 1.99.1 (5f94df478 2026-08-27)
  rustc 1.99.1 (58cf8f9c3 2026-10-13)
  ```
- **Analysis:** Phase 1 involves exclusively in-memory data structures (`src/memtable.rs`), safety guardrails (`src/safety.rs`), and documentation. None of these components execute disk I/O, `fsync` barriers, or platform-specific syscalls. Standard library Rust (`BTreeMap`, `Vec`, slices) behaves identically across Windows and Linux.
- **Decision:**
  1. Author `docs/DURABILITY.md` to formalize the durability contract strictly for Linux ext4.
  2. Implement Phase 1 Memtable and Safety Guardrails in pure safe Rust and verify them using the native `cargo test` toolchain.
  3. Create `scripts/run_wsl2_tests.sh` to enforce execution under ext4 for Phase 2 (WAL persistence) and Phase 7 (Fuzzers).
  4. Explicitly warn in `README.md` and `docs/DURABILITY.md` that Windows NTFS is unsupported for durability claims.
- **Status:** Approved in Phase 1 plan.

---

### Entry 2026-11-04-02: Standard Library Directory `fsync` Portability
- **Context:** The durability contract requires a directory `fsync` on every file creation and atomic rename (`temp -> fsync -> rename -> dir fsync`).
- **Observation:** In the Rust standard library, opening a directory via `std::fs::File::open(path)` succeeds on Unix/Linux platforms and allows calling `.sync_all()`. On Windows, however, calling `File::open` on a directory immediately fails with `std::io::ErrorKind::PermissionDenied` (`Access is denied`), because Windows Win32 APIs require special `FILE_FLAG_BACKUP_SEMANTICS` flags to open directory handles.
- **Decision:** Provide a portable directory sync utility function:
  ```rust
  pub fn sync_directory(path: &std::path::Path) -> std::io::Result<()> {
      #[cfg(unix)]
      {
          let dir = std::fs::File::open(path)?;
          dir.sync_all()
      }
      #[cfg(not(unix))]
      {
          let _ = path;
          Ok(())
      }
  }
  ```
  On Linux ext4, this guarantees full dentry persistence. On Windows development environments, it gracefully returns `Ok(())`, allowing cross-platform compilation and developer iteration.
- **Status:** Adopted for file management modules.

---

### Entry 2026-11-04-03: Zero-Dependency Handcrafted Castagnoli CRC32C
- **Context:** `AGENT_GUIDE.md` §3 and §6 mandate standard library only with zero external crates, including CRC32C. It explicitly specifies the standard verification check vector: CRC32C of the ASCII string `"123456789"` must equal `0xE3069283`.
- **Analysis:** Castagnoli CRC32C uses polynomial `0x1EDC6F41` (reflected: `0x82F63B78`). A precomputed 256-element `u32` lookup table can be generated at compile time using a `const fn` or hardcoded into the module, ensuring zero heap allocation and high throughput without third-party crates.
- **Decision:** Implement handcrafted CRC32C in Phase 2 with unit tests asserting against known vectors (`""`, `"123456789"`, and multi-kilobyte buffers).
- **Status:** Architectural blueprint approved for Phase 2 WAL.

---

### Entry 2026-11-04-04: Structured Error Handling for Payload Constraints
- **Context:** `AGENT_GUIDE.md` §5 imposes default size limits: key $\le 1\text{ KiB}$ and value $\le 1\text{ MiB}$.
- **Trade-off Analysis:** Silent truncation would corrupt user data. Panicking would crash the caller's server process.
- **Decision:** Introduce a strongly typed `StorageError` enum:
  ```rust
  #[derive(Debug, PartialEq, Eq)]
  pub enum StorageError {
      KeyTooLarge { len: usize, max: usize },
      ValueTooLarge { len: usize, max: usize },
      // Future variants for I/O and corruption
  }
  ```
  Methods `put` and `delete` return `Result<(), StorageError>`. Validations occur immediately before assigning sequence numbers, touching the Memtable, or allocating WAL buffers.
- **Status:** Integrated into Phase 1 `src/error.rs` and `src/memtable.rs`.

---

### Entry 2026-11-04-05: Dual-Interface Range Scan vs Internal Compaction Iteration
- **Context:** `ORIGINAL_REQUEST.md` R2 specifies that Memtable range `scan` must filter tombstones and return sorted, duplicate-free key-value pairs. However, Phase 2/3 memtable flushes to SSTables and Phase 5 compaction must be able to observe tombstones and sequence numbers so that deletions are written to disk.
- **Decision:** Provide two distinct iterator methods on `Memtable`:
  1. `scan<R>(&self, range: R) -> impl DoubleEndedIterator<Item = (&[u8], &[u8])>`:
     Public query interface. Automatically filters out `ValueKind::Tombstone`, yielding only active `(key, value)` pairs in lexicographical order.
  2. `iter_entries(&self) -> impl DoubleEndedIterator<Item = (&[u8], &MemtableEntry)>`:
     Internal engine interface. Yields all entries including sequence numbers and tombstones for immutable SSTable generation.
- **Status:** Integrated into `PROJECT.md` contract.

---

### Entry 2026-11-04-06: Accurate Payload and Memory Accounting in Memtable
- **Context:** `AGENT_GUIDE.md` §5 specifies a 4 MiB Memtable flush threshold.
- **Analysis:** Simply tracking `btree.len()` is insufficient because key and value sizes vary dramatically (from 1 byte to 1 MiB). Conversely, tracking only raw payload bytes underestimates heap usage by omitting `BTreeMap` node pointers, key/value `Vec` buffer overheads, and sequence metadata.
- **Decision:** Track two metrics in `Memtable`:
  1. `raw_data_size`: Sum of `key.len() + val.len()` across active entries.
  2. `estimated_memory_size`: Accurate heap accounting factoring in `Vec` capacity, `MemtableEntry` enum discriminants, 64-bit sequence numbers, and estimated B-tree node overhead (~64 bytes per entry).
  Flush readiness is evaluated using `estimated_memory_size >= flush_threshold`.
- **Status:** Adopted for `src/memtable.rs`.

---

### Entry 2026-11-04-07: Safety Sentinel and Traversal Defense
- **Context:** `AGENT_GUIDE.md` §4 sets non-negotiable safety rules: all database files must reside under a dedicated scratch directory with a `.lsm-scratch` sentinel file; path traversal (`..`) must be rejected; child process termination must strictly use spawned handles.
- **Implementation Strategy:**
  - `ScratchDir` struct verifies `.lsm-scratch` existence on every operation before creating or deleting files.
  - Path canonicalization resolves paths and asserts `path.starts_with(canonical_scratch_root)`.
  - Windows extended-length paths (`\\?\`) are normalized during canonical prefix matching.
  - Quota checks compute total directory footprint and reject operations if size exceeds 2 GiB.
  - `ChildProcessGuard` wraps `std::process::Child` and terminates only explicitly managed child processes upon `Drop` or `kill()`.
- **Status:** Specified in `src/safety.rs`.

---

## 3. Engineering Decisions Matrix

| ID | Component | Decision | Rationale | Verified By |
|---|---|---|---|---|
| D01 | Durability | Sync mode requires `sync_all` before ACK | Enforces physical persistence on storage media; avoids data loss on power failure | Unit tests, Fuzzer |
| D02 | Durability | Safe file replacement: `temp -> sync -> rename -> dir sync` | Eliminates torn files during crashes; guarantees atomic metadata swaps | Code review, Fault injection |
| D03 | Portability | Conditional compilation for directory fsync | Allows native compilation and testing on Windows while guaranteeing POSIX ext4 compliance | Cross-platform build |
| D04 | Memtable | `std::collections::BTreeMap` for sorted storage | Standard library container; optimal cache locality; guaranteed $O(\log N)$ sorted order | Unit test suite |
| D05 | Memtable | Explicit tombstones with sequence numbers | Tombstones cleanly shadow older values in Memtable and propagate to SSTables | Shadowing unit tests |
| D06 | Safety | Sentinel verification (`.lsm-scratch`) | Prevents accidental deletion of host files during test runs | Safety unit tests |
| D07 | Safety | Process termination via `child.kill()` handle only | Prevents killing unrelated OS processes; forbids `pkill` / `taskkill` | Safety unit tests |
| D08 | Codebase | `#![forbid(unsafe_code)]` at crate root | Enforces memory safety; prevents undefined behavior | `cargo check` |

---

## 4. Bug & Incident Post-Mortems

### Entry 2026-11-04-08: Phase 1 Code Review Findings & Fixes
- **Context:** Architecture and code review of Phase 1 deliverables identified three edge cases / alignment gaps prior to Phase 2 WAL construction.
- **Finding 1 (Sequence Number Burn on Rejection):** `Memtable::put` and `Memtable::delete` previously pre-incremented `self.next_seq += 1` before invoking `put_with_seq` / `delete_with_seq`. If the key or value exceeded maximum size limits, the operation was rejected with `StorageError`, but `next_seq` had already advanced, leaving sequence number gaps.
  - *Remediation:* `put` and `delete` pass `self.next_seq` directly without pre-incrementing. `put_with_seq` and `delete_with_seq` advance `next_seq = seq + 1` only after input validation succeeds. Covered by assertion in `test_adversarial_rejection_limits`.
- **Finding 2 (Stale Sequence Number Overwrite Guard):** In `put_with_seq` and `delete_with_seq` (used during WAL replay), a stale entry with `seq < existing.seq` could overwrite a newer entry.
  - *Remediation:* If `self.map.get(&key)` contains an entry with `existing.seq > seq`, the mutation is skipped and returns `Ok(())` without clobbering newer entries (Put over Put, Delete over Put, Put over Delete, Delete over Delete). Tested in `test_adversarial_stale_sequence_ignored`.
- **Finding 3 (Directory Sync Export & Doc Alignment):** `docs/DURABILITY.md` §6.2 specified `sync_directory(path: &Path)`, but the function was not yet exposed in `src/safety.rs` or `src/lib.rs`. Additionally, Entry 2026-11-04-06 misstated the flush readiness condition.
  - *Remediation:* Implemented and re-exported `pub fn sync_directory(path: &Path) -> std::io::Result<()>` in `safety.rs` and `lib.rs`. Updated Entry 2026-11-04-06 to state `estimated_memory_size >= flush_threshold`.

### Entry 2026-11-05-01: Phase 2 WAL Framing, Torn-Tail Truncation & OOM-Bomb Defense
- **Context:** A crash mid-WAL append can leave a partial 25-byte header, a partial payload, or garbage bytes in `klen`/`vlen` at the tail of the log.
- **Decision:** `WalReader::read_next` validates structural invariants (`len == 17 + klen + vlen`, `klen <= MAX_KEY_SIZE`, `vlen <= MAX_VALUE_SIZE`, valid `WalRecordKind`, and `vlen == 0` for tombstones) *before* allocating the payload buffer, preventing OOM panics on corrupted tail headers. Any short read, invariant violation, or CRC32C mismatch returns `WalReadResult::TornTail { offset }`, causing `WalRecovery::recover` to truncate the file at `offset` via `set_len(offset)` + `sync_all()`. Also added `.lsm-scratch` sentinel protection in `WalWriter::open`, `WalWriter::rotate`, and `WalReader::open`.

### Entry 2026-11-05-02: Phase 3 SSTable Block Index (`[first_key, last_key]`) & Per-Block Checksums
- **Context:** `AGENT_GUIDE.md` §5–§6 requires ~4 KiB data blocks, an index block, a Bloom filter block, and a footer with a magic number and a checksum over every block.
- **Decision:** Each `BlockIndexEntry` records both `first_key` and `last_key` alongside `block_offset`, `block_len`, and `entry_count`. Point lookups (`SstableReader::get_entry`) binary-search the `[first_key, last_key]` intervals in $O(\log B)$ time so keys falling between blocks require zero disk reads, and keys inside a block read and CRC32C-verify at most one 4 KiB block. Every Data Block, the Bloom Filter Block, the Index Block, and the 64-byte Footer carry independent Castagnoli CRC32C checksums.

### Entry 2026-11-05-03: Phase 3 Atomic Manifest Commit & Three-Stage Crash Orphan Cleanup
- **Context:** Flushing a memtable creates a new `.sst` file, rotates the WAL segment, updates `MANIFEST`, and deletes the old WAL segment. A crash at any intermediate step must leave either the pure old state or the pure new state, never a mix.
- **Decision:** `flush_memtable_atomic` executes:
  1. Write `<id>.sst.tmp` -> `sync_all()` -> `rename` to `<id>.sst` -> `sync_directory()`.
  2. Rotate `WalWriter` to `<next_seg>.wal` -> `sync_directory()`.
  3. Write `MANIFEST.tmp` (with whole-file CRC32C) -> `sync_all()` -> `rename` to `MANIFEST` -> `sync_directory()`.
  4. Unlink obsolete `<old_seg>.wal` -> `sync_directory()`.
  On startup, `Manifest::cleanup_orphans` sweeps the scratch directory and deletes any `*.tmp` files, any `.sst` files not present in `manifest.live_table_ids()`, and any `.wal` files with segment number `< manifest.active_wal_segment`.

### Entry 2026-11-05-04: Phase 4 Unified `LsmEngine`, Newest-First Read Path & K-Way `MergeScanIter`
- **Context:** `AGENT_GUIDE.md` §7 Phase 4 requires merging the Memtable and all on-disk SSTables newest-first with tombstone shadowing and a merging iterator for range scans.
- **Decision:** Implemented `LsmEngine`, `MergeEntryIter`, and `MergeScanIter` in `src/engine.rs`:
  1. **Point Read (`LsmEngine::get`)**: Probes active `Memtable`, then `L0` SSTables in reverse flush order (`levels[0].iter().rev()`), then `L1..=L6` SSTables. Skips opening any SSTable whose `[min_key, max_key]` does not contain `key`. Immediately returns `Ok(None)` if the first matching entry is `ValueKind::Tombstone`, shadowing all older SSTables.
  2. **Range Scan (`LsmEngine::scan` / `MergeScanIter`)**: Uses a binary min-heap (`BinaryHeap<MergeHeapItem>`) ordered by `(key ASC, seq DESC)` across the active `Memtable` and all SSTables whose `[min_key, max_key]` overlaps `range`. Deduplicates older versions of the same key and filters out keys whose highest-sequence version is a tombstone.

### Entry 2026-11-07-01: Phase 5 Leveled Compaction, Bottommost Tombstone Purging & Crash Failpoints
- **Context:** `AGENT_GUIDE.md` §7 Phase 5 requires leveled background compaction (`L0 -> L1 -> L2...` with a 10x size multiplier) that never deletes input SSTables before the new `MANIFEST` is durable on disk.
- **Decision:** Implemented background compaction (`compactor_worker_loop` with `Arc<CompactorShared>`, `Mutex`, `Condvar`, and clean shutdown in `Drop`) and deterministic synchronous compaction (`compact_level`, `compact_all`, `compact_level_with_failpoint`) in `src/engine.rs` and `Manifest::apply_compaction` in `src/manifest.rs`:
  1. **Tombstone Purging Invariant**: During compaction from `level` to `target_level`, a tombstone is dropped if and only if `target_level` is the bottommost level or no SSTable in `levels[(target_level + 1)..]` has a `[min_key, max_key]` interval containing `key`. Otherwise the tombstone is preserved so it continues to shadow older values in deeper levels.
  2. **Four Deterministic Crash Failpoints**: Added `crash_mid_output_tmp`, `crash_after_output_sst_before_manifest`, `crash_mid_manifest_tmp`, and `crash_after_manifest_before_input_delete` to verify that crashing at any intermediate stage of compaction leaves the database 100% recoverable and orphan-free upon restart.

### Entry 2026-11-08-01: Phase 6 Handcrafted Per-SSTable Bloom Filters, Tombstone Insertion & In-Memory Pinning
- **Context:** `AGENT_GUIDE.md` §1 Phase 6 & §7 requires implementing Bloom filters from scratch, storing one per SSTable, skipping SSTables that definitely do not contain a key during point reads, and measuring the empirical false-positive rate (FPR) and read I/O saved.
- **Decision:** Implemented `BloomFilter` in `src/bloom.rs` and integrated it into `SstableWriter`, `SstableReader`, and `LsmEngine`:
  1. **Double Hashing (`bloom_hash_pair`)**: Uses two independent 64-bit seeded chunk mixers (`0x517c_c1b7_2722_0a95` and `0x9e37_79b9_7f4a_7c15`) finalized with MurmurHash3 `fmix64`, enforcing an odd step `h2 |= 1` (coprime to 64-bit-aligned bit arrays) and quadratic enhanced double hashing `(h1 + i*h2 + i^2) mod m`. At `DEFAULT_BITS_PER_KEY = 10` ($k = 7$ probes), standalone testing on 10,000 keys and 100,000 unseen probes measured **0.8290% empirical FPR** (`829 / 100,000`) vs. `0.8181%` theoretical FPR, with **0 false negatives** across 50,000 diverse keys.
  2. **Tombstone Inclusion Rule**: Both `SstableWriter::write_from_memtable` and `SstableWriter::write_from_entries_with_bloom` (used by compaction) insert **every** entry's key—including `ValueKind::Tombstone`—into the SSTable's Bloom filter. If tombstones were omitted, a point lookup for a deleted key could skip a newer SSTable containing the tombstone and resurrect a stale `Put` from a deeper level.
  3. **In-Memory Bloom Pinning & Read I/O Saved (`bloom_cache` & `ReadStatsSnapshot`)**: Because SSTables are immutable and uniquely identified by `table_id`, `LsmEngine` caches decoded `Option<BloomFilter>` instances in memory (`bloom_cache`, holding zero open `File` handles so Windows file unlinking during compaction is unaffected). When a cached Bloom filter returns `false`, `LsmEngine::get` skips `SstableReader::open` and all disk reads entirely. Across 10,000 missing-key point lookups over 8 SSTables (`4,000` keys across `L0`–`L2`), enabling Bloom filters achieved an **empirical FPR of 0.8662%** (`693 / 80,000` probes), reducing `.sst` file opens from `80,000` to `701` (**99.12% saved**) and 4 KiB Data Block reads from `77,920` (`297.33 MiB`) to `678` (`2.60 MiB`), saving **294.73 MiB (99.13%) of disk read I/O**.

### Entry 2026-11-24-01: Phase 7 Architectural Decision — `Arc<dyn Fs>` Embedded in `ScratchDir` & OS-Independent `SimFs::sync_dir`
- **Context:** `AGENT_GUIDE.md` §8.2 requires routing all storage engine file and directory I/O behind an `Fs` abstraction so `SimFs` can simulate durable vs. pending bytes and unsynced directory mutations in-process without altering real-disk execution paths (`RealFs`).
- **Analysis:**
  1. **Zero-signature-churn VFS injection via `ScratchDir`:** Every storage subsystem (`WalWriter`, `WalReader`, `WalRecovery`, `SstableWriter`, `SstableReader`, `Manifest`, `flush_memtable_atomic`, `LsmEngine`, `CompactorShared`, and `compactor_worker_loop`) already takes `&ScratchDir` or owns `ScratchDir`. Making `ScratchDir` `Clone` and embedding `fs: Arc<dyn Fs>` (`ScratchDir::create_with_fs`, `ScratchDir::open_with_fs`, `ScratchDir::fs()`) routes 100% of foreground and background compaction I/O through the injected `Fs` while preserving every Phase 1–6 public API signature (`ScratchDir::create`/`open` default to `RealFs`).
  2. **Why OS-independent `SimFs::sync_dir` was essential:** Per Entry 2026-11-04-02, `RealFs::sync_dir` delegates to `safety::sync_directory`, which is a `#[cfg(not(unix))]` no-op (`Ok(())`) on Windows because `std::fs::File::open` on a Windows directory fails with `Access is denied`. Had `SimFs::sync_dir` mirrored that Windows no-op, unsynced directory entries (`Create`, `Unlink`, `Rename`) could neither be committed nor verified on a Windows host, masking `omit_dir_sync` bugs. Instead, `SimFs::sync_dir` unconditionally commits `durable_children` and clears matching `unsynced_dir_ops` on both Linux and Windows, while `SimFsState::new()` pre-creates `__sim__` as durable and `ScratchDir::create_with_fs` syncs `.lsm-scratch`, the scratch root, and its parent directory so relative paths survive immediate crashes while engine directory mutations remain crash-vulnerable until `sync_dir`.
- **Verification:** Stray-FS audit across `src/*.rs` confirmed direct `std::fs` / `File::` / `OpenOptions` / `Path::exists` calls exist only in `src/fs.rs` (`RealFs`) and `src/safety.rs` (`sync_directory`). All `163/163` workspace tests (including `8/8` `tests/fs_sim_tests.rs`) and `cargo clippy --all-targets -- -D warnings` passed with 0 warnings.

### Entry 2026-11-24-02: Phase 7 Engineering Findings — Concurrent `recursive_dir_size`, Windows `CreateProcess` Retry/WER Latency & Split WAL Write
- **Finding 1 (`ScratchDir::recursive_dir_size` transient deletion race under concurrent stress):**
  1. *Symptoms & Suspected Cause:* After routing `ScratchDir::recursive_dir_size` through `self.fs.read_dir` and `self.fs.metadata_len`, `challenge_concurrent_scratch_dir_usage` intermittently failed on Windows with `NotFound` / `PermissionDenied` when measuring directory size concurrently with file removals.
  2. *Actual Root Cause:* Another thread unlinked a child file between `read_dir` enumeration and `metadata_len`, causing `NotFound` or Windows `PermissionDenied` (`STATUS_DELETE_PENDING`).
  3. *Method of Discovery:* Running `cargo test --test challenger_safety_stress_tests challenge_concurrent_scratch_dir_usage -- --exact`.
  4. *Remediation:* Updated `ScratchDir::recursive_dir_size` in `src/safety.rs` to ignore transient `ErrorKind::NotFound` (and `cfg!(windows)` `ErrorKind::PermissionDenied`) on disappearing entries during directory traversal. Verified `5/5` consecutive passes (`0.18s–0.20s` each).
- **Finding 2 (Windows `os error 32` `CreateProcess` sharing violation & `abort()` WER latency in `phase7_kill_fuzzer`):**
  1. *Symptoms & Suspected Cause:* High-frequency spawning of `lsm_fuzz_worker` immediately after `TerminateProcess` (`ChildProcessGuard::kill_and_wait()`) or `std::process::abort()` occasionally failed `Command::spawn()` with Windows `ERROR_SHARING_VIOLATION` (`os error 32`), and deterministic `abort()` failpoint cycles stalled significantly compared to `kill_and_wait()`.
  2. *Actual Root Cause:* Windows briefly holds executable/handle locks during teardown after abrupt process termination (`os error 32`), and `std::process::abort()` invokes Windows Error Reporting (`WerFault.exe`) adding ~6s per abort on some runs, whereas `ChildProcessGuard::kill_and_wait()` averages ~13.5ms amortized across parallel workers.
  3. *Method of Discovery:* High-cycle `phase7_kill_fuzzer` stress runs and per-phase timing measurements on `x86_64-pc-windows-gnu`.
  4. *Remediation:* Added bounded `spawn_with_retry` (up to 20 attempts with `5ms * attempt` backoff on `cfg!(windows)` `raw_os_error() == Some(32)`) in `src/bin/phase7_kill_fuzzer.rs`, and ran parallel independent `ScratchDir` worker jobs (`--jobs`, clamped to 16) executing `9,900` random `kill_and_wait` cycles + `100` deterministic failpoints (`10–12` hits per hook) to complete `10,000` real-disk crash cycles in `366.192s`.
- **Finding 3 (Conditional split WAL header/body write for `wal_after_header_before_body`):**
  1. *Context:* Testing `wal_after_header_before_body` requires crashing *after* the 25-byte `WAL_RECORD_HEADER_SIZE` reaches disk and *before* the payload body is written, without degrading normal single-buffer WAL appends.
  2. *Remediation:* `src/failpoint.rs` caches `STRATUM_FAILPOINT` / `STRATUM_FAILPOINT_HIT` in a `OnceLock<Option<FailpointConfig>>` for a near-zero-cost fast path when unset. In `WalWriter::append` (`src/wal.rs`), `is_failpoint_armed("wal_after_header_before_body")` splits `write_all` at `WAL_RECORD_HEADER_SIZE` (25 bytes) and invokes `check_failpoint("wal_after_header_before_body")` between the header and payload writes only when that specific failpoint is armed.

### Entry 2026-11-24-03: Phase 7 Empirical Verification Summary — Process-Kill Fuzzer, `SimFs` Fuzzer & 4-Site Mutation Check
- **Process-Kill Fuzzer (`phase7_kill_fuzzer` + `lsm_fuzz_worker`, real OS child processes):**
  - `cargo test --test process_kill_fuzzer_tests`: `3/3` passed in `12.91s` (`test_process_kill_all_9_deterministic_failpoints`, `test_process_kill_random_kill_and_wait_chain`, `test_process_kill_recovery_mid_replay_idempotency`).
  - `cargo run --release --bin phase7_kill_fuzzer -- --cycles 10000` (seed `0x5eedcafe20260001`):
    - **10,000** crash cycles (`9,900` random `ChildProcessGuard::kill_and_wait` + `100` deterministic failpoints across all 9 hooks: `wal_after_header_before_body`: 11, `wal_after_body_before_fsync`: 10, `wal_after_fsync_before_return`: 11, `sstable_mid_write`: 12, `after_sstable_before_manifest`: 11, `manifest_after_rename_before_dir_sync`: 10, `compaction_after_output_before_manifest`: 11, `compaction_after_manifest_before_input_delete`: 12, `recovery_mid_replay`: 12).
    - **809** Invariant-6 recovery-idempotency checks passed; **21,128** ACKed ops (`15,292` puts, `5,836` deletes).
    - **0** lost ACKed writes; **0** torn-record recovery failures; wall time **366.192s** on Windows (`x86_64-pc-windows-gnu`, where `sync_directory` is a no-op; Linux WSL2 ext4 verification remains required for physical directory-`fsync` coverage).
- **Simulated-Disk (`SimFs`) Fuzzer (`phase7_sim_fuzzer`):**
  - `cargo test --test simfs_fuzzer_tests --test fsync_mutation_tests --test fs_sim_tests`: `14/14` passed (`fs_sim_tests`: `8/8` in `0.05s`; `fsync_mutation_tests`: `4/4` in `0.24s`; `simfs_fuzzer_tests`: `2/2` covering `2,350` cycles in `1.08s`).
  - `cargo run --release --bin phase7_sim_fuzzer -- --cycles 1000000 --mutation-check` (seed `0x5eedca9e20260003`, 8 threads):
    - **1,000,000** crash-restart cycles (**1,100,000** total simulated crashes including **100,000** Invariant-6 idempotency checks).
    - **1,500,860** total operations (`675,342` puts, `301,033` overwrites, `299,395` deletes, `75,272` flushes, `74,885` compactions, `74,933` scans).
    - **409,636** simulated faults injected (`170,740` dirty files torn, `3,468,750` pending bytes discarded, `19,823` dir ops kept, `19,721` dir ops dropped, `119,596` in-flight WAL tails, `39,544` orphan `.tmp` files, `40,212` compaction failpoints).
    - **0** lost acknowledged writes; **0** torn records breaking recovery; wall time **409.88s** (`2,440 cycles/sec`).
- **4-Site `fsync`-Omission Mutation Check (`SimFsOmitSync`):**
  - **4/4** mutations caught in `1` trial each (`omit_wal_sync`, `omit_sstable_sync`, `omit_manifest_sync`, `omit_dir_sync`) in both `phase7_sim_fuzzer --mutation-check` and `tests/fsync_mutation_tests.rs` (control runs with `SimFsOmitSync::default()` pass `8/8` trials cleanly).
- **Gate Status:** `Cargo.toml` has zero external dependencies, `#![forbid(unsafe_code)]` is enforced, and `cargo clippy --all-targets -- -D warnings` exits with 0 warnings. Submitted for Dev review, Linux WSL2 ext4 verification, and Dev's personal `fsync`-omission mutation verification (`AGENT_GUIDE.md` §11) before Phase 8 (Benchmarks).

### Entry 2026-11-24-04: Post-Mortem — Premature `active_wal_segment` Advancement During Recovery & Non-Atomic `Manifest::record_flush`
- **Context:** Adversarial Tier 5 verification (`tests/challenger_phase7_sim_tests.rs` by `challenger_1`) uncovered an Invariant 1 (lost acknowledged write) bug triggered when an interrupted memtable flush leaves a rotated WAL segment on disk before `MANIFEST` commits, followed by recovery and compaction.
- **1. Symptoms & Suspected Cause:**
  - After a crash or `QuotaExceeded` error inside `flush_memtable_atomic` between `wal_writer.rotate` (which creates and `sync_dir`s segment `N+1`) and `manifest.record_flush`, reopening `LsmEngine`, calling `compact_all()`, crashing again, and reopening resulted in permanent loss of acknowledged writes stored in WAL segment `N` (`expected Some(...), got None`).
- **2. Actual Root Cause:**
  1. `LsmEngine::open_with_flush_threshold` (`src/engine.rs`) replayed all segments `>= manifest.active_wal_segment` into the in-memory `Memtable` and then bumped `manifest.active_wal_segment = last_seg` (`N+1`) **in memory** even though segment `N`'s records had never been flushed to any SSTable. If compaction (`run_compaction_on_level` -> `Manifest::apply_compaction`) ran before a flush, it persisted `active_wal_segment = N+1` to `MANIFEST` on disk. On the next restart, `Manifest::cleanup_orphans` saw `N < N+1` and unlinked WAL segment `N`, permanently destroying those acknowledged writes.
  2. `Manifest::record_flush` and `Manifest::apply_compaction` (`src/manifest.rs`) mutated `self` fields in place *before* calling `self.save(scratch)`, allowing `QuotaExceeded` or I/O errors in `save()` to leave the in-memory `Manifest` diverged from disk.
  3. `flush_memtable_atomic` (`src/manifest.rs`) derived `next_wal_segment` solely from `wal_writer.segment_num()` and only unlinked a single `old_wal_segment`, leaving earlier un-flushed segments behind if multiple rotations occurred across failed flushes.
- **3. Method of Discovery:**
  - `cargo test --test challenger_phase7_sim_tests` (`challenger_repro_wal_rotation_before_manifest_then_compaction_loses_acknowledged_wal` and `challenger_repro_pure_api_quota_flush_then_compaction_loses_acknowledged_wal`).
- **4. Remediation & Post-Fix Re-Verification:**
  1. **Keep `manifest.active_wal_segment` authoritative on recovery (`src/engine.rs`):** Removed the in-memory `manifest.active_wal_segment = last_seg` bump in `LsmEngine::open_with_flush_threshold`. `WalWriter` opens on `manifest.active_wal_segment.max(last_seg)` so new writes append to the latest segment while earlier un-flushed segments (`>= manifest.active_wal_segment`) remain protected across compactions and crashes until a flush commits an SSTable covering them.
  2. **Stage `Manifest` mutations before `save()` (`src/manifest.rs`):** Updated `Manifest::record_flush` and `Manifest::apply_compaction` to mutate a `staged = self.clone()`, persist via `staged.save(scratch)?`, and assign `*self = staged` only after `save()` succeeds.
  3. **Multi-segment WAL rotation & cleanup (`src/manifest.rs`):** Updated `flush_memtable_atomic` to compute `next_wal_segment = manifest.active_wal_segment.max(wal_writer.segment_num()) + 1` and, once `manifest.record_flush` succeeds, unlink all obsolete WAL segments in `old_manifest_wal_seg.min(current_wal_seg)..next_wal_segment` followed by `sync_dir`.
  4. **Post-Fix Empirical Verification:**
     - `cargo clippy --all-targets -- -D warnings`: exited 0 (0 warnings).
     - All 13 verification suites passed (`challenger_phase7_sim_tests`: `8/8` in `0.60s`; `challenger_phase7_kill_tests`: `6/6` in `14.31s`; `e2e_phase7_tests`: `17/17` in `5.52s`; `process_kill_fuzzer_tests`: `3/3` in `10.82s`; `simfs_fuzzer_tests`: `2/2` in `0.80s`; `fsync_mutation_tests`: `4/4` in `0.21s`; `fs_sim_tests`: `8/8` in `0.04s`; `manifest_and_flush_tests`: `3/3` in `0.09s`; `compaction_tests`: `8/8` in `1.72s`; `adversarial_compaction_crash_tests`: `6/6` in `2.25s`; `challenger_compaction_fault_tests`: `7/7` in `5.03s`; `wal_tests`: `17/17` in `4.97s`; `adversarial_wal_tests`: `5/5` in `18.86s`).
     - `cargo run --release --bin phase7_sim_fuzzer -- --cycles 1000000 --mutation-check` (seed `0x5eedca9e20260003`, 8 threads): `1,000,000` crash-restart cycles (`1,100,000` crashes incl. `100,000` Inv-6 checks), `1,500,860` ops, `409,636` injected faults, **0** lost acknowledged writes, **0** torn records breaking recovery, `4/4` mutation detections, `118.05s` (`8,471 cycles/sec`).
     - `cargo run --release --bin phase7_kill_fuzzer -- --cycles 10000` (seed `0x5eedcafe20260001`): `10,000` crash cycles (`9,900` random `kill_and_wait` + `100` deterministic failpoints across all 9 hooks), `809` Inv-6 checks, `20,006` ACKed ops (`14,515` puts, `5,491` deletes), **0** lost ACKed writes, **0** torn-record recovery failures, `195.041s`.

### Entry 2026-11-25-01: Phase 8 Telemetry (`CountingFs`), `WalSyncPolicy::{SyncData, SyncAll}`, & Empirical Benchmarks vs. RocksDB and LMDB
- **Context:** `AGENT_GUIDE.md` §3 Rule 7, §5, & §9 require measuring Sync (`sync_all` and `sync_data`) vs. Buffered modes against RocksDB and LMDB with identical durability parity, reporting throughput, `p50`/`p99`/`p99.9` latencies including during active background compaction, `SAF`, `WAF`, and an honest analysis of every workload where `stratum-lsm` loses.
- **Decisions & Telemetry Design:**
  1. **`CountingFs` & Rule 7 Barrier Verification (`src/fs.rs`):** Wrapped `Arc<dyn Fs>` transparently in `CountingFs`, proving via [`test_counting_fs_rule7_fsync_verification`](tests/phase8_benchmark_tests.rs) and `phase8_bench` assertions that Sync runs genuinely issue `sync_all_calls >= N` (`2,000 / 2,000`) or `sync_data_calls >= N` (`2,000 / 2,000`) and measuring exact byte-level `WAF` (`bytes_written / logical_user_bytes`).
  2. **`WalSyncPolicy` (`src/wal.rs`, `src/engine.rs`):** Added `WalSyncPolicy::{None, SyncData, SyncAll}` while preserving all Phase 1–7 `sync_mode: bool` APIs (`SyncAll` for `true`, `None` for `false`).
  3. **Opt-In Background `auto_compaction` (`src/engine.rs`):** Added `LsmEngine::set_auto_compaction(bool)` (defaulting to `false` to preserve deterministic Phase 5/7 tests) so `LsmEngine::flush()` automatically wakes `lsm-compaction` when `L0 >= l0_trigger_files` during compaction-storm benchmarks.
  4. **Tail Latency Finding (`241.89 ms` max concurrent read spike):** `stratum_read_during_compaction` empirically exposed lock contention in `run_compaction_on_level` (`src/engine.rs`), which holds `manifest.write()` for the full read-merge-write duration of a compaction rather than holding `manifest.write()` only during the final atomic `MANIFEST` swap. Documented honestly in `README.md` §6.6 alongside the missing BlockCache / table-handle cache (`2,635.9` vs. `293,354` RocksDB hit `ops/s`) and uncompressed storage (`1.08x` vs. `0.69x` RocksDB LZ4 `SAF`).
  5. **Host Environment Note:** Evaluated on Windows 11 NTFS (`x86_64`) using native `--release` Rust (`phase8_bench`) and an isolated temporary Python venv (`rocksdict` + `lmdb`, deleted post-run; `Cargo.toml` remains zero-dependency); `scripts/run_wsl2_benchmarks.sh` is provided for Linux WSL2 `ext4` validation.







### Entry 2026-11-25-02: Phases 1–8 Final Sign-Off & Repository Publication Polish
- **Context:** Dev reviewed and approved finalizing Phases 1–8 and polishing the repository for publication.
- **Actions:**
  1. Updated `README.md` (§1, §3.1, §8, §9.2) and `PROJECT.md` to reflect completion and sign-off across all 8 phases while keeping host-OS caveats (`Windows NTFS` vs. Linux `ext4` scripts) and honest benchmark loss explanations explicit.
  2. Added `.gitignore` (ignoring `/target/`, `.venv/`, `__pycache__/`, `*.pyc`, `.agents/`, OS metadata) and removed temporary multi-agent scratch orchestration files (`.agents/`, `TEST_INFRA.md`, `TEST_READY.md`) from the workspace root.
  3. Re-verified `cargo tree` (`0` external dependencies), `cargo clippy --all-targets -- -D warnings` (`0` warnings, `#![forbid(unsafe_code)]`), and full `cargo test` (`207 / 207` passing across all 25 test targets).
