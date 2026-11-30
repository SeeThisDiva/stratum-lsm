# Project: `stratum-lsm` — Crash-Durable LSM-Tree Key-Value Storage Engine (Phases 1–8)

## Overview
- **Authoritative Contract:** [`AGENT_GUIDE.md`](AGENT_GUIDE.md) and [`docs/DURABILITY.md`](docs/DURABILITY.md)
- **Language & Dependencies:** Pure Rust (`edition = "2021"`, `rustc 1.99.1`), strictly **zero external dependencies** in [`Cargo.toml`](Cargo.toml), `#![forbid(unsafe_code)]`, and `#![warn(missing_docs)]`.
- **Verification Posture:** `207 / 207` workspace tests passing across 25 test targets, `0` clippy warnings (`--all-targets -- -D warnings`).

## Architecture & Repository Layout

### Library Modules (`src/`)
- [`src/lib.rs`](src/lib.rs): Crate root (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) and public re-exports.
- [`src/error.rs`](src/error.rs): Structured `StorageError` and `SafetyError` types.
- [`src/safety.rs`](src/safety.rs): `ScratchDir` (`.lsm-scratch` sentinel check, canonical containment, 2 GiB quota, `Fs` injection), `ChildProcessGuard` (`kill_and_wait`, drop reaping), and cross-platform `sync_directory`.
- [`src/memtable.rs`](src/memtable.rs): `BTreeMap`-backed `Memtable` with zero-alloc `get`, sequence-tagged tombstones, double-ended range `scan`, key (`1 KiB`) / value (`1 MiB`) bounds checks, and `4 MiB` default flush threshold.
- [`src/crc32c.rs`](src/crc32c.rs): Compile-time 256-entry Castagnoli CRC32C (`0x82F63B78`, verified `"123456789"` -> `0xE3069283`).
- [`src/wal.rs`](src/wal.rs): Append-only WAL (`WalWriter`, `WalReader`, `WalRecovery`), `WalSyncPolicy::{None, SyncData, SyncAll}`, segment rotation with parent dir sync, and OOM-safe torn-tail truncation.
- [`src/sstable.rs`](src/sstable.rs): Immutable SSTables (`SstableWriter`, `SstableReader`) with ~4 KiB data blocks, `[first_key, last_key]` block index, Bloom filter block, 64-byte `"SST1"` footer, and per-block CRC32C.
- [`src/bloom.rs`](src/bloom.rs): Handcrafted double-hashing `BloomFilter` (`bloom_hash_pair`, `DEFAULT_BITS_PER_KEY = 10`, $k = 7$ probes, `"BLM1"` framing), inserting both `Put` and `Tombstone` keys.
- [`src/manifest.rs`](src/manifest.rs): Whole-file CRC32C-verified `Manifest` (`"MNF1"`), staged safe-file-replacement (`MANIFEST.tmp` -> `sync_all` -> `rename` -> `sync_dir`), `flush_memtable_atomic`, and startup `cleanup_orphans`.
- [`src/engine.rs`](src/engine.rs): Unified `LsmEngine` with newest-first point reads + `bloom_cache`, `ReadStatsSnapshot` telemetry, `MergeScanIter` / `MergeEntryIter`, background leveled compaction (`lsm-compaction`, opt-in `auto_compaction`, bottommost tombstone purging, `10x` level multiplier, L0 trigger at `4` files), and 4 compaction crash failpoints.
- [`src/fs.rs`](src/fs.rs): Pluggable `Fs` / `FsFile` VFS layer (`RealFs`, power-loss fault simulator `SimFs` + `SimFsOmitSync`, and `CountingFs` + `IoTelemetrySnapshot` for Rule 7 `fsync` / `WAF` verification).
- [`src/failpoint.rs`](src/failpoint.rs): Env-configured deterministic abort hooks (`STRATUM_FAILPOINT` / `STRATUM_FAILPOINT_HIT`) across all 9 critical crash points.
- [`src/oracle.rs`](src/oracle.rs): Deterministic `XorShift64` PRNG, independent `BTreeMap` `ReferenceOracle`, and 6-invariant verification (`verify_invariants`, `verify_recovery_idempotency`, `verify_simfs_recovery_idempotency`).

### Binaries (`src/bin/`), Scripts (`scripts/`) & Docs (`docs/`)
- [`src/bin/lsm_fuzz_worker.rs`](src/bin/lsm_fuzz_worker.rs) & [`src/bin/phase7_kill_fuzzer.rs`](src/bin/phase7_kill_fuzzer.rs): Real OS child-process crash fuzzer (`BEGIN`/`ACK` pipe protocol, `ChildProcessGuard`, all 9 failpoints).
- [`src/bin/phase7_sim_fuzzer.rs`](src/bin/phase7_sim_fuzzer.rs): In-process `SimFs` power-loss crash fuzzer and 4-site `fsync`-omission mutation check.
- [`src/bin/phase8_bench.rs`](src/bin/phase8_bench.rs): Native std-only release benchmark harness (`--quick`, `--json`).
- [`scripts/bench_competitors.py`](scripts/bench_competitors.py): Head-to-head Python comparison driver for RocksDB (`rocksdict`) and LMDB (`lmdb`).
- [`scripts/run_wsl2_tests.sh`](scripts/run_wsl2_tests.sh) & [`scripts/run_wsl2_benchmarks.sh`](scripts/run_wsl2_benchmarks.sh): Linux WSL2 `ext4` verification and benchmark runners (refusing `/mnt/*` DrvFS).
- [`docs/DURABILITY.md`](docs/DURABILITY.md): Formal Sync-mode durability specification and Linux `ext4` vs. Windows NTFS notes.

## Phase Status Summary

| Phase | Deliverable | Key Verification Evidence | Status |
|---|---|---|---|
| **1** | Durability contract, `Memtable`, `ScratchDir` & `ChildProcessGuard` | `memtable_tests` (18), `adversarial_memtable_tests` (9), `safety_tests` (11), `challenger_safety_stress_tests` (19) | **DONE & SIGNED OFF** |
| **2** | Write-Ahead Log & Castagnoli CRC32C (`0xE3069283`) | `crc32c_tests` (16), `wal_tests` (17), `adversarial_wal_tests` (5) | **DONE & SIGNED OFF** |
| **3** | Immutable SSTables, `Manifest` & orphan cleanup | `sstable_tests` (6), `manifest_and_flush_tests` (3) | **DONE & SIGNED OFF** |
| **4** | Unified `LsmEngine`, newest-first read path & `MergeScanIter` | `read_path_and_engine_tests` (5, incl. 5,000-op oracle fuzz) | **DONE & SIGNED OFF** |
| **5** | Background leveled compaction, tombstone purging & 4 failpoints | `compaction_tests` (8), `adversarial_compaction_crash_tests` (6), `challenger_compaction_stress_tests` (5), `challenger_compaction_fault_tests` (7) | **DONE & SIGNED OFF** |
| **6** | Handcrafted per-SSTable Bloom filters & read I/O telemetry | `bloom_tests` (9), `sstable_bloom_and_io_tests` (4); 0.8290% standalone FPR, 99.13% block read I/O saved (`294.73 MiB`) | **DONE & SIGNED OFF** |
| **7** | Process-Kill Fuzzer, `SimFs` Fuzzer & 4-site `fsync`-omission check | `10,000` real-kill cycles (`0` lost, `0` torn failures); `1,000,000` `SimFs` cycles (`0` lost, `0` torn failures); `4/4` mutations caught; `44` Phase 7 tests | **DONE & SIGNED OFF** |
| **8** | Benchmarks (`SyncAll` / `SyncData` / Buffered / Scans / Compaction `p99` / `SAF` / `WAF`) vs. RocksDB & LMDB | `phase8_benchmark_tests` (4); Rule 7 verified (`2,000/2,000` barriers); `SyncData` `1,988.4 ops/s`; `1.08x` post-compaction `SAF`; honest losses documented in `README.md` §6.6 | **DONE & SIGNED OFF** |

## Verification Commands
```bash
cargo tree
cargo clippy --all-targets -- -D warnings
cargo test
cargo run --release --bin phase7_sim_fuzzer -- --cycles 1000 --mutation-check
cargo run --release --bin phase8_bench -- --quick
```
