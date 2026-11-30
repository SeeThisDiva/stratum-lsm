# Benchmarks & Honest Analysis of Losses

All benchmarks use deterministic `XorShift64` workloads (`16`-byte keys, `256`-byte values = `272` logical bytes/entry) via `phase8_bench` (`CountingFs` barrier and byte-level `WAF`/`SAF` telemetry) and `scripts/bench_competitors.py` (RocksDB via `rocksdict`, LMDB via `lmdb`).

> **Environment & Parity Caveats:**
> - Baseline numbers below were measured on **Windows 11 (`x86_64`) NTFS** (`scripts/run_wsl2_benchmarks.sh` targets native Linux `ext4`).
> - RocksDB and LMDB calls traverse Python C-extension bindings (~`1–2 µs` overhead on sub-millisecond reads), whereas `stratum-lsm` runs directly in native Rust.
> - Sync-mode benchmarks verify real barrier counts via `CountingFs` (`sync_all = 2,000` / `sync_data = 2,000`).

## Summary Results (Windows 11 NTFS Baseline)

| Workload | `stratum-lsm` | RocksDB (`rocksdict`) | LMDB (`mmap`) |
|---|---:|---:|---:|
| **Sync Random Writes (`2,000` ops, `SyncData`)** | `1,988.4 ops/s` (`p50=482.4 µs`, `p99=792.4 µs`) | `1,969.1 ops/s` (`p50=476.5 µs`, `p99=838.3 µs`) | `1,288.6 ops/s` (`p50=730.2 µs`) |
| **Buffered Random Writes (`20,000` ops)** | `106,482.0 ops/s` (`p50=5.5 µs`, `p99=31.0 µs`) | `119,585.6 ops/s` (`p50=7.4 µs`, `p99=14.0 µs`) | `35,528.2 ops/s` (`1` op/txn) |
| **Missing-Key Point Reads (`10,000` ops)** | `268,032.6 ops/s` (`0.811%` FPR, `81` opens) | `1,037,559.7 ops/s` | `502,681.8 ops/s` |
| **Positive Point Reads (`10,000` ops)** | `2,635.9 ops/s` (`p50=355.9 µs`) | `293,354.1 ops/s` (`p50=2.3 µs`) | `420,265.2 ops/s` (`p50=1.9 µs`) |
| **100-Key Range Scans (`1,000` scans)** | `1,778.6 scans/s` (`46.14 MiB/s`) | `17,107.5 scans/s` (`443.77 MiB/s`) | `25,107.8 scans/s` (`651.30 MiB/s`) |
| **Point Reads During Compaction (`5,000` ops)** | `2,476.5 ops/s` (`max=241.89 ms`) | `213,478.2 ops/s` (`max=156.6 µs`) | — |
| **Post-Compaction `SAF`** | `1.08x` (uncompressed, `WAF=2.48x`) | `1.17x` (`none`) / `0.69x` (`lz4`) | `4.43x` high-water (no compact) |

## Honest Analysis of Losses

1. **Positive Point Reads (`111x–159x` slower):** `bloom_cache` pins Bloom filters in memory, but baseline `stratum-lsm` lacked an open-SSTable index/handle cache and data-block cache, re-opening `.sst` files and re-verifying 4 KiB blocks per `get`.
2. **Range Scans (`9.6x–14.1x` slower):** `scan` re-opens overlapping SSTables per call and materializes overlapping blocks eagerly rather than streaming from a cached block cursor.
3. **Read Tail Spikes During Compaction (`241.89 ms` max):** `run_compaction_on_level` held `manifest.write()` for the entire compaction I/O lifecycle instead of snapshotting inputs under a short read lock, writing outputs lock-free, and locking `manifest.write()` only for the atomic `MANIFEST` swap.
4. **Buffered Write `p99`/Max Spikes:** `LsmEngine::put` runs `flush()` synchronously on the writer thread when the memtable threshold is reached instead of freezing an immutable memtable for background flush.
5. **Compressed Footprint (`1.08x` vs. `0.69x` RocksDB LZ4):** SSTable blocks are stored uncompressed and writes serialize through `&mut self`.
