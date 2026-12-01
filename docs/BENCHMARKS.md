# Benchmarks & Architectural Trade-offs

All benchmarks use deterministic `XorShift64` workloads (`16`-byte keys, `256`-byte values = `272` logical bytes/entry) via `bench` (`CountingFs` barrier and byte-level `WAF`/`SAF` telemetry) and `scripts/bench_competitors.py` (RocksDB via `rocksdict`, LMDB `0.9.36` via `lmdb`).

> **Environment & Parity Caveats:**
> - Results below were measured post-cache-and-compaction-fix on **Linux (`7.0.0-1020-azure`, `x86_64`, Ubuntu 26.04, 4 vCPUs AMD EPYC 9V74, `ext4`)** in the `Linux ext4 Fuzz & Benchmarks` workflow (`rustc 1.100.1`, `--release`).
> - RocksDB and LMDB calls traverse Python C-extension bindings (~`0.4–1.5 µs` overhead on sub-millisecond reads), whereas `stratum-lsm` runs directly in native Rust.
> - Sync-mode `stratum-lsm` benchmarks verify real barrier counts via `CountingFs` (`sync_all = 2,000` / `sync_data = 2,000`).

## Summary Results (Linux `ext4`, Post-Cache Baseline)

| Workload | `stratum-lsm` | RocksDB (`rocksdict`) | LMDB (`mmap`) |
|---|---:|---:|---:|
| **Sync Random Writes (`2,000` ops, `SyncData`)** | `5,670.4 ops/s` (`p50=160.2 µs`, `p99=341.5 µs`) | `5,841.1 ops/s` (`p50=156.0 µs`, `p99=265.9 µs`) | `4,368.8 ops/s` (`p50=141.2 µs`, `p99=479.7 µs`) |
| **Sync Random Writes (`2,000` ops, `SyncAll`)** | `5,598.0 ops/s` (`p50=154.6 µs`, `p99=608.6 µs`) | — | — |
| **Buffered Sequential Writes (`20,000` ops)** | `212,932.7 ops/s` (`p50=2.0 µs`, `p99=6.2 µs`) | `292,467.0 ops/s` (`p50=2.6 µs`, `p99=7.2 µs`) | `127,167.9 ops/s` (`1` op/txn) |
| **Buffered Random Writes (`20,000` ops)** | `126,187.0 ops/s` (`p50=2.1 µs`, `p99=4.9 µs`) | `274,681.5 ops/s` (`p50=3.0 µs`, `p99=7.6 µs`) | `127,245.3 ops/s` (`1` op/txn; `1.23M` single txn) |
| **Positive Point Reads (`10,000` ops, `20k` keys)** | `346,365.7 ops/s` (`p50=0.7 µs`, `p99=15.9 µs`) | `467,182.0 ops/s` (`p50=1.5 µs`, `p99=6.0 µs`) | `1,019,107.6 ops/s` (`p50=0.8 µs`, `p99=1.5 µs`) |
| **Missing-Key Point Reads (`10,000` ops, in-range)** | **`5,439,471.2 ops/s`** (`p50=0.1 µs`, `0.831%` FPR, `0` opens) | `1,859,426.6 ops/s` (`p50=0.4 µs`, `p99=0.7 µs`) | `1,273,386.9 ops/s` (`p50=0.7 µs`, `p99=1.0 µs`) |
| **100-Key Range Scans (`1,000` scans)** | `6,822.9 scans/s` (`176.99 MiB/s`, `p50=144.4 µs`) | `32,660.0 scans/s` (`847.20 MiB/s`, `p50=29.7 µs`) | `47,944.8 scans/s` (`1,243.69 MiB/s`, `p50=19.3 µs`) |
| **Writes During Compaction (`25,000` ops)** | `77,994.2 ops/s` (`p50=2.0 µs`, `max=65.06 ms`, `WAF=4.53x`) | `214,271.2 ops/s` (`p50=3.0 µs`, `max=3.12 ms`) | — |
| **Point Reads During Compaction (`5,000` ops)** | `345,087.8 ops/s` (`p50=1.1 µs`, `max=316.9 µs`) | `428,090.8 ops/s` (`p50=1.4 µs`, `max=84.6 µs`) | — |
| **Quiescent Point Reads (`5,000` ops)** | `444,800.0 ops/s` (`p50=0.4 µs`, `p99=15.7 µs`) | `691,382.1 ops/s` (`p50=1.3 µs`, `p99=1.8 µs`) | — |
| **Post-Compaction `SAF`** | `1.08x` (uncompressed, `WAF=2.48x`) | `1.18x` (`none`) / `0.75x` (`lz4`) | `4.43x` allocated high-water (no compact) |

## Architectural Improvements & Remaining Trade-offs

1. **Positive Point Reads (Resolved via Index + Block Cache):** `LsmEngine` pins SSTable block indexes in `sstable_index_cache` (without holding OS file descriptors open) and caches verified 4 KiB data blocks in a bounded 4,096-block `BlockCache`, lifting Linux `ext4` hit throughput to **`346,365.7 ops/s` (`p50 = 0.7 µs`)** (`87,760.7 ops/s` on local Windows 11 NTFS vs. `2,635.9 ops/s` pre-cache). LMDB (`mmap`) remains faster overall on warm positive hits (`1.02M ops/s`).
2. **Read Tail Spikes During Compaction (Resolved via Lock-Free Compaction I/O):** `run_compaction_on_level` snapshots input metadata under a short `manifest.read()` lock, executes all SSTable reads, k-way merge, and output writes lock-free under `compaction_mutex` with atomic SSTable ID allocation, and acquires `manifest.write()` only for the final atomic `MANIFEST` swap. On Linux `ext4`, concurrent read throughput reaches **`345,087.8 ops/s`** (`max = 316.9 µs`, down from a `241.89 ms` Windows pre-fix stall).
3. **Range Scans (`4.8x–7.0x` slower than RocksDB/LMDB):** `scan` still opens overlapping SSTables per call and materializes overlapping blocks into `Vec`s rather than streaming directly from the block cache.
4. **Write Stalls & Buffered Random Writes (`126k–78k ops/s` vs. `275k–214k ops/s` RocksDB):** `LsmEngine::put` runs `flush()` synchronously on the writer thread once `Memtable::is_flush_ready()` triggers instead of freezing an immutable memtable for a dedicated background flush thread, causing `45–110 ms` flush spikes.
5. **Compressed Footprint (`1.08x` vs. `0.75x` RocksDB LZ4) & Single-Writer Locking:** SSTable blocks are stored uncompressed and writes serialize through `&mut self`.
