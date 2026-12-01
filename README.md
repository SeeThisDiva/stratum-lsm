# stratum-lsm

A crash-durable Log-Structured Merge-tree (LSM-tree) key-value storage engine built from scratch in pure Rust using **strictly the standard library** — zero external crate dependencies and `#![forbid(unsafe_code)]`.

## Quick Start

```rust
use stratum_lsm::{LsmEngine, ScratchDir};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = ScratchDir::create("./my_db")?;
    let mut db = LsmEngine::open(scratch, true)?; // sync_mode = true (fsync before ACK)

    db.put(b"user:1".to_vec(), b"alice".to_vec())?;
    assert_eq!(db.get(b"user:1")?, Some(b"alice".to_vec()));

    let rows: Vec<_> = db.scan(b"user:".as_slice()..b"user;".as_slice())?.collect();
    assert_eq!(rows.len(), 1);
    db.delete(b"user:1".to_vec())?;
    Ok(())
}
```

## Guarantees & Fault Model

In **Sync mode** (`WalSyncPolicy::SyncAll` or `SyncData`), `put` and `delete` return `Ok(())` only after the Castagnoli CRC32C-framed WAL record is appended and flushed through a storage write barrier (`File::sync_all` / `File::sync_data`).

- **All-or-nothing in-flight writes:** Power loss before `Ok(())` returns either recovers the complete record or truncates the torn tail during WAL replay.
- **Atomic SSTable & Manifest updates:** Flushes and compactions write to `*.tmp`, `fsync` the file, atomically `rename`, and `fsync` the parent directory before unlinking obsolete WAL segments or input SSTables.
- **Fault model boundary:** CRC32C detects silent corruption and halts safely, but does not self-heal bit rot. Hardware that lies about `FLUSH CACHE`/`FUA`, corruption of already-synced blocks, and non-ECC RAM bitflips are outside the fault model (see [docs/DURABILITY.md](docs/DURABILITY.md)).

## Honest Limitations

- **Simulated vs. physical disk:** `SimFs` models durable vs. pending page-cache bytes and unsynced directory entries; 1M `SimFs` crash cycles test the engine against that crash model, not physical disk firmware.
- **Target OS (`Linux ext4` vs. Windows):** `std::fs::File::open` on a directory fails on Windows, so `sync_directory` is a no-op on non-Unix hosts. Real-disk durability targets Linux `ext4` and is verified on Linux `ext4` in CI ([`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [`.github/workflows/ext4-fuzz-and-bench.yml`](.github/workflows/ext4-fuzz-and-bench.yml)); [scripts/run_wsl2_tests.sh](scripts/run_wsl2_tests.sh) supports local WSL2 `ext4` runs.
- **Storage & concurrency:** Blocks are uncompressed (`~1.08x` post-compaction space amplification) and writes serialize through `&mut self` with synchronous foreground memtable flushes.

## Verification & Benchmark Highlights

| Suite / Workload | Scope & Conditions | Key Result |
|---|---|---|
| **Process-Kill Fuzzer** | `10,000` real child kills/aborts across all `9` failpoint hooks (**Linux `ext4`**, `800` Inv-6 checks) | `0` lost ACKed writes across `21,236` ACKed ops (`46.61s`) |
| **Simulated-Disk Fuzzer (`SimFs`)** | `1,000,000` crash-restart cycles (`409,636` faults, `100,000` Inv-6 checks; `100k` re-verified on Linux `ext4`) | `0` lost ACKed writes, `0` torn-record failures (`118.05s`) |
| **`fsync`-Omission Mutation Check** | Deliberate `fsync` omission at WAL, SSTable, Manifest, and Directory sites | **`4/4` mutations caught** in `1` trial each |
| **Sync Writes (`2,000` ops, `SyncData`)** | Native Rust (`CountingFs`-verified `2,000` barriers) on **Linux `ext4`** | `5,670.4 ops/s` (`p50=160.2 µs`, `p99=341.5 µs`) |
| **Positive Point Reads (`10,000` ops)** | Index + bounded 4,096-block cache across `20,000` keys on **Linux `ext4`** | `346,365.7 ops/s` (`p50=0.7 µs`, `p99=15.9 µs`) |
| **Missing-Key Reads (`10,000` ops)** | `10`-bpk handcrafted Bloom filters pinned in memory on **Linux `ext4`** | `5,439,471.2 ops/s` (`0.831%` FPR, `0` `.sst` opens) |
| **Reads During Compaction (`5,000` ops)** | Lock-free compaction I/O (`5,000/5,000` concurrent overlap) on **Linux `ext4`** | `345,087.8 ops/s` (`p50=1.1 µs`, `max=316.9 µs`) |

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — Memtable, WAL, SSTable layout, Bloom filters, leveled compaction, and read path
- [Durability Contract](docs/DURABILITY.md) — Formal crash invariants, fault model, and recovery rules
- [Testing & Fuzzing](docs/TESTING.md) — `SimFs` power-loss simulator, process-kill harness, and `fsync`-omission mutation checks
- [Benchmarks & Loss Analysis](docs/BENCHMARKS.md) — Telemetry, RocksDB/LMDB comparison with caveats, and architectural bottlenecks
- [Design Notes](docs/design-notes.md) — Key trade-offs and crash-recovery post-mortems

---

Built with AI coding assistants; design, durability contract, and verification are mine. Licensed under [MIT](LICENSE).
