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

    let rows: Vec<_> = db.scan(b"user:"..b"user;").collect();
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
- **Target OS (`Linux ext4` vs. Windows):** `std::fs::File::open` on a directory fails on Windows, so `sync_directory` is a no-op on non-Unix hosts. The 10,000-cycle process-kill run below executed on Windows 11 NTFS (`x86_64`); Linux `ext4` CI is configured in [`.github/workflows/ci.yml`](.github/workflows/ci.yml) and [scripts/run_wsl2_tests.sh](scripts/run_wsl2_tests.sh).
- **Storage & concurrency:** Blocks are uncompressed (`~1.08x` post-compaction space amplification) and writes serialize through `&mut self` with synchronous foreground memtable flushes.

## Verification & Benchmark Highlights

| Suite / Workload | Scope & Conditions | Key Result |
|---|---|---|
| **Simulated-Disk Fuzzer (`SimFs`)** | `1,000,000` crash-restart cycles (`409,636` injected faults, `100,000` idempotency checks) | `0` lost ACKed writes, `0` torn-record failures (`118.05s`) |
| **`fsync`-Omission Mutation Check** | Deliberate `fsync` omission at WAL, SSTable, Manifest, and Directory sites | **`4/4` mutations caught** in `1` trial each |
| **Process-Kill Fuzzer** | `10,000` real child kills/aborts across all `9` failpoint hooks *(Windows 11 NTFS host)* | `0` lost ACKed writes across `20,006` ACKed ops |
| **Sync Writes (`2,000` ops, `SyncData`)** | Native Rust (`CountingFs`-verified `2,000` barriers) on Windows 11 NTFS | `1,988.4 ops/s` (`p50=482.4 µs`, `p99=792.4 µs`) |
| **Missing-Key Reads (`10,000` queries)** | `10`-bpk handcrafted Bloom filters pinned in memory | `268,032.6 ops/s` (`0.811%` FPR, `99%+` I/O saved) |

## Documentation

- [Architecture](docs/ARCHITECTURE.md) — Memtable, WAL, SSTable layout, Bloom filters, leveled compaction, and read path
- [Durability Contract](docs/DURABILITY.md) — Formal crash invariants, fault model, and recovery rules
- [Testing & Fuzzing](docs/TESTING.md) — `SimFs` power-loss simulator, process-kill harness, and `fsync`-omission mutation checks
- [Benchmarks & Loss Analysis](docs/BENCHMARKS.md) — Telemetry, RocksDB/LMDB comparison with caveats, and architectural bottlenecks
- [Design Notes](docs/design-notes.md) — Key trade-offs and crash-recovery post-mortems

---

Built with AI coding assistants; design, durability contract, and verification are mine. Licensed under [MIT](LICENSE).
