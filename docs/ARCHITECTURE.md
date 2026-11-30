# Architecture

`stratum-lsm` is a leveled Log-Structured Merge-tree (LSM-tree) key-value engine implemented in pure safe Rust (`#![forbid(unsafe_code)]`) with zero external dependencies.

```text
Writes (put / delete)                         Reads (get / scan)
          │                                             │
          ▼                                             │
+-------------------+                                   │
| Write-Ahead Log   | (fsync before ACK)                │
| (Castagnoli CRC)  |                                   ▼
+-------------------+                         +-------------------+
          │                                   |  Active Memtable  |
          ▼                                   | (std::BTreeMap)   |
+-------------------+                         +-------------------+
|  Active Memtable  |                                   │
|  (Memory buffer)  | ──► [4 MiB threshold]             │ (if not found)
+-------------------+           │                       ▼
                                ▼             +-------------------+
                        +---------------+     |  L0 SSTables      |
                        | Flush to Disk | ──► |  (overlapping)    |
                        +---------------+     +-------------------+
                                                        │ [Leveled compaction, 10x]
                                                        ▼
                                              +-------------------+
                                              |  L1..L6 SSTables  |
                                              |  (disjoint runs)  |
                                              +-------------------+
```

## Core Components

1. **Memtable (`src/memtable.rs`):**
   - Sorted in-memory buffer backed by `std::collections::BTreeMap`.
   - Zero-allocation point lookups (`get`), sequence-tagged tombstones (`ValueKind::Tombstone`), and sorted, tombstone-filtered range scans (`scan`).
   - Tracks both payload bytes and estimated heap overhead against the configurable flush threshold (`4 MiB` default).

2. **Write-Ahead Log & Castagnoli CRC32C (`src/wal.rs`, `src/crc32c.rs`):**
   - Append-only binary framing: `[crc32c (u32) | len (u32) | seq (u64) | kind (u8) | klen (u32) | vlen (u32) | key | val]`.
   - Handcrafted Castagnoli CRC32C (`0x1EDC6F41` / reflected `0x82F63B78`, verified against `"123456789"` -> `0xE3069283`).
   - Startup replay validates structural invariants before allocating payload buffers and truncates torn tails idempotently.

3. **Immutable SSTables (`src/sstable.rs`):**
   - Divided into ~4 KiB data blocks, a Bloom filter block, a `[first_key, last_key, offset, len, count]` index block, and a 64-byte `"SST1"` footer.
   - Every block and the footer carry independent Castagnoli CRC32C checksums.
   - Binary search over `[first_key, last_key]` bounds disk reads to at most one 4 KiB data block per candidate table.

4. **Per-SSTable Bloom Filters (`src/bloom.rs`):**
   - Double-hashing `BloomFilter` (`bloom_hash_pair` with 64-bit chunk mixing, MurmurHash3 `fmix64` finalizer, odd coprime step `h2 |= 1`, and `"BLM1"` framing).
   - Built into every flushed and compacted SSTable at `10` bits/key ($k = 7$ probes), including `Tombstone` keys so deleted keys never skip newer tables and resurrect stale values.
   - Pinned in `bloom_cache` by `table_id` and evicted on compaction.

5. **Manifest & Safe File Replacement (`src/manifest.rs`):**
   - Tracks live SSTables across `L0..=L6`, `last_seq`, `next_table_id`, and `active_wal_segment` under a whole-file CRC32C checksum.
   - All flushes and manifest updates follow `write *.tmp -> sync_all -> rename -> sync_directory`.
   - Startup `cleanup_orphans` removes `*.tmp` files, unreferenced 6-digit `.sst` files, and obsolete `.wal` segments (`< active_wal_segment`).

6. **Leveled Compaction & Read Path (`src/engine.rs`):**
   - Background compaction worker (`lsm-compaction`, lazily started) and deterministic `compact_level` / `compact_all` APIs (`L0` trigger `4`, `10x` level multiplier).
   - `run_compaction_on_level` snapshots input metadata under a short `manifest.read()` lock, runs SSTable reads/merge/writes lock-free under `compaction_mutex`, and acquires `manifest.write()` only for the final atomic `MANIFEST` swap.
   - Tombstones are purged only when compacting into the bottommost level or when no deeper level overlaps the key.
   - `get` probes `Memtable -> L0 (newest first) -> L1..=L6` using `sstable_index_cache` (zero open file handles) and a bounded 4,096-block `BlockCache`; `scan` merges iterators via a binary min-heap ordered by `(key ASC, seq DESC)`.

7. **Safety Guardrails & Pluggable VFS (`src/safety.rs`, `src/fs.rs`):**
   - `ScratchDir` enforces `.lsm-scratch` sentinel verification, canonical path containment, and storage quotas (`2 GiB` default).
   - `Fs` / `FsFile` supports `RealFs`, `SimFs` (in-memory crash simulator), and `CountingFs` (barrier & byte-level telemetry).
