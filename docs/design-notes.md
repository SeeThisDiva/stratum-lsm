# Design Notes & Post-Mortems

Key architectural trade-offs and crash-recovery post-mortems from building `stratum-lsm`.

## 1. Portable Directory `fsync` (`src/safety.rs`)

Safe file replacement (`write *.tmp -> sync_all -> rename -> sync_directory`) requires `File::open(dir)?.sync_all()` on Unix/Linux `ext4`. On Windows, opening a directory without `FILE_FLAG_BACKUP_SEMANTICS` fails with `PermissionDenied`. `sync_directory` uses `#[cfg(unix)]` for real directory `fsync` on Linux and returns `Ok(())` on non-Unix hosts so unit tests compile and run cross-platform, while `SimFs::sync_dir` enforces directory-`fsync` durability unconditionally on all host OSes.

## 2. OOM-Bomb Defense in Binary Decoders

Corrupted or crafted lengths in WAL, SSTable, or Manifest headers must never trigger capacity-overflow panics or multi-gigabyte allocations:
- `WalReader::read_next` validates `len == 17 + klen + vlen`, `klen <= MAX_KEY_SIZE`, `vlen <= MAX_VALUE_SIZE`, and `vlen == 0` for tombstones *before* allocating payload buffers.
- `Manifest::decode` and `SstableReader` (`open`, `iter_all_entries`, `read_and_verify_data_block`) bound `Vec::with_capacity` against remaining buffer bytes and return `ManifestCorrupted` / `SstableCorrupted`.

## 3. Tombstones in Per-SSTable Bloom Filters

Both memtable flushes and leveled compactions insert **every** entry's key—including `ValueKind::Tombstone`—into the SSTable's Bloom filter. Omitting tombstones would allow a point lookup for a deleted key to skip a newer SSTable containing the tombstone and resurrect a stale `Put` from a deeper level.

## 4. Post-Mortem: Premature `active_wal_segment` Advancement & Non-Atomic `Manifest`

- **Symptom:** Crashing inside `flush_memtable_atomic` between `wal_writer.rotate` (creating segment `N+1`) and `manifest.record_flush`, then reopening, compacting, crashing, and reopening lost acknowledged writes from WAL segment `N`.
- **Root Cause:** Recovery bumped `manifest.active_wal_segment = last_seg` (`N+1`) in memory even though segment `N` had not been flushed to an SSTable. Compaction then persisted `active_wal_segment = N+1` to `MANIFEST`, causing `cleanup_orphans` on the next restart to delete segment `N`. Additionally, `Manifest::record_flush` and `Manifest::apply_compaction` mutated `self` before `save()` succeeded.
- **Fix:** Recovery keeps `manifest.active_wal_segment` authoritative until a flush succeeds (`WalWriter` opens on `manifest.active_wal_segment.max(last_seg)`). `Manifest::record_flush` and `apply_compaction` stage changes on a cloned `Manifest`, persist via `staged.save(scratch)?`, and commit `*self = staged` only after `save()` succeeds.

## 5. Post-Mortem: `auto_compaction` Error Spin, WAL Quota Bypass & `u64::MAX` Sequence Overflow

- **Compactor Error Spin:** `compactor_worker_loop` previously discarded `Err(...)` from `run_compaction_on_level`, spinning infinitely on corrupt SSTables or quota errors while holding `in_progress = true`. It now breaks on `Err`, clears `in_progress`, and notifies waiters.
- **WAL Quota Bypass:** Hot-key overwrites kept the `Memtable` below `flush_threshold` while growing the WAL unboundedly past `scratch.quota()`. `WalWriter::append` now enforces `estimated_scratch_bytes` against `scratch.quota()`, and `LsmEngine` rotates/flushes when `wal.bytes_written() >= 2 * flush_threshold`.
- **Sequence Overflow:** `put_with_seq`, `delete_with_seq`, and recovery `max_known_seq` now use `checked_add(1)` and return `Err(StorageError::InvalidRecord)` instead of panicking in debug or wrapping to `0` in release.
