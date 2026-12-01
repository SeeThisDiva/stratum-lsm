//! Unified LSM-Tree Storage Engine & Newest-First Read/Scan Path.
//!
//! Integrates `Memtable`, `WalWriter` / `WalRecovery`, `SstableWriter` / `SstableReader`,
//! and `Manifest` into a cohesive crash-durable storage engine (`LsmEngine`):
//! - **Write Path (`put`, `delete`)**: Validate bounds -> assign monotonic `seq` -> append & `sync_all()`
//!   in WAL -> insert into `Memtable` -> auto-flush to L0 SSTable when `Memtable::is_flush_ready()`.
//! - **Point Read Path (`get`)**: Queries `Memtable` first, then `L0` SSTables newest-first, then
//!   `L1..=L6` SSTables. Stops immediately at the first match; if that match is a `ValueKind::Tombstone`,
//!   returns `Ok(None)` (shadowing all older SSTables).
//! - **Range Scan Path (`scan`)**: Uses a k-way `MergeScanIter` (`BinaryHeap`) across the `Memtable`
//!   and all overlapping SSTables, resolving key collisions by highest `seq`, dropping shadowed older
//!   versions, and filtering out tombstones.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::ops::{Bound, RangeBounds};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex, RwLock, RwLockReadGuard};
use std::thread::{self, JoinHandle};
use std::vec::IntoIter;

use crate::bloom::{BloomFilter, DEFAULT_BITS_PER_KEY};
use crate::error::StorageError;
use crate::failpoint::check_failpoint;
use crate::manifest::{
    flush_memtable_atomic_with_id, CompactionSummary, Manifest, OrphanCleanupSummary,
};
use crate::memtable::{
    is_empty_byte_range, Memtable, MemtableEntry, ValueKind, DEFAULT_FLUSH_THRESHOLD, MAX_KEY_SIZE,
    MAX_VALUE_SIZE,
};
use crate::safety::{ScratchDir, SENTINEL_FILE_NAME};
use crate::sstable::{
    locate_block_for_key, read_and_verify_block_by_meta, sst_file_name, BlockIndexEntry,
    SstableMeta, SstableReader, SstableWriter,
};
use crate::wal::{
    parse_wal_segment_number, wal_file_name, WalRecordKind, WalRecovery, WalRecoverySummary,
    WalSyncPolicy, WalWriter,
};

/// Internal heap item for k-way merge iteration ordered by `(key ASC, seq DESC)`.
#[derive(Debug, Eq, PartialEq)]
struct MergeHeapItem {
    key: Vec<u8>,
    seq: u64,
    kind: ValueKind,
    source_idx: usize,
}

impl Ord for MergeHeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // BinaryHeap in std is a max-heap, so we invert comparisons to get a min-heap on:
        // 1. Smallest key first (lexicographical ascending)
        // 2. Highest sequence number first (descending)
        // 3. Smallest source_idx as deterministic tie-breaker
        match other.key.cmp(&self.key) {
            Ordering::Equal => match self.seq.cmp(&other.seq) {
                Ordering::Equal => other.source_idx.cmp(&self.source_idx),
                ord => ord,
            },
            ord => ord,
        }
    }
}

impl PartialOrd for MergeHeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// K-way merging iterator over multiple sorted runs of `(Vec<u8>, MemtableEntry)`.
///
/// For any key that appears in multiple sources (or multiple times), yields only the single
/// entry with the highest sequence number `seq` and discards all older shadowed versions.
/// Preserves `ValueKind::Tombstone` entries (used by compaction and wrapped by `MergeScanIter`).
#[derive(Debug)]
pub struct MergeEntryIter {
    sources: Vec<IntoIter<(Vec<u8>, MemtableEntry)>>,
    heap: BinaryHeap<MergeHeapItem>,
    keys_dropped: usize,
}

impl MergeEntryIter {
    /// Constructs a new `MergeEntryIter` from a list of sorted `(key, MemtableEntry)` runs.
    pub fn new(runs: Vec<Vec<(Vec<u8>, MemtableEntry)>>) -> Self {
        let mut sources: Vec<IntoIter<(Vec<u8>, MemtableEntry)>> =
            runs.into_iter().map(|r| r.into_iter()).collect();
        let mut heap = BinaryHeap::with_capacity(sources.len());

        for (idx, src) in sources.iter_mut().enumerate() {
            if let Some((key, entry)) = src.next() {
                heap.push(MergeHeapItem {
                    key,
                    seq: entry.seq,
                    kind: entry.kind,
                    source_idx: idx,
                });
            }
        }

        Self {
            sources,
            heap,
            keys_dropped: 0,
        }
    }

    /// Returns the total count of older overwritten keys dropped during iteration.
    pub fn keys_dropped(&self) -> usize {
        self.keys_dropped
    }

    fn advance_source(&mut self, source_idx: usize) {
        if let Some((key, entry)) = self.sources[source_idx].next() {
            self.heap.push(MergeHeapItem {
                key,
                seq: entry.seq,
                kind: entry.kind,
                source_idx,
            });
        }
    }
}

impl Iterator for MergeEntryIter {
    type Item = (Vec<u8>, MemtableEntry);

    fn next(&mut self) -> Option<Self::Item> {
        let winner = self.heap.pop()?;
        self.advance_source(winner.source_idx);

        // Drain and discard any older shadowed entries for the exact same key
        while let Some(peeked) = self.heap.peek() {
            if peeked.key == winner.key {
                let shadowed = self.heap.pop().expect("peeked item exists");
                self.advance_source(shadowed.source_idx);
                self.keys_dropped += 1;
            } else {
                break;
            }
        }

        Some((
            winner.key,
            MemtableEntry {
                seq: winner.seq,
                kind: winner.kind,
            },
        ))
    }
}

/// User-facing merging scan iterator yielding strictly ascending, duplicate-free `(Vec<u8>, Vec<u8>)`
/// live key-value pairs across the Memtable and all on-disk SSTables, with tombstones filtered out.
#[derive(Debug)]
pub struct MergeScanIter {
    inner: MergeEntryIter,
}

impl MergeScanIter {
    /// Creates a new `MergeScanIter` from sorted runs of `(key, MemtableEntry)`.
    pub fn new(runs: Vec<Vec<(Vec<u8>, MemtableEntry)>>) -> Self {
        Self {
            inner: MergeEntryIter::new(runs),
        }
    }
}

impl Iterator for MergeScanIter {
    type Item = (Vec<u8>, Vec<u8>);

    fn next(&mut self) -> Option<Self::Item> {
        for (key, entry) in self.inner.by_ref() {
            if let ValueKind::Put(val) = entry.kind {
                return Some((key, val));
            }
            // If entry.kind is ValueKind::Tombstone, the tombstone already shadowed
            // all older entries for `key` inside `MergeEntryIter`, so we skip it.
        }
        None
    }
}

/// Telemetry summary returned when opening and recovering an `LsmEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineOpenSummary {
    /// Summary of WAL replay and any torn-tail truncation performed.
    pub wal_recovery: WalRecoverySummary,
    /// Summary of orphan `.tmp`, `.sst`, and obsolete `.wal` files cleaned up.
    pub orphan_cleanup: OrphanCleanupSummary,
}

/// Configuration parameters governing leveled compaction triggers, multipliers, and sizing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionOptions {
    /// Number of SSTables in L0 that trigger L0 -> L1 compaction (default: 4).
    pub l0_trigger_files: usize,
    /// Size multiplier between adjacent levels (default: 10).
    pub level_size_multiplier: usize,
    /// Base byte capacity of Level 1 (default: 10 MiB).
    pub l1_base_bytes: u64,
    /// Target output file size for compacted SSTables (default: 2 MiB).
    pub target_file_size: u64,
}

impl Default for CompactionOptions {
    fn default() -> Self {
        Self {
            l0_trigger_files: 4,
            level_size_multiplier: 10,
            l1_base_bytes: 10 * 1024 * 1024,
            target_file_size: 2 * 1024 * 1024,
        }
    }
}

impl CompactionOptions {
    /// Creates a new `CompactionOptions` with default parameters.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the L0 trigger file count.
    pub fn l0_trigger_files(mut self, count: usize) -> Self {
        self.l0_trigger_files = count;
        self
    }

    /// Sets the level size multiplier.
    pub fn level_size_multiplier(mut self, mult: usize) -> Self {
        self.level_size_multiplier = mult;
        self
    }

    /// Sets the L1 base capacity in bytes.
    pub fn l1_base_bytes(mut self, bytes: u64) -> Self {
        self.l1_base_bytes = bytes;
        self
    }

    /// Sets the target file size in bytes.
    pub fn target_file_size(mut self, size: u64) -> Self {
        self.target_file_size = size;
        self
    }
}

const DEFAULT_BLOCK_CACHE_CAPACITY: usize = 4096;

type CachedBlockEntries = Arc<Vec<(Vec<u8>, MemtableEntry)>>;

struct CachedSstableMeta {
    path: PathBuf,
    index: Vec<BlockIndexEntry>,
    bloom_filter: Option<BloomFilter>,
}

struct BlockCache {
    capacity: usize,
    map: HashMap<(u64, u64), CachedBlockEntries>,
    order: VecDeque<(u64, u64)>,
}

impl BlockCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            map: HashMap::new(),
            order: VecDeque::new(),
        }
    }

    fn get(&self, table_id: u64, block_offset: u64) -> Option<CachedBlockEntries> {
        self.map.get(&(table_id, block_offset)).cloned()
    }

    fn insert(&mut self, table_id: u64, block_offset: u64, entries: CachedBlockEntries) {
        let key = (table_id, block_offset);
        if let std::collections::hash_map::Entry::Occupied(mut e) = self.map.entry(key) {
            e.insert(entries);
            return;
        }
        while self.map.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                break;
            }
        }
        self.map.insert(key, entries);
        self.order.push_back(key);
    }

    fn evict_table(&mut self, table_id: u64) {
        self.map.retain(|&(tid, _), _| tid != table_id);
        self.order.retain(|&(tid, _)| tid != table_id);
    }
}

struct CompactorStatus {
    wake_requested: bool,
    in_progress: bool,
    shutdown: bool,
}

struct CompactorShared {
    scratch: ScratchDir,
    manifest: Arc<RwLock<Manifest>>,
    bloom_cache: Arc<RwLock<HashMap<u64, Option<BloomFilter>>>>,
    sstable_index_cache: Arc<RwLock<HashMap<u64, Arc<CachedSstableMeta>>>>,
    block_cache: Arc<RwLock<BlockCache>>,
    compaction_mutex: Arc<Mutex<()>>,
    next_table_id_alloc: Arc<AtomicU64>,
    options: Mutex<CompactionOptions>,
    auto_compaction: Arc<AtomicBool>,
    condvar: Condvar,
    status: Mutex<CompactorStatus>,
}

/// Snapshot of point-lookup and Bloom filter I/O metrics recorded by `LsmEngine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadStatsSnapshot {
    /// Total `LsmEngine::get` point lookup calls.
    pub point_lookups: u64,
    /// Point lookups satisfied directly from the active in-memory `Memtable`.
    pub memtable_hits: u64,
    /// Candidate SSTables skipped via `[min_key, max_key]` metadata range bounds.
    pub range_pruned_tables: u64,
    /// Candidate SSTables probed with a per-SSTable `BloomFilter`.
    pub bloom_checks: u64,
    /// Candidate SSTables definitively skipped by the `BloomFilter` (`may_contain == false`), saving disk block reads.
    pub bloom_negatives: u64,
    /// Candidate SSTables where the `BloomFilter` returned `true` (`may_contain == true`).
    pub bloom_positives: u64,
    /// Lookups where the `BloomFilter` returned `true` and the key (Put or Tombstone) was found in the SSTable.
    pub bloom_true_positives: u64,
    /// Lookups where the `BloomFilter` returned `true` but the key was NOT present in the SSTable.
    pub bloom_false_positives: u64,
    /// Total `.sst` files opened on disk during `get()` (skipped on in-memory Bloom filter negatives).
    pub sstables_opened: u64,
    /// Total SSTable Data Blocks read and CRC32C-verified from disk during `get()`.
    pub data_blocks_read: u64,
    /// Total SSTable Data Block bytes read from disk during `get()`.
    pub data_bytes_read: u64,
}

impl ReadStatsSnapshot {
    /// Calculates the empirical false positive rate (FPR) of the Bloom filter probes.
    ///
    /// Returns `0.0` if no negative or false positive outcomes occurred.
    pub fn empirical_fpr(&self) -> f64 {
        let denom = self.bloom_negatives + self.bloom_false_positives;
        if denom == 0 {
            0.0
        } else {
            self.bloom_false_positives as f64 / denom as f64
        }
    }
}

/// The unified LSM-Tree Key-Value Storage Engine combining Memtable, WAL, SSTables, and Manifest.
pub struct LsmEngine {
    scratch: ScratchDir,
    manifest: Arc<RwLock<Manifest>>,
    memtable: Memtable,
    wal: WalWriter,
    sync_policy: WalSyncPolicy,
    last_open_summary: EngineOpenSummary,
    options: CompactionOptions,
    auto_compaction: Arc<AtomicBool>,
    compactor_handle: Mutex<Option<JoinHandle<()>>>,
    compactor_shared: Arc<CompactorShared>,
    bloom_cache: Arc<RwLock<HashMap<u64, Option<BloomFilter>>>>,
    sstable_index_cache: Arc<RwLock<HashMap<u64, Arc<CachedSstableMeta>>>>,
    block_cache: Arc<RwLock<BlockCache>>,
    compaction_mutex: Arc<Mutex<()>>,
    next_table_id_alloc: Arc<AtomicU64>,
    bloom_enabled: AtomicBool,
    block_cache_enabled: AtomicBool,
    stats_point_lookups: AtomicU64,
    stats_memtable_hits: AtomicU64,
    stats_range_pruned_tables: AtomicU64,
    stats_bloom_checks: AtomicU64,
    stats_bloom_negatives: AtomicU64,
    stats_bloom_positives: AtomicU64,
    stats_bloom_true_positives: AtomicU64,
    stats_bloom_false_positives: AtomicU64,
    stats_sstables_opened: AtomicU64,
    stats_data_blocks_read: AtomicU64,
    stats_data_bytes_read: AtomicU64,
}

impl std::fmt::Debug for LsmEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LsmEngine")
            .field("scratch", &self.scratch)
            .field("manifest", &self.manifest)
            .field("memtable", &self.memtable)
            .field("wal", &self.wal)
            .field("sync_policy", &self.sync_policy)
            .field("last_open_summary", &self.last_open_summary)
            .field("options", &self.options)
            .field(
                "auto_compaction",
                &self.auto_compaction.load(AtomicOrdering::Relaxed),
            )
            .field(
                "bloom_enabled",
                &self.bloom_enabled.load(AtomicOrdering::Relaxed),
            )
            .finish()
    }
}

impl LsmEngine {
    /// Opens or initializes an `LsmEngine` inside `scratch` with the default 4 MiB memtable flush threshold.
    pub fn open(scratch: ScratchDir, sync_mode: bool) -> Result<Self, StorageError> {
        Self::open_with_flush_threshold(scratch, sync_mode, DEFAULT_FLUSH_THRESHOLD)
    }

    /// Opens or initializes an `LsmEngine` inside `scratch` with a custom memtable flush threshold.
    ///
    /// Recovery sequence:
    /// 1. Loads or creates `MANIFEST`.
    /// 2. Cleans up any uncommitted `*.tmp`, unreferenced `.sst`, and obsolete `.wal` (`< active_wal_segment`).
    /// 3. Discovers all WAL segments `>= manifest.active_wal_segment` in ascending order and replays them
    ///    into the `Memtable` (truncating any torn tail at the end of a segment).
    /// 4. Sets `memtable.next_seq` to `max(manifest.last_seq, recovered_highest_seq) + 1`.
    /// 5. Opens `WalWriter` on the current active WAL segment.
    pub fn open_with_flush_threshold(
        scratch: ScratchDir,
        sync_mode: bool,
        flush_threshold: usize,
    ) -> Result<Self, StorageError> {
        Self::open_with_sync_policy(scratch, WalSyncPolicy::from(sync_mode), flush_threshold)
    }

    /// Opens or initializes an `LsmEngine` with an explicit [`WalSyncPolicy`] and flush threshold.
    pub fn open_with_sync_policy(
        scratch: ScratchDir,
        sync_policy: WalSyncPolicy,
        flush_threshold: usize,
    ) -> Result<Self, StorageError> {
        scratch.verify_sentinel()?;

        // 1. Load or create Manifest
        let manifest = Manifest::load_or_create(&scratch)?;

        // 2. Sweep orphan .tmp, unreferenced .sst, and obsolete .wal (< active_wal_segment)
        let orphan_cleanup = manifest.cleanup_orphans(&scratch)?;

        // 3. Discover active WAL segments (>= manifest.active_wal_segment)
        let mut active_wal_segments: Vec<u64> = Vec::new();
        for path in scratch.fs().read_dir(scratch.root())? {
            if scratch.fs().is_file(&path) {
                if let Some(seg_num) = parse_wal_segment_number(&path) {
                    if seg_num >= manifest.active_wal_segment {
                        active_wal_segments.push(seg_num);
                    }
                }
            }
        }
        active_wal_segments.sort_unstable();

        let mut memtable = Memtable::with_flush_threshold(flush_threshold);
        let wal_recovery = if active_wal_segments.is_empty() {
            WalRecoverySummary {
                records_replayed: 0,
                highest_seq: 0,
                truncated_bytes: 0,
                valid_file_size: 0,
            }
        } else {
            let seg_names: Vec<String> = active_wal_segments
                .iter()
                .map(|&n| wal_file_name(n))
                .collect();
            WalRecovery::recover_segments(&seg_names, &scratch, &mut memtable)?
        };

        // 4. Ensure sequence number watermark reflects both flushed SSTables and replayed WAL records
        let max_known_seq = manifest.last_seq.max(wal_recovery.highest_seq);
        if max_known_seq >= 1 {
            let next_seq =
                max_known_seq
                    .checked_add(1)
                    .ok_or_else(|| StorageError::InvalidRecord {
                        offset: 0,
                        reason: "Recovered sequence number exhausted (u64::MAX)".to_string(),
                    })?;
            memtable.set_next_seq(next_seq);
        }

        // 5. Open WalWriter on the latest discovered WAL segment (or manifest.active_wal_segment),
        //    keeping manifest.active_wal_segment at its durable MANIFEST value until a flush commits.
        let active_seg = active_wal_segments
            .last()
            .copied()
            .map(|last_seg| manifest.active_wal_segment.max(last_seg))
            .unwrap_or(manifest.active_wal_segment);
        let wal = WalWriter::open_segment_with_policy(
            wal_file_name(active_seg),
            &scratch,
            active_seg,
            sync_policy,
        )?;

        let next_table_id_alloc = Arc::new(AtomicU64::new(manifest.next_table_id));
        let manifest = Arc::new(RwLock::new(manifest));
        let bloom_cache = Arc::new(RwLock::new(HashMap::new()));
        let sstable_index_cache = Arc::new(RwLock::new(HashMap::new()));
        let block_cache = Arc::new(RwLock::new(BlockCache::new(DEFAULT_BLOCK_CACHE_CAPACITY)));
        let compaction_mutex = Arc::new(Mutex::new(()));
        let options = CompactionOptions::default();
        let auto_compaction = Arc::new(AtomicBool::new(false));

        let compactor_shared = Arc::new(CompactorShared {
            scratch: scratch.clone(),
            manifest: Arc::clone(&manifest),
            bloom_cache: Arc::clone(&bloom_cache),
            sstable_index_cache: Arc::clone(&sstable_index_cache),
            block_cache: Arc::clone(&block_cache),
            compaction_mutex: Arc::clone(&compaction_mutex),
            next_table_id_alloc: Arc::clone(&next_table_id_alloc),
            options: Mutex::new(options.clone()),
            auto_compaction: Arc::clone(&auto_compaction),
            condvar: Condvar::new(),
            status: Mutex::new(CompactorStatus {
                wake_requested: false,
                in_progress: false,
                shutdown: false,
            }),
        });

        Ok(Self {
            scratch,
            manifest,
            memtable,
            wal,
            sync_policy,
            last_open_summary: EngineOpenSummary {
                wal_recovery,
                orphan_cleanup,
            },
            options,
            auto_compaction,
            compactor_handle: Mutex::new(None),
            compactor_shared,
            bloom_cache,
            sstable_index_cache,
            block_cache,
            compaction_mutex,
            next_table_id_alloc,
            bloom_enabled: AtomicBool::new(true),
            block_cache_enabled: AtomicBool::new(true),
            stats_point_lookups: AtomicU64::new(0),
            stats_memtable_hits: AtomicU64::new(0),
            stats_range_pruned_tables: AtomicU64::new(0),
            stats_bloom_checks: AtomicU64::new(0),
            stats_bloom_negatives: AtomicU64::new(0),
            stats_bloom_positives: AtomicU64::new(0),
            stats_bloom_true_positives: AtomicU64::new(0),
            stats_bloom_false_positives: AtomicU64::new(0),
            stats_sstables_opened: AtomicU64::new(0),
            stats_data_blocks_read: AtomicU64::new(0),
            stats_data_bytes_read: AtomicU64::new(0),
        })
    }

    /// Inserts or overwrites a key-value pair.
    ///
    /// In Sync mode (`sync_mode == true`), the mutation is encoded, written to the WAL,
    /// and synced to disk via `File::sync_all()` before being inserted into the `Memtable`
    /// and returning `Ok(())`. If the `Memtable` reaches its flush threshold, it is
    /// automatically flushed to a new Level-0 SSTable.
    pub fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), StorageError> {
        if key.len() > MAX_KEY_SIZE {
            return Err(StorageError::KeyTooLarge {
                size: key.len(),
                limit: MAX_KEY_SIZE,
            });
        }
        if value.len() > MAX_VALUE_SIZE {
            return Err(StorageError::ValueTooLarge {
                size: value.len(),
                limit: MAX_VALUE_SIZE,
            });
        }

        if self.memtable.is_flush_ready() {
            self.flush()?;
        }

        let seq = self.memtable.next_seq();
        if seq == u64::MAX {
            return Err(StorageError::InvalidRecord {
                offset: 0,
                reason: "Sequence number overflow: seq == u64::MAX".to_string(),
            });
        }
        self.wal.append(seq, WalRecordKind::Put, &key, &value)?;
        self.memtable.put_with_seq(key, value, seq)?;

        let wal_cap = (self.memtable.flush_threshold() as u64).saturating_mul(2);
        if self.memtable.is_flush_ready() || self.wal.bytes_written() >= wal_cap {
            let _ = self.flush();
        }

        Ok(())
    }

    /// Convenience helper to insert or overwrite a key-value pair from byte slices.
    pub fn put_slice(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.put(key.to_vec(), value.to_vec())
    }

    /// Deletes a key by writing a tombstone record to the WAL and `Memtable`.
    ///
    /// In Sync mode, the tombstone is fsynced to the WAL before returning `Ok(())`.
    /// If the `Memtable` reaches its flush threshold, it is automatically flushed to an L0 SSTable.
    pub fn delete(&mut self, key: Vec<u8>) -> Result<(), StorageError> {
        if key.len() > MAX_KEY_SIZE {
            return Err(StorageError::KeyTooLarge {
                size: key.len(),
                limit: MAX_KEY_SIZE,
            });
        }

        if self.memtable.is_flush_ready() {
            self.flush()?;
        }

        let seq = self.memtable.next_seq();
        if seq == u64::MAX {
            return Err(StorageError::InvalidRecord {
                offset: 0,
                reason: "Sequence number overflow: seq == u64::MAX".to_string(),
            });
        }
        self.wal.append(seq, WalRecordKind::Delete, &key, b"")?;
        self.memtable.delete_with_seq(key, seq)?;

        let wal_cap = (self.memtable.flush_threshold() as u64).saturating_mul(2);
        if self.memtable.is_flush_ready() || self.wal.bytes_written() >= wal_cap {
            let _ = self.flush();
        }

        Ok(())
    }

    /// Convenience helper to delete a key from a byte slice.
    pub fn delete_slice(&mut self, key: &[u8]) -> Result<(), StorageError> {
        self.delete(key.to_vec())
    }

    /// Explicitly flushes the active `Memtable` to an immutable Level-0 SSTable,
    /// rotates the WAL segment, updates `MANIFEST`, and deletes the old WAL segment.
    pub fn flush(&mut self) -> Result<Option<SstableMeta>, StorageError> {
        if self.memtable.is_empty() {
            return Ok(None);
        }
        let meta = {
            let mut manifest = self.manifest.write().unwrap();
            let table_id = alloc_table_id(&self.next_table_id_alloc, manifest.next_table_id);
            flush_memtable_atomic_with_id(
                &mut self.memtable,
                &mut self.wal,
                &mut manifest,
                &self.scratch,
                Some(table_id),
            )?
        };

        if meta.is_some() && self.auto_compaction.load(AtomicOrdering::Relaxed) {
            let l0_len = self
                .manifest
                .read()
                .unwrap()
                .levels
                .first()
                .map_or(0, Vec::len);
            if l0_len >= self.options.l0_trigger_files.max(1) {
                let _ = self.trigger_compaction();
            }
        }

        Ok(meta)
    }

    /// Point lookup across the `Memtable` and all on-disk SSTables, newest-first:
    /// 1. Active `Memtable`.
    /// 2. `Level 0` SSTables in reverse flush order (newest to oldest).
    /// 3. `Level 1..=N` SSTables from `L1` down to `LN` (newest to oldest).
    ///
    /// Returns `Ok(Some(value))` if the newest version of `key` is a `Put`, or `Ok(None)`
    /// if `key` does not exist or its newest version is a `Tombstone`.
    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        self.stats_point_lookups
            .fetch_add(1, AtomicOrdering::Relaxed);

        // 1. Check active in-memory Memtable first
        if let Some(entry) = self.memtable.get_entry(key) {
            self.stats_memtable_hits
                .fetch_add(1, AtomicOrdering::Relaxed);
            return match &entry.kind {
                ValueKind::Put(val) => Ok(Some(val.clone())),
                ValueKind::Tombstone => Ok(None),
            };
        }

        let use_bloom = self.bloom_enabled();
        let manifest = self.manifest.read().unwrap();

        // 2. Check Level 0 SSTables newest-first (levels[0] is ordered oldest -> newest)
        if let Some(l0_tables) = manifest.levels.first() {
            for meta in l0_tables.iter().rev() {
                if meta.entry_count == 0
                    || key < meta.min_key.as_slice()
                    || key > meta.max_key.as_slice()
                {
                    self.stats_range_pruned_tables
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    continue;
                }
                if let Some(entry) = self.probe_sstable_on_read(meta.table_id, key, use_bloom)? {
                    return match entry.kind {
                        ValueKind::Put(val) => Ok(Some(val)),
                        ValueKind::Tombstone => Ok(None),
                    };
                }
            }
        }

        // 3. Check Level 1..N SSTables (L1 -> LN, newest-first within each level if multiple match)
        for level_tables in manifest.levels.iter().skip(1) {
            for meta in level_tables.iter().rev() {
                if meta.entry_count == 0
                    || key < meta.min_key.as_slice()
                    || key > meta.max_key.as_slice()
                {
                    self.stats_range_pruned_tables
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    continue;
                }
                if let Some(entry) = self.probe_sstable_on_read(meta.table_id, key, use_bloom)? {
                    return match entry.kind {
                        ValueKind::Put(val) => Ok(Some(val)),
                        ValueKind::Tombstone => Ok(None),
                    };
                }
            }
        }

        Ok(None)
    }

    fn probe_sstable_on_read(
        &self,
        table_id: u64,
        key: &[u8],
        use_bloom: bool,
    ) -> Result<Option<MemtableEntry>, StorageError> {
        let cached_meta = {
            let guard = self.sstable_index_cache.read().unwrap();
            guard.get(&table_id).cloned()
        };

        let meta = match cached_meta {
            Some(m) => m,
            None => {
                self.stats_sstables_opened
                    .fetch_add(1, AtomicOrdering::Relaxed);
                let reader = SstableReader::open(sst_file_name(table_id), &self.scratch)?;
                let (path, index, bloom_filter) = reader.take_index_and_bloom();
                if use_bloom {
                    self.bloom_cache
                        .write()
                        .unwrap()
                        .insert(table_id, bloom_filter.clone());
                }
                let arc_meta = Arc::new(CachedSstableMeta {
                    path,
                    index,
                    bloom_filter,
                });
                self.sstable_index_cache
                    .write()
                    .unwrap()
                    .insert(table_id, Arc::clone(&arc_meta));
                arc_meta
            }
        };

        let mut bloom_checked = false;
        if use_bloom {
            if let Some(ref bf) = meta.bloom_filter {
                bloom_checked = true;
                self.stats_bloom_checks
                    .fetch_add(1, AtomicOrdering::Relaxed);
                if !bf.may_contain(key) {
                    self.stats_bloom_negatives
                        .fetch_add(1, AtomicOrdering::Relaxed);
                    return Ok(None);
                }
                self.stats_bloom_positives
                    .fetch_add(1, AtomicOrdering::Relaxed);
            }
        }

        let block_idx = match locate_block_for_key(&meta.index, key) {
            Some(i) => i,
            None => {
                if bloom_checked {
                    self.stats_bloom_false_positives
                        .fetch_add(1, AtomicOrdering::Relaxed);
                }
                return Ok(None);
            }
        };

        let blk = &meta.index[block_idx];
        let use_block_cache = self.block_cache_enabled.load(AtomicOrdering::Relaxed);
        let cached_entries = if use_block_cache {
            let guard = self.block_cache.read().unwrap();
            guard.get(table_id, blk.block_offset)
        } else {
            None
        };

        let entries = match cached_entries {
            Some(e) => e,
            None => {
                self.stats_sstables_opened
                    .fetch_add(1, AtomicOrdering::Relaxed);
                let decoded = Arc::new(read_and_verify_block_by_meta(
                    &meta.path,
                    &self.scratch,
                    blk,
                )?);
                self.stats_data_blocks_read
                    .fetch_add(1, AtomicOrdering::Relaxed);
                self.stats_data_bytes_read
                    .fetch_add(blk.block_len as u64, AtomicOrdering::Relaxed);
                if use_block_cache {
                    self.block_cache.write().unwrap().insert(
                        table_id,
                        blk.block_offset,
                        Arc::clone(&decoded),
                    );
                }
                decoded
            }
        };

        let found = match entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
            Ok(pos) => Some(entries[pos].1.clone()),
            Err(_) => None,
        };

        if bloom_checked {
            if found.is_some() {
                self.stats_bloom_true_positives
                    .fetch_add(1, AtomicOrdering::Relaxed);
            } else {
                self.stats_bloom_false_positives
                    .fetch_add(1, AtomicOrdering::Relaxed);
            }
        }

        Ok(found)
    }

    /// Performs a merged range scan across the active `Memtable` and all overlapping on-disk SSTables.
    ///
    /// Resolves duplicate keys across levels by choosing the entry with the highest sequence number `seq`,
    /// suppresses keys whose newest version is a deletion tombstone, and yields `(key, value)` pairs
    /// in strictly ascending lexicographical order.
    pub fn scan<R>(&self, range: R) -> Result<MergeScanIter, StorageError>
    where
        R: RangeBounds<[u8]>,
    {
        if is_empty_byte_range(&range) {
            return Ok(MergeScanIter::new(Vec::new()));
        }

        let mut runs: Vec<Vec<(Vec<u8>, MemtableEntry)>> = Vec::new();

        // 1. Collect matching entries (including tombstones!) from active Memtable
        let mem_run: Vec<(Vec<u8>, MemtableEntry)> = self
            .memtable
            .iter_entries()
            .filter(|(k, _)| range.contains(*k))
            .map(|(k, e)| (k.to_vec(), e.clone()))
            .collect();
        if !mem_run.is_empty() {
            runs.push(mem_run);
        }

        let manifest = self.manifest.read().unwrap();

        // 2. Collect matching entries from all overlapping SSTables across all levels
        for level_tables in &manifest.levels {
            for meta in level_tables.iter().rev() {
                if meta.entry_count == 0 {
                    continue;
                }

                // Prune whole SSTable if its [min_key, max_key] does not overlap `range`
                let before_start = match range.start_bound() {
                    Bound::Included(s) => meta.max_key.as_slice() < s,
                    Bound::Excluded(s) => meta.max_key.as_slice() <= s,
                    Bound::Unbounded => false,
                };
                if before_start {
                    continue;
                }

                let after_end = match range.end_bound() {
                    Bound::Included(e) => meta.min_key.as_slice() > e,
                    Bound::Excluded(e) => meta.min_key.as_slice() >= e,
                    Bound::Unbounded => false,
                };
                if after_end {
                    continue;
                }

                let mut reader = SstableReader::open(sst_file_name(meta.table_id), &self.scratch)?;
                let sst_run = reader.scan_entries((range.start_bound(), range.end_bound()))?;
                if !sst_run.is_empty() {
                    runs.push(sst_run);
                }
            }
        }

        Ok(MergeScanIter::new(runs))
    }

    /// Returns a read guard to the current `Manifest`.
    pub fn manifest(&self) -> RwLockReadGuard<'_, Manifest> {
        self.manifest.read().unwrap()
    }

    /// Returns a reference to the active in-memory `Memtable`.
    pub fn memtable(&self) -> &Memtable {
        &self.memtable
    }

    /// Returns a reference to the underlying `ScratchDir`.
    pub fn scratch(&self) -> &ScratchDir {
        &self.scratch
    }

    /// Returns the recovery and orphan cleanup summary from when this engine instance was opened.
    pub fn last_open_summary(&self) -> &EngineOpenSummary {
        &self.last_open_summary
    }

    /// Returns `true` if the engine is running in Sync mode (`SyncAll` or `SyncData`).
    pub fn sync_mode(&self) -> bool {
        self.sync_policy != WalSyncPolicy::None
    }

    /// Returns the engine's active [`WalSyncPolicy`].
    pub fn sync_policy(&self) -> WalSyncPolicy {
        self.sync_policy
    }

    /// Flushes OS buffers for the active WAL segment to durable storage via `sync_all()`.
    pub fn sync_wal(&mut self) -> Result<(), StorageError> {
        self.wal.sync()
    }

    /// Enables or disables automatic background compaction when L0 reaches `l0_trigger_files`.
    ///
    /// Defaults to `false` so existing manual compaction tests remain deterministic; enable
    /// this for production-like background compaction benchmarks.
    pub fn set_auto_compaction(&self, enabled: bool) {
        self.auto_compaction.store(enabled, AtomicOrdering::Relaxed);
        if enabled {
            self.ensure_compactor_started();
        }
    }

    /// Returns `true` if automatic background compaction triggering on flush is enabled.
    pub fn auto_compaction(&self) -> bool {
        self.auto_compaction.load(AtomicOrdering::Relaxed)
    }

    /// Returns the number of SSTable Bloom filters currently pinned in `bloom_cache`.
    pub fn bloom_cache_len(&self) -> usize {
        self.bloom_cache.read().unwrap().len()
    }

    /// Enables or disables the in-memory SSTable data-block cache (default: enabled).
    pub fn set_block_cache_enabled(&self, enabled: bool) {
        self.block_cache_enabled
            .store(enabled, AtomicOrdering::Relaxed);
    }

    /// Computes total on-disk footprint in bytes for all storage files in `scratch`
    /// (all `.wal`, `.sst`, `MANIFEST`, and temporary files, excluding `.lsm-scratch`).
    pub fn disk_footprint_bytes(&self) -> Result<u64, StorageError> {
        let mut total = 0u64;
        for path in self.scratch.fs().read_dir(self.scratch.root())? {
            if path.file_name().and_then(|n| n.to_str()) == Some(SENTINEL_FILE_NAME) {
                continue;
            }
            if self.scratch.fs().is_file(&path) {
                total = total.saturating_add(self.scratch.fs().metadata_len(&path)?);
            }
        }
        Ok(total)
    }

    /// Enables or disables consulting SSTable Bloom filters during point lookups (`get`).
    pub fn set_bloom_enabled(&self, enabled: bool) {
        self.bloom_enabled.store(enabled, AtomicOrdering::Relaxed);
    }

    /// Returns `true` if Bloom filters are enabled for point lookups.
    pub fn bloom_enabled(&self) -> bool {
        self.bloom_enabled.load(AtomicOrdering::Relaxed)
    }

    /// Captures a point-in-time snapshot of the engine's read and Bloom filter telemetry counters.
    pub fn read_stats(&self) -> ReadStatsSnapshot {
        ReadStatsSnapshot {
            point_lookups: self.stats_point_lookups.load(AtomicOrdering::Relaxed),
            memtable_hits: self.stats_memtable_hits.load(AtomicOrdering::Relaxed),
            range_pruned_tables: self.stats_range_pruned_tables.load(AtomicOrdering::Relaxed),
            bloom_checks: self.stats_bloom_checks.load(AtomicOrdering::Relaxed),
            bloom_negatives: self.stats_bloom_negatives.load(AtomicOrdering::Relaxed),
            bloom_positives: self.stats_bloom_positives.load(AtomicOrdering::Relaxed),
            bloom_true_positives: self
                .stats_bloom_true_positives
                .load(AtomicOrdering::Relaxed),
            bloom_false_positives: self
                .stats_bloom_false_positives
                .load(AtomicOrdering::Relaxed),
            sstables_opened: self.stats_sstables_opened.load(AtomicOrdering::Relaxed),
            data_blocks_read: self.stats_data_blocks_read.load(AtomicOrdering::Relaxed),
            data_bytes_read: self.stats_data_bytes_read.load(AtomicOrdering::Relaxed),
        }
    }

    /// Resets all read path telemetry counters to zero.
    pub fn reset_read_stats(&self) {
        self.stats_point_lookups.store(0, AtomicOrdering::Relaxed);
        self.stats_memtable_hits.store(0, AtomicOrdering::Relaxed);
        self.stats_range_pruned_tables
            .store(0, AtomicOrdering::Relaxed);
        self.stats_bloom_checks.store(0, AtomicOrdering::Relaxed);
        self.stats_bloom_negatives.store(0, AtomicOrdering::Relaxed);
        self.stats_bloom_positives.store(0, AtomicOrdering::Relaxed);
        self.stats_bloom_true_positives
            .store(0, AtomicOrdering::Relaxed);
        self.stats_bloom_false_positives
            .store(0, AtomicOrdering::Relaxed);
        self.stats_sstables_opened.store(0, AtomicOrdering::Relaxed);
        self.stats_data_blocks_read
            .store(0, AtomicOrdering::Relaxed);
        self.stats_data_bytes_read.store(0, AtomicOrdering::Relaxed);
    }

    /// Forces synchronous compaction of `level` into `level + 1`.
    pub fn compact_level(
        &mut self,
        level: usize,
    ) -> Result<Option<CompactionSummary>, StorageError> {
        self.compact_level_with_failpoint(level, None)
    }

    /// Recursively compacts all levels exceeding their score or file count until no level qualifies.
    pub fn compact_all(&mut self) -> Result<Vec<CompactionSummary>, StorageError> {
        let mut summaries = Vec::new();
        loop {
            let next_level = {
                let manifest = self.manifest.read().unwrap();
                pick_level_to_compact(&manifest, &self.options)
            };
            match next_level {
                Some(lvl) => {
                    if let Some(s) = self.compact_level(lvl)? {
                        summaries.push(s);
                    } else {
                        break;
                    }
                }
                None => break,
            }
        }
        Ok(summaries)
    }

    fn ensure_compactor_started(&self) {
        let mut handle_guard = self.compactor_handle.lock().unwrap();
        if handle_guard.is_none() {
            let thread_shared = Arc::clone(&self.compactor_shared);
            *handle_guard = thread::Builder::new()
                .name("lsm-compaction".to_string())
                .spawn(move || {
                    compactor_worker_loop(thread_shared);
                })
                .ok();
        }
    }

    /// Triggers background compaction on the asynchronous worker thread.
    pub fn trigger_compaction(&self) -> Result<(), StorageError> {
        self.ensure_compactor_started();
        let mut status = self.compactor_shared.status.lock().unwrap();
        status.wake_requested = true;
        self.compactor_shared.condvar.notify_all();
        Ok(())
    }

    /// Blocks until any in-flight background compaction has completed.
    pub fn wait_for_compaction(&self) -> Result<(), StorageError> {
        let mut status = self.compactor_shared.status.lock().unwrap();
        while status.in_progress || status.wake_requested {
            status = self.compactor_shared.condvar.wait(status).unwrap();
        }
        Ok(())
    }

    /// Returns `true` if background compaction is currently running or queued to run.
    pub fn compaction_in_progress(&self) -> bool {
        let status = self.compactor_shared.status.lock().unwrap();
        status.in_progress || status.wake_requested
    }

    /// Updates the compaction options for this engine and the background worker thread.
    pub fn set_compaction_options(&mut self, options: CompactionOptions) {
        *self.compactor_shared.options.lock().unwrap() = options.clone();
        self.options = options;
    }

    /// Forces synchronous compaction of `level` with an optional failpoint crash injection.
    pub fn compact_level_with_failpoint(
        &mut self,
        level: usize,
        failpoint: Option<&str>,
    ) -> Result<Option<CompactionSummary>, StorageError> {
        let res = run_compaction_on_level(
            &self.manifest,
            &self.compaction_mutex,
            &self.next_table_id_alloc,
            &self.scratch,
            &self.options,
            level,
            failpoint,
        );
        if let Ok(Some(ref summary)) = res {
            evict_compacted_tables(
                &self.bloom_cache,
                &self.sstable_index_cache,
                &self.block_cache,
                &summary.input_tables,
            );
        }
        res
    }
}

fn evict_compacted_tables(
    bloom_cache: &RwLock<HashMap<u64, Option<BloomFilter>>>,
    sstable_index_cache: &RwLock<HashMap<u64, Arc<CachedSstableMeta>>>,
    block_cache: &RwLock<BlockCache>,
    table_ids: &[u64],
) {
    {
        let mut cache = bloom_cache.write().unwrap();
        for id in table_ids {
            cache.remove(id);
        }
    }
    {
        let mut idx_cache = sstable_index_cache.write().unwrap();
        for id in table_ids {
            idx_cache.remove(id);
        }
    }
    {
        let mut blk_cache = block_cache.write().unwrap();
        for id in table_ids {
            blk_cache.evict_table(*id);
        }
    }
}

impl Drop for LsmEngine {
    fn drop(&mut self) {
        {
            let mut status = self.compactor_shared.status.lock().unwrap();
            status.shutdown = true;
            status.wake_requested = false;
            self.compactor_shared.condvar.notify_all();
        }
        if let Some(handle) = self.compactor_handle.lock().unwrap().take() {
            let _ = handle.join();
        }
    }
}

fn compactor_worker_loop(shared: Arc<CompactorShared>) {
    loop {
        {
            let mut status = shared.status.lock().unwrap();
            while !status.wake_requested && !status.shutdown {
                status = shared.condvar.wait(status).unwrap();
            }
            if status.shutdown {
                break;
            }
            status.wake_requested = false;
            status.in_progress = true;
        }

        if let Ok(scratch) =
            ScratchDir::open_with_fs(shared.scratch.root(), Arc::clone(shared.scratch.fs()))
        {
            let scratch = scratch.with_quota(shared.scratch.quota());
            if shared.auto_compaction.load(AtomicOrdering::Relaxed) {
                loop {
                    {
                        let status = shared.status.lock().unwrap();
                        if status.shutdown {
                            break;
                        }
                    }
                    let options = shared.options.lock().unwrap().clone();
                    let next_lvl = {
                        let manifest = shared.manifest.read().unwrap();
                        pick_level_to_compact_auto(&manifest, &options)
                    };
                    let progressed = match next_lvl {
                        Some(lvl) => match run_compaction_on_level(
                            &shared.manifest,
                            &shared.compaction_mutex,
                            &shared.next_table_id_alloc,
                            &scratch,
                            &options,
                            lvl,
                            None,
                        ) {
                            Ok(Some(summary)) => {
                                evict_compacted_tables(
                                    &shared.bloom_cache,
                                    &shared.sstable_index_cache,
                                    &shared.block_cache,
                                    &summary.input_tables,
                                );
                                true
                            }
                            Ok(None) | Err(_) => false,
                        },
                        None => false,
                    };
                    if !progressed {
                        break;
                    }
                }
            } else {
                let options = shared.options.lock().unwrap().clone();
                let next_lvl = {
                    let manifest = shared.manifest.read().unwrap();
                    pick_level_to_compact(&manifest, &options)
                };
                if let Some(lvl) = next_lvl {
                    if let Ok(Some(summary)) = run_compaction_on_level(
                        &shared.manifest,
                        &shared.compaction_mutex,
                        &shared.next_table_id_alloc,
                        &scratch,
                        &options,
                        lvl,
                        None,
                    ) {
                        evict_compacted_tables(
                            &shared.bloom_cache,
                            &shared.sstable_index_cache,
                            &shared.block_cache,
                            &summary.input_tables,
                        );
                    }
                }
            }
        }

        {
            let mut status = shared.status.lock().unwrap();
            status.in_progress = false;
            shared.condvar.notify_all();
        }
    }
}

fn level_capacity(options: &CompactionOptions, level: usize) -> u64 {
    if level == 0 {
        0
    } else {
        let mult = options.level_size_multiplier as u64;
        let exp = (level - 1) as u32;
        options
            .l1_base_bytes
            .saturating_mul(mult.saturating_pow(exp))
    }
}

fn pick_level_to_compact(manifest: &Manifest, options: &CompactionOptions) -> Option<usize> {
    if !manifest.levels.is_empty() && !manifest.levels[0].is_empty() {
        return Some(0);
    }
    let upper = manifest.levels.len().saturating_sub(1);
    for (lvl, tables) in manifest.levels.iter().enumerate().take(upper).skip(1) {
        let cap = level_capacity(options, lvl);
        let current_bytes: u64 = tables.iter().map(|m| m.file_size).sum();
        if current_bytes >= cap && !tables.is_empty() {
            return Some(lvl);
        }
    }
    None
}

fn pick_level_to_compact_auto(manifest: &Manifest, options: &CompactionOptions) -> Option<usize> {
    if !manifest.levels.is_empty() && manifest.levels[0].len() >= options.l0_trigger_files.max(1) {
        return Some(0);
    }
    let upper = manifest.levels.len().saturating_sub(1);
    for (lvl, tables) in manifest.levels.iter().enumerate().take(upper).skip(1) {
        let cap = level_capacity(options, lvl);
        let current_bytes: u64 = tables.iter().map(|m| m.file_size).sum();
        if current_bytes >= cap && !tables.is_empty() {
            return Some(lvl);
        }
    }
    None
}

fn alloc_table_id(counter: &AtomicU64, min_floor: u64) -> u64 {
    loop {
        let cur = counter.load(AtomicOrdering::SeqCst);
        let next = cur.max(min_floor);
        if counter
            .compare_exchange(
                cur,
                next + 1,
                AtomicOrdering::SeqCst,
                AtomicOrdering::SeqCst,
            )
            .is_ok()
        {
            return next;
        }
    }
}

fn run_compaction_on_level(
    manifest_lock: &RwLock<Manifest>,
    compaction_mutex: &Mutex<()>,
    next_table_id_alloc: &AtomicU64,
    scratch: &ScratchDir,
    options: &CompactionOptions,
    level: usize,
    failpoint: Option<&str>,
) -> Result<Option<CompactionSummary>, StorageError> {
    let _compaction_guard = compaction_mutex.lock().unwrap();

    // 1. Snapshot compaction plan under a brief read lock so readers and concurrent
    //    memtable flushes are not blocked during compaction I/O.
    let (target_level, input_table_ids, deeper_ranges, is_bottommost, base_next_table_id) = {
        let manifest = manifest_lock.read().unwrap();
        if level >= manifest.levels.len().saturating_sub(1) {
            return Ok(None);
        }

        let target_level = level + 1;
        let input_table_ids = if level == 0 {
            if manifest.levels[0].is_empty() {
                return Ok(None);
            }
            let min_key = manifest.levels[0]
                .iter()
                .map(|m| &m.min_key)
                .min()
                .unwrap()
                .clone();
            let max_key = manifest.levels[0]
                .iter()
                .map(|m| &m.max_key)
                .max()
                .unwrap()
                .clone();

            let mut ids: Vec<u64> = manifest.levels[0].iter().map(|m| m.table_id).collect();
            for g in &manifest.levels[1] {
                if g.max_key >= min_key && g.min_key <= max_key {
                    ids.push(g.table_id);
                }
            }
            ids
        } else {
            if manifest.levels[level].is_empty() {
                return Ok(None);
            }
            let candidate = manifest.levels[level][0].clone();
            let mut ids = vec![candidate.table_id];
            for g in &manifest.levels[target_level] {
                if g.max_key >= candidate.min_key && g.min_key <= candidate.max_key {
                    ids.push(g.table_id);
                }
            }
            ids
        };

        let is_bottommost = target_level >= manifest.levels.len().saturating_sub(1);
        let mut deeper_ranges: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        if !is_bottommost {
            for level_tables in manifest.levels.iter().skip(target_level + 1) {
                for meta in level_tables {
                    deeper_ranges.push((meta.min_key.clone(), meta.max_key.clone()));
                }
            }
        }

        (
            target_level,
            input_table_ids,
            deeper_ranges,
            is_bottommost,
            manifest.next_table_id,
        )
    };

    // 2. Execute all SSTable reads, k-way merge, and output SSTable writes lock-free.
    let mut runs: Vec<Vec<(Vec<u8>, MemtableEntry)>> = Vec::with_capacity(input_table_ids.len());
    for &table_id in &input_table_ids {
        let mut reader = SstableReader::open(sst_file_name(table_id), scratch)?;
        let entries = reader.iter_all_entries()?;
        runs.push(entries);
    }

    let mut merge_iter = MergeEntryIter::new(runs);
    let mut tombstones_dropped = 0usize;
    let mut surviving_entries: Vec<(Vec<u8>, MemtableEntry)> = Vec::new();

    for (key, entry) in merge_iter.by_ref() {
        if entry.is_tombstone() {
            let can_drop = if is_bottommost {
                true
            } else {
                !deeper_ranges.iter().any(|(min_k, max_k)| {
                    key.as_slice() >= min_k.as_slice() && key.as_slice() <= max_k.as_slice()
                })
            };

            if can_drop {
                tombstones_dropped += 1;
                continue;
            }
        }
        surviving_entries.push((key, entry));
    }

    let keys_dropped = merge_iter.keys_dropped();
    let mut new_tables: Vec<SstableMeta> = Vec::new();
    let target_size = options.target_file_size.max(256);

    let mut current_chunk: Vec<(Vec<u8>, MemtableEntry)> = Vec::new();
    let mut current_bytes = 0u64;

    for (k, e) in surviving_entries {
        let val_len = match &e.kind {
            ValueKind::Put(v) => v.len(),
            ValueKind::Tombstone => 0,
        };
        let approx_len = 17 + k.len() as u64 + val_len as u64;

        if current_bytes >= target_size && !current_chunk.is_empty() {
            let out_id = alloc_table_id(next_table_id_alloc, base_next_table_id);
            if new_tables.is_empty() && failpoint == Some("crash_mid_output_tmp") {
                inject_mid_output_tmp_failpoint(scratch, out_id)?;
            }

            let meta = SstableWriter::write_from_entries_with_bloom(
                current_chunk.iter().map(|(k, e)| (k.as_slice(), e)),
                out_id,
                target_level as u32,
                crate::sstable::DEFAULT_BLOCK_SIZE,
                DEFAULT_BITS_PER_KEY,
                scratch,
            )?;
            new_tables.push(meta);
            current_chunk.clear();
            current_bytes = 0;
        }

        current_bytes += approx_len;
        current_chunk.push((k, e));
    }

    if !current_chunk.is_empty() {
        let out_id = alloc_table_id(next_table_id_alloc, base_next_table_id);
        if new_tables.is_empty() && failpoint == Some("crash_mid_output_tmp") {
            inject_mid_output_tmp_failpoint(scratch, out_id)?;
        }

        let meta = SstableWriter::write_from_entries_with_bloom(
            current_chunk.iter().map(|(k, e)| (k.as_slice(), e)),
            out_id,
            target_level as u32,
            crate::sstable::DEFAULT_BLOCK_SIZE,
            DEFAULT_BITS_PER_KEY,
            scratch,
        )?;
        new_tables.push(meta);
    }

    if failpoint == Some("crash_after_output_sst_before_manifest") {
        return Err(StorageError::FailpointInjected(
            "crash_after_output_sst_before_manifest".to_string(),
        ));
    }

    if failpoint == Some("crash_mid_manifest_tmp") {
        let man_tmp = scratch.resolve_and_validate(crate::manifest::MANIFEST_TEMP_FILE_NAME)?;
        scratch
            .fs()
            .write(&man_tmp, b"corrupted_manifest_partial_bytes_bad_crc")?;
        scratch.fs().sync_dir(scratch.root())?;
        return Err(StorageError::FailpointInjected(
            "crash_mid_manifest_tmp".to_string(),
        ));
    }

    check_failpoint("compaction_after_output_before_manifest");

    // 3. Acquire manifest write lock only for the final atomic MANIFEST swap.
    let mut summary = {
        let mut manifest = manifest_lock.write().unwrap();
        manifest.apply_compaction(level, target_level, &input_table_ids, new_tables, scratch)?
    };
    summary.keys_dropped = keys_dropped;
    summary.tombstones_dropped = tombstones_dropped;

    check_failpoint("compaction_after_manifest_before_input_delete");

    if failpoint == Some("crash_after_manifest_before_input_delete") {
        return Err(StorageError::FailpointInjected(
            "crash_after_manifest_before_input_delete".to_string(),
        ));
    }

    for &id in &input_table_ids {
        let p = scratch.resolve_and_validate(sst_file_name(id))?;
        if scratch.fs().exists(&p) {
            scratch.fs().remove_file(&p)?;
        }
    }
    scratch.fs().sync_dir(scratch.root())?;

    Ok(Some(summary))
}

fn inject_mid_output_tmp_failpoint(scratch: &ScratchDir, out_id: u64) -> Result<(), StorageError> {
    let tmp_path = scratch.resolve_and_validate(crate::sstable::sst_temp_file_name(out_id))?;
    scratch.fs().write(
        &tmp_path,
        b"torn_halfway_written_data_blocks_and_incomplete_footer",
    )?;
    scratch.fs().sync_dir(scratch.root())?;
    Err(StorageError::FailpointInjected(
        "crash_mid_output_tmp".to_string(),
    ))
}
