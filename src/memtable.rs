use std::collections::btree_map::{BTreeMap, Range};
use std::ops::{Bound, RangeBounds};

use crate::error::StorageError;

/// Maximum allowable key size: 1 KiB (1024 bytes).
pub const MAX_KEY_SIZE: usize = 1024;

/// Maximum allowable value size: 1 MiB (1,048,576 bytes).
pub const MAX_VALUE_SIZE: usize = 1024 * 1024;

/// Default memtable flush threshold: 4 MiB (4,194,304 bytes).
pub const DEFAULT_FLUSH_THRESHOLD: usize = 4 * 1024 * 1024;

/// Estimated heap memory overhead per entry in bytes (key Vec header, MemtableEntry, BTreeMap node amortized).
pub const ESTIMATED_ENTRY_OVERHEAD: usize = 96;

/// Returns `true` if a byte range has inverted or empty bounds (`start > end`, etc.)
/// so callers can short-circuit without panicking in `BTreeMap::range`.
pub(crate) fn is_empty_byte_range<R>(range: &R) -> bool
where
    R: RangeBounds<[u8]> + ?Sized,
{
    match (range.start_bound(), range.end_bound()) {
        (Bound::Included(s), Bound::Included(e)) => s > e,
        (Bound::Included(s), Bound::Excluded(e)) => s >= e,
        (Bound::Excluded(s), Bound::Included(e)) => s >= e,
        (Bound::Excluded(s), Bound::Excluded(e)) => s >= e,
        _ => false,
    }
}

/// Distinguishes between active user values and tombstone deletion markers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueKind {
    /// Active payload data for a key.
    Put(Vec<u8>),
    /// Deletion tombstone shadowing previous writes.
    Tombstone,
}

/// A versioned entry stored in the memtable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemtableEntry {
    /// Monotonically increasing sequence number assigned at write time.
    pub seq: u64,
    /// The entry value kind (active payload or tombstone marker).
    pub kind: ValueKind,
}

impl MemtableEntry {
    /// Creates a new active put entry with the given value and sequence number.
    pub fn new_put(value: Vec<u8>, seq: u64) -> Self {
        Self {
            seq,
            kind: ValueKind::Put(value),
        }
    }

    /// Creates a new tombstone entry with the given sequence number.
    pub fn new_tombstone(seq: u64) -> Self {
        Self {
            seq,
            kind: ValueKind::Tombstone,
        }
    }

    /// Returns `true` if this entry represents a deletion tombstone.
    pub fn is_tombstone(&self) -> bool {
        matches!(self.kind, ValueKind::Tombstone)
    }

    /// Returns a slice reference to the payload if this is an active put entry, or `None` if tombstone.
    pub fn value(&self) -> Option<&[u8]> {
        match &self.kind {
            ValueKind::Put(ref v) => Some(v.as_slice()),
            ValueKind::Tombstone => None,
        }
    }

    /// Returns the sequence number assigned to this entry.
    pub fn seq(&self) -> u64 {
        self.seq
    }
}

/// In-memory sorted memtable backed by `std::collections::BTreeMap`.
///
/// Provides point queries (`get`), mutations (`put`, `delete`), and ordered range scans (`scan`).
/// Maintains dynamic tracking of raw payload data size and estimated memory footprint for flush triggers.
#[derive(Debug)]
pub struct Memtable {
    map: BTreeMap<Vec<u8>, MemtableEntry>,
    raw_data_size: usize,
    estimated_memory_size: usize,
    flush_threshold: usize,
    next_seq: u64,
}

impl Default for Memtable {
    fn default() -> Self {
        Self::new()
    }
}

impl Memtable {
    /// Creates a new empty `Memtable` with the default 4 MiB flush threshold.
    pub fn new() -> Self {
        Self::with_flush_threshold(DEFAULT_FLUSH_THRESHOLD)
    }

    /// Creates a new empty `Memtable` with a customized flush threshold in bytes.
    pub fn with_flush_threshold(threshold: usize) -> Self {
        Self {
            map: BTreeMap::new(),
            raw_data_size: 0,
            estimated_memory_size: 0,
            flush_threshold: threshold,
            next_seq: 1,
        }
    }

    /// Returns the total number of distinct entries (including tombstones) currently held in the memtable.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if the memtable contains zero entries.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Returns the configured flush threshold in bytes.
    pub fn flush_threshold(&self) -> usize {
        self.flush_threshold
    }

    /// Returns the next sequence number that will be assigned to a write operation.
    pub fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Sets the next sequence number watermark (only advances if `next_seq > self.next_seq`).
    pub fn set_next_seq(&mut self, next_seq: u64) {
        if next_seq > self.next_seq {
            self.next_seq = next_seq;
        }
    }

    /// Clears all entries from the memtable while preserving `next_seq` and `flush_threshold`.
    pub fn clear(&mut self) {
        self.map.clear();
        self.raw_data_size = 0;
        self.estimated_memory_size = 0;
    }

    /// Returns the exact raw payload size in bytes (sum of key lengths plus live value lengths).
    pub fn raw_data_size(&self) -> usize {
        self.raw_data_size
    }

    /// Returns the estimated total heap memory usage in bytes, including amortized BTreeMap and entry overhead.
    pub fn estimated_memory_size(&self) -> usize {
        self.estimated_memory_size
    }

    /// Returns `true` if the estimated memory footprint has met or exceeded the flush threshold.
    pub fn is_flush_ready(&self) -> bool {
        self.estimated_memory_size >= self.flush_threshold
    }

    /// Performs a zero-heap-allocation point lookup for a key.
    ///
    /// Returns `Some(&[u8])` with the value slice if present and active.
    /// Returns `None` if the key does not exist or has been deleted (shadowed by a tombstone).
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.map.get(key).and_then(|entry| entry.value())
    }

    /// Looks up the raw `MemtableEntry` for a key, exposing sequence number and tombstone status.
    pub fn get_entry(&self, key: &[u8]) -> Option<&MemtableEntry> {
        self.map.get(key)
    }

    /// Inserts or overwrites a key-value pair, assigning an auto-incremented sequence number.
    ///
    /// Validates that `key.len() <= MAX_KEY_SIZE` (1 KiB) and `value.len() <= MAX_VALUE_SIZE` (1 MiB).
    pub fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<(), StorageError> {
        let seq = self.next_seq;
        self.put_with_seq(key, value, seq)
    }

    /// Inserts or overwrites a key-value pair with a caller-specified sequence number (e.g. during WAL replay).
    pub fn put_with_seq(
        &mut self,
        key: Vec<u8>,
        value: Vec<u8>,
        seq: u64,
    ) -> Result<(), StorageError> {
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

        let next_after = seq
            .checked_add(1)
            .ok_or_else(|| StorageError::InvalidRecord {
                offset: 0,
                reason: "Sequence number overflow: seq == u64::MAX".to_string(),
            })?;
        if next_after > self.next_seq {
            self.next_seq = next_after;
        }

        if let Some(existing) = self.map.get(&key) {
            if existing.seq > seq {
                return Ok(());
            }
        }

        let key_len = key.len();
        let val_len = value.len();
        let new_entry = MemtableEntry::new_put(value, seq);

        if let Some(old_entry) = self.map.insert(key, new_entry) {
            match old_entry.kind {
                ValueKind::Put(old_val) => {
                    self.raw_data_size = self.raw_data_size + val_len - old_val.len();
                    self.estimated_memory_size =
                        self.estimated_memory_size + val_len - old_val.len();
                }
                ValueKind::Tombstone => {
                    self.raw_data_size += val_len;
                    self.estimated_memory_size += val_len;
                }
            }
        } else {
            self.raw_data_size += key_len + val_len;
            self.estimated_memory_size += key_len + val_len + ESTIMATED_ENTRY_OVERHEAD;
        }

        Ok(())
    }

    /// Inserts or overwrites a key-value pair from borrowed byte slices.
    pub fn put_slice(&mut self, key: &[u8], value: &[u8]) -> Result<(), StorageError> {
        self.put(key.to_vec(), value.to_vec())
    }

    /// Inserts a deletion tombstone for the given key, shadowing any previous values.
    ///
    /// Assigns an auto-incremented sequence number.
    pub fn delete(&mut self, key: Vec<u8>) -> Result<(), StorageError> {
        let seq = self.next_seq;
        self.delete_with_seq(key, seq)
    }

    /// Inserts a deletion tombstone with a caller-specified sequence number.
    pub fn delete_with_seq(&mut self, key: Vec<u8>, seq: u64) -> Result<(), StorageError> {
        if key.len() > MAX_KEY_SIZE {
            return Err(StorageError::KeyTooLarge {
                size: key.len(),
                limit: MAX_KEY_SIZE,
            });
        }

        let next_after = seq
            .checked_add(1)
            .ok_or_else(|| StorageError::InvalidRecord {
                offset: 0,
                reason: "Sequence number overflow: seq == u64::MAX".to_string(),
            })?;
        if next_after > self.next_seq {
            self.next_seq = next_after;
        }

        if let Some(existing) = self.map.get(&key) {
            if existing.seq > seq {
                return Ok(());
            }
        }

        let key_len = key.len();
        let new_entry = MemtableEntry::new_tombstone(seq);

        if let Some(old_entry) = self.map.insert(key, new_entry) {
            match old_entry.kind {
                ValueKind::Put(old_val) => {
                    self.raw_data_size -= old_val.len();
                    self.estimated_memory_size -= old_val.len();
                }
                ValueKind::Tombstone => {}
            }
        } else {
            self.raw_data_size += key_len;
            self.estimated_memory_size += key_len + ESTIMATED_ENTRY_OVERHEAD;
        }

        Ok(())
    }

    /// Inserts a deletion tombstone for a key borrowed from a slice.
    pub fn delete_slice(&mut self, key: &[u8]) -> Result<(), StorageError> {
        self.delete(key.to_vec())
    }

    /// Scans a range of keys in strictly ascending lexicographical order, filtering out tombstones.
    ///
    /// Accepts any standard range bounds over `[u8]` (e.g. `..`, `(Bound::Included(a), Bound::Excluded(b))`).
    /// Returns a double-ended iterator yielding `(&[u8], &[u8])` pairs without heap allocations.
    /// Inverted or empty ranges (where start > end) return an empty iterator rather than panicking.
    pub fn scan<'a, R>(&'a self, range: R) -> MemtableScanIter<'a>
    where
        R: RangeBounds<[u8]>,
    {
        if is_empty_byte_range(&range) {
            MemtableScanIter { inner: None }
        } else {
            MemtableScanIter {
                inner: Some(self.map.range::<[u8], _>(range)),
            }
        }
    }

    /// Helper to scan keys starting from `start` up to `end` (half-open range `[start, end)`).
    pub fn scan_range<'a>(&'a self, start: &'a [u8], end: &'a [u8]) -> MemtableScanIter<'a> {
        self.scan((Bound::Included(start), Bound::Excluded(end)))
    }

    /// Helper to scan keys starting from `start` to the end of the memtable (`[start, ...)`).
    pub fn scan_from<'a>(&'a self, start: &'a [u8]) -> MemtableScanIter<'a> {
        self.scan((Bound::Included(start), Bound::Unbounded))
    }

    /// Helper to scan keys from the beginning of the memtable up to `end` (`[..., end)`).
    pub fn scan_to<'a>(&'a self, end: &'a [u8]) -> MemtableScanIter<'a> {
        self.scan((Bound::Unbounded, Bound::Excluded(end)))
    }

    /// Exposes an iterator over all raw entries (including tombstones) in lexicographical order.
    ///
    /// Used by SSTable writers during memtable flushes.
    pub fn iter_entries(&self) -> impl DoubleEndedIterator<Item = (&[u8], &MemtableEntry)> {
        self.map.iter().map(|(k, e)| (k.as_slice(), e))
    }
}

/// Double-ended iterator yielding active key-value pairs from a `Memtable::scan`.
///
/// Automatically filters out tombstone markers so the caller observes only live keys.
pub struct MemtableScanIter<'a> {
    inner: Option<Range<'a, Vec<u8>, MemtableEntry>>,
}

impl<'a> Iterator for MemtableScanIter<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        let iter = self.inner.as_mut()?;
        for (key, entry) in iter.by_ref() {
            if let ValueKind::Put(ref val) = entry.kind {
                return Some((key.as_slice(), val.as_slice()));
            }
        }
        None
    }
}

impl<'a> DoubleEndedIterator for MemtableScanIter<'a> {
    fn next_back(&mut self) -> Option<Self::Item> {
        let iter = self.inner.as_mut()?;
        while let Some((key, entry)) = iter.next_back() {
            if let ValueKind::Put(ref val) = entry.kind {
                return Some((key.as_slice(), val.as_slice()));
            }
        }
        None
    }
}
