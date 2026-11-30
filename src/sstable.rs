//! Immutable on-disk Sorted String Table (SSTable) writer, reader, and block index.
//!
//! Enforces the durability and format rules in the durability specification–§7 and `docs/DURABILITY.md` §4:
//! - Safe file replacement pattern on flush: write `<id>.sst.tmp` -> `sync_all()` -> `rename` to `<id>.sst` -> `sync_directory()`.
//! - Data blocks (~4 KiB target size) with per-block Castagnoli CRC32C checksums.
//! - Bloom filter block with CRC32C checksum (extensible for Phase 6).
//! - Block Index mapping each data block's `[first_key, last_key]`, offset, and length, protected by CRC32C.
//! - Fixed 64-byte Footer with magic number (`0x5353_5431`, `"SST1"`) and footer CRC32C.

#![forbid(unsafe_code)]

use std::cmp::Ordering;
use std::io::SeekFrom;
use std::ops::{Bound, RangeBounds};
use std::path::{Path, PathBuf};

use crate::bloom::{BloomFilter, BLOOM_MAGIC, DEFAULT_BITS_PER_KEY};
use crate::crc32c::crc32c;
use crate::error::{SafetyError, StorageError};
use crate::failpoint::check_failpoint;
use crate::fs::{FsFile, OpenOptionsSpec};
use crate::memtable::{
    is_empty_byte_range, Memtable, MemtableEntry, ValueKind, MAX_KEY_SIZE, MAX_VALUE_SIZE,
};
use crate::safety::ScratchDir;

/// Default target size for an SSTable data block: 4 KiB (4,096 bytes).
pub const DEFAULT_BLOCK_SIZE: usize = 4 * 1024;

/// Magic number at the end of every SSTable footer (`"SST1"` in ASCII = `0x5353_5431`).
pub const SSTABLE_MAGIC: u32 = 0x5353_5431;

/// Fixed size of the SSTable footer in bytes.
pub const SSTABLE_FOOTER_SIZE: usize = 64;

/// Fixed size of a block trailer (`[count: u32][crc32c: u32]`).
pub const BLOCK_TRAILER_SIZE: usize = 8;

/// Fixed size of an entry header inside a data block (`[seq: u64][kind: u8][klen: u32][vlen: u32]`).
pub const SST_ENTRY_HEADER_SIZE: usize = 17;

/// Formats a table ID into the standard 6-digit zero-padded SSTable filename (e.g. `000001.sst`).
pub fn sst_file_name(table_id: u64) -> String {
    format!("{:06}.sst", table_id)
}

/// Formats a table ID into the temporary SSTable filename used before atomic rename (e.g. `000001.sst.tmp`).
pub fn sst_temp_file_name(table_id: u64) -> String {
    format!("{:06}.sst.tmp", table_id)
}

/// Parses an SSTable ID from a `.sst` file path with a zero-padded numeric stem of at least 6 ASCII digits.
pub fn parse_sst_table_id(path: &Path) -> Option<u64> {
    if path.extension().and_then(|ext| ext.to_str()) != Some("sst") {
        return None;
    }
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| stem.len() >= 6 && stem.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|stem| stem.parse::<u64>().ok())
}

/// Metadata summary for a live immutable SSTable on disk, stored in the Manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SstableMeta {
    /// Unique monotonically increasing SSTable identifier.
    pub table_id: u64,
    /// Compaction level (`0` for newly flushed memtables).
    pub level: u32,
    /// Total file size in bytes on disk.
    pub file_size: u64,
    /// Total number of entries (including tombstones) stored in the table.
    pub entry_count: u64,
    /// Minimum sequence number across all entries in the table.
    pub min_seq: u64,
    /// Maximum sequence number across all entries in the table.
    pub max_seq: u64,
    /// Smallest key in the table (lexicographical).
    pub min_key: Vec<u8>,
    /// Largest key in the table (lexicographical).
    pub max_key: Vec<u8>,
}

/// An entry in the SSTable's block index describing a single Data Block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockIndexEntry {
    /// First (smallest) key in the data block.
    pub first_key: Vec<u8>,
    /// Last (largest) key in the data block.
    pub last_key: Vec<u8>,
    /// Byte offset of the data block from the start of the `.sst` file.
    pub block_offset: u64,
    /// Total byte length of the data block (including its 8-byte trailer).
    pub block_len: u32,
    /// Number of key-value/tombstone entries inside the data block.
    pub entry_count: u32,
}

/// Fixed 64-byte footer located at the end of an SSTable file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SstableFooter {
    /// Byte offset of the Index Block.
    pub index_offset: u64,
    /// Byte length of the Index Block.
    pub index_len: u64,
    /// Byte offset of the Bloom Filter Block.
    pub bloom_offset: u64,
    /// Byte length of the Bloom Filter Block.
    pub bloom_len: u64,
    /// Total number of entries in the SSTable.
    pub entry_count: u64,
    /// Minimum sequence number in the SSTable.
    pub min_seq: u64,
    /// Maximum sequence number in the SSTable.
    pub max_seq: u64,
    /// Castagnoli CRC32C of the first 56 bytes of the footer.
    pub footer_crc32c: u32,
    /// Magic number (`SSTABLE_MAGIC`).
    pub magic: u32,
}

impl SstableFooter {
    /// Encodes the footer into a fixed 64-byte buffer, computing the CRC32C over bytes `0..56`.
    pub fn encode(&self) -> [u8; SSTABLE_FOOTER_SIZE] {
        let mut buf = [0u8; SSTABLE_FOOTER_SIZE];
        buf[0..8].copy_from_slice(&self.index_offset.to_le_bytes());
        buf[8..16].copy_from_slice(&self.index_len.to_le_bytes());
        buf[16..24].copy_from_slice(&self.bloom_offset.to_le_bytes());
        buf[24..32].copy_from_slice(&self.bloom_len.to_le_bytes());
        buf[32..40].copy_from_slice(&self.entry_count.to_le_bytes());
        buf[40..48].copy_from_slice(&self.min_seq.to_le_bytes());
        buf[48..56].copy_from_slice(&self.max_seq.to_le_bytes());
        let crc = crc32c(&buf[0..56]);
        buf[56..60].copy_from_slice(&crc.to_le_bytes());
        buf[60..64].copy_from_slice(&SSTABLE_MAGIC.to_le_bytes());
        buf
    }

    /// Decodes and validates a 64-byte footer buffer.
    pub fn decode(
        buf: &[u8; SSTABLE_FOOTER_SIZE],
        footer_offset: u64,
    ) -> Result<Self, StorageError> {
        let magic = u32::from_le_bytes(buf[60..64].try_into().expect("4 bytes"));
        if magic != SSTABLE_MAGIC {
            return Err(StorageError::SstableCorrupted {
                offset: footer_offset + 60,
                reason: format!(
                    "Invalid SSTable magic: expected 0x{:08X}, got 0x{:08X}",
                    SSTABLE_MAGIC, magic
                ),
            });
        }

        let stored_crc = u32::from_le_bytes(buf[56..60].try_into().expect("4 bytes"));
        let computed_crc = crc32c(&buf[0..56]);
        if stored_crc != computed_crc {
            return Err(StorageError::CrcMismatch {
                offset: footer_offset + 56,
                expected: stored_crc,
                actual: computed_crc,
            });
        }

        Ok(Self {
            index_offset: u64::from_le_bytes(buf[0..8].try_into().expect("8 bytes")),
            index_len: u64::from_le_bytes(buf[8..16].try_into().expect("8 bytes")),
            bloom_offset: u64::from_le_bytes(buf[16..24].try_into().expect("8 bytes")),
            bloom_len: u64::from_le_bytes(buf[24..32].try_into().expect("8 bytes")),
            entry_count: u64::from_le_bytes(buf[32..40].try_into().expect("8 bytes")),
            min_seq: u64::from_le_bytes(buf[40..48].try_into().expect("8 bytes")),
            max_seq: u64::from_le_bytes(buf[48..56].try_into().expect("8 bytes")),
            footer_crc32c: stored_crc,
            magic,
        })
    }
}

/// Builder that flushes a sorted sequence of entries or a `Memtable` to an immutable SSTable on disk.
pub struct SstableWriter;

impl SstableWriter {
    /// Flushes a `Memtable` to `<table_id:06>.sst` at level `level` inside `scratch`
    /// using the default 4 KiB block size and automatically building an embedded `BloomFilter`.
    pub fn write_from_memtable(
        memtable: &Memtable,
        table_id: u64,
        level: u32,
        scratch: &ScratchDir,
    ) -> Result<SstableMeta, StorageError> {
        let mut bloom = BloomFilter::new(memtable.len(), DEFAULT_BITS_PER_KEY);
        for (k, _) in memtable.iter_entries() {
            bloom.insert(k);
        }
        let bloom_bytes = bloom.encode();
        Self::write_from_memtable_with_block_size(
            memtable,
            table_id,
            level,
            DEFAULT_BLOCK_SIZE,
            &bloom_bytes,
            scratch,
        )
    }

    /// Writes an immutable SSTable from a slice or iterator of entries while automatically building
    /// and embedding a per-SSTable `BloomFilter` with `bits_per_key` (inserting both Puts and Tombstones).
    pub fn write_from_entries_with_bloom<'a, I>(
        entries: I,
        table_id: u64,
        level: u32,
        target_block_size: usize,
        bits_per_key: usize,
        scratch: &ScratchDir,
    ) -> Result<SstableMeta, StorageError>
    where
        I: IntoIterator<Item = (&'a [u8], &'a MemtableEntry)>,
    {
        let collected: Vec<(&'a [u8], &'a MemtableEntry)> = entries.into_iter().collect();
        let bloom = BloomFilter::from_keys(collected.iter().map(|(k, _)| *k), bits_per_key);
        let bloom_bytes = bloom.encode();
        Self::write_from_entries(
            collected,
            table_id,
            level,
            target_block_size,
            &bloom_bytes,
            scratch,
        )
    }

    /// Flushes a `Memtable` to `<table_id:06>.sst` with a configurable target block size and optional Bloom filter payload.
    pub fn write_from_memtable_with_block_size(
        memtable: &Memtable,
        table_id: u64,
        level: u32,
        target_block_size: usize,
        bloom_filter_bytes: &[u8],
        scratch: &ScratchDir,
    ) -> Result<SstableMeta, StorageError> {
        Self::write_from_entries(
            memtable.iter_entries(),
            table_id,
            level,
            target_block_size,
            bloom_filter_bytes,
            scratch,
        )
    }

    /// Writes an immutable SSTable from a strictly ascending iterator of `(&[u8], &MemtableEntry)`
    /// using the Safe File Replacement Pattern (`<id>.sst.tmp` -> `sync_all` -> `rename` -> `sync_directory`).
    pub fn write_from_entries<'a, I>(
        entries: I,
        table_id: u64,
        level: u32,
        target_block_size: usize,
        bloom_filter_bytes: &[u8],
        scratch: &ScratchDir,
    ) -> Result<SstableMeta, StorageError>
    where
        I: IntoIterator<Item = (&'a [u8], &'a MemtableEntry)>,
    {
        let block_size = target_block_size.max(64);
        let final_name = sst_file_name(table_id);
        let temp_name = sst_temp_file_name(table_id);

        let final_path = scratch.resolve_child_file_path(&final_name)?;
        let temp_path = scratch.resolve_child_file_path(&temp_name)?;

        let current_usage = scratch.calculate_total_size()?;
        if current_usage >= scratch.quota() {
            return Err(StorageError::Safety(SafetyError::QuotaExceeded {
                current_bytes: current_usage,
                max_bytes: scratch.quota(),
            }));
        }

        let mut file = scratch.fs().open_file(
            &temp_path,
            OpenOptionsSpec::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true),
        )?;

        let mut current_offset = 0u64;
        let mut index_entries: Vec<BlockIndexEntry> = Vec::new();
        let mut block_buf: Vec<u8> = Vec::with_capacity(block_size + 1024);
        let mut block_first_key: Option<Vec<u8>> = None;
        let mut block_last_key: Option<Vec<u8>> = None;
        let mut block_entry_count: u32 = 0;

        let mut total_entries: u64 = 0;
        let mut min_seq: u64 = u64::MAX;
        let mut max_seq: u64 = 0;
        let mut global_min_key: Option<Vec<u8>> = None;
        let mut global_max_key: Option<Vec<u8>> = None;

        for (key, entry) in entries {
            if key.len() > MAX_KEY_SIZE {
                return Err(StorageError::KeyTooLarge {
                    size: key.len(),
                    limit: MAX_KEY_SIZE,
                });
            }
            let (kind_byte, val_slice): (u8, &[u8]) = match &entry.kind {
                ValueKind::Put(v) => {
                    if v.len() > MAX_VALUE_SIZE {
                        return Err(StorageError::ValueTooLarge {
                            size: v.len(),
                            limit: MAX_VALUE_SIZE,
                        });
                    }
                    (0x01, v.as_slice())
                }
                ValueKind::Tombstone => (0x02, &[]),
            };

            if let Some(ref prev_max) = global_max_key {
                if key <= prev_max.as_slice() {
                    return Err(StorageError::SstableCorrupted {
                        offset: current_offset,
                        reason: "SSTable input entries must be in strictly ascending key order"
                            .to_string(),
                    });
                }
            }

            let entry_encoded_len = SST_ENTRY_HEADER_SIZE + key.len() + val_slice.len();

            // Flush current data block if adding this entry would exceed target block_size
            // and the current block already has at least one entry.
            if block_entry_count > 0
                && (block_buf.len() + entry_encoded_len + BLOCK_TRAILER_SIZE > block_size)
            {
                let written_len =
                    Self::flush_data_block(&mut *file, &mut block_buf, block_entry_count)?;
                index_entries.push(BlockIndexEntry {
                    first_key: block_first_key.take().expect("first_key present"),
                    last_key: block_last_key.take().expect("last_key present"),
                    block_offset: current_offset,
                    block_len: written_len,
                    entry_count: block_entry_count,
                });
                current_offset += written_len as u64;
                block_entry_count = 0;
            }

            if block_first_key.is_none() {
                block_first_key = Some(key.to_vec());
            }
            block_last_key = Some(key.to_vec());

            if global_min_key.is_none() {
                global_min_key = Some(key.to_vec());
            }
            global_max_key = Some(key.to_vec());

            if entry.seq < min_seq {
                min_seq = entry.seq;
            }
            if entry.seq > max_seq {
                max_seq = entry.seq;
            }

            // Encode entry into block_buf
            block_buf.extend_from_slice(&entry.seq.to_le_bytes());
            block_buf.push(kind_byte);
            block_buf.extend_from_slice(&(key.len() as u32).to_le_bytes());
            block_buf.extend_from_slice(&(val_slice.len() as u32).to_le_bytes());
            block_buf.extend_from_slice(key);
            block_buf.extend_from_slice(val_slice);

            block_entry_count += 1;
            total_entries += 1;
        }

        // Flush final remaining data block if non-empty
        if block_entry_count > 0 {
            let written_len =
                Self::flush_data_block(&mut *file, &mut block_buf, block_entry_count)?;
            index_entries.push(BlockIndexEntry {
                first_key: block_first_key.take().expect("first_key present"),
                last_key: block_last_key.take().expect("last_key present"),
                block_offset: current_offset,
                block_len: written_len,
                entry_count: block_entry_count,
            });
            current_offset += written_len as u64;
        }

        check_failpoint("sstable_mid_write");

        if total_entries == 0 {
            min_seq = 0;
        }

        // Write Bloom Filter Block: [bloom_filter_bytes][crc32c: u32]
        let bloom_offset = current_offset;
        let bloom_crc = crc32c(bloom_filter_bytes);
        file.write_all(bloom_filter_bytes)?;
        file.write_all(&bloom_crc.to_le_bytes())?;
        let bloom_len = (bloom_filter_bytes.len() + 4) as u64;
        current_offset += bloom_len;

        // Write Index Block: [entries...][block_count: u32][crc32c: u32]
        let index_offset = current_offset;
        let mut index_buf = Vec::with_capacity(index_entries.len() * 64 + 8);
        for idx in &index_entries {
            index_buf.extend_from_slice(&(idx.first_key.len() as u32).to_le_bytes());
            index_buf.extend_from_slice(&idx.first_key);
            index_buf.extend_from_slice(&(idx.last_key.len() as u32).to_le_bytes());
            index_buf.extend_from_slice(&idx.last_key);
            index_buf.extend_from_slice(&idx.block_offset.to_le_bytes());
            index_buf.extend_from_slice(&idx.block_len.to_le_bytes());
            index_buf.extend_from_slice(&idx.entry_count.to_le_bytes());
        }
        index_buf.extend_from_slice(&(index_entries.len() as u32).to_le_bytes());
        let index_crc = crc32c(&index_buf);
        index_buf.extend_from_slice(&index_crc.to_le_bytes());
        file.write_all(&index_buf)?;
        let index_len = index_buf.len() as u64;
        current_offset += index_len;

        // Write 64-byte Footer
        let footer = SstableFooter {
            index_offset,
            index_len,
            bloom_offset,
            bloom_len,
            entry_count: total_entries,
            min_seq,
            max_seq,
            footer_crc32c: 0,
            magic: SSTABLE_MAGIC,
        };
        let encoded_footer = footer.encode();
        file.write_all(&encoded_footer)?;
        current_offset += SSTABLE_FOOTER_SIZE as u64;

        // Safe File Replacement Pattern Step 2: fsync temporary file
        file.sync_all()?;
        drop(file);

        // Safe File Replacement Pattern Step 3: atomic rename
        scratch.fs().rename(&temp_path, &final_path)?;

        // Safe File Replacement Pattern Step 4: fsync parent directory
        if let Some(parent) = final_path.parent() {
            scratch.fs().sync_dir(parent)?;
        }

        Ok(SstableMeta {
            table_id,
            level,
            file_size: current_offset,
            entry_count: total_entries,
            min_seq,
            max_seq,
            min_key: global_min_key.unwrap_or_default(),
            max_key: global_max_key.unwrap_or_default(),
        })
    }

    fn flush_data_block(
        file: &mut dyn FsFile,
        block_buf: &mut Vec<u8>,
        entry_count: u32,
    ) -> Result<u32, StorageError> {
        block_buf.extend_from_slice(&entry_count.to_le_bytes());
        let crc = crc32c(block_buf);
        block_buf.extend_from_slice(&crc.to_le_bytes());
        file.write_all(block_buf)?;
        let len = block_buf.len() as u32;
        block_buf.clear();
        Ok(len)
    }
}

/// Telemetry outcome for a single SSTable point lookup (`get_entry_with_bloom`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SstableLookupOutcome {
    /// Whether a valid `BloomFilter` was consulted before searching the block index.
    pub bloom_checked: bool,
    /// Whether the `BloomFilter` definitively rejected `key` (`may_contain == false`), skipping all block I/O.
    pub bloom_rejected: bool,
    /// Number of Data Blocks read and CRC32C-verified from disk during this lookup (`0` or `1`).
    pub data_blocks_read: u64,
    /// Total bytes of Data Blocks read from disk during this lookup.
    pub data_bytes_read: u64,
}

/// Reader for an immutable on-disk SSTable, holding the verified footer, block index, and Bloom filter.
#[derive(Debug)]
pub struct SstableReader {
    file: Box<dyn FsFile>,
    path: PathBuf,
    file_size: u64,
    footer: SstableFooter,
    index: Vec<BlockIndexEntry>,
    raw_bloom_bytes: Vec<u8>,
    bloom_filter: Option<BloomFilter>,
}

impl SstableReader {
    /// Opens an SSTable inside `scratch`, verifying the footer magic/CRC, Bloom block CRC, and Index block CRC.
    pub fn open<P: AsRef<Path>>(path: P, scratch: &ScratchDir) -> Result<Self, StorageError> {
        let resolved = scratch.resolve_child_file_path(path)?;

        let mut file = scratch
            .fs()
            .open_file(&resolved, OpenOptionsSpec::new().read(true))?;
        let file_size = file.file_len()?;

        if file_size < SSTABLE_FOOTER_SIZE as u64 {
            return Err(StorageError::SstableCorrupted {
                offset: 0,
                reason: format!(
                    "SSTable file too small ({} bytes < {} footer bytes)",
                    file_size, SSTABLE_FOOTER_SIZE
                ),
            });
        }

        // 1. Read and verify 64-byte footer
        let footer_offset = file_size - SSTABLE_FOOTER_SIZE as u64;
        file.seek(SeekFrom::Start(footer_offset))?;
        let mut footer_buf = [0u8; SSTABLE_FOOTER_SIZE];
        file.read_exact(&mut footer_buf)?;
        let footer = SstableFooter::decode(&footer_buf, footer_offset)?;

        // Validate section offsets against file bounds
        if footer.bloom_len < 4
            || footer.index_len < 8
            || footer.bloom_offset.saturating_add(footer.bloom_len) > footer.index_offset
            || footer.index_offset.saturating_add(footer.index_len) != footer_offset
        {
            return Err(StorageError::SstableCorrupted {
                offset: footer_offset,
                reason: "SSTable footer section offsets or lengths are out of bounds".to_string(),
            });
        }

        let max_possible_entries = footer.bloom_offset / SST_ENTRY_HEADER_SIZE as u64;
        if footer.entry_count > max_possible_entries {
            return Err(StorageError::SstableCorrupted {
                offset: footer_offset,
                reason: format!(
                    "SSTable footer entry_count {} exceeds maximum possible ({}) for data section",
                    footer.entry_count, max_possible_entries
                ),
            });
        }

        // 2. Read and verify Bloom Filter Block
        file.seek(SeekFrom::Start(footer.bloom_offset))?;
        let mut bloom_raw = vec![0u8; footer.bloom_len as usize];
        file.read_exact(&mut bloom_raw)?;
        let bloom_payload_len = bloom_raw.len() - 4;
        let stored_bloom_crc =
            u32::from_le_bytes(bloom_raw[bloom_payload_len..].try_into().expect("4 bytes"));
        let computed_bloom_crc = crc32c(&bloom_raw[..bloom_payload_len]);
        if stored_bloom_crc != computed_bloom_crc {
            return Err(StorageError::CrcMismatch {
                offset: footer.bloom_offset + bloom_payload_len as u64,
                expected: stored_bloom_crc,
                actual: computed_bloom_crc,
            });
        }
        bloom_raw.truncate(bloom_payload_len);

        let bloom_filter = if bloom_raw.len() >= 4
            && u32::from_le_bytes(bloom_raw[0..4].try_into().expect("4 bytes")) == BLOOM_MAGIC
        {
            Some(BloomFilter::decode(&bloom_raw).map_err(|err| match err {
                StorageError::SstableCorrupted { reason, .. } => StorageError::SstableCorrupted {
                    offset: footer.bloom_offset,
                    reason,
                },
                other => other,
            })?)
        } else {
            None
        };
        let raw_bloom_bytes = if bloom_filter.is_some() {
            Vec::new()
        } else {
            bloom_raw
        };

        // 3. Read and verify Index Block
        file.seek(SeekFrom::Start(footer.index_offset))?;
        let mut index_raw = vec![0u8; footer.index_len as usize];
        file.read_exact(&mut index_raw)?;
        let crc_pos = index_raw.len() - 4;
        let stored_index_crc =
            u32::from_le_bytes(index_raw[crc_pos..].try_into().expect("4 bytes"));
        let computed_index_crc = crc32c(&index_raw[..crc_pos]);
        if stored_index_crc != computed_index_crc {
            return Err(StorageError::CrcMismatch {
                offset: footer.index_offset + crc_pos as u64,
                expected: stored_index_crc,
                actual: computed_index_crc,
            });
        }

        let count_pos = crc_pos - 4;
        let block_count =
            u32::from_le_bytes(index_raw[count_pos..crc_pos].try_into().expect("4 bytes")) as usize;

        // Minimum encoded size per BlockIndexEntry: first_key_len(4) + last_key_len(4) + block_offset(8) + block_len(4) + entry_count(4) = 24 bytes
        const MIN_INDEX_ENTRY_ENCODED_SIZE: usize = 24;
        let max_possible_blocks = count_pos / MIN_INDEX_ENTRY_ENCODED_SIZE;
        if block_count > max_possible_blocks {
            return Err(StorageError::SstableCorrupted {
                offset: footer.index_offset + count_pos as u64,
                reason: format!(
                    "SSTable index block_count {} exceeds maximum possible ({}) for index size {}",
                    block_count, max_possible_blocks, count_pos
                ),
            });
        }

        let mut cursor = 0usize;
        let mut index = Vec::with_capacity(block_count);
        for _ in 0..block_count {
            if cursor + 4 > count_pos {
                return Err(StorageError::SstableCorrupted {
                    offset: footer.index_offset + cursor as u64,
                    reason: "Truncated first_key_len in index block".to_string(),
                });
            }
            let fk_len =
                u32::from_le_bytes(index_raw[cursor..cursor + 4].try_into().expect("4 bytes"))
                    as usize;
            cursor += 4;
            if fk_len > MAX_KEY_SIZE || cursor + fk_len + 4 > count_pos {
                return Err(StorageError::SstableCorrupted {
                    offset: footer.index_offset + cursor as u64,
                    reason: "Invalid or truncated first_key in index block".to_string(),
                });
            }
            let first_key = index_raw[cursor..cursor + fk_len].to_vec();
            cursor += fk_len;

            let lk_len =
                u32::from_le_bytes(index_raw[cursor..cursor + 4].try_into().expect("4 bytes"))
                    as usize;
            cursor += 4;
            if lk_len > MAX_KEY_SIZE || cursor + lk_len + 16 > count_pos {
                return Err(StorageError::SstableCorrupted {
                    offset: footer.index_offset + cursor as u64,
                    reason: "Invalid or truncated last_key/metadata in index block".to_string(),
                });
            }
            let last_key = index_raw[cursor..cursor + lk_len].to_vec();
            cursor += lk_len;

            let block_offset =
                u64::from_le_bytes(index_raw[cursor..cursor + 8].try_into().expect("8 bytes"));
            cursor += 8;
            let block_len =
                u32::from_le_bytes(index_raw[cursor..cursor + 4].try_into().expect("4 bytes"));
            cursor += 4;
            let entry_count =
                u32::from_le_bytes(index_raw[cursor..cursor + 4].try_into().expect("4 bytes"));
            cursor += 4;

            if (block_len as usize) < BLOCK_TRAILER_SIZE
                || block_offset.saturating_add(block_len as u64) > footer.bloom_offset
            {
                return Err(StorageError::SstableCorrupted {
                    offset: footer.index_offset,
                    reason: "Data block offset/len is invalid or extends past data section"
                        .to_string(),
                });
            }

            let max_block_entries =
                (block_len as u64 - BLOCK_TRAILER_SIZE as u64) / SST_ENTRY_HEADER_SIZE as u64;
            if (entry_count as u64) > max_block_entries {
                return Err(StorageError::SstableCorrupted {
                    offset: footer.index_offset,
                    reason: format!(
                        "Data block entry_count {} exceeds maximum possible ({}) for block_len {}",
                        entry_count, max_block_entries, block_len
                    ),
                });
            }

            index.push(BlockIndexEntry {
                first_key,
                last_key,
                block_offset,
                block_len,
                entry_count,
            });
        }

        if cursor != count_pos {
            return Err(StorageError::SstableCorrupted {
                offset: footer.index_offset + cursor as u64,
                reason: "Index block byte length did not match decoded entries".to_string(),
            });
        }

        Ok(Self {
            file,
            path: resolved,
            file_size,
            footer,
            index,
            raw_bloom_bytes,
            bloom_filter,
        })
    }

    /// Returns the parsed 64-byte footer.
    pub fn footer(&self) -> &SstableFooter {
        &self.footer
    }

    /// Returns the in-memory block index slice.
    pub fn index(&self) -> &[BlockIndexEntry] {
        &self.index
    }

    /// Returns the Bloom filter bit array slice (or raw fallback bytes if non-`BLM1`).
    pub fn bloom_bytes(&self) -> &[u8] {
        match &self.bloom_filter {
            Some(bf) => bf.as_slice(),
            None => &self.raw_bloom_bytes,
        }
    }

    /// Returns a reference to the decoded `BloomFilter`, if present and valid.
    pub fn bloom_filter(&self) -> Option<&BloomFilter> {
        self.bloom_filter.as_ref()
    }

    /// Returns `true` if the key may be present in this SSTable according to its Bloom filter.
    ///
    /// If no Bloom filter is present, conservatively returns `true`.
    pub fn may_contain(&self, key: &[u8]) -> bool {
        match &self.bloom_filter {
            Some(bf) => bf.may_contain(key),
            None => true,
        }
    }

    /// Returns the file size on disk in bytes.
    pub fn file_size(&self) -> u64 {
        self.file_size
    }

    /// Returns the resolved file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn take_index_and_bloom(
        self,
    ) -> (PathBuf, Vec<BlockIndexEntry>, Option<BloomFilter>) {
        (self.path, self.index, self.bloom_filter)
    }

    /// Point lookup returning the `MemtableEntry` along with I/O telemetry outcome,
    /// optionally consulting the Bloom filter before any disk block reads.
    pub fn get_entry_with_bloom(
        &mut self,
        key: &[u8],
        use_bloom: bool,
    ) -> Result<(Option<MemtableEntry>, SstableLookupOutcome), StorageError> {
        let bloom_checked = use_bloom && self.bloom_filter.is_some();
        if use_bloom {
            if let Some(ref bf) = self.bloom_filter {
                if !bf.may_contain(key) {
                    return Ok((
                        None,
                        SstableLookupOutcome {
                            bloom_checked: true,
                            bloom_rejected: true,
                            data_blocks_read: 0,
                            data_bytes_read: 0,
                        },
                    ));
                }
            }
        }

        // Binary search for a block where first_key <= key <= last_key
        let idx = match locate_block_for_key(&self.index, key) {
            Some(i) => i,
            None => {
                return Ok((
                    None,
                    SstableLookupOutcome {
                        bloom_checked,
                        bloom_rejected: false,
                        data_blocks_read: 0,
                        data_bytes_read: 0,
                    },
                ));
            }
        };

        let block_len = self.index[idx].block_len as u64;
        let entries = self.read_and_verify_data_block(idx)?;
        let found = match entries.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
            Ok(pos) => Some(entries[pos].1.clone()),
            Err(_) => None,
        };

        Ok((
            found,
            SstableLookupOutcome {
                bloom_checked,
                bloom_rejected: false,
                data_blocks_read: 1,
                data_bytes_read: block_len,
            },
        ))
    }

    /// Point lookup returning the `MemtableEntry` (including sequence number and tombstone state) if present.
    ///
    /// Uses binary search over the block index (`[first_key, last_key]`) so at most ONE data block
    /// is read and CRC32C-verified from disk.
    pub fn get_entry(&mut self, key: &[u8]) -> Result<Option<MemtableEntry>, StorageError> {
        Ok(self.get_entry_with_bloom(key, true)?.0)
    }

    /// Point lookup returning `Ok(Some(value))` for live `Put` entries and `Ok(None)` if missing or tombstoned.
    pub fn get_value(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        match self.get_entry(key)? {
            Some(entry) => match entry.kind {
                ValueKind::Put(val) => Ok(Some(val)),
                ValueKind::Tombstone => Ok(None),
            },
            None => Ok(None),
        }
    }

    /// Reads and verifies all entries in the SSTable in ascending key order (including tombstones).
    pub fn iter_all_entries(&mut self) -> Result<Vec<(Vec<u8>, MemtableEntry)>, StorageError> {
        let mut expected_total = 0usize;
        for blk in &self.index {
            expected_total = expected_total.saturating_add(blk.entry_count as usize);
        }
        let max_cap = (self.footer.bloom_offset / SST_ENTRY_HEADER_SIZE as u64) as usize;
        let mut all = Vec::with_capacity(expected_total.min(max_cap));
        for idx in 0..self.index.len() {
            let block_entries = self.read_and_verify_data_block(idx)?;
            all.extend(block_entries);
        }
        Ok(all)
    }

    /// Scans a key range, reading and verifying only the Data Blocks whose `[first_key, last_key]`
    /// intervals overlap `range`. Returns entries (including tombstones for Phase 4 merge iterators).
    pub fn scan_entries<R>(
        &mut self,
        range: R,
    ) -> Result<Vec<(Vec<u8>, MemtableEntry)>, StorageError>
    where
        R: RangeBounds<[u8]>,
    {
        if is_empty_byte_range(&range) {
            return Ok(Vec::new());
        }

        let mut results = Vec::new();
        for idx in 0..self.index.len() {
            let blk = &self.index[idx];

            // Skip block if its largest key is before start_bound
            let before_start = match range.start_bound() {
                Bound::Included(s) => blk.last_key.as_slice() < s,
                Bound::Excluded(s) => blk.last_key.as_slice() <= s,
                Bound::Unbounded => false,
            };
            if before_start {
                continue;
            }

            // Stop scanning blocks if this block's smallest key is past end_bound
            let after_end = match range.end_bound() {
                Bound::Included(e) => blk.first_key.as_slice() > e,
                Bound::Excluded(e) => blk.first_key.as_slice() >= e,
                Bound::Unbounded => false,
            };
            if after_end {
                break;
            }

            let block_entries = self.read_and_verify_data_block(idx)?;
            for (k, entry) in block_entries {
                if range.contains(k.as_slice()) {
                    results.push((k, entry));
                }
            }
        }

        Ok(results)
    }

    fn read_and_verify_data_block(
        &mut self,
        block_index: usize,
    ) -> Result<Vec<(Vec<u8>, MemtableEntry)>, StorageError> {
        let meta = &self.index[block_index];
        let block_offset = meta.block_offset;
        let block_len = meta.block_len as usize;
        let expected_entries = meta.entry_count as usize;

        if block_len < BLOCK_TRAILER_SIZE {
            return Err(StorageError::SstableCorrupted {
                offset: block_offset,
                reason: "Data block length smaller than 8-byte trailer".to_string(),
            });
        }

        self.file.seek(SeekFrom::Start(block_offset))?;
        let mut raw = vec![0u8; block_len];
        self.file.read_exact(&mut raw)?;
        decode_verified_data_block(&raw, block_offset, expected_entries)
    }
}

pub(crate) fn locate_block_for_key(index: &[BlockIndexEntry], key: &[u8]) -> Option<usize> {
    index
        .binary_search_by(|blk| {
            if key < blk.first_key.as_slice() {
                Ordering::Greater
            } else if key > blk.last_key.as_slice() {
                Ordering::Less
            } else {
                Ordering::Equal
            }
        })
        .ok()
}

pub(crate) fn read_and_verify_block_by_meta(
    resolved_path: &Path,
    scratch: &ScratchDir,
    meta: &BlockIndexEntry,
) -> Result<Vec<(Vec<u8>, MemtableEntry)>, StorageError> {
    let block_len = meta.block_len as usize;
    let block_offset = meta.block_offset;
    let expected_entries = meta.entry_count as usize;
    if block_len < BLOCK_TRAILER_SIZE {
        return Err(StorageError::SstableCorrupted {
            offset: block_offset,
            reason: "Data block length smaller than 8-byte trailer".to_string(),
        });
    }
    let mut file = scratch
        .fs()
        .open_file(resolved_path, OpenOptionsSpec::new().read(true))?;
    file.seek(SeekFrom::Start(block_offset))?;
    let mut raw = vec![0u8; block_len];
    file.read_exact(&mut raw)?;
    decode_verified_data_block(&raw, block_offset, expected_entries)
}

fn decode_verified_data_block(
    raw: &[u8],
    block_offset: u64,
    expected_entries: usize,
) -> Result<Vec<(Vec<u8>, MemtableEntry)>, StorageError> {
    let block_len = raw.len();
    let crc_pos = block_len - 4;
    let stored_crc = u32::from_le_bytes(raw[crc_pos..].try_into().expect("4 bytes"));
    let computed_crc = crc32c(&raw[..crc_pos]);
    if stored_crc != computed_crc {
        return Err(StorageError::CrcMismatch {
            offset: block_offset + crc_pos as u64,
            expected: stored_crc,
            actual: computed_crc,
        });
    }

    let count_pos = crc_pos - 4;
    let trailer_count =
        u32::from_le_bytes(raw[count_pos..crc_pos].try_into().expect("4 bytes")) as usize;
    if trailer_count != expected_entries {
        return Err(StorageError::SstableCorrupted {
            offset: block_offset + count_pos as u64,
            reason: format!(
                "Data block entry count mismatch: trailer={}, index={}",
                trailer_count, expected_entries
            ),
        });
    }

    let max_entries_in_block = count_pos / SST_ENTRY_HEADER_SIZE;
    if expected_entries > max_entries_in_block {
        return Err(StorageError::SstableCorrupted {
            offset: block_offset + count_pos as u64,
            reason: format!(
                "Data block entry count {} exceeds maximum possible ({}) for {} payload bytes",
                expected_entries, max_entries_in_block, count_pos
            ),
        });
    }

    let mut cursor = 0usize;
    let mut out = Vec::with_capacity(expected_entries);
    for _ in 0..expected_entries {
        if cursor + SST_ENTRY_HEADER_SIZE > count_pos {
            return Err(StorageError::SstableCorrupted {
                offset: block_offset + cursor as u64,
                reason: "Truncated entry header in data block".to_string(),
            });
        }
        let seq = u64::from_le_bytes(raw[cursor..cursor + 8].try_into().expect("8 bytes"));
        let kind_byte = raw[cursor + 8];
        let klen =
            u32::from_le_bytes(raw[cursor + 9..cursor + 13].try_into().expect("4 bytes")) as usize;
        let vlen =
            u32::from_le_bytes(raw[cursor + 13..cursor + 17].try_into().expect("4 bytes")) as usize;
        cursor += SST_ENTRY_HEADER_SIZE;

        if klen > MAX_KEY_SIZE || vlen > MAX_VALUE_SIZE || cursor + klen + vlen > count_pos {
            return Err(StorageError::SstableCorrupted {
                offset: block_offset + cursor as u64,
                reason: "Invalid or truncated entry payload in data block".to_string(),
            });
        }

        let key = raw[cursor..cursor + klen].to_vec();
        cursor += klen;
        let val = raw[cursor..cursor + vlen].to_vec();
        cursor += vlen;

        let entry = match kind_byte {
            0x01 => MemtableEntry::new_put(val, seq),
            0x02 => {
                if !val.is_empty() {
                    return Err(StorageError::SstableCorrupted {
                        offset: block_offset + cursor as u64,
                        reason: "Tombstone entry in SSTable has non-empty value".to_string(),
                    });
                }
                MemtableEntry::new_tombstone(seq)
            }
            other => {
                return Err(StorageError::SstableCorrupted {
                    offset: block_offset + cursor as u64,
                    reason: format!("Invalid SSTable entry kind byte: 0x{:02X}", other),
                });
            }
        };

        out.push((key, entry));
    }

    if cursor != count_pos {
        return Err(StorageError::SstableCorrupted {
            offset: block_offset + cursor as u64,
            reason: "Data block payload length mismatch".to_string(),
        });
    }

    Ok(out)
}
