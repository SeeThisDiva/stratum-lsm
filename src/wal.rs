//! Write-Ahead Log (WAL) writer, reader, rotation, and crash recovery.
//!
//! Enforces the durability contract specified in `docs/DURABILITY.md` §2–§5
//! and the durability specification:
//! - Little-endian binary framing with fixed 25-byte header.
//! - Per-record Castagnoli CRC32C checksums covering all bytes following `crc32c`.
//! - Fsync-before-ack discipline in Sync mode (`file.sync_all()`).
//! - Durable segment rotation with parent directory fsync (`sync_directory`).
//! - Crash recovery with clean torn-tail truncation and strict idempotency.

#![forbid(unsafe_code)]

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::crc32c::{crc32c, crc32c_update};
use crate::error::StorageError;
use crate::failpoint::{check_failpoint, is_failpoint_armed};
use crate::fs::{FsFile, OpenOptionsSpec};
use crate::memtable::{Memtable, MAX_KEY_SIZE, MAX_VALUE_SIZE};
use crate::safety::ScratchDir;

/// Fixed size of a WAL record header in bytes.
///
/// Header layout (25 bytes, little-endian):
/// - `crc32c`: `u32` (4 bytes, offset 0..4)
/// - `len`: `u32` (4 bytes, offset 4..8) = `17 + klen + vlen`
/// - `seq`: `u64` (8 bytes, offset 8..16)
/// - `kind`: `u8` (1 byte, offset 16..17)
/// - `klen`: `u32` (4 bytes, offset 17..21)
/// - `vlen`: `u32` (4 bytes, offset 21..25)
pub const WAL_RECORD_HEADER_SIZE: usize = 25;

/// Record kind discriminator for WAL entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WalRecordKind {
    /// Active key-value put operation (`0x01`).
    Put = 0x01,
    /// Tombstone deletion operation (`0x02`).
    Delete = 0x02,
}

impl TryFrom<u8> for WalRecordKind {
    type Error = StorageError;

    fn try_from(val: u8) -> Result<Self, Self::Error> {
        match val {
            0x01 => Ok(Self::Put),
            0x02 => Ok(Self::Delete),
            other => Err(StorageError::InvalidRecordKind(other)),
        }
    }
}

/// An in-memory decoded WAL mutation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecord {
    /// Monotonically increasing sequence number assigned to this mutation.
    pub seq: u64,
    /// Operation kind (`Put` or `Delete`).
    pub kind: WalRecordKind,
    /// User key bytes.
    pub key: Vec<u8>,
    /// User value bytes (empty for `Delete` tombstones).
    pub value: Vec<u8>,
}

impl WalRecord {
    /// Creates a new `Put` record.
    pub fn new_put(seq: u64, key: Vec<u8>, value: Vec<u8>) -> Self {
        Self {
            seq,
            kind: WalRecordKind::Put,
            key,
            value,
        }
    }

    /// Creates a new `Delete` tombstone record.
    pub fn new_delete(seq: u64, key: Vec<u8>) -> Self {
        Self {
            seq,
            kind: WalRecordKind::Delete,
            key,
            value: Vec::new(),
        }
    }

    /// Encodes this WAL record into its framed byte representation with Castagnoli CRC32C.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf =
            Vec::with_capacity(WAL_RECORD_HEADER_SIZE + self.key.len() + self.value.len());
        encode_wal_record_into(&mut buf, self.seq, self.kind, &self.key, &self.value);
        buf
    }
}

/// Encodes a single WAL record into `buf` (clearing `buf` first) and writes the Castagnoli CRC32C.
pub fn encode_wal_record_into(
    buf: &mut Vec<u8>,
    seq: u64,
    kind: WalRecordKind,
    key: &[u8],
    val: &[u8],
) {
    let klen = key.len() as u32;
    let vlen = val.len() as u32;
    let len: u32 = 17 + klen + vlen;
    let total_size = WAL_RECORD_HEADER_SIZE + (klen + vlen) as usize;

    buf.clear();
    buf.reserve(total_size);
    buf.extend_from_slice(&[0u8; 4]);
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(&seq.to_le_bytes());
    buf.push(kind as u8);
    buf.extend_from_slice(&klen.to_le_bytes());
    buf.extend_from_slice(&vlen.to_le_bytes());
    buf.extend_from_slice(key);
    buf.extend_from_slice(val);

    let checksum = crc32c(&buf[4..]);
    buf[0..4].copy_from_slice(&checksum.to_le_bytes());
}

/// Formats a segment number into the standard 6-digit zero-padded WAL file name (e.g. `000001.wal`).
pub fn wal_file_name(segment_num: u64) -> String {
    format!("{:06}.wal", segment_num)
}

/// Parses a WAL segment sequence number from a file path.
///
/// Returns `Some(u64)` if the file has extension `.wal` and a zero-padded numeric stem
/// of at least 6 ASCII digits; otherwise returns `None`.
pub fn parse_wal_segment_number(path: &Path) -> Option<u64> {
    if path.extension().and_then(|ext| ext.to_str()) != Some("wal") {
        return None;
    }
    path.file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| stem.len() >= 6 && stem.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|stem| stem.parse::<u64>().ok())
}

/// Durability sync policy applied after appending each record to the Write-Ahead Log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalSyncPolicy {
    /// Buffered writes only; no per-record fsync barrier is issued before acknowledging.
    None,
    /// Flushes modified file data via `File::sync_data()` (`fdatasync`) before acknowledging.
    SyncData,
    /// Flushes modified file data and metadata via `File::sync_all()` (`fsync`) before acknowledging.
    SyncAll,
}

impl From<bool> for WalSyncPolicy {
    fn from(sync_mode: bool) -> Self {
        if sync_mode {
            Self::SyncAll
        } else {
            Self::None
        }
    }
}

/// Write-Ahead Log writer managing sequential appends, fsync-before-ack, and rotation.
#[derive(Debug)]
pub struct WalWriter {
    file: Box<dyn FsFile>,
    segment_num: u64,
    scratch: ScratchDir,
    sync_policy: WalSyncPolicy,
    path: PathBuf,
    bytes_written: u64,
    estimated_scratch_bytes: u64,
    encode_buf: Vec<u8>,
}

impl WalWriter {
    /// Opens an existing WAL file or creates a new one inside the scratch directory.
    ///
    /// Validates path containment within `scratch`. If creating a new file,
    /// calls `sync_dir` on the parent directory before returning.
    pub fn open<P: AsRef<Path>>(
        path: P,
        scratch: &ScratchDir,
        sync_mode: bool,
    ) -> Result<Self, StorageError> {
        Self::open_with_policy(path, scratch, WalSyncPolicy::from(sync_mode))
    }

    /// Opens an existing WAL file or creates a new one using an explicit [`WalSyncPolicy`].
    pub fn open_with_policy<P: AsRef<Path>>(
        path: P,
        scratch: &ScratchDir,
        sync_policy: WalSyncPolicy,
    ) -> Result<Self, StorageError> {
        let resolved = scratch.resolve_child_file_path(path)?;
        let fs = scratch.fs();
        let exists = fs.exists(&resolved);
        let segment_num = parse_wal_segment_number(&resolved).unwrap_or(1);

        if let Some(parent) = resolved.parent() {
            if !fs.exists(parent) {
                fs.create_dir_all(parent)?;
            }
        }

        let file = fs.open_file(
            &resolved,
            OpenOptionsSpec::new().read(true).create(true).append(true),
        )?;

        let bytes_written = file.file_len()?;

        if !exists {
            if let Some(parent) = resolved.parent() {
                fs.sync_dir(parent)?;
            }
        }

        let estimated_scratch_bytes = scratch.calculate_total_size()?;
        let owned_scratch = scratch.clone();

        Ok(Self {
            file,
            segment_num,
            scratch: owned_scratch,
            sync_policy,
            path: resolved,
            bytes_written,
            estimated_scratch_bytes,
            encode_buf: Vec::with_capacity(4096),
        })
    }

    /// Opens or creates a WAL segment with an explicitly designated segment number.
    pub fn open_segment<P: AsRef<Path>>(
        path: P,
        scratch: &ScratchDir,
        segment_num: u64,
        sync_mode: bool,
    ) -> Result<Self, StorageError> {
        Self::open_segment_with_policy(path, scratch, segment_num, WalSyncPolicy::from(sync_mode))
    }

    /// Opens or creates a WAL segment with an explicit segment number and [`WalSyncPolicy`].
    pub fn open_segment_with_policy<P: AsRef<Path>>(
        path: P,
        scratch: &ScratchDir,
        segment_num: u64,
        sync_policy: WalSyncPolicy,
    ) -> Result<Self, StorageError> {
        let mut writer = Self::open_with_policy(path, scratch, sync_policy)?;
        writer.segment_num = segment_num;
        Ok(writer)
    }

    /// Appends a mutation record to the WAL.
    ///
    /// Validates that `key.len() <= MAX_KEY_SIZE` (1024) and `val.len() <= MAX_VALUE_SIZE` (1048576).
    /// Serializes header and payload into buffer, calculates CRC32C over bytes 4 through end,
    /// and writes the record to disk.
    ///
    /// In `sync_mode`, invokes `file.sync_all()` before returning `Ok(())`.
    pub fn append(
        &mut self,
        seq: u64,
        kind: WalRecordKind,
        key: &[u8],
        val: &[u8],
    ) -> Result<(), StorageError> {
        if key.len() > MAX_KEY_SIZE {
            return Err(StorageError::KeyTooLarge {
                size: key.len(),
                limit: MAX_KEY_SIZE,
            });
        }
        if val.len() > MAX_VALUE_SIZE {
            return Err(StorageError::ValueTooLarge {
                size: val.len(),
                limit: MAX_VALUE_SIZE,
            });
        }
        if kind == WalRecordKind::Delete && !val.is_empty() {
            return Err(StorageError::InvalidRecord {
                offset: self.bytes_written,
                reason: "Delete tombstone record cannot contain a non-empty value".to_string(),
            });
        }

        let total_size = WAL_RECORD_HEADER_SIZE + key.len() + val.len();
        let quota = self.scratch.quota();
        if self.estimated_scratch_bytes >= quota
            || self
                .estimated_scratch_bytes
                .saturating_add(total_size as u64)
                > quota
        {
            let exact = self.scratch.calculate_total_size()?;
            self.estimated_scratch_bytes = exact;
            if exact >= quota || exact.saturating_add(total_size as u64) > quota {
                return Err(StorageError::Safety(
                    crate::error::SafetyError::QuotaExceeded {
                        current_bytes: exact,
                        max_bytes: quota,
                    },
                ));
            }
        }

        encode_wal_record_into(&mut self.encode_buf, seq, kind, key, val);

        if is_failpoint_armed("wal_after_header_before_body") {
            self.file
                .write_all(&self.encode_buf[..WAL_RECORD_HEADER_SIZE])?;
            check_failpoint("wal_after_header_before_body");
            self.file
                .write_all(&self.encode_buf[WAL_RECORD_HEADER_SIZE..])?;
        } else {
            self.file.write_all(&self.encode_buf)?;
        }
        self.bytes_written += total_size as u64;
        self.estimated_scratch_bytes = self
            .estimated_scratch_bytes
            .saturating_add(total_size as u64);

        check_failpoint("wal_after_body_before_fsync");

        match self.sync_policy {
            WalSyncPolicy::SyncAll => self.file.sync_all()?,
            WalSyncPolicy::SyncData => self.file.sync_data()?,
            WalSyncPolicy::None => {}
        }

        check_failpoint("wal_after_fsync_before_return");

        Ok(())
    }

    /// Explicitly synchronizes written file data and metadata to storage media via `sync_all()`.
    pub fn sync(&mut self) -> Result<(), StorageError> {
        self.file.sync_all()?;
        Ok(())
    }

    /// Rotates to a new WAL segment.
    ///
    /// 1. Flushes and syncs the current active file (`self.file.sync_all()`).
    /// 2. Validates new segment path inside the scratch directory.
    /// 3. Creates the new segment file.
    /// 4. Synchronizes the parent directory metadata via `sync_directory`.
    /// 5. Replaces active file handle.
    pub fn rotate<P: AsRef<Path>>(&mut self, new_path: P) -> Result<(), StorageError> {
        self.sync()?;

        let resolved = self.scratch.resolve_child_file_path(new_path)?;

        let fs = self.scratch.fs();
        if let Some(parent) = resolved.parent() {
            if !fs.exists(parent) {
                fs.create_dir_all(parent)?;
            }
        }

        let new_file = fs.open_file(
            &resolved,
            OpenOptionsSpec::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true),
        )?;

        if let Some(parent) = resolved.parent() {
            fs.sync_dir(parent)?;
        }

        self.file = new_file;
        self.segment_num = parse_wal_segment_number(&resolved).unwrap_or(self.segment_num + 1);
        self.path = resolved;
        self.bytes_written = 0;
        self.estimated_scratch_bytes = self.scratch.calculate_total_size()?;

        Ok(())
    }

    /// Convenience rotation helper that rotates to segment `segment_num + 1`
    /// in the same directory using standard naming (`000002.wal`).
    pub fn rotate_next(&mut self) -> Result<(), StorageError> {
        let next_num = self.segment_num + 1;
        let next_name = wal_file_name(next_num);
        let next_path = match self.path.parent() {
            Some(parent) => parent.join(&next_name),
            None => PathBuf::from(&next_name),
        };
        self.rotate(next_path)
    }

    /// Returns the current segment number.
    pub fn segment_num(&self) -> u64 {
        self.segment_num
    }

    /// Returns the total bytes written to the current active segment.
    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    /// Returns the path to the current active WAL segment file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns `true` if this writer was opened with per-record sync enabled (`SyncAll` or `SyncData`).
    pub fn sync_mode(&self) -> bool {
        self.sync_policy != WalSyncPolicy::None
    }

    /// Returns the active [`WalSyncPolicy`].
    pub fn sync_policy(&self) -> WalSyncPolicy {
        self.sync_policy
    }

    /// Updates the active [`WalSyncPolicy`].
    pub fn set_sync_policy(&mut self, policy: WalSyncPolicy) {
        self.sync_policy = policy;
    }
}

/// Result of reading a single record candidate from the log.
#[derive(Debug)]
pub enum WalReadResult {
    /// A fully intact and verified record.
    Record(WalRecord),
    /// Reached a clean EOF on a record boundary.
    Eof,
    /// An unacknowledged torn write or corrupted tail was encountered.
    TornTail {
        /// File byte offset where the torn/corrupt record begins.
        offset: u64,
        /// Description of the corruption or short read condition.
        reason: String,
    },
}

/// Sequential WAL reader for inspecting and replaying log records.
#[derive(Debug)]
pub struct WalReader {
    file: Box<dyn FsFile>,
    path: PathBuf,
    current_offset: u64,
    file_len: u64,
    header_buf: [u8; WAL_RECORD_HEADER_SIZE],
}

impl WalReader {
    /// Opens a WAL file with read and write permissions for sequential verification and tail truncation.
    pub fn open<P: AsRef<Path>>(path: P, scratch: &ScratchDir) -> Result<Self, StorageError> {
        let resolved = scratch.resolve_child_file_path(path)?;
        let file = scratch
            .fs()
            .open_file(&resolved, OpenOptionsSpec::new().read(true).write(true))?;

        let file_len = file.file_len()?;

        Ok(Self {
            file,
            path: resolved,
            current_offset: 0,
            file_len,
            header_buf: [0u8; WAL_RECORD_HEADER_SIZE],
        })
    }

    /// Reads and verifies the next record from the log stream.
    ///
    /// Verifies 25-byte header, checks invariant constraints, reads payload,
    /// and verifies CRC32C checksum. If any check fails, returns `WalReadResult::TornTail`.
    pub fn read_next(&mut self) -> Result<WalReadResult, StorageError> {
        if self.current_offset >= self.file_len {
            return Ok(WalReadResult::Eof);
        }

        self.file.seek(SeekFrom::Start(self.current_offset))?;

        // 1. Read 25-byte header
        let mut bytes_read = 0;
        while bytes_read < WAL_RECORD_HEADER_SIZE {
            let n = self.file.read(&mut self.header_buf[bytes_read..])?;
            if n == 0 {
                break;
            }
            bytes_read += n;
        }

        if bytes_read == 0 {
            return Ok(WalReadResult::Eof);
        }

        if bytes_read < WAL_RECORD_HEADER_SIZE {
            return Ok(WalReadResult::TornTail {
                offset: self.current_offset,
                reason: format!(
                    "Short header read: {} of {} bytes",
                    bytes_read, WAL_RECORD_HEADER_SIZE
                ),
            });
        }

        // 2. Decode header fields (all little endian)
        let stored_crc = u32::from_le_bytes(
            self.header_buf[0..4]
                .try_into()
                .expect("slice length matches 4"),
        );
        let len = u32::from_le_bytes(
            self.header_buf[4..8]
                .try_into()
                .expect("slice length matches 4"),
        );
        let seq = u64::from_le_bytes(
            self.header_buf[8..16]
                .try_into()
                .expect("slice length matches 8"),
        );
        let kind_byte = self.header_buf[16];
        let klen = u32::from_le_bytes(
            self.header_buf[17..21]
                .try_into()
                .expect("slice length matches 4"),
        );
        let vlen = u32::from_le_bytes(
            self.header_buf[21..25]
                .try_into()
                .expect("slice length matches 4"),
        );

        // 3. Structural invariant checks
        if (len as u64) != (17u64 + klen as u64 + vlen as u64) {
            return Ok(WalReadResult::TornTail {
                offset: self.current_offset,
                reason: format!(
                    "Payload len mismatch: len={}, expected 17+{}+{}",
                    len, klen, vlen
                ),
            });
        }

        if klen as usize > MAX_KEY_SIZE {
            return Ok(WalReadResult::TornTail {
                offset: self.current_offset,
                reason: format!("Key size {} exceeds limit {}", klen, MAX_KEY_SIZE),
            });
        }

        if vlen as usize > MAX_VALUE_SIZE {
            return Ok(WalReadResult::TornTail {
                offset: self.current_offset,
                reason: format!("Value size {} exceeds limit {}", vlen, MAX_VALUE_SIZE),
            });
        }

        let kind = match WalRecordKind::try_from(kind_byte) {
            Ok(k) => k,
            Err(_) => {
                return Ok(WalReadResult::TornTail {
                    offset: self.current_offset,
                    reason: format!("Invalid record kind byte 0x{:02X}", kind_byte),
                });
            }
        };

        if kind == WalRecordKind::Delete && vlen != 0 {
            return Ok(WalReadResult::TornTail {
                offset: self.current_offset,
                reason: format!("Tombstone record with non-zero vlen {}", vlen),
            });
        }

        // 4. Read body payload (key + val)
        let payload_len = (klen + vlen) as usize;
        let mut body = vec![0u8; payload_len];
        let mut body_read = 0;
        while body_read < payload_len {
            let n = self.file.read(&mut body[body_read..])?;
            if n == 0 {
                break;
            }
            body_read += n;
        }

        if body_read < payload_len {
            return Ok(WalReadResult::TornTail {
                offset: self.current_offset,
                reason: format!("Short body read: {} of {} bytes", body_read, payload_len),
            });
        }

        // 5. Checksum verification: covers header[4..25] and body
        let expected_crc = crc32c_update(crc32c(&self.header_buf[4..25]), &body);
        if expected_crc != stored_crc {
            return Ok(WalReadResult::TornTail {
                offset: self.current_offset,
                reason: format!(
                    "CRC mismatch: stored=0x{:08X}, computed=0x{:08X}",
                    stored_crc, expected_crc
                ),
            });
        }

        // 6. Split payload into key and value
        let key = body[0..klen as usize].to_vec();
        let value = body[klen as usize..].to_vec();

        self.current_offset += WAL_RECORD_HEADER_SIZE as u64 + payload_len as u64;

        Ok(WalReadResult::Record(WalRecord {
            seq,
            kind,
            key,
            value,
        }))
    }

    /// Truncates the underlying file to `offset` and synchronizes metadata to storage media.
    ///
    /// Returns the number of bytes removed.
    pub fn truncate_and_sync(&mut self, offset: u64) -> Result<u64, StorageError> {
        self.file.set_len(offset)?;
        self.file.sync_all()?;
        let truncated = self.file_len.saturating_sub(offset);
        self.file_len = offset;
        self.current_offset = offset;
        Ok(truncated)
    }

    /// Returns the current read offset.
    pub fn current_offset(&self) -> u64 {
        self.current_offset
    }

    /// Returns the total file length at opening or after truncation.
    pub fn file_len(&self) -> u64 {
        self.file_len
    }

    /// Returns the path to the WAL file being read.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// Recovery telemetry returned upon completing WAL replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalRecoverySummary {
    /// Number of valid mutations successfully replayed into the memtable.
    pub records_replayed: usize,
    /// Highest sequence number recovered from the log (0 if empty).
    pub highest_seq: u64,
    /// Number of partial/torn bytes truncated from the file tail.
    pub truncated_bytes: u64,
    /// Final valid file size on disk following recovery.
    pub valid_file_size: u64,
}

/// Orchestrates sequential recovery of WAL segments into an active Memtable.
pub struct WalRecovery;

impl WalRecovery {
    /// Replays a WAL segment into the provided `Memtable`, cleanly truncating any torn tail.
    ///
    /// Reads records sequentially. On short header, short payload, invariant check failure,
    /// or CRC32C mismatch:
    /// 1. Halts recovery.
    /// 2. Truncates file to the start offset of that record via `file.set_len(offset)`.
    /// 3. Flushes metadata via `file.sync_all()`.
    /// 4. Returns summary of replayed records, highest sequence number, and truncated bytes.
    ///
    /// Subsequent calls on the same file are strictly idempotent, yielding identical Memtable state
    /// and 0 truncated bytes.
    pub fn recover<P: AsRef<Path>>(
        path: P,
        scratch: &ScratchDir,
        memtable: &mut Memtable,
    ) -> Result<WalRecoverySummary, StorageError> {
        let mut reader = WalReader::open(path, scratch)?;

        let mut records_replayed = 0usize;
        let mut highest_seq = 0u64;
        let mut truncated_bytes = 0u64;

        loop {
            match reader.read_next()? {
                WalReadResult::Record(record) => {
                    match record.kind {
                        WalRecordKind::Put => {
                            memtable.put_with_seq(record.key, record.value, record.seq)?;
                        }
                        WalRecordKind::Delete => {
                            memtable.delete_with_seq(record.key, record.seq)?;
                        }
                    }
                    if record.seq > highest_seq {
                        highest_seq = record.seq;
                    }
                    records_replayed += 1;
                    check_failpoint("recovery_mid_replay");
                }
                WalReadResult::Eof => {
                    break;
                }
                WalReadResult::TornTail { offset, .. } => {
                    truncated_bytes = reader.truncate_and_sync(offset)?;
                    break;
                }
            }
        }

        if records_replayed == 0 {
            check_failpoint("recovery_mid_replay");
        }

        Ok(WalRecoverySummary {
            records_replayed,
            highest_seq,
            truncated_bytes,
            valid_file_size: reader.file_len(),
        })
    }

    /// Replays multiple ordered WAL segments in sequence into `memtable`.
    pub fn recover_segments<P: AsRef<Path>>(
        segment_paths: &[P],
        scratch: &ScratchDir,
        memtable: &mut Memtable,
    ) -> Result<WalRecoverySummary, StorageError> {
        let mut total_replayed = 0usize;
        let mut highest_seq = 0u64;
        let mut total_truncated = 0u64;
        let mut last_size = 0u64;

        for path in segment_paths {
            let summary = Self::recover(path, scratch, memtable)?;
            total_replayed += summary.records_replayed;
            if summary.highest_seq > highest_seq {
                highest_seq = summary.highest_seq;
            }
            total_truncated += summary.truncated_bytes;
            last_size = summary.valid_file_size;
        }

        Ok(WalRecoverySummary {
            records_replayed: total_replayed,
            highest_seq,
            truncated_bytes: total_truncated,
            valid_file_size: last_size,
        })
    }
}
