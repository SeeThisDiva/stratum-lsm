//! Storage I/O abstraction (`Fs`, `FsFile`), real OS backend (`RealFs`), and
//! deterministic simulated power-loss filesystem (`SimFs`).
//!
//! Enables routing all LSM engine file and directory operations through a single trait
//! so both real-disk execution (`RealFs`) and in-process crash-durability simulation
//! (`SimFs`) share the exact same persistence logic.
//!
//! `SimFs` models POSIX/ext4 durability semantics unconditionally across all host OSes
//! (including Windows):
//! - Per-file `durable_bytes` vs `pending_bytes` and unsynced `set_len`/truncate changes.
//! - Unsynced directory operations (`create`, `unlink`, `rename`) per parent directory
//!   until `sync_dir(parent)` is explicitly invoked.
//! - Configurable `SimFsOmitSync` knobs to verify that omitted `fsync` / `sync_dir` calls
//!   are immediately caught as durability violations.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};
use std::sync::{Arc, Mutex};

use crate::oracle::XorShift64;

/// File open mode specification mirroring `std::fs::OpenOptions`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OpenOptionsSpec {
    /// Open for reading.
    pub read: bool,
    /// Open for writing.
    pub write: bool,
    /// Create the file if it does not exist.
    pub create: bool,
    /// Create a new file, failing if it already exists.
    pub create_new: bool,
    /// Truncate an existing file to zero length upon opening.
    pub truncate: bool,
    /// Append all writes to the end of the file.
    pub append: bool,
}

impl OpenOptionsSpec {
    /// Creates a blank `OpenOptionsSpec` with all flags set to `false`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the `read` flag.
    pub fn read(mut self, read: bool) -> Self {
        self.read = read;
        self
    }

    /// Sets the `write` flag.
    pub fn write(mut self, write: bool) -> Self {
        self.write = write;
        self
    }

    /// Sets the `create` flag.
    pub fn create(mut self, create: bool) -> Self {
        self.create = create;
        self
    }

    /// Sets the `create_new` flag.
    pub fn create_new(mut self, create_new: bool) -> Self {
        self.create_new = create_new;
        self
    }

    /// Sets the `truncate` flag.
    pub fn truncate(mut self, truncate: bool) -> Self {
        self.truncate = truncate;
        self
    }

    /// Sets the `append` flag.
    pub fn append(mut self, append: bool) -> Self {
        self.append = append;
        self
    }
}

/// Abstract open file handle supporting read, write, seek, sync, and length operations.
pub trait FsFile: Read + Write + Seek + Send + Sync + fmt::Debug {
    /// Synchronizes all modified file data and metadata to durable storage.
    fn sync_all(&self) -> io::Result<()>;

    /// Synchronizes modified file data to durable storage.
    fn sync_data(&self) -> io::Result<()>;

    /// Truncates or extends the underlying file to `len` bytes.
    fn set_len(&self, len: u64) -> io::Result<()>;

    /// Returns the current length of the file in bytes.
    fn file_len(&self) -> io::Result<u64>;
}

/// Trait abstracting all filesystem and directory operations used by the storage engine.
pub trait Fs: Send + Sync + fmt::Debug {
    /// Recursively creates a directory and all of its parent components if missing.
    fn create_dir_all(&self, path: &Path) -> io::Result<()>;

    /// Returns the canonical, normalized form of an existing path.
    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf>;

    /// Returns `true` if `path` currently exists in the filesystem.
    fn exists(&self, path: &Path) -> bool;

    /// Returns `true` if `path` exists and refers to a regular file.
    fn is_file(&self, path: &Path) -> bool;

    /// Returns `true` if `path` exists and refers to a directory.
    fn is_dir(&self, path: &Path) -> bool;

    /// Lists the child entry paths inside directory `path`.
    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>>;

    /// Reads the entire contents of a file into a byte vector.
    fn read(&self, path: &Path) -> io::Result<Vec<u8>>;

    /// Creates or overwrites a file with the given byte slice (not synced).
    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()>;

    /// Opens or creates a file using the provided `OpenOptionsSpec`.
    fn open_file(&self, path: &Path, opts: OpenOptionsSpec) -> io::Result<Box<dyn FsFile>>;

    /// Atomically renames `from` to `to`, replacing `to` if it exists.
    fn rename(&self, from: &Path, to: &Path) -> io::Result<()>;

    /// Removes a regular file from the filesystem.
    fn remove_file(&self, path: &Path) -> io::Result<()>;

    /// Recursively removes a directory and all of its contents.
    fn remove_dir_all(&self, path: &Path) -> io::Result<()>;

    /// Returns the byte length of the file or entry at `path`.
    fn metadata_len(&self, path: &Path) -> io::Result<u64>;

    /// Synchronizes directory metadata (creations, renames, unlinks) to durable storage.
    fn sync_dir(&self, path: &Path) -> io::Result<()>;
}

/// Real OS filesystem file wrapper delegating directly to `std::fs::File`.
#[derive(Debug)]
struct RealFsFile {
    file: File,
}

impl Read for RealFsFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.file.read(buf)
    }
}

impl Write for RealFsFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.file.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Seek for RealFsFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.file.seek(pos)
    }
}

impl FsFile for RealFsFile {
    fn sync_all(&self) -> io::Result<()> {
        self.file.sync_all()
    }

    fn sync_data(&self) -> io::Result<()> {
        self.file.sync_data()
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.file.set_len(len)
    }

    fn file_len(&self) -> io::Result<u64> {
        Ok(self.file.metadata()?.len())
    }
}

/// Real operating-system filesystem implementation delegating to `std::fs`
/// and `crate::safety::sync_directory`.
#[derive(Debug, Default, Clone, Copy)]
pub struct RealFs;

impl Fs for RealFs {
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        fs::create_dir_all(path)
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        fs::canonicalize(path)
    }

    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn is_file(&self, path: &Path) -> bool {
        path.is_file()
    }

    fn is_dir(&self, path: &Path) -> bool {
        path.is_dir()
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let mut entries = Vec::new();
        for entry in fs::read_dir(path)? {
            entries.push(entry?.path());
        }
        Ok(entries)
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        fs::read(path)
    }

    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        fs::write(path, contents)
    }

    fn open_file(&self, path: &Path, opts: OpenOptionsSpec) -> io::Result<Box<dyn FsFile>> {
        let mut std_opts = OpenOptions::new();
        std_opts
            .read(opts.read)
            .write(opts.write)
            .create(opts.create)
            .create_new(opts.create_new)
            .truncate(opts.truncate)
            .append(opts.append);
        let file = std_opts.open(path)?;
        Ok(Box::new(RealFsFile { file }))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        fs::rename(from, to)
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        fs::remove_file(path)
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        fs::remove_dir_all(path)
    }

    fn metadata_len(&self, path: &Path) -> io::Result<u64> {
        Ok(fs::metadata(path)?.len())
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        crate::safety::sync_directory(path)
    }
}

/// Fault-injection configuration for omitting specific sync barriers in `SimFs`.
///
/// Used by mutation checks to verify that bypassing `sync_all` or `sync_dir` at any
/// durability-critical path is caught by `SimFs::crash` and the verification oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SimFsOmitSync {
    /// Omit `sync_all` / `sync_data` on WAL files (`*.wal`).
    pub omit_wal_sync: bool,
    /// Omit `sync_all` / `sync_data` on SSTable files (`*.sst` and `*.sst.tmp`).
    pub omit_sstable_sync: bool,
    /// Omit `sync_all` / `sync_data` on Manifest files (`MANIFEST` and `MANIFEST.tmp`).
    pub omit_manifest_sync: bool,
    /// Omit `sync_dir` calls on all directories.
    pub omit_dir_sync: bool,
}

/// Telemetry counters tracked by `SimFs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SimFsStats {
    /// Total file sync calls (`sync_all` / `sync_data`) invoked.
    pub sync_file_calls: u64,
    /// Total directory sync calls (`sync_dir`) invoked.
    pub sync_dir_calls: u64,
    /// Total file sync calls that actually committed durable data (not omitted).
    pub sync_file_committed: u64,
    /// Total directory sync calls that actually committed directory entries (not omitted).
    pub sync_dir_committed: u64,
    /// Total simulated power-loss crashes executed.
    pub crashes: u64,
    /// Total bytes written across all `SimFs` files.
    pub bytes_written: u64,
}

/// Summary report describing what changed during a `SimFs::crash` simulation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimCrashReport {
    /// Deterministic seed used for this crash.
    pub seed: u64,
    /// Number of dirty files affected by pending-byte truncation/corruption.
    pub files_affected: usize,
    /// Total unsynced bytes discarded or torn across all files.
    pub pending_bytes_discarded: u64,
    /// Number of unsynced directory operations that survived the crash.
    pub dir_ops_kept: usize,
    /// Number of unsynced directory operations reverted by the crash.
    pub dir_ops_dropped: usize,
}

type InodeId = u64;

#[derive(Debug, Clone)]
struct SimFileData {
    durable_bytes: Vec<u8>,
    pending_bytes: Vec<u8>,
    dirty: bool,
    dirty_from_offset: usize,
    dirty_end_offset: usize,
    truncated: bool,
    last_path: PathBuf,
}

#[derive(Debug, Clone)]
struct SimDirData {
    durable_children: BTreeMap<String, InodeId>,
    live_children: BTreeMap<String, InodeId>,
}

#[derive(Debug, Clone)]
enum SimInode {
    File(SimFileData),
    Dir(SimDirData),
}

#[derive(Debug, Clone)]
enum PendingDirOp {
    Create {
        parent_id: InodeId,
        name: String,
        child_id: InodeId,
    },
    Unlink {
        parent_id: InodeId,
        name: String,
    },
    Rename {
        from_parent_id: InodeId,
        from_name: String,
        to_parent_id: InodeId,
        to_name: String,
        moved_id: InodeId,
    },
}

impl PendingDirOp {
    fn touches_dir(&self, dir_id: InodeId) -> bool {
        match self {
            Self::Create { parent_id, .. } | Self::Unlink { parent_id, .. } => *parent_id == dir_id,
            Self::Rename {
                from_parent_id,
                to_parent_id,
                ..
            } => *from_parent_id == dir_id || *to_parent_id == dir_id,
        }
    }
}

#[derive(Debug)]
struct SimFsState {
    next_inode_id: InodeId,
    inodes: HashMap<InodeId, SimInode>,
    unsynced_dir_ops: Vec<PendingDirOp>,
    omit_sync: SimFsOmitSync,
    stats: SimFsStats,
    generation: u64,
}

impl SimFsState {
    fn new(omit_sync: SimFsOmitSync) -> Self {
        let mut inodes = HashMap::new();
        let mut root_children = BTreeMap::new();
        root_children.insert("__sim__".to_string(), 1);
        inodes.insert(
            0,
            SimInode::Dir(SimDirData {
                durable_children: root_children.clone(),
                live_children: root_children,
            }),
        );
        inodes.insert(
            1,
            SimInode::Dir(SimDirData {
                durable_children: BTreeMap::new(),
                live_children: BTreeMap::new(),
            }),
        );
        Self {
            next_inode_id: 2,
            inodes,
            unsynced_dir_ops: Vec::new(),
            omit_sync,
            stats: SimFsStats::default(),
            generation: 0,
        }
    }

    fn alloc_inode(&mut self, inode: SimInode) -> InodeId {
        let id = self.next_inode_id;
        self.next_inode_id += 1;
        self.inodes.insert(id, inode);
        id
    }

    fn resolve_live(&self, segments: &[String]) -> Option<InodeId> {
        let mut cur = 0u64;
        for seg in segments {
            match self.inodes.get(&cur) {
                Some(SimInode::Dir(dir)) => {
                    cur = *dir.live_children.get(seg)?;
                }
                _ => return None,
            }
        }
        Some(cur)
    }

    fn resolve_parent_live(&self, segments: &[String]) -> io::Result<(InodeId, String)> {
        if segments.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot operate on virtual root directory",
            ));
        }
        let (parent_segs, name) = (
            &segments[..segments.len() - 1],
            &segments[segments.len() - 1],
        );
        let parent_id = self
            .resolve_live(parent_segs)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "parent directory not found"))?;
        match self.inodes.get(&parent_id) {
            Some(SimInode::Dir(_)) => Ok((parent_id, name.clone())),
            _ => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "parent path is not a directory",
            )),
        }
    }

    fn should_omit_file_sync(&self, path: &Path) -> bool {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if self.omit_sync.omit_wal_sync && name.ends_with(".wal") {
            return true;
        }
        if self.omit_sync.omit_sstable_sync
            && (name.ends_with(".sst") || name.ends_with(".sst.tmp"))
        {
            return true;
        }
        if self.omit_sync.omit_manifest_sync && (name == "MANIFEST" || name == "MANIFEST.tmp") {
            return true;
        }
        false
    }

    fn sync_file_inode(&mut self, inode_id: InodeId, hint_path: &Path) -> io::Result<()> {
        self.stats.sync_file_calls += 1;
        let current_path = match self.inodes.get(&inode_id) {
            Some(SimInode::File(f)) => f.last_path.clone(),
            _ => hint_path.to_path_buf(),
        };
        if self.should_omit_file_sync(&current_path) {
            return Ok(());
        }
        match self.inodes.get_mut(&inode_id) {
            Some(SimInode::File(f)) => {
                f.durable_bytes = f.pending_bytes.clone();
                f.dirty = false;
                f.dirty_from_offset = f.durable_bytes.len();
                f.dirty_end_offset = f.durable_bytes.len();
                f.truncated = false;
                self.stats.sync_file_committed += 1;
                Ok(())
            }
            _ => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "file inode no longer exists",
            )),
        }
    }

    fn gc_unreachable_inodes(&mut self) {
        let mut reachable = HashSet::new();
        let mut stack = vec![0u64];
        while let Some(id) = stack.pop() {
            if !reachable.insert(id) {
                continue;
            }
            if let Some(SimInode::Dir(d)) = self.inodes.get(&id) {
                for &child_id in d.live_children.values() {
                    stack.push(child_id);
                }
                for &child_id in d.durable_children.values() {
                    stack.push(child_id);
                }
            }
        }
        self.inodes.retain(|id, _| reachable.contains(id));
    }
}

/// Deterministic in-memory simulated filesystem modeling POSIX/ext4 file & directory durability.
#[derive(Debug, Clone)]
pub struct SimFs {
    state: Arc<Mutex<SimFsState>>,
}

impl Default for SimFs {
    fn default() -> Self {
        Self::new()
    }
}

impl SimFs {
    /// Creates a new empty `SimFs` with all sync barriers enforced.
    pub fn new() -> Self {
        Self::with_omit_sync(SimFsOmitSync::default())
    }

    /// Creates a new `SimFs` configured with specific sync-omission fault flags.
    pub fn with_omit_sync(omit_sync: SimFsOmitSync) -> Self {
        Self {
            state: Arc::new(Mutex::new(SimFsState::new(omit_sync))),
        }
    }

    /// Updates the `SimFsOmitSync` flags dynamically.
    pub fn set_omit_sync(&self, omit_sync: SimFsOmitSync) {
        self.state.lock().unwrap().omit_sync = omit_sync;
    }

    /// Returns the current `SimFsOmitSync` configuration.
    pub fn omit_sync(&self) -> SimFsOmitSync {
        self.state.lock().unwrap().omit_sync
    }

    /// Returns a snapshot of `SimFs` telemetry counters.
    pub fn stats(&self) -> SimFsStats {
        self.state.lock().unwrap().stats
    }

    /// Simulates a sudden power-loss crash using deterministic PRNG seeded by `seed`:
    /// - Replays/reverts unsynced directory operations (`create`, `unlink`, `rename`) randomly
    ///   while maintaining structural tree consistency (no dangling entries).
    /// - Retains every file's `durable_bytes`, keeps a random prefix of `pending_bytes`
    ///   (sometimes injecting torn/garbage tail bytes in the unsynced region), and randomly
    ///   keeps or reverts unsynced `set_len`/truncate mutations.
    /// - Discards all uncommitted volatile state and garbage-collects unreachable inodes.
    pub fn crash(&self, seed: u64) -> SimCrashReport {
        let mut state = self.state.lock().unwrap();
        state.stats.crashes += 1;
        state.generation = state.generation.wrapping_add(1);

        let mut rng = XorShift64::new(seed ^ state.generation.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut report = SimCrashReport {
            seed,
            ..SimCrashReport::default()
        };

        // 1. Reset every directory's live_children to its last durable snapshot
        for inode in state.inodes.values_mut() {
            if let SimInode::Dir(dir) = inode {
                dir.live_children = dir.durable_children.clone();
            }
        }

        // 2. Chronologically keep or drop unsynced directory ops
        let ops = std::mem::take(&mut state.unsynced_dir_ops);
        for op in ops {
            let keep = (rng.next_u64() & 1) == 1;
            if !keep {
                report.dir_ops_dropped += 1;
                continue;
            }

            let applied = match op {
                PendingDirOp::Create {
                    parent_id,
                    name,
                    child_id,
                } => {
                    if state.inodes.contains_key(&child_id) {
                        if let Some(SimInode::Dir(parent)) = state.inodes.get_mut(&parent_id) {
                            parent.live_children.insert(name, child_id);
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    }
                }
                PendingDirOp::Unlink { parent_id, name } => {
                    if let Some(SimInode::Dir(parent)) = state.inodes.get_mut(&parent_id) {
                        parent.live_children.remove(&name).is_some()
                    } else {
                        false
                    }
                }
                PendingDirOp::Rename {
                    from_parent_id,
                    from_name,
                    to_parent_id,
                    to_name,
                    moved_id,
                } => {
                    let can_move = match state.inodes.get(&from_parent_id) {
                        Some(SimInode::Dir(from_dir)) => {
                            from_dir.live_children.get(&from_name) == Some(&moved_id)
                                && state.inodes.contains_key(&to_parent_id)
                        }
                        _ => false,
                    };
                    if can_move {
                        if let Some(SimInode::Dir(from_dir)) = state.inodes.get_mut(&from_parent_id)
                        {
                            from_dir.live_children.remove(&from_name);
                        }
                        if let Some(SimInode::Dir(to_dir)) = state.inodes.get_mut(&to_parent_id) {
                            to_dir.live_children.insert(to_name, moved_id);
                        }
                        true
                    } else {
                        false
                    }
                }
            };

            if applied {
                report.dir_ops_kept += 1;
            } else {
                report.dir_ops_dropped += 1;
            }
        }

        // Post-crash mounted filesystem treats surviving directory state as baseline
        for inode in state.inodes.values_mut() {
            if let SimInode::Dir(dir) = inode {
                dir.durable_children = dir.live_children.clone();
            }
        }

        // 3. Apply partial/torn crash semantics to dirty file inodes
        let mut inode_ids: Vec<InodeId> = state.inodes.keys().copied().collect();
        inode_ids.sort_unstable();
        for id in inode_ids {
            if let Some(SimInode::File(file)) = state.inodes.get_mut(&id) {
                if !file.dirty {
                    continue;
                }
                report.files_affected += 1;
                let d_len = file.durable_bytes.len();
                let p_len = file.pending_bytes.len();

                let crashed_bytes =
                    if !file.truncated && file.dirty_from_offset >= d_len && p_len >= d_len {
                        // Append/extend path: durable_bytes[0..d_len] are 100% intact.
                        let extra = p_len - d_len;
                        let keep_extra = if extra == 0 {
                            0
                        } else {
                            (rng.next_u64() as usize) % (extra + 1)
                        };
                        let mut out = Vec::with_capacity(d_len + keep_extra + 8);
                        out.extend_from_slice(&file.durable_bytes);
                        out.extend_from_slice(&file.pending_bytes[d_len..d_len + keep_extra]);

                        // Inject torn/garbage bytes in the unsynced tail ~25% of the time when extra > 0
                        if extra > 0 && (rng.next_u64() & 3) == 0 {
                            if keep_extra > 0 && (rng.next_u64() & 1) == 0 {
                                let corrupt_pos = d_len + ((rng.next_u64() as usize) % keep_extra);
                                out[corrupt_pos] ^= ((rng.next_u64() as u8) & 0x7F).max(1);
                            } else {
                                let garbage_len = 1 + ((rng.next_u64() as usize) % 8);
                                for _ in 0..garbage_len {
                                    out.push((rng.next_u64() & 0xFF) as u8);
                                }
                            }
                        }

                        report.pending_bytes_discarded += extra.saturating_sub(keep_extra) as u64;
                        out
                    } else if !file.truncated && p_len >= d_len {
                        // In-place overwrite without truncation: durable tail past dirty_end_offset stays intact.
                        let extra = p_len - d_len;
                        if (rng.next_u64() & 1) == 0 {
                            report.pending_bytes_discarded +=
                                (file.dirty_end_offset.saturating_sub(file.dirty_from_offset)
                                    + extra) as u64;
                            file.durable_bytes.clone()
                        } else {
                            let keep_extra = if extra == 0 {
                                0
                            } else {
                                (rng.next_u64() as usize) % (extra + 1)
                            };
                            let mut out = Vec::with_capacity(d_len + keep_extra);
                            out.extend_from_slice(&file.durable_bytes);
                            out.extend_from_slice(&file.pending_bytes[d_len..d_len + keep_extra]);
                            let start = file.dirty_from_offset.min(out.len());
                            let end = file.dirty_end_offset.min(out.len());
                            if end > start {
                                let span = end - start;
                                let apply = 1 + ((rng.next_u64() as usize) % span);
                                let split = start + apply;
                                out[start..split]
                                    .copy_from_slice(&file.pending_bytes[start..split]);
                                report.pending_bytes_discarded +=
                                    (span - apply + extra.saturating_sub(keep_extra)) as u64;
                            } else {
                                report.pending_bytes_discarded +=
                                    extra.saturating_sub(keep_extra) as u64;
                            }
                            out
                        }
                    } else {
                        // Unsynced truncation or shrink before d_len
                        report.pending_bytes_discarded += p_len.abs_diff(d_len) as u64;
                        if (rng.next_u64() & 1) == 0 {
                            file.durable_bytes.clone()
                        } else {
                            let start = file.dirty_from_offset.min(p_len);
                            let span = p_len.saturating_sub(start);
                            let keep = start
                                + if span == 0 {
                                    0
                                } else {
                                    (rng.next_u64() as usize) % (span + 1)
                                };
                            file.pending_bytes[..keep].to_vec()
                        }
                    };

                file.durable_bytes = crashed_bytes.clone();
                file.pending_bytes = crashed_bytes;
                file.dirty = false;
                file.dirty_from_offset = file.durable_bytes.len();
                file.dirty_end_offset = file.durable_bytes.len();
                file.truncated = false;
            }
        }

        // 4. Garbage-collect orphaned inodes
        state.gc_unreachable_inodes();
        report
    }

    fn normalize_path(path: &Path) -> (Vec<String>, PathBuf) {
        let mut prefix_str: Option<String> = None;
        let mut has_root = false;
        let mut segments: Vec<String> = Vec::new();

        for comp in path.components() {
            match comp {
                Component::Prefix(p) => {
                    prefix_str = Some(p.as_os_str().to_string_lossy().into_owned());
                }
                Component::RootDir => {
                    has_root = true;
                }
                Component::CurDir => {}
                Component::ParentDir => {
                    if !segments.is_empty() {
                        segments.pop();
                    }
                }
                Component::Normal(s) => {
                    segments.push(s.to_string_lossy().into_owned());
                }
            }
        }

        let mut internal_keys = Vec::new();
        let mut canonical = PathBuf::new();

        if let Some(ref pfx) = prefix_str {
            internal_keys.push(pfx.clone());
            let mut root_s = pfx.clone();
            root_s.push(std::path::MAIN_SEPARATOR);
            canonical.push(root_s);
        } else if has_root {
            canonical.push("/");
        } else {
            // Anchor relative paths consistently under a virtual working root
            internal_keys.push("__sim__".to_string());
            canonical.push("/__sim__");
        }

        for seg in segments {
            internal_keys.push(seg.clone());
            canonical.push(seg);
        }

        (internal_keys, canonical)
    }
}

impl Fs for SimFs {
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        let (segments, _) = Self::normalize_path(path);
        let mut state = self.state.lock().unwrap();
        let mut cur_id = 0u64;
        for seg in segments {
            let existing = match state.inodes.get(&cur_id) {
                Some(SimInode::Dir(d)) => d.live_children.get(&seg).copied(),
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "path component is a file",
                    ));
                }
            };
            if let Some(next_id) = existing {
                if !matches!(state.inodes.get(&next_id), Some(SimInode::Dir(_))) {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "path component is not a directory",
                    ));
                }
                cur_id = next_id;
            } else {
                let new_dir_id = state.alloc_inode(SimInode::Dir(SimDirData {
                    durable_children: BTreeMap::new(),
                    live_children: BTreeMap::new(),
                }));
                if let Some(SimInode::Dir(d)) = state.inodes.get_mut(&cur_id) {
                    d.live_children.insert(seg.clone(), new_dir_id);
                }
                state.unsynced_dir_ops.push(PendingDirOp::Create {
                    parent_id: cur_id,
                    name: seg,
                    child_id: new_dir_id,
                });
                cur_id = new_dir_id;
            }
        }
        Ok(())
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        let (segments, canonical) = Self::normalize_path(path);
        let state = self.state.lock().unwrap();
        if state.resolve_live(&segments).is_some() {
            Ok(canonical)
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("path not found: {}", path.display()),
            ))
        }
    }

    fn exists(&self, path: &Path) -> bool {
        let (segments, _) = Self::normalize_path(path);
        let state = self.state.lock().unwrap();
        state.resolve_live(&segments).is_some()
    }

    fn is_file(&self, path: &Path) -> bool {
        let (segments, _) = Self::normalize_path(path);
        let state = self.state.lock().unwrap();
        matches!(
            state
                .resolve_live(&segments)
                .and_then(|id| state.inodes.get(&id)),
            Some(SimInode::File(_))
        )
    }

    fn is_dir(&self, path: &Path) -> bool {
        let (segments, _) = Self::normalize_path(path);
        let state = self.state.lock().unwrap();
        matches!(
            state
                .resolve_live(&segments)
                .and_then(|id| state.inodes.get(&id)),
            Some(SimInode::Dir(_))
        )
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        let (segments, canonical) = Self::normalize_path(path);
        let state = self.state.lock().unwrap();
        let id = state
            .resolve_live(&segments)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "directory not found"))?;
        match state.inodes.get(&id) {
            Some(SimInode::Dir(d)) => Ok(d
                .live_children
                .keys()
                .map(|name| canonical.join(name))
                .collect()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is not a directory",
            )),
        }
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let (segments, _) = Self::normalize_path(path);
        let state = self.state.lock().unwrap();
        let id = state
            .resolve_live(&segments)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?;
        match state.inodes.get(&id) {
            Some(SimInode::File(f)) => Ok(f.pending_bytes.clone()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is a directory",
            )),
        }
    }

    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        let mut handle = self.open_file(
            path,
            OpenOptionsSpec::new()
                .write(true)
                .create(true)
                .truncate(true),
        )?;
        handle.write_all(contents)
    }

    fn open_file(&self, path: &Path, opts: OpenOptionsSpec) -> io::Result<Box<dyn FsFile>> {
        let (segments, canonical) = Self::normalize_path(path);
        let mut state = self.state.lock().unwrap();
        let (parent_id, name) = state.resolve_parent_live(&segments)?;

        let existing_id = match state.inodes.get(&parent_id) {
            Some(SimInode::Dir(d)) => d.live_children.get(&name).copied(),
            _ => None,
        };

        let (inode_id, initial_cursor) = match existing_id {
            Some(id) => {
                if opts.create_new {
                    return Err(io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "file already exists",
                    ));
                }
                match state.inodes.get_mut(&id) {
                    Some(SimInode::File(f)) => {
                        f.last_path = canonical.clone();
                        if opts.truncate {
                            if !opts.write {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidInput,
                                    "truncate requires write access",
                                ));
                            }
                            f.pending_bytes.clear();
                            f.dirty = true;
                            f.dirty_from_offset = 0;
                            f.dirty_end_offset = 0;
                            f.truncated = true;
                        }
                        let cursor = if opts.append {
                            f.pending_bytes.len() as u64
                        } else {
                            0
                        };
                        (id, cursor)
                    }
                    Some(SimInode::Dir(_)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "cannot open directory as file",
                        ));
                    }
                    None => {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            "dangling file entry",
                        ));
                    }
                }
            }
            None => {
                if !opts.create && !opts.create_new {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("file not found: {}", path.display()),
                    ));
                }
                if !opts.write && !opts.append {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "create requires write or append access",
                    ));
                }
                let id = state.alloc_inode(SimInode::File(SimFileData {
                    durable_bytes: Vec::new(),
                    pending_bytes: Vec::new(),
                    dirty: false,
                    dirty_from_offset: 0,
                    dirty_end_offset: 0,
                    truncated: false,
                    last_path: canonical.clone(),
                }));
                if let Some(SimInode::Dir(d)) = state.inodes.get_mut(&parent_id) {
                    d.live_children.insert(name.clone(), id);
                }
                state.unsynced_dir_ops.push(PendingDirOp::Create {
                    parent_id,
                    name,
                    child_id: id,
                });
                (id, 0)
            }
        };

        let writable = opts.write || opts.append;
        let readable = opts.read;
        let generation = state.generation;

        Ok(Box::new(SimFsFile {
            state: Arc::clone(&self.state),
            inode_id,
            cursor: initial_cursor,
            readable,
            writable,
            append: opts.append,
            generation,
            hint_path: canonical,
        }))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        let (from_segs, _) = Self::normalize_path(from);
        let (to_segs, to_canonical) = Self::normalize_path(to);
        let mut state = self.state.lock().unwrap();

        let (from_parent_id, from_name) = state.resolve_parent_live(&from_segs)?;
        let (to_parent_id, to_name) = state.resolve_parent_live(&to_segs)?;

        let moved_id = match state.inodes.get(&from_parent_id) {
            Some(SimInode::Dir(d)) => {
                d.live_children.get(&from_name).copied().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::NotFound, "rename source not found")
                })?
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "source parent missing",
                ))
            }
        };

        if from_parent_id == to_parent_id && from_name == to_name {
            return Ok(());
        }

        let dest_existing = match state.inodes.get(&to_parent_id) {
            Some(SimInode::Dir(d)) => d.live_children.get(&to_name).copied(),
            _ => None,
        };

        if let Some(dest_id) = dest_existing {
            let src_is_dir = matches!(state.inodes.get(&moved_id), Some(SimInode::Dir(_)));
            match state.inodes.get(&dest_id) {
                Some(SimInode::Dir(d)) => {
                    if !src_is_dir {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "cannot overwrite directory with file",
                        ));
                    }
                    if !d.live_children.is_empty() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "destination directory is not empty",
                        ));
                    }
                }
                Some(SimInode::File(_)) if src_is_dir => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "cannot overwrite file with directory",
                    ));
                }
                Some(SimInode::File(_)) | None => {}
            }
        }

        if let Some(SimInode::Dir(d)) = state.inodes.get_mut(&from_parent_id) {
            d.live_children.remove(&from_name);
        }
        if let Some(SimInode::Dir(d)) = state.inodes.get_mut(&to_parent_id) {
            d.live_children.insert(to_name.clone(), moved_id);
        }
        if let Some(SimInode::File(f)) = state.inodes.get_mut(&moved_id) {
            f.last_path = to_canonical;
        }

        state.unsynced_dir_ops.push(PendingDirOp::Rename {
            from_parent_id,
            from_name,
            to_parent_id,
            to_name,
            moved_id,
        });

        Ok(())
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        let (segments, _) = Self::normalize_path(path);
        let mut state = self.state.lock().unwrap();
        let (parent_id, name) = state.resolve_parent_live(&segments)?;

        let child_id = match state.inodes.get(&parent_id) {
            Some(SimInode::Dir(d)) => d
                .live_children
                .get(&name)
                .copied()
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "file not found"))?,
            _ => return Err(io::Error::new(io::ErrorKind::NotFound, "parent not found")),
        };

        if matches!(state.inodes.get(&child_id), Some(SimInode::Dir(_))) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot remove directory via remove_file",
            ));
        }

        if let Some(SimInode::Dir(d)) = state.inodes.get_mut(&parent_id) {
            d.live_children.remove(&name);
        }
        state
            .unsynced_dir_ops
            .push(PendingDirOp::Unlink { parent_id, name });
        Ok(())
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        let (segments, _) = Self::normalize_path(path);
        let mut state = self.state.lock().unwrap();
        let (parent_id, name) = state.resolve_parent_live(&segments)?;

        let exists = match state.inodes.get(&parent_id) {
            Some(SimInode::Dir(d)) => d.live_children.contains_key(&name),
            _ => false,
        };
        if !exists {
            return Err(io::Error::new(io::ErrorKind::NotFound, "path not found"));
        }

        if let Some(SimInode::Dir(d)) = state.inodes.get_mut(&parent_id) {
            d.live_children.remove(&name);
        }
        state
            .unsynced_dir_ops
            .push(PendingDirOp::Unlink { parent_id, name });
        Ok(())
    }

    fn metadata_len(&self, path: &Path) -> io::Result<u64> {
        let (segments, _) = Self::normalize_path(path);
        let state = self.state.lock().unwrap();
        let id = state
            .resolve_live(&segments)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "path not found"))?;
        match state.inodes.get(&id) {
            Some(SimInode::File(f)) => Ok(f.pending_bytes.len() as u64),
            Some(SimInode::Dir(_)) => Ok(0),
            None => Err(io::Error::new(io::ErrorKind::NotFound, "path not found")),
        }
    }

    /// Synchronizes directory metadata unconditionally across all host OSes (Windows & Unix).
    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        let (segments, _) = Self::normalize_path(path);
        let mut state = self.state.lock().unwrap();
        state.stats.sync_dir_calls += 1;

        let dir_id = state
            .resolve_live(&segments)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "directory not found"))?;

        if !matches!(state.inodes.get(&dir_id), Some(SimInode::Dir(_))) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is not a directory",
            ));
        }

        if state.omit_sync.omit_dir_sync {
            return Ok(());
        }

        let live_snapshot = match state.inodes.get(&dir_id) {
            Some(SimInode::Dir(d)) => d.live_children.clone(),
            _ => unreachable!(),
        };
        if let Some(SimInode::Dir(d)) = state.inodes.get_mut(&dir_id) {
            d.durable_children = live_snapshot;
        }
        state.unsynced_dir_ops.retain(|op| !op.touches_dir(dir_id));
        state.stats.sync_dir_committed += 1;
        Ok(())
    }
}

#[derive(Debug)]
struct SimFsFile {
    state: Arc<Mutex<SimFsState>>,
    inode_id: InodeId,
    cursor: u64,
    readable: bool,
    writable: bool,
    append: bool,
    generation: u64,
    hint_path: PathBuf,
}

impl Read for SimFsFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.readable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "file not opened for reading",
            ));
        }
        let state = self.state.lock().unwrap();
        if state.generation != self.generation {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "file handle invalidated by simulated crash",
            ));
        }
        let file = match state.inodes.get(&self.inode_id) {
            Some(SimInode::File(f)) => f,
            _ => return Err(io::Error::new(io::ErrorKind::NotFound, "inode missing")),
        };
        let pos = self.cursor as usize;
        if pos >= file.pending_bytes.len() {
            return Ok(0);
        }
        let avail = file.pending_bytes.len() - pos;
        let to_copy = avail.min(buf.len());
        buf[..to_copy].copy_from_slice(&file.pending_bytes[pos..pos + to_copy]);
        self.cursor += to_copy as u64;
        Ok(to_copy)
    }
}

impl Write for SimFsFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "file not opened for writing",
            ));
        }
        let mut state = self.state.lock().unwrap();
        if state.generation != self.generation {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "file handle invalidated by simulated crash",
            ));
        }
        let write_pos = {
            let file = match state.inodes.get_mut(&self.inode_id) {
                Some(SimInode::File(f)) => f,
                _ => return Err(io::Error::new(io::ErrorKind::NotFound, "inode missing")),
            };
            let pos = if self.append {
                file.pending_bytes.len()
            } else {
                self.cursor as usize
            };
            let end_pos = pos + buf.len();
            if end_pos > file.pending_bytes.len() {
                file.pending_bytes.resize(end_pos, 0);
            }
            file.pending_bytes[pos..end_pos].copy_from_slice(buf);
            if !file.dirty {
                file.dirty = true;
                file.dirty_from_offset = pos.min(file.durable_bytes.len());
                file.dirty_end_offset = end_pos;
            } else {
                file.dirty_from_offset = file.dirty_from_offset.min(pos);
                file.dirty_end_offset = file.dirty_end_offset.max(end_pos);
            }
            end_pos as u64
        };
        state.stats.bytes_written += buf.len() as u64;
        self.cursor = write_pos;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Seek for SimFsFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        let state = self.state.lock().unwrap();
        if state.generation != self.generation {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "file handle invalidated by simulated crash",
            ));
        }
        let len = match state.inodes.get(&self.inode_id) {
            Some(SimInode::File(f)) => f.pending_bytes.len() as i128,
            _ => return Err(io::Error::new(io::ErrorKind::NotFound, "inode missing")),
        };
        let target: i128 = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(offset) => len + offset as i128,
            SeekFrom::Current(offset) => self.cursor as i128 + offset as i128,
        };
        if target < 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seek before byte 0",
            ));
        }
        self.cursor = target as u64;
        Ok(self.cursor)
    }
}

impl FsFile for SimFsFile {
    fn sync_all(&self) -> io::Result<()> {
        let mut state = self.state.lock().unwrap();
        if state.generation != self.generation {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "file handle invalidated by simulated crash",
            ));
        }
        state.sync_file_inode(self.inode_id, &self.hint_path)
    }

    fn sync_data(&self) -> io::Result<()> {
        self.sync_all()
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        if !self.writable {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "file not opened for writing",
            ));
        }
        let mut state = self.state.lock().unwrap();
        if state.generation != self.generation {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "file handle invalidated by simulated crash",
            ));
        }
        match state.inodes.get_mut(&self.inode_id) {
            Some(SimInode::File(f)) => {
                let target = len as usize;
                let old_len = f.pending_bytes.len();
                if target < old_len {
                    f.pending_bytes.truncate(target);
                    f.truncated = true;
                    f.dirty_end_offset = f.dirty_end_offset.min(target);
                } else if target > old_len {
                    f.pending_bytes.resize(target, 0);
                    f.dirty_end_offset = f.dirty_end_offset.max(target);
                }
                let change_start = target.min(old_len);
                if !f.dirty {
                    f.dirty = true;
                    f.dirty_from_offset = change_start.min(f.durable_bytes.len());
                } else {
                    f.dirty_from_offset = f.dirty_from_offset.min(change_start);
                }
                Ok(())
            }
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "inode missing")),
        }
    }

    fn file_len(&self) -> io::Result<u64> {
        let state = self.state.lock().unwrap();
        if state.generation != self.generation {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "file handle invalidated by simulated crash",
            ));
        }
        match state.inodes.get(&self.inode_id) {
            Some(SimInode::File(f)) => Ok(f.pending_bytes.len() as u64),
            _ => Err(io::Error::new(io::ErrorKind::NotFound, "inode missing")),
        }
    }
}

/// Cumulative I/O and barrier telemetry recorded by [`CountingFs`].
///
/// Enables direct the durability specification fsync barrier checks verifying that `sync_all` /
/// `sync_data` calls occur on storage writes as well as computing byte-level
/// Write Amplification Factor (WAF).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IoTelemetrySnapshot {
    /// Total bytes written across `FsFile::write` and `Fs::write`.
    pub bytes_written: u64,
    /// Total bytes read across `FsFile::read` and `Fs::read`.
    pub bytes_read: u64,
    /// Total `FsFile::sync_all()` barriers executed.
    pub sync_all_calls: u64,
    /// Total `FsFile::sync_data()` barriers executed.
    pub sync_data_calls: u64,
    /// Total `Fs::sync_dir()` directory metadata barriers executed.
    pub sync_dir_calls: u64,
    /// Total file handles opened via `Fs::open_file`.
    pub files_opened: u64,
    /// Total atomic file renames executed via `Fs::rename`.
    pub renames: u64,
    /// Total file deletions executed via `Fs::remove_file`.
    pub unlinks: u64,
}

#[derive(Debug, Default)]
struct CountingCounters {
    bytes_written: AtomicU64,
    bytes_read: AtomicU64,
    sync_all_calls: AtomicU64,
    sync_data_calls: AtomicU64,
    sync_dir_calls: AtomicU64,
    files_opened: AtomicU64,
    renames: AtomicU64,
    unlinks: AtomicU64,
}

impl CountingCounters {
    fn snapshot(&self) -> IoTelemetrySnapshot {
        IoTelemetrySnapshot {
            bytes_written: self.bytes_written.load(AtomicOrdering::Relaxed),
            bytes_read: self.bytes_read.load(AtomicOrdering::Relaxed),
            sync_all_calls: self.sync_all_calls.load(AtomicOrdering::Relaxed),
            sync_data_calls: self.sync_data_calls.load(AtomicOrdering::Relaxed),
            sync_dir_calls: self.sync_dir_calls.load(AtomicOrdering::Relaxed),
            files_opened: self.files_opened.load(AtomicOrdering::Relaxed),
            renames: self.renames.load(AtomicOrdering::Relaxed),
            unlinks: self.unlinks.load(AtomicOrdering::Relaxed),
        }
    }

    fn reset(&self) {
        self.bytes_written.store(0, AtomicOrdering::Relaxed);
        self.bytes_read.store(0, AtomicOrdering::Relaxed);
        self.sync_all_calls.store(0, AtomicOrdering::Relaxed);
        self.sync_data_calls.store(0, AtomicOrdering::Relaxed);
        self.sync_dir_calls.store(0, AtomicOrdering::Relaxed);
        self.files_opened.store(0, AtomicOrdering::Relaxed);
        self.renames.store(0, AtomicOrdering::Relaxed);
        self.unlinks.store(0, AtomicOrdering::Relaxed);
    }
}

#[derive(Debug)]
struct CountingFsFile {
    inner: Box<dyn FsFile>,
    counters: Arc<CountingCounters>,
}

impl Read for CountingFsFile {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            self.counters
                .bytes_read
                .fetch_add(n as u64, AtomicOrdering::Relaxed);
        }
        Ok(n)
    }
}

impl Write for CountingFsFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        if n > 0 {
            self.counters
                .bytes_written
                .fetch_add(n as u64, AtomicOrdering::Relaxed);
        }
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Seek for CountingFsFile {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.inner.seek(pos)
    }
}

impl FsFile for CountingFsFile {
    fn sync_all(&self) -> io::Result<()> {
        self.inner.sync_all()?;
        self.counters
            .sync_all_calls
            .fetch_add(1, AtomicOrdering::Relaxed);
        Ok(())
    }

    fn sync_data(&self) -> io::Result<()> {
        self.inner.sync_data()?;
        self.counters
            .sync_data_calls
            .fetch_add(1, AtomicOrdering::Relaxed);
        Ok(())
    }

    fn set_len(&self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }

    fn file_len(&self) -> io::Result<u64> {
        self.inner.file_len()
    }
}

/// Transparent [`Fs`] decorator that measures bytes written/read, `sync_all`,
/// `sync_data`, `sync_dir`, file opens, renames, and unlinks across any backend.
#[derive(Debug)]
pub struct CountingFs {
    inner: Arc<dyn Fs>,
    counters: Arc<CountingCounters>,
}

impl CountingFs {
    /// Wraps any [`Fs`] backend (such as [`RealFs`] or [`SimFs`]) with I/O telemetry counters.
    pub fn new(inner: Arc<dyn Fs>) -> Self {
        Self {
            inner,
            counters: Arc::new(CountingCounters::default()),
        }
    }

    /// Convenience constructor wrapping [`RealFs`] in a shared `Arc<CountingFs>`.
    pub fn new_real() -> Arc<Self> {
        Arc::new(Self::new(Arc::new(RealFs)))
    }

    /// Returns a snapshot of cumulative I/O and barrier operations recorded so far.
    pub fn snapshot(&self) -> IoTelemetrySnapshot {
        self.counters.snapshot()
    }

    /// Resets all telemetry counters back to zero.
    pub fn reset(&self) {
        self.counters.reset();
    }

    /// Returns a reference to the wrapped [`Fs`] implementation.
    pub fn inner(&self) -> &Arc<dyn Fs> {
        &self.inner
    }
}

impl Fs for CountingFs {
    fn create_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.create_dir_all(path)
    }

    fn canonicalize(&self, path: &Path) -> io::Result<PathBuf> {
        self.inner.canonicalize(path)
    }

    fn exists(&self, path: &Path) -> bool {
        self.inner.exists(path)
    }

    fn is_file(&self, path: &Path) -> bool {
        self.inner.is_file(path)
    }

    fn is_dir(&self, path: &Path) -> bool {
        self.inner.is_dir(path)
    }

    fn read_dir(&self, path: &Path) -> io::Result<Vec<PathBuf>> {
        self.inner.read_dir(path)
    }

    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let data = self.inner.read(path)?;
        self.counters
            .bytes_read
            .fetch_add(data.len() as u64, AtomicOrdering::Relaxed);
        Ok(data)
    }

    fn write(&self, path: &Path, contents: &[u8]) -> io::Result<()> {
        self.inner.write(path, contents)?;
        self.counters
            .bytes_written
            .fetch_add(contents.len() as u64, AtomicOrdering::Relaxed);
        Ok(())
    }

    fn open_file(&self, path: &Path, opts: OpenOptionsSpec) -> io::Result<Box<dyn FsFile>> {
        let file = self.inner.open_file(path, opts)?;
        self.counters
            .files_opened
            .fetch_add(1, AtomicOrdering::Relaxed);
        Ok(Box::new(CountingFsFile {
            inner: file,
            counters: Arc::clone(&self.counters),
        }))
    }

    fn rename(&self, from: &Path, to: &Path) -> io::Result<()> {
        self.inner.rename(from, to)?;
        self.counters.renames.fetch_add(1, AtomicOrdering::Relaxed);
        Ok(())
    }

    fn remove_file(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_file(path)?;
        self.counters.unlinks.fetch_add(1, AtomicOrdering::Relaxed);
        Ok(())
    }

    fn remove_dir_all(&self, path: &Path) -> io::Result<()> {
        self.inner.remove_dir_all(path)
    }

    fn metadata_len(&self, path: &Path) -> io::Result<u64> {
        self.inner.metadata_len(path)
    }

    fn sync_dir(&self, path: &Path) -> io::Result<()> {
        self.inner.sync_dir(path)?;
        self.counters
            .sync_dir_calls
            .fetch_add(1, AtomicOrdering::Relaxed);
        Ok(())
    }
}
