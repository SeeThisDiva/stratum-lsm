use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::sync::Arc;
use std::time::Duration;

use crate::error::SafetyError;
use crate::fs::{Fs, FsFile, OpenOptionsSpec, RealFs};

/// The mandatory sentinel file name that must be present at the scratch directory root.
pub const SENTINEL_FILE_NAME: &str = ".lsm-scratch";

/// The default maximum scratch directory storage quota (2 GiB).
pub const DEFAULT_MAX_SCRATCH_BYTES: u64 = 2 * 1024 * 1024 * 1024;

/// Synchronizes parent directory metadata to disk.
///
/// On POSIX / Linux ext4, opens the directory descriptor and calls `sync_all()`.
/// On non-Unix platforms (e.g. Windows development), returns `Ok(())` since Windows
/// directories cannot be opened via `std::fs::File::open`.
pub fn sync_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let dir = std::fs::File::open(path)?;
        dir.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(())
    }
}

/// Sandboxed scratch directory manager enforcing strict isolation, sentinel verification,
/// path containment, traversal defense, and storage quotas.
#[derive(Debug, Clone)]
pub struct ScratchDir {
    root: PathBuf,
    quota_bytes: u64,
    fs: Arc<dyn Fs>,
}

impl ScratchDir {
    /// Creates a new scratch directory at the given path using `RealFs`, canonicalizes it,
    /// writes and syncs the mandatory `.lsm-scratch` sentinel file, and returns a verified `ScratchDir`.
    pub fn create<P: AsRef<Path>>(root: P) -> Result<Self, SafetyError> {
        Self::create_with_fs(root, Arc::new(RealFs))
    }

    /// Creates a new scratch directory at the given path backed by the supplied `Fs` implementation,
    /// canonicalizes it, writes and syncs the mandatory `.lsm-scratch` sentinel file and directory,
    /// and returns a verified `ScratchDir`.
    pub fn create_with_fs<P: AsRef<Path>>(root: P, fs: Arc<dyn Fs>) -> Result<Self, SafetyError> {
        let root_ref = root.as_ref();
        fs.create_dir_all(root_ref)?;
        let canonical_root = fs.canonicalize(root_ref)?;
        let sentinel_path = canonical_root.join(SENTINEL_FILE_NAME);

        if fs.exists(&sentinel_path) {
            if !fs.is_file(&sentinel_path) {
                return Err(SafetyError::MissingSentinel(sentinel_path));
            }
        } else {
            let mut file = fs.open_file(
                &sentinel_path,
                OpenOptionsSpec::new()
                    .write(true)
                    .create(true)
                    .truncate(true),
            )?;
            file.write_all(b"lsm-scratch-sentinel-v1\n")?;
            file.sync_all()?;
            drop(file);
            fs.sync_dir(&canonical_root)?;
            if let Some(parent) = canonical_root.parent() {
                let _ = fs.sync_dir(parent);
            }
        }

        Ok(Self {
            root: canonical_root,
            quota_bytes: DEFAULT_MAX_SCRATCH_BYTES,
            fs,
        })
    }

    /// Opens and validates an existing scratch directory using `RealFs`.
    ///
    /// Verifies that the `.lsm-scratch` sentinel file is present. If the sentinel is missing
    /// or invalid, immediately returns `Err(SafetyError::MissingSentinel)`.
    pub fn open<P: AsRef<Path>>(root: P) -> Result<Self, SafetyError> {
        Self::open_with_fs(root, Arc::new(RealFs))
    }

    /// Opens and validates an existing scratch directory backed by the supplied `Fs` implementation.
    ///
    /// Verifies that the `.lsm-scratch` sentinel file is present. If the sentinel is missing
    /// or invalid, immediately returns `Err(SafetyError::MissingSentinel)`.
    pub fn open_with_fs<P: AsRef<Path>>(root: P, fs: Arc<dyn Fs>) -> Result<Self, SafetyError> {
        let root_ref = root.as_ref();
        if !fs.exists(root_ref) || !fs.is_dir(root_ref) {
            return Err(SafetyError::MissingSentinel(
                root_ref.join(SENTINEL_FILE_NAME),
            ));
        }

        let canonical_root = fs.canonicalize(root_ref)?;
        let sentinel_path = canonical_root.join(SENTINEL_FILE_NAME);

        if !fs.exists(&sentinel_path) || !fs.is_file(&sentinel_path) {
            return Err(SafetyError::MissingSentinel(sentinel_path));
        }

        Ok(Self {
            root: canonical_root,
            quota_bytes: DEFAULT_MAX_SCRATCH_BYTES,
            fs,
        })
    }

    /// Returns a reference to the underlying `Fs` backend.
    pub fn fs(&self) -> &Arc<dyn Fs> {
        &self.fs
    }

    /// Sets a custom storage quota in bytes.
    pub fn with_quota(mut self, quota_bytes: u64) -> Self {
        self.quota_bytes = quota_bytes;
        self
    }

    /// Returns a reference to the canonical root path of the scratch directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns the path to the `.lsm-scratch` sentinel file.
    pub fn sentinel_path(&self) -> PathBuf {
        self.root.join(SENTINEL_FILE_NAME)
    }

    /// Returns the configured storage quota in bytes.
    pub fn quota(&self) -> u64 {
        self.quota_bytes
    }

    /// Verifies that the `.lsm-scratch` sentinel file exists and is a regular file.
    pub fn verify_sentinel(&self) -> Result<(), SafetyError> {
        let sentinel = self.sentinel_path();
        if !self.fs.exists(&sentinel) || !self.fs.is_file(&sentinel) {
            return Err(SafetyError::MissingSentinel(sentinel));
        }
        Ok(())
    }

    /// Resolves and validates a subpath relative to the scratch root.
    ///
    /// Defenses:
    /// 1. Re-verifies presence of `.lsm-scratch` sentinel.
    /// 2. Performs syntactic checks: rejects `..` (traversal) and absolute prefixes/roots.
    /// 3. Ensures the resolved canonical path starts with the scratch directory root.
    pub fn resolve_and_validate<P: AsRef<Path>>(&self, subpath: P) -> Result<PathBuf, SafetyError> {
        self.verify_sentinel()?;

        let subpath_ref = subpath.as_ref();

        // 1. Cross-platform syntactic inspection: reject traversal and absolute/drive paths
        let raw = subpath_ref.to_string_lossy();
        let raw_bytes = raw.as_bytes();
        if raw.starts_with('/')
            || raw.starts_with('\\')
            || (raw_bytes.len() >= 2 && raw_bytes[0].is_ascii_alphabetic() && raw_bytes[1] == b':')
        {
            return Err(SafetyError::AbsolutePathRejected(subpath_ref.to_path_buf()));
        }
        if raw.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(SafetyError::PathTraversalDetected(
                subpath_ref.to_path_buf(),
            ));
        }

        for component in subpath_ref.components() {
            match component {
                Component::ParentDir => {
                    return Err(SafetyError::PathTraversalDetected(
                        subpath_ref.to_path_buf(),
                    ));
                }
                Component::Prefix(_) | Component::RootDir => {
                    return Err(SafetyError::AbsolutePathRejected(subpath_ref.to_path_buf()));
                }
                Component::Normal(_) | Component::CurDir => {}
            }
        }

        // 2. Combine with canonical scratch root
        let candidate = self.root.join(subpath_ref);

        // 3. Resolve canonical path and verify containment
        let canonical_target = if self.fs.exists(&candidate) {
            self.fs.canonicalize(&candidate)?
        } else {
            // If candidate does not exist yet, verify closest existing ancestor directory
            let mut ancestor = candidate.as_path();
            let mut relative_steps = Vec::new();

            while !self.fs.exists(ancestor) {
                if let Some(file_name) = ancestor.file_name() {
                    relative_steps.push(file_name);
                }
                match ancestor.parent() {
                    Some(parent) => ancestor = parent,
                    None => return Err(SafetyError::PathOutsideScratch(candidate)),
                }
            }

            let canonical_ancestor = self.fs.canonicalize(ancestor)?;
            if !canonical_ancestor.starts_with(&self.root) {
                return Err(SafetyError::PathOutsideScratch(candidate));
            }

            // Rebuild normalized path from canonical ancestor
            let mut rebuilt = canonical_ancestor;
            for segment in relative_steps.into_iter().rev() {
                rebuilt.push(segment);
            }
            rebuilt
        };

        if !canonical_target.starts_with(&self.root) {
            return Err(SafetyError::PathOutsideScratch(canonical_target));
        }

        Ok(canonical_target)
    }

    /// Resolves a path (either relative to the scratch root or prefixed with it) and verifies
    /// containment inside the scratch directory while rejecting the sentinel file and root directory.
    pub fn resolve_child_file_path<P: AsRef<Path>>(&self, path: P) -> Result<PathBuf, SafetyError> {
        let path_ref = path.as_ref();
        let rel_path = path_ref.strip_prefix(&self.root).unwrap_or(path_ref);
        let resolved = self.resolve_and_validate(rel_path)?;
        if resolved == self.sentinel_path() || resolved == self.root {
            return Err(SafetyError::PathOutsideScratch(resolved));
        }
        Ok(resolved)
    }

    /// Creates and opens a new child file inside the scratch directory.
    ///
    /// Validates path containment, ensures the sentinel file and root cannot be overwritten,
    /// verifies storage quota, creates parent directories if needed, and returns the opened file.
    pub fn create_child_file<P: AsRef<Path>>(
        &self,
        subpath: P,
    ) -> Result<Box<dyn FsFile>, SafetyError> {
        let resolved = self.resolve_child_file_path(subpath)?;

        let current_size = self.calculate_total_size()?;
        if current_size >= self.quota_bytes {
            return Err(SafetyError::QuotaExceeded {
                current_bytes: current_size,
                max_bytes: self.quota_bytes,
            });
        }

        if let Some(parent) = resolved.parent() {
            self.fs.create_dir_all(parent)?;
        }

        let file = self.fs.open_file(
            &resolved,
            OpenOptionsSpec::new()
                .write(true)
                .create(true)
                .truncate(true),
        )?;
        Ok(file)
    }

    /// Safely deletes a child file inside the scratch directory.
    ///
    /// Protects the sentinel file and the scratch root from accidental deletion.
    pub fn remove_child_file<P: AsRef<Path>>(&self, subpath: P) -> Result<(), SafetyError> {
        let resolved = self.resolve_child_file_path(subpath)?;

        self.fs.remove_file(&resolved)?;
        Ok(())
    }

    /// Creates a subdirectory inside the scratch directory after verifying path containment.
    pub fn create_child_dir<P: AsRef<Path>>(&self, subpath: P) -> Result<PathBuf, SafetyError> {
        let resolved = self.resolve_and_validate(subpath)?;
        self.fs.create_dir_all(&resolved)?;
        Ok(resolved)
    }

    /// Recursively calculates the total disk space consumed by files in the scratch directory.
    pub fn calculate_total_size(&self) -> Result<u64, SafetyError> {
        self.verify_sentinel()?;
        let mut visited = HashSet::new();
        self.recursive_dir_size(&self.root, &mut visited)
            .map_err(SafetyError::Io)
    }

    fn recursive_dir_size(
        &self,
        dir: &Path,
        visited: &mut HashSet<PathBuf>,
    ) -> std::io::Result<u64> {
        if !self.fs.is_dir(dir) {
            return Ok(0);
        }
        let canon = match self.fs.canonicalize(dir) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        if !visited.insert(canon) {
            return Ok(0);
        }
        let mut total = 0u64;
        let entries = match self.fs.read_dir(dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        for path in entries {
            if self.fs.is_dir(&path) {
                total = total.saturating_add(self.recursive_dir_size(&path, visited)?);
            } else {
                match self.fs.metadata_len(&path) {
                    Ok(len) => total = total.saturating_add(len),
                    Err(e)
                        if e.kind() == std::io::ErrorKind::NotFound
                            || (cfg!(windows)
                                && e.kind() == std::io::ErrorKind::PermissionDenied) => {}
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(total)
    }

    /// Completely destroys and removes the scratch directory and all its contents.
    ///
    /// Re-verifies sentinel presence before calling `remove_dir_all`.
    pub fn destroy_and_cleanup(self) -> Result<(), SafetyError> {
        self.verify_sentinel()?;
        self.fs.remove_dir_all(&self.root)?;
        Ok(())
    }
}

/// RAII process guard tracking spawned child processes.
///
/// Ensures only handles specifically spawned by this process are ever killed.
/// Never invokes kill-by-name (`taskkill`, `pkill`, `killall`) or kill-by-pattern.
#[derive(Debug)]
pub struct ChildProcessGuard {
    child: Option<Child>,
    label: String,
}

impl ChildProcessGuard {
    /// Creates a new guard wrapping a spawned child process handle.
    pub fn new(child: Child, label: &str) -> Self {
        Self {
            child: Some(child),
            label: label.to_string(),
        }
    }

    /// Returns the descriptive label for this child process.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Returns the operating system process ID if the child is still active.
    pub fn id(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    /// Immediately terminates the tracked child process handle and waits for its exit status.
    pub fn kill(&mut self) -> std::io::Result<()> {
        if let Some(mut child) = self.child.take() {
            child.kill()?;
            let _ = child.wait();
        }
        Ok(())
    }

    /// Immediately terminates the tracked child process handle and returns its `ExitStatus`.
    pub fn kill_and_wait(&mut self) -> std::io::Result<ExitStatus> {
        match self.child.take() {
            Some(mut child) => {
                let kill_res = child.kill();
                match child.wait() {
                    Ok(status) => Ok(status),
                    Err(wait_err) => Err(kill_res.err().unwrap_or(wait_err)),
                }
            }
            None => Err(std::io::Error::other(
                "Child process already terminated or awaited",
            )),
        }
    }

    /// Non-blocking poll checking whether the tracked child process has exited.
    ///
    /// If the child has exited, clears the internal handle so subsequent waits/drops do not
    /// re-reap it and returns `Ok(Some(status))`.
    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let Some(child) = self.child.as_mut() else {
            return Ok(None);
        };
        match child.try_wait()? {
            Some(status) => {
                self.child = None;
                Ok(Some(status))
            }
            None => Ok(None),
        }
    }

    /// Waits for the tracked child process to complete normally and returns its exit status.
    pub fn wait(&mut self) -> std::io::Result<ExitStatus> {
        match self.child.take() {
            Some(mut child) => child.wait(),
            None => Err(std::io::Error::other(
                "Child process already terminated or awaited",
            )),
        }
    }
}

/// Spawns a child process command with bounded backoff retries on Windows `ERROR_SHARING_VIOLATION` (`os error 32`).
pub fn spawn_child_with_retry(cmd: &mut Command) -> std::io::Result<Child> {
    let mut attempts = 0u32;
    loop {
        match cmd.spawn() {
            Ok(child) => return Ok(child),
            Err(err) if cfg!(windows) && err.raw_os_error() == Some(32) && attempts < 20 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(5 * u64::from(attempts)));
            }
            Err(err) => return Err(err),
        }
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
