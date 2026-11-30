# Durability Contract and Storage Engine Specification

## 1. Executive Summary & Purpose

This document establishes the formal durability contract, disk persistence mechanics, and fault model for the LSM-tree key-value storage engine. It serves as the authoritative specification governing all data persistence, crash recovery, and synchronization logic across the engine phases.

The primary objective of this storage engine is to guarantee uncompromised crash durability. Under the headline publication claim:

> **N crash-restart cycles, zero lost acknowledged writes, zero torn records breaking recovery.**

This document details the exact preconditions required for an operation to be considered acknowledged, explains the filesystem-level and hardware-level mechanics of synchronization on the target operating system (Linux ext4 in WSL2), formalizes the safe file replacement protocol, enumerates the defended and non-defended failure modes, and documents all engineering adjustments relative to `AGENT_GUIDE.md`.

---

## 2. Definition of "Acknowledged" Writes (Sync Mode)

### 2.1 The Sync Mode Lifecycle
The storage engine operates primarily in **Sync mode**, which is the mode under which the headline durability claim is guaranteed. 

A mutation operation—specifically `put(key, value)` or `delete(key)`—is defined as **Acknowledged** if, and only if, the API call has returned `Ok(())` to the calling application thread.

For `Ok(())` to be returned in Sync mode, the engine must execute the following linear sequence of operations without error:

```
+----------------------------------------------------------------------------------+
|                              Sync Write Pipeline                                 |
+----------------------------------------------------------------------------------+
  [Application calls put(k, v) or delete(k)]
                    │
                    ▼
  1. Validate Constraints
     - key.len() <= 1,024 bytes (1 KiB)
     - val.len() <= 1,048,576 bytes (1 MiB)
                    │
                    ▼
  2. Assign Monotonic Sequence Number
     - seq = next_sequence_number()
                    │
                    ▼
  3. Encode WAL Record
     - Format: [crc32c: u32][len: u32][seq: u64][kind: u8][klen: u32][vlen: u32][key][val]
     - Compute Castagnoli CRC32C over all bytes after the crc32c field
                    │
                    ▼
  4. Append to WAL File
     - Write complete byte payload to active WAL file descriptor
                    │
                    ▼
  5. Synchronize File to Storage Media (fsync)
     - Invoke std::fs::File::sync_all() on WAL file descriptor
     - Block until the OS and hardware write cache confirm persistence
                    │
                    ▼
  6. Commit to In-Memory Memtable
     - Insert entry into BTreeMap: key -> (seq, ValueKind)
     - Update memory footprint tracking
                    │
                    ▼
  7. Return Ok(()) to Caller  <=== WRITE IS NOW OFFICIALLY ACKNOWLEDGED
```

If any failure occurs prior to step 7, the method returns `Err(StorageError)` (or the process halts abruptly).

### 2.2 In-Flight Writes and the All-or-Nothing Guarantee
An **in-flight write** is an operation that has been submitted to the engine but whose calling thread has not yet received `Ok(())` or `Err(...)` (for example, because the process crashed, the power was cut, or the operating system panicked while `File::sync_all()` was executing).

For all in-flight writes, the engine guarantees **all-or-nothing atomicity**:
1. **Case A (Pre-Commit Crash):** If the crash occurs during steps 1 through 4, or during step 5 before the hardware write barrier completes, the WAL contains either nothing or an incomplete, torn record at its tail. On subsequent recovery, the checksum verification will detect the torn record, truncate the unpersisted tail, and discard the mutation. To the caller, the write was never acknowledged, and upon restart the key retains its prior state.
2. **Case B (Post-Barrier Crash):** If the crash occurs after the storage media has made the WAL record durable in step 5, but before step 7 returns `Ok(())` (e.g., during the Memtable update or context switch back to the caller), the WAL record is fully intact with a valid CRC32C. On recovery, the engine replays this record into the Memtable. The caller, having crashed, did not receive an acknowledgement, but the write is safely recovered and preserved.
3. **No Partial State:** At no point can an in-flight write result in a partially updated key, corrupted payload, or torn bytes visible to subsequent reads or scans.

### 2.3 Recovery Invariant
The fundamental recovery invariant across arbitrary crash-restart cycles is:
- **Zero Lost Acknowledged Writes:** If an operation returned `Ok(())` prior to a crash, its state (or a superseding acknowledged update) is guaranteed to be present after restart and recovery.
- **Zero Torn Records Breaking Recovery:** Any crash occurring mid-write results at worst in a torn record at the physical tail of the WAL. Recovery must cleanly detect this condition, truncate the partial tail, and successfully resume without manual intervention.
- **Idempotence:** Replaying the recovery process repeatedly without intervening mutations produces the exact same engine state. If the process crashes *during* recovery, restarting recovery again produces the identical clean state.

---

## 3. Linux WSL2 ext4 fsync Guarantees & Operating System Semantics

### 3.1 Target OS Environment
The formal durability contract is specified for **Linux ext4 running inside WSL2 (or native Linux)**. The filesystem must be mounted on a native Linux ext4 virtual disk image (`ext4.vhdx`), located under the Linux root filesystem (`/home/...` or `/var/...`), and **never under Windows-mounted DrvFS (`/mnt/c/...`)**.

### 3.2 ext4 Journaling Semantics (`data=ordered`)
Standard Linux ext4 filesystems operate with the `data=ordered` journaling mode. Under this mode:
1. When user applications write data to an open file via `write()`, data pages are initially placed into the Linux kernel page cache (dirty memory).
2. Metadata changes (such as inode size, extents, and timestamps) are tracked by ext4's journaling layer (JBD2 - Journaling Block Device 2).
3. In `data=ordered` mode, ext4 guarantees that dirty data blocks are forced to disk before the corresponding metadata transaction is committed to the journal.

### 3.3 What `fsync` Guarantees
In Rust, `std::fs::File::sync_all()` invokes the POSIX `fsync(fd)` system call. When `fsync` is invoked on a Linux ext4 file descriptor:
1. The kernel flushes all dirty page-cache pages associated with the file descriptor to the underlying block device driver.
2. The JBD2 subsystem commits any outstanding filesystem metadata transaction associated with the file's inode (file size, block allocation mapping, modification time `mtime`, change time `ctime`).
3. The kernel block layer issues hardware-level write barriers—specifically `REQ_PREFLUSH` and `REQ_FUA` (Force Unit Access) commands in modern Linux kernels, or ATA `FLUSH CACHE` / SCSI `SYNCHRONIZE CACHE` commands.
4. These commands instruct the non-volatile drive controller (SSD or HDD) to flush its internal volatile DRAM/SRAM write cache onto non-volatile flash cells or magnetic platters.
5. The `fsync` call blocks and does not return until the drive controller signals completion of the flush barrier.

### 3.4 `sync_all` (`fsync`) vs `sync_data` (`fdatasync`)
The Rust standard library provides two synchronization methods on `std::fs::File`:
- **`sync_all(&self)` (`fsync`)**: Synchronizes both file data and all inode metadata, including modification timestamps (`mtime`) and access times (`atime`). Because timestamp changes require a journal transaction commit in ext4, `sync_all` frequently triggers a JBD2 journal commit even if the file size did not change.
- **`sync_data(&self)` (`fdatasync`)**: Synchronizes file data and only those metadata attributes required to retrieve the data later (such as block pointer extents and file size). If data is written into previously allocated blocks or pre-allocated space without altering the file size, `sync_data` can bypass the journal commit, substantially reducing I/O latency.

**Contract Policy:**
Per the durability specification, the storage engine must strictly utilize `sync_all` during initial development and correctness verification. Only after all durability fuzzers and crash-restart cycles pass cleanly will `sync_data` be evaluated as a performance optimization.

### 3.5 WSL2 Virtualization Considerations
In WSL2, the Linux kernel runs as a lightweight Hyper-V virtual machine. 
- The ext4 filesystem is a virtual hard disk (`.vhdx`) managed by the virtual machine's Linux kernel.
- When `fsync()` is called inside WSL2, the Linux kernel issues flush commands to the virtual disk device (`/dev/sdb`), which Hyper-V translates into native Windows host cache-flush operations (`FlushFileBuffers`).
- **Critical Requirement:** Testing must take place on the ext4 filesystem inside WSL2. If code runs under `/mnt/c/`, the filesystem is DrvFS (a 9P network filesystem translation layer over NTFS). DrvFS does not support POSIX directory fsync, exhibits distinct caching semantics, and does not provide ext4 crash-ordering guarantees.

---

## 4. Why Directory `fsync` is Mandatory on File Creation and Atomic Replacement

### 4.1 Inode vs Directory Entry Separation in POSIX
A common source of data loss in storage systems is the misconception that calling `fsync` on a file descriptor is sufficient to guarantee the file's persistence.

In POSIX filesystems (including ext4), a file is composed of two distinct structures:
1. **The Inode:** Contains file metadata, file size, permissions, and pointers to data blocks.
2. **The Directory Entry (dentry):** A mapping stored in the *parent directory's* data blocks that maps a human-readable filename (e.g., `manifest.000001` or `000001.wal`) to an inode number.

When a new file is created:
1. A new inode is allocated, and data is written to it.
2. The parent directory's block is updated in memory to include the new `(filename, inode_number)` tuple.

Calling `file.sync_all()` guarantees that the inode and its data blocks are flushed to non-volatile storage. However, **it does not flush the parent directory's dirty data blocks**. 

If power is lost immediately after `file.sync_all()`, the inode exists on disk, but the directory entry does not. Upon reboot, the filesystem check will find an unreferenced inode (which may be moved to `lost+found` or reclaimed), and the file will simply **not exist** in the directory.

### 4.2 Safe File Replacement Protocol
Whenever the engine replaces an existing file (such as updating the engine's `MANIFEST` or compacting SSTables), it must follow the **Safe File Replacement Protocol**:

```
+----------------------------------------------------------------------------------+
|                          Safe File Replacement Protocol                          |
+----------------------------------------------------------------------------------+
  Step 1: Write New Content to Temporary File
          Path: "<target>.tmp"
          Action: Write entire new payload sequentially.
                    │
                    ▼
  Step 2: Fsync the Temporary File
          Action: temp_file.sync_all()
          Guarantee: Temporary file data and inode are durable on media.
                    │
                    ▼
  Step 3: Atomic Rename
          Action: std::fs::rename("<target>.tmp", "<target>")
          Guarantee: Under POSIX / ext4, rename is atomic. If the system crashes,
                     the target filename points either entirely to the old file
                     or entirely to the new file; it is never in a half-way state.
                    │
                    ▼
  Step 4: Fsync the Parent Directory
          Action: Open parent directory descriptor and call dir.sync_all()
          Guarantee: The dentry change (unlinking .tmp, linking/swapping target)
                     is committed to durable non-volatile storage.
```

### 4.3 Crash Failure Analysis Across Replacement Steps

| Point of Crash | State on Restart | Recovery Action | Durability Outcome |
|---|---|---|---|
| **Before Step 2** (`temp_file.sync_all()`) | Target file has old content. `.tmp` file is either missing or partial. | Engine ignores or unlinks `.tmp` file. | **Safe:** Old state preserved completely. |
| **Between Step 2 and Step 3** (`rename`) | Target file has old content. `.tmp` file has complete new content. | Engine detects orphaned `.tmp` file during startup sweep and removes it. | **Safe:** Old state preserved completely. |
| **Between Step 3 and Step 4** (`dir.sync_all()`) | In memory, rename occurred; on disk media, dentry may point to old or new file. | Inode data for both old and new files was already synced. Filesystem replay resolves dentry to either old or new. | **Safe:** Result is strictly either old or new state; never torn or corrupted. |
| **After Step 4** (`dir.sync_all()` completes) | Target file has new content durable on disk media. `.tmp` unlinked. | Engine opens new target file directly. | **Safe:** New state preserved completely. |

---

## 5. Detailed Fault Model and Limitations

The storage engine's durability model explicitly defines which categories of failure are actively defended against and which fall outside the engine's operational assumptions (limitations).

### 5.1 Fault Matrix

| Fault / Threat Category | Defended? | Failure Description & Architectural Defense |
|---|---|---|
| **Process Sudden Termination** (`SIGKILL`, `abort()`, Panic) | **YES** | The operating system kernel remains active. Unwritten page-cache pages eventually flush, but the engine does not rely on this. On restart, WAL replay reconstructs the Memtable up to the last acknowledged write. |
| **System Crash / Sudden Power Loss** | **YES** | Power cuts out instantly during normal operation. In Sync mode, every acknowledged write was forced through the drive cache barrier via `fsync`. Any unacknowledged write in the disk buffer that was lost leaves either no trace or a torn tail. |
| **Torn WAL Tail / Short Read** | **YES** | A crash occurs while bytes are being written to the WAL. The physical file contains a truncated record header or partial payload. The recovery engine computes Castagnoli CRC32C, identifies the checksum mismatch, truncates the file back to the last valid record boundary, and resumes. |
| **Crash Mid-Manifest Swap or Compaction** | **YES** | Manifest updates and SSTable publications utilize the safe replacement protocol (`temp -> fsync -> rename -> dir fsync`). Recovery verifies the manifest and cleans up any uncommitted temporary files or unreferenced SSTables. |
| **Repeated Crash During Recovery** | **YES** | Recovery replay is purely deterministic and idempotent. Crashing repeatedly during WAL replay or manifest loading leaves the on-disk state unchanged until the final clean recovery commit. |
| **Bit Rot / Spontaneous Media Degradation** | **NO (Limitation)** | Spontaneous flipped bits on NAND flash or magnetic media without an I/O error are detected by CRC32C validation, which halts recovery and alerts the operator. The engine does not implement parity/erasure coding or Reed-Solomon redundancy to self-heal bit rot. |
| **Disks That Lie About fsync** | **NO (Limitation)** | Consumer-grade drives or misconfigured virtualized hypervisors that acknowledge `FLUSH CACHE` / `FUA` commands without actually persisting volatile buffers violate POSIX and hardware contracts. If a drive claims data is durable when it is not, durability cannot be mathematically guaranteed. |
| **Torn Writes Inside Already-Synced Blocks** | **NO (Limitation)** | Standard drives write in sectors (512 B or 4 KiB). The engine does not perform in-place updates on existing blocks; WAL files are strictly append-only, and SSTables are strictly immutable. If a hardware failure corrupts an already-synced, historically durable block, the engine halts with a checksum error. |
| **Host Hardware / CPU / Non-ECC Memory Corruption** | **NO (Limitation)** | Stray memory writes caused by failing DRAM, cosmic rays, or CPU cache defects are outside the scope of software storage engine recovery. |
| **Unbounded Disk Exhaustion** | **DEFENDED VIA QUOTA** | The engine monitors scratch usage against quota limits (default 2 GiB) to avoid catastrophic filesystem exhaustion. |

---

## 6. Documented Discussion & Adjustments to `AGENT_GUIDE.md`

During specification mining and infrastructure evaluation, four critical areas were identified that warrant discussion and concrete engineering adjustments:

### 6.1 Host Execution Environment & WSL2 Availability
- **Observation:** the durability specification specifies:
  > *"Target OS for the durability contract: Linux (develop in WSL2 on the ext4 filesystem, not under `/mnt/c`). Windows is untested and unsupported; say so in the README."*
- **Host Finding:** Probing the current execution host via `wsl --status` and `wsl -l -v` confirmed:
  > `The Windows Subsystem for Linux is not installed. You can install by running 'wsl.exe --install'.`
  Furthermore, the agent process does not have administrative elevation (`denyonlysid` present in process token), preventing silent headless installation of WSL2.
- **Analysis:**
  - Phase 1 focuses exclusively on the in-memory Memtable (`BTreeMap`), safety guardrails, and project documentation.
  - In-memory data structures, boundary checks, tombstone shadowing, and range scans are 100% platform-independent safe Rust code using only the Rust standard library (`cargo 1.99.1`, `rustc 1.99.1` installed natively).
- **Engineering Adjustment:**
  1. The durability specification (`docs/DURABILITY.md`) remains strictly grounded in Linux WSL2 ext4 semantics.
  2. Phase 1 Memtable implementation and safety guardrail tests are developed and validated using the host's native `cargo test`.
  3. `scripts/run_wsl2_tests.sh` is provided to enforce execution rules under WSL2 for subsequent phases (WAL, SSTables, Fuzzers) where real ext4 write barriers and directory fsync are executed.
  4. `README.md` explicitly notes that Windows is unsupported for durability claims.

### 6.2 Standard Library Directory `fsync` Portability
- **Observation:** `AGENT_GUIDE.md` mandates directory fsync for all file creations and renames.
- **Technical Barrier:** In the Rust standard library:
  - On Unix/Linux: `std::fs::File::open(dir_path)` succeeds and allows calling `.sync_all()`.
  - On Windows: `std::fs::File::open(dir_path)` fails with `std::io::ErrorKind::PermissionDenied` (`Access is denied`) because Windows requires special flags (`FILE_FLAG_BACKUP_SEMANTICS`) to open directory handles.
- **Engineering Adjustment:**
  Directory syncing in file management abstractions must use conditional compilation:
  ```rust
  /// Synchronize parent directory metadata to disk.
  /// On POSIX / Linux ext4, opens the directory descriptor and calls sync_all().
  /// On non-Unix platforms (e.g. Windows development), returns Ok(()) since Windows
  /// directories cannot be opened via std::fs::File::open.
  pub fn sync_directory(path: &std::path::Path) -> std::io::Result<()> {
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
  ```
  This ensures that when compiled and run on Linux WSL2 ext4, full directory persistence is enforced, while cross-platform developer runs on Windows do not crash.

### 6.3 Key and Value Size Limit Error Handling
- **Observation:** the durability specification sets default limits:
  - Key limit: up to 1 KiB (1,024 bytes)
  - Value limit: up to 1 MiB (1,048,576 bytes)
- **Design Decision:**
  Silent truncation or panics on oversized inputs violate robust systems programming principles.
- **Engineering Adjustment:**
  All mutation methods (`put`, `delete`) must return a structured `Result<(), StorageError>`, with explicit error variants:
  ```rust
  #[derive(Debug, PartialEq, Eq)]
  pub enum StorageError {
      KeyTooLarge { size: usize, limit: usize },
      ValueTooLarge { size: usize, limit: usize },
      // Future variants for I/O and recovery
  }
  ```
  If an oversized key or value is passed, the engine returns the appropriate error immediately without altering Memtable state or writing any WAL bytes.

### 6.4 Public Range Scan vs Internal Compaction Iteration
- **Observation:** the durability specification and `ORIGINAL_REQUEST.md` R2 require range `scan` to return sorted, duplicate-free key-value pairs with tombstones filtered out. However, Phase 2/3 memtable flushes and compaction must preserve tombstones and sequence numbers to propagate deletions to disk.
- **Engineering Adjustment:**
  The `Memtable` provides two distinct iterator interfaces:
  1. `scan<R>(&self, range: R) -> impl DoubleEndedIterator<Item = (&[u8], &[u8])>`:
     Public API. Filters out all `ValueKind::Tombstone` entries and yields only active `(key, value)` pairs in sorted order.
  2. `iter_entries(&self) -> impl DoubleEndedIterator<Item = (&[u8], &MemtableEntry)>`:
     Internal engine API. Yields all entries including sequence numbers and tombstones, enabling lossless SSTable flushes.

---

## 7. Sign-off & Verification Matrix

Before proceeding to subsequent phases, the durability specification must satisfy the following checklist:

| Verification Item | Specification Section | Status |
|---|---|---|
| Exact definition of Sync Mode ACK | Section 2.1 | **SPECIFIED** |
| All-or-nothing in-flight write guarantee | Section 2.2 | **SPECIFIED** |
| Linux WSL2 ext4 journal ordering & write barriers | Section 3.2, 3.3 | **SPECIFIED** |
| `sync_all` vs `sync_data` rationale | Section 3.4 | **SPECIFIED** |
| Directory fsync necessity and mechanism | Section 4.1 | **SPECIFIED** |
| Safe file replacement protocol step-by-step | Section 4.2, 4.3 | **SPECIFIED** |
| Comprehensive fault model table | Section 5.1 | **SPECIFIED** |
| Documented adjustments to `AGENT_GUIDE.md` | Section 6.1 - 6.4 | **SPECIFIED** |
