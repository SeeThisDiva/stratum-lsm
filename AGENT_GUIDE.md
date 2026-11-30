# AGENT_GUIDE.md: LSM-tree storage engine with a crash-durability fuzzer

Read this file fully before writing any code. It is the contract between the human (Dev) and you (the coding agent).

## 1. Roles

- **Dev designs and verifies.** Dev owns the durability contract, the file formats, the crash model, and the decision to move to the next phase.
- **You implement.** You write code, tests, fuzzers, and benchmarks, and you explain what you did.
- **You never declare a phase done.** You report the evidence (test output, numbers) and stop. Dev signs off.
- If you think a decision in this file is wrong, say so before coding. Do not silently deviate.

## 2. Goal

Build a key-value storage engine from scratch: write-ahead log, memtable, immutable sorted tables (SSTables), leveled compaction, Bloom filters, crash recovery. Then prove durability with fuzzers. The headline claim for the README must be provable:

> N crash-restart cycles, zero lost acknowledged writes, zero torn records breaking recovery.

## 3. Hard rules

1. Language: Rust (override here if Dev changes it: `LANGUAGE = Rust`). Standard library only. No external crates, including for CRC, Bloom filters, or the fuzzer. Test and benchmark helper crates are allowed only if Dev approves each one.
2. No `unsafe` unless Dev approves it and the reason is documented next to the code.
3. Correctness before speed. Do not optimize anything before the durability tests pass.
4. Work in phases (section 7). Stop after each phase and report.
5. Every phase ships with tests. Write the failing test first when practical.
6. Never weaken or delete a test to make it pass. If a test is wrong, explain why and get approval.
7. If a number looks too good, assume a bug first. Check that `fsync` is actually being called.

## 4. Safety rules (non-negotiable)

- **Scratch directory only.** All databases, logs, and fuzzer files live under one scratch directory created by the harness. On creation it writes a sentinel file `.lsm-scratch`. The harness refuses to run, and refuses to delete anything, unless the sentinel is present and the canonical path is inside the scratch root. Never use a path that could hold real data.
- **Kill only what you spawned.** The fuzzer keeps the `Child` handles of the processes it started and kills only those handles. Never use `taskkill`, `pkill`, `killall`, or any kill-by-name or kill-by-pattern.
- **Resource caps.** Cap scratch size (default 2 GiB), cap per-run wall time, and abort if free disk space falls below a threshold.
- **No secrets.** There are no API keys in this project. If something asks for one, stop and ask.

## 5. Decisions Dev owns (defaults shown; Dev may change them)

| Decision | Default |
|---|---|
| Target OS for the durability contract | Linux (develop in WSL2 on the ext4 filesystem, not under `/mnt/c`). Windows is untested and unsupported; say so in the README. |
| Acknowledgement | `put`/`delete` returns `Ok` only after the WAL record is fsynced (Sync mode). The headline claim is for Sync mode only. |
| WAL sync call | `sync_all` first. Measure `sync_data` later as an optimization. |
| Key / value limits | key up to 1 KiB, value up to 1 MiB |
| Memtable flush threshold | 4 MiB |
| SSTable block size | 4 KiB |
| Compaction | Leveled, size multiplier 10, L0 trigger at 4 files |
| Fault model | Process crash and power loss. **Not defended:** bit rot, disks that lie about fsync, torn writes inside already-synced data. List these under Limitations. |

Before Phase 1, write `docs/DURABILITY.md` explaining exactly what "acknowledged" means and what fsync guarantees on the target OS, including why a new file needs a directory fsync. Dev reviews it first.

## 6. On-disk formats (defaults; Dev reviews before Phase 2)

**WAL record:** `crc32c (u32) | len (u32) | seq (u64) | kind (u8: put/delete) | key_len (u32) | val_len (u32) | key | value`. The CRC covers every byte after the CRC field. Implement CRC32C by hand and test it against the standard check value: CRC32C of the ASCII string `123456789` is `0xE3069283`.

**Recovery rule:** replay records in order. At the first record with a short read or a bad checksum, stop and truncate the WAL at that point. That tail is an unacknowledged partial write.

**SSTable:** data blocks, index block, Bloom filter block, footer with a magic number and a checksum over every block.

**Manifest:** lists the live SSTables per level and the last sequence number. Updated atomically by writing a new manifest file, fsyncing it, renaming over the old one, then fsyncing the directory.

**Safe file replacement pattern (use everywhere):** write to a temp file, fsync the file, rename, fsync the directory.

## 7. Phases

Stop after each one and report evidence.

1. **Memtable.** Ordered in-memory map with get, put, delete (tombstones), range scan. Tests include tombstone shadowing and scan ordering.
2. **WAL.** Fsync-before-ack, per-record checksums, recovery by replay with tail truncation. Includes WAL rotation and the directory fsync when creating a file. Tests: truncate the WAL at every byte offset and flip bytes in the tail; recovery must always succeed and never return a corrupted record.
3. **SSTable flush and manifest.** Flush the memtable to an immutable SSTable using the safe replacement pattern. Manifest tracks live files. A crash at any point leaves either the old state or the new state, never a mix. Orphan files are cleaned up on startup.
4. **Read path.** Merge the memtable and SSTables newest-first, with correct tombstone handling and a merging iterator for scans.
5. **Compaction.** Background leveled compaction. Obsolete files are deleted only after the new manifest is durable. A crash during compaction must be safe at every step.
6. **Bloom filters.** One per SSTable, stored in the table. Measure the false-positive rate and the read I/O saved.
7. **Fuzzers** (section 8).
8. **Benchmarks** (section 9).

Include a benchmark script from Phase 1 so numbers can be tracked across phases.

## 8. Fuzzer design (the core of the project)

A plain process-kill fuzzer has a blind spot: when a process dies, the OS keeps its page cache, so unsynced data still reaches disk. Killing processes tests recovery logic, but it cannot test whether the engine's fsync discipline is correct. So build **two fuzzers** and keep them separate in the README.

### 8.1 Process-kill fuzzer (real files)

- A harness spawns the engine as a child running a seeded random workload (puts, deletes, overwrites, scans). The child reports each acknowledged operation to the harness over a pipe, after the call returns.
- The harness kills the child at random times. It also supports **failpoints**: the engine calls `failpoint("name")` at critical spots and aborts when an environment variable selects that name and hit count. Required failpoints: WAL after header before body; WAL after body before fsync; after fsync before return; mid-SSTable write; after SSTable written before manifest; after manifest rename before directory fsync; compaction output written before manifest swap; after manifest swap before input files deleted; and during recovery itself.
- After each kill, restart the engine, recover, and verify (section 8.3). Loop thousands of times with different seeds. Log the seed of any failure so it replays exactly.

### 8.2 Simulated-disk fuzzer (fault injection)

- Put all file I/O behind a trait (for example `Fs`). Provide a real implementation and a `SimFs`.
- `SimFs` tracks, per file, the durable bytes (up to the last fsync) and pending bytes (written but not fsynced). It also tracks directory operations (create, rename, delete) as not durable until the directory is fsynced.
- On a simulated crash, `SimFs` keeps the durable bytes plus a **random prefix** of the pending bytes (sometimes with a garbage tail), and randomly applies or reverts unsynced directory operations.
- This is deterministic by seed, in-process, and fast, so run it for millions of crash cycles. It is the only way to catch a missing fsync.

### 8.3 Verification model

Use an independent oracle (a plain map, no code shared with the engine), updated only when the harness sees an acknowledgement. After recovery, check:

1. Every acknowledged write is present with its acknowledged value, and every acknowledged delete stays deleted.
2. The one in-flight operation at crash time is all-or-nothing. The key holds either the old state or the new state, never something partial.
3. No key appears that was never written, and no old value resurrects.
4. Scans return sorted, duplicate-free keys consistent with point gets.
5. **Recovery is idempotent.** Crash again during recovery, recover again, and the state is identical.

The README must state how many cycles each fuzzer ran. Do not blur the two.

## 9. Benchmarks

- Compare against RocksDB or LMDB (run these in WSL2). **Use the same durability setting on both sides.** RocksDB's default does not fsync each write, so comparing it with a Sync-mode engine is unfair. Report both a sync and a no-sync configuration.
- Report: write and read throughput, p50 and p99 latency (not just the average), space amplification (bytes on disk divided by live data), and write amplification.
- Measure p99 during compaction, since that is where latency spikes live.
- Include results where you lose, with an explanation.

## 10. Build log and README

- Keep `BUILDLOG.md`. For every bug that cost more than an hour: what was suspected, what the cause actually was, how it was found. Draft the entry when you find the cause. Dev reviews and edits it.
- Write the README skeleton **before** the code, with the benchmark and fuzzer claims you intend to publish. Update it with real numbers only.
- README sections: result first, durability contract, architecture, fuzzer results (kill and simulated, reported separately), benchmarks with the losses, limitations (including the fault model gaps in section 5), and **authorship**: what Dev designed, what the agent implemented, what Dev personally verified.

## 11. Definition of done

- All phases signed off by Dev.
- Both fuzzers run clean at the published cycle counts, and a deliberately injected bug (for example, removing an fsync) is caught by the simulated-disk fuzzer. Dev performs this mutation check personally.
- README, `docs/DURABILITY.md`, and `BUILDLOG.md` are complete and honest.

## 12. First message to the agent

> Read AGENT_GUIDE.md. Do not write code yet. First, summarize the durability contract you will implement, list any decision in the guide you disagree with, and draft `docs/DURABILITY.md` for my review. Then start Phase 1 and stop when it is done.
