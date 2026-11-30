# Testing & Crash-Durability Verification

Because OS page caches preserve unsynced writes across process kills, `stratum-lsm` separates real-process crash testing from simulated power-loss testing.

## 1. Simulated-Disk Power-Loss Fuzzer (`SimFs`)

`SimFs` (`src/fs.rs`) tracks **durable bytes** (`sync_all` / `sync_data`), **pending bytes** (unsynced writes), and **unsynced directory mutations** (`Create`, `Unlink`, `Rename` prior to `sync_dir`). On `SimFs::crash(seed)`, durable bytes are retained, a random prefix of pending bytes is kept (tearing/discarding unsynced tails), and unsynced directory operations are randomly kept or dropped.

- **Note on scope:** `SimFs` validates the engine against this software crash model, not physical disk controller firmware.
- **Observed release run (`1,000,000` cycles, seed `0x5eedca9e20260003`):** `1,100,000` simulated crashes (including `100,000` crash-during-recovery idempotency checks), `1,500,860` ops, `409,636` injected faults, **`0` lost acknowledged writes**, **`0` torn-record recovery failures** (`118.05s`, `8,471 cycles/sec`).

## 2. 4-Site `fsync`-Omission Mutation Check

To verify that `SimFs` catches missing durability barriers rather than passing vacuously, `SimFsOmitSync` deliberately omits `fsync` at each critical site:

| Mutation Site | Trials to Detect | Failure Caught by `SimFs` |
|---|---|---|
| `omit_wal_sync` | `1` | Lost/corrupted acknowledged write (`Invariant 1`) |
| `omit_sstable_sync` | `1` | `Invalid SSTable magic` on reopen |
| `omit_manifest_sync` | `1` | Manifest `CRC32C mismatch` on reopen |
| `omit_dir_sync` | `1` | `file not found` for un-synced `.sst` dentry |

Control runs with `SimFsOmitSync::default()` pass `8/8` trials cleanly.

## 3. Process-Kill Fuzzer & Deterministic Failpoints

The process-kill harness spawns a child worker inside a `.lsm-scratch`-guarded `ScratchDir`, exchanges `BEGIN <id> ...` / `ACK <id> ...` lines over `stdout`, and terminates the worker either randomly via `ChildProcessGuard::kill_and_wait()` or deterministically via `std::process::abort()` at all 9 `STRATUM_FAILPOINT` hooks (`src/failpoint.rs`):

1. `wal_after_header_before_body`
2. `wal_after_body_before_fsync`
3. `wal_after_fsync_before_return`
4. `sstable_mid_write`
5. `after_sstable_before_manifest`
6. `manifest_after_rename_before_dir_sync`
7. `compaction_after_output_before_manifest`
8. `compaction_after_manifest_before_input_delete`
9. `recovery_mid_replay`

- **Observed release run (`10,000` cycles, seed `0x5eedcafe20260001`):** `9,900` random kills + `100` deterministic failpoints (`10–12` hits per hook), `809` idempotency checks, `20,006` ACKed ops, **`0` lost ACKed writes**, **`0` torn-record failures** (`195.041s`). Executed on Windows 11 NTFS (`x86_64`), where `sync_directory` is a no-op; Linux `ext4` validation is configured in CI and `scripts/run_wsl2_tests.sh`.

## 4. Six Crash-Durability Invariants (`src/oracle.rs`)

After every crash and reopen, `ReferenceOracle` (`BTreeMap` sharing zero engine code) asserts:
1. Every acknowledged `put` returns its exact expected value.
2. Every acknowledged `delete` returns `None`.
3. Any single in-flight operation at crash time is all-or-nothing.
4. No ghost keys appear and no deleted/overwritten values resurrect.
5. `scan` returns strictly sorted, duplicate-free keys matching `get`.
6. Recovery is idempotent across repeated crashes during replay.

## Running Tests & Fuzzers

```bash
cargo test --release
cargo run --release --bin phase7_sim_fuzzer -- --cycles 20000 --mutation-check
cargo run --release --bin phase7_kill_fuzzer -- --cycles 100
```
