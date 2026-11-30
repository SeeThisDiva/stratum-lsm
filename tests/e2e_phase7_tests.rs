//! Opaque-box requirement-driven End-to-End (E2E) test suite for Phase 7
//! (Crash-Durability Fuzzers and `fsync`-Omission Mutation Check).
//!
//! Covers Tiers 1–4 using only public `stratum_lsm` APIs and CLI binaries,
//! enforcing `#![forbid(unsafe_code)]` and Rust standard library only.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use stratum_lsm::{
    hex_decode as lib_hex_decode, spawn_child_with_retry as spawn_with_retry, verify_invariants,
    verify_recovery_idempotency, verify_simfs_recovery_idempotency, ChildProcessGuard,
    CompactionOptions, Fs, InFlightOp, LsmEngine, OpenOptionsSpec, ReferenceOracle, SafetyError,
    ScratchDir, SimFs, SimFsOmitSync, StorageError, ENV_FAILPOINT_HIT, ENV_FAILPOINT_NAME,
    MAX_KEY_SIZE, MAX_VALUE_SIZE, SENTINEL_FILE_NAME,
};

static E2E_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_e2e_dir(tag: &str) -> PathBuf {
    let id = E2E_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "stratum_e2e_phase7_{}_{}_{}",
        tag,
        std::process::id(),
        id
    ))
}

fn exe_suffix(name: &str) -> String {
    if cfg!(windows) {
        format!("{}.exe", name)
    } else {
        name.to_string()
    }
}

fn find_binary(compile_time_env: Option<&str>, bin_name: &str) -> PathBuf {
    if let Some(p) = compile_time_env {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    let file_name = exe_suffix(bin_name);
    let current = std::env::current_exe().expect("current_exe");
    let dir = current.parent().expect("exe parent");
    let direct = dir.join(&file_name);
    if direct.is_file() {
        return direct;
    }
    if let Some(parent) = dir.parent() {
        let candidate = parent.join(&file_name);
        if candidate.is_file() {
            return candidate;
        }
    }
    panic!(
        "Could not locate binary '{}' next to '{}'",
        file_name,
        current.display()
    );
}

fn worker_bin() -> PathBuf {
    find_binary(
        option_env!("CARGO_BIN_EXE_lsm_fuzz_worker"),
        "lsm_fuzz_worker",
    )
}

fn kill_fuzzer_bin() -> PathBuf {
    find_binary(
        option_env!("CARGO_BIN_EXE_phase7_kill_fuzzer"),
        "phase7_kill_fuzzer",
    )
}

fn sim_fuzzer_bin() -> PathBuf {
    find_binary(
        option_env!("CARGO_BIN_EXE_phase7_sim_fuzzer"),
        "phase7_sim_fuzzer",
    )
}

fn hex_decode(hex: &str) -> Vec<u8> {
    lib_hex_decode(hex).expect("valid hex")
}

#[derive(Debug)]
struct PendingIpcOp {
    op_id: u64,
    kind: &'static str,
    key: Vec<u8>,
    value: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
struct IpcProtocolTracker {
    pending_op: Option<PendingIpcOp>,
    begin_count: u64,
    ack_count: u64,
}

impl IpcProtocolTracker {
    fn feed_line(
        &mut self,
        raw_line: &str,
        oracle: &mut ReferenceOracle,
        in_flight: &mut Option<InFlightOp>,
        all_keys: &mut BTreeSet<Vec<u8>>,
    ) {
        if !raw_line.ends_with('\n') {
            return;
        }
        let line = raw_line.trim_end_matches(['\r', '\n']);
        if line.is_empty() || line == "RECOVERED" {
            return;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        assert!(parts.len() >= 4, "malformed IPC line: '{}'", line);
        let op_id: u64 = parts[1].parse().expect("op_id must be u64");

        match (parts[0], parts[2]) {
            ("BEGIN", "PUT") => {
                assert_eq!(parts.len(), 5, "malformed BEGIN PUT: '{}'", line);
                assert!(
                    self.pending_op.is_none(),
                    "overlapping BEGIN without ACK: '{}'",
                    line
                );
                let k = hex_decode(parts[3]);
                let v = hex_decode(parts[4]);
                all_keys.insert(k.clone());
                self.pending_op = Some(PendingIpcOp {
                    op_id,
                    kind: "PUT",
                    key: k.clone(),
                    value: Some(v.clone()),
                });
                *in_flight = Some(InFlightOp::Put { key: k, value: v });
                self.begin_count += 1;
            }
            ("BEGIN", "DEL") => {
                assert_eq!(parts.len(), 4, "malformed BEGIN DEL: '{}'", line);
                assert!(
                    self.pending_op.is_none(),
                    "overlapping BEGIN without ACK: '{}'",
                    line
                );
                let k = hex_decode(parts[3]);
                all_keys.insert(k.clone());
                self.pending_op = Some(PendingIpcOp {
                    op_id,
                    kind: "DEL",
                    key: k.clone(),
                    value: None,
                });
                *in_flight = Some(InFlightOp::Delete { key: k });
                self.begin_count += 1;
            }
            ("ACK", "PUT") => {
                assert_eq!(parts.len(), 5, "malformed ACK PUT: '{}'", line);
                let k = hex_decode(parts[3]);
                let v = hex_decode(parts[4]);
                let pending = self
                    .pending_op
                    .take()
                    .unwrap_or_else(|| panic!("ACK PUT without preceding BEGIN: '{}'", line));
                assert_eq!(pending.op_id, op_id, "op_id mismatch between BEGIN and ACK");
                assert_eq!(
                    pending.kind, "PUT",
                    "op kind mismatch between BEGIN and ACK"
                );
                assert_eq!(pending.key, k, "key mismatch between BEGIN and ACK");
                assert_eq!(
                    pending.value.as_deref(),
                    Some(v.as_slice()),
                    "value mismatch between BEGIN and ACK"
                );
                all_keys.insert(k.clone());
                oracle.apply_put(k, v);
                *in_flight = None;
                self.ack_count += 1;
            }
            ("ACK", "DEL") => {
                assert_eq!(parts.len(), 4, "malformed ACK DEL: '{}'", line);
                let k = hex_decode(parts[3]);
                let pending = self
                    .pending_op
                    .take()
                    .unwrap_or_else(|| panic!("ACK DEL without preceding BEGIN: '{}'", line));
                assert_eq!(pending.op_id, op_id, "op_id mismatch between BEGIN and ACK");
                assert_eq!(
                    pending.kind, "DEL",
                    "op kind mismatch between BEGIN and ACK"
                );
                assert_eq!(pending.key, k, "key mismatch between BEGIN and ACK");
                all_keys.insert(k.clone());
                oracle.apply_delete(&k);
                *in_flight = None;
                self.ack_count += 1;
            }
            _ => panic!("unknown IPC line '{}'", line),
        }
    }
}

fn reconcile_in_flight(
    engine: &LsmEngine,
    oracle: &mut ReferenceOracle,
    in_flight: &mut Option<InFlightOp>,
) {
    if let Some(op) = in_flight.take() {
        match op {
            InFlightOp::Put { key, value } => {
                if engine.get(&key).expect("reconcile get") == Some(value.clone()) {
                    oracle.apply_put(key, value);
                }
            }
            InFlightOp::Delete { key } => {
                if engine.get(&key).expect("reconcile get").is_none() {
                    oracle.apply_delete(&key);
                }
            }
        }
    }
}

fn assert_clean_cli_failure(bin: &Path, args: &[&str], label: &str) {
    let mut cmd = Command::new(bin);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("failed to run {} ({}): {}", bin.display(), label, e));
    assert!(
        !out.status.success(),
        "{} ({}) unexpectedly exited with success",
        bin.display(),
        label
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stderr.trim().is_empty(),
        "{} ({}) failed with empty stderr",
        bin.display(),
        label
    );
    assert!(
        !stderr.contains("panicked at"),
        "{} ({}) panicked on negative args: {}",
        bin.display(),
        label,
        stderr
    );
}

// ============================================================================
// TIER 1: Feature Coverage (CLI Binaries, IPC, SimFs, Guard, Sentinel)
// ============================================================================

#[test]
fn tier1_phase7_kill_fuzzer_cli_smoke() {
    let bin = kill_fuzzer_bin();
    let worker = worker_bin();
    let scratch_base = unique_e2e_dir("kill_cli_smoke");

    let mut cmd = Command::new(&bin);
    cmd.arg("--cycles")
        .arg("8")
        .arg("--jobs")
        .arg("2")
        .arg("--failpoint-every")
        .arg("4")
        .arg("--scratch-base")
        .arg(&scratch_base)
        .arg("--worker")
        .arg(&worker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = cmd.output().expect("execute phase7_kill_fuzzer");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        out.status.success(),
        "phase7_kill_fuzzer --cycles 8 failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout,
        stderr
    );
    assert!(
        stdout.contains("=== Phase 7 Process-Kill Fuzzer Summary ==="),
        "missing summary header in stdout:\n{}",
        stdout
    );
    assert!(
        stdout.contains("Total crash cycles:            8"),
        "expected 8 total crash cycles in stdout:\n{}",
        stdout
    );
    assert!(
        stdout.contains("Lost ACKed writes:             0"),
        "expected 0 lost ACKed writes in stdout:\n{}",
        stdout
    );
    assert!(
        stdout.contains("Torn-record recovery failures: 0"),
        "expected 0 torn-record failures in stdout:\n{}",
        stdout
    );

    if scratch_base.exists() {
        let _ = std::fs::remove_dir_all(&scratch_base);
    }
}

#[test]
fn tier1_phase7_sim_fuzzer_cli_smoke_with_mutation_check() {
    let bin = sim_fuzzer_bin();
    let mut cmd = Command::new(&bin);
    cmd.arg("--cycles")
        .arg("50")
        .arg("--threads")
        .arg("2")
        .arg("--mutation-check")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = cmd.output().expect("execute phase7_sim_fuzzer");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        out.status.success(),
        "phase7_sim_fuzzer failed (status={:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout,
        stderr
    );
    assert!(
        stdout.contains("Crash-restart cycles      : 50"),
        "expected 50 crash-restart cycles:\n{}",
        stdout
    );
    assert!(
        stdout.contains("Lost acknowledged writes  : 0"),
        "expected 0 lost acknowledged writes:\n{}",
        stdout
    );
    assert!(
        stdout.contains("Torn records breaking rec.: 0"),
        "expected 0 torn records breaking recovery:\n{}",
        stdout
    );
    for site in [
        "[CAUGHT] omit_wal_sync:",
        "[CAUGHT] omit_sstable_sync:",
        "[CAUGHT] omit_manifest_sync:",
        "[CAUGHT] omit_dir_sync:",
        "Mutation check detections : 4/4",
    ] {
        assert!(
            stdout.contains(site),
            "expected '{}' in phase7_sim_fuzzer output:\n{}",
            site,
            stdout
        );
    }
}

#[test]
fn tier1_lsm_fuzz_worker_ipc_begin_ack_and_recovery_mode() {
    let worker = worker_bin();
    let dir = unique_e2e_dir("worker_ipc");
    let scratch = ScratchDir::create(&dir).expect("create scratch");

    let mut cmd = Command::new(&worker);
    cmd.arg("--scratch")
        .arg(scratch.root())
        .arg("--mode")
        .arg("workload")
        .arg("--seed")
        .arg("42")
        .arg("--ops")
        .arg("18")
        .arg("--flush-threshold")
        .arg("512")
        .arg("--l0-trigger")
        .arg("2")
        .arg("--key-space")
        .arg("12")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = cmd.output().expect("run lsm_fuzz_worker workload");
    assert!(
        out.status.success(),
        "lsm_fuzz_worker workload failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8(out.stdout).expect("valid utf8 ipc");
    let mut tracker = IpcProtocolTracker::default();
    let mut oracle = ReferenceOracle::new();
    let mut in_flight = None;
    let mut all_keys_set = BTreeSet::new();

    for line in stdout.split_inclusive('\n') {
        tracker.feed_line(line, &mut oracle, &mut in_flight, &mut all_keys_set);
    }
    assert!(tracker.begin_count > 0, "expected BEGIN IPC events");
    assert_eq!(
        tracker.begin_count, tracker.ack_count,
        "clean workload exit should ACK every BEGIN"
    );
    assert!(in_flight.is_none());

    // Now invoke worker in recovery mode
    let mut rec_cmd = Command::new(&worker);
    rec_cmd
        .arg("--scratch")
        .arg(scratch.root())
        .arg("--mode")
        .arg("recovery")
        .arg("--flush-threshold")
        .arg("512")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let rec_out = rec_cmd.output().expect("run lsm_fuzz_worker recovery");
    assert!(
        rec_out.status.success(),
        "lsm_fuzz_worker recovery failed: {}",
        String::from_utf8_lossy(&rec_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&rec_out.stdout).trim(), "RECOVERED");

    let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
    let engine = LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512)
        .expect("open recovered engine");
    verify_invariants(&engine, &oracle, None, &all_keys).expect("verify_invariants");
    drop(engine);

    scratch.destroy_and_cleanup().expect("cleanup scratch");
}

#[test]
fn tier1_simfs_crash_restart_durability() {
    let sim = SimFs::new();
    let fs_arc: Arc<dyn Fs> = Arc::new(sim.clone());
    let scratch = ScratchDir::create_with_fs("tier1_simfs_db", fs_arc).expect("create SimFs");

    let mut oracle = ReferenceOracle::new();
    let keys: Vec<Vec<u8>> = (0..12)
        .map(|i| format!("k_{:02}", i).into_bytes())
        .collect();

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("open");
        for (i, k) in keys.iter().enumerate() {
            let v = format!("val_{:02}_{:040}", i, i * 17).into_bytes();
            engine.put(k.clone(), v.clone()).expect("put");
            oracle.apply_put(k.clone(), v);
        }
        engine.delete(keys[3].clone()).expect("delete");
        oracle.apply_delete(&keys[3]);
        engine
            .put(keys[5].clone(), b"overwritten_v2".to_vec())
            .expect("overwrite");
        oracle.apply_put(keys[5].clone(), b"overwritten_v2".to_vec());
    }

    let stats = sim.stats();
    assert!(
        stats.sync_file_committed > 0,
        "expected committed file syncs"
    );
    assert!(stats.sync_dir_committed > 0, "expected committed dir syncs");

    let _report = sim.crash(0x51A1_0001);
    let recovered =
        LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("reopen");
    verify_invariants(&recovered, &oracle, None, &keys).expect("verify_invariants");
    drop(recovered);

    verify_simfs_recovery_idempotency(&scratch, &sim, 0x51A1_0002, true, 512, &keys)
        .expect("verify_simfs_recovery_idempotency");
}

#[test]
fn tier1_child_process_guard_kill_and_wait() {
    let worker = worker_bin();
    let dir = unique_e2e_dir("guard_kill");
    let scratch = ScratchDir::create(&dir).expect("create scratch");

    let mut cmd = Command::new(&worker);
    cmd.arg("--scratch")
        .arg(scratch.root())
        .arg("--mode")
        .arg("workload")
        .arg("--seed")
        .arg("99")
        .arg("--ops")
        .arg("0")
        .arg("--flush-threshold")
        .arg("512")
        .stdout(Stdio::piped())
        .stderr(Stdio::null());

    let mut child = spawn_with_retry(&mut cmd).expect("spawn worker");
    let stdout = child.stdout.take().expect("piped stdout");
    let mut guard = ChildProcessGuard::new(child, "e2e_guard_test");
    assert_eq!(guard.label(), "e2e_guard_test");
    assert!(guard.id().is_some(), "active guard must expose PID");

    let mut reader = BufReader::new(stdout);
    let mut tracker = IpcProtocolTracker::default();
    let mut oracle = ReferenceOracle::new();
    let mut in_flight = None;
    let mut all_keys_set = BTreeSet::new();
    let mut line = String::new();

    while tracker.ack_count < 3 {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stdout");
        assert!(n > 0, "worker exited before 3 ACKs");
        tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
    }

    let status = guard.kill_and_wait().expect("kill_and_wait");
    assert!(!status.success(), "killed child must report non-success");
    assert!(guard.id().is_none(), "PID should be cleared after wait");
    assert!(
        guard.kill_and_wait().is_err(),
        "second kill_and_wait must fail cleanly"
    );

    loop {
        line.clear();
        if reader.read_line(&mut line).expect("drain stdout") == 0 {
            break;
        }
        tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
    }

    let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
    let engine = LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
    verify_invariants(&engine, &oracle, in_flight.as_ref(), &all_keys).expect("verify_invariants");
    drop(engine);

    scratch.destroy_and_cleanup().expect("cleanup scratch");
}

#[test]
fn tier1_scratch_dir_sentinel_enforcement() {
    let dir = unique_e2e_dir("sentinel_ok");
    let scratch = ScratchDir::create(&dir).expect("ScratchDir::create");
    assert!(scratch.sentinel_path().is_file());
    assert_eq!(
        scratch.sentinel_path().file_name().unwrap(),
        SENTINEL_FILE_NAME
    );

    let reopened = ScratchDir::open(&dir).expect("ScratchDir::open");
    assert_eq!(reopened.root(), scratch.root());

    let resolved = reopened
        .resolve_and_validate("000001.wal")
        .expect("resolve relative wal path");
    assert!(resolved.starts_with(reopened.root()));

    {
        let mut f = reopened
            .create_child_file("nested/test.tmp")
            .expect("create_child_file");
        f.write_all(b"scratch-ok").expect("write");
        f.sync_all().expect("sync_all");
    }
    reopened
        .remove_child_file("nested/test.tmp")
        .expect("remove_child_file");

    reopened.destroy_and_cleanup().expect("destroy_and_cleanup");
    assert!(!dir.exists());
}

// ============================================================================
// TIER 2: Boundary & Corner Cases
// ============================================================================

#[test]
fn tier2_empty_db_crash_and_recover() {
    // 1. SimFs empty DB crash & recover
    let sim = SimFs::new();
    let sim_scratch =
        ScratchDir::create_with_fs("tier2_empty_sim", Arc::new(sim.clone())).expect("create");
    {
        let engine = LsmEngine::open(sim_scratch.clone(), true).expect("open empty");
        assert_eq!(engine.get(b"missing").expect("get"), None);
        assert_eq!(engine.scan(..).expect("scan").count(), 0);
    }
    sim.crash(0xE001);
    let recovered_sim = LsmEngine::open(sim_scratch.clone(), true).expect("reopen empty sim");
    let empty_oracle = ReferenceOracle::new();
    let probe_keys = vec![b"missing".to_vec(), b"alpha".to_vec()];
    verify_invariants(&recovered_sim, &empty_oracle, None, &probe_keys).expect("empty invariants");
    drop(recovered_sim);
    verify_simfs_recovery_idempotency(&sim_scratch, &sim, 0xE002, true, 4096, &probe_keys)
        .expect("empty sim idempotency");

    // 2. RealFs empty DB reopen & idempotency
    let dir = unique_e2e_dir("empty_real");
    let real_scratch = ScratchDir::create(&dir).expect("create real");
    {
        let _engine = LsmEngine::open(real_scratch.clone(), true).expect("open real empty");
    }
    verify_recovery_idempotency(&real_scratch, true, 4096, &probe_keys)
        .expect("empty real idempotency");
    real_scratch.destroy_and_cleanup().expect("cleanup real");
}

#[test]
fn tier2_max_key_and_large_value_boundary_across_crash() {
    let sim = SimFs::new();
    let scratch =
        ScratchDir::create_with_fs("tier2_boundary_kv", Arc::new(sim.clone())).expect("create");

    let max_key = vec![b'K'; MAX_KEY_SIZE];
    let max_val = vec![b'V'; MAX_VALUE_SIZE];
    let empty_key = Vec::new();
    let empty_val = Vec::new();

    let mut oracle = ReferenceOracle::new();
    {
        let mut engine = LsmEngine::open(scratch.clone(), true).expect("open");
        // Exact boundary puts: empty key/value and MAX_KEY_SIZE / MAX_VALUE_SIZE
        engine
            .put(empty_key.clone(), empty_val.clone())
            .expect("empty kv put");
        oracle.apply_put(empty_key.clone(), empty_val.clone());

        engine
            .put(max_key.clone(), max_val.clone())
            .expect("max key + max val put");
        oracle.apply_put(max_key.clone(), max_val.clone());

        let seq_before_reject = engine.memtable().next_seq();

        // Oversized key & value must be rejected without advancing seq or mutating state
        let over_key = vec![b'X'; MAX_KEY_SIZE + 1];
        assert!(matches!(
                    engine.put(over_key.clone(), b"v".to_vec()),
                    Err(StorageError::KeyTooLarge { size, limit })
                        if size == MAX_KEY_SIZE + 1 && limit == MAX_KEY_SIZE
        ));
        assert!(matches!(
                    engine.delete(over_key),
                    Err(StorageError::KeyTooLarge { size, limit })
                        if size == MAX_KEY_SIZE + 1 && limit == MAX_KEY_SIZE
        ));

        let over_val = vec![b'Y'; MAX_VALUE_SIZE + 1];
        assert!(matches!(
                    engine.put(b"valid_key".to_vec(), over_val),
                    Err(StorageError::ValueTooLarge { size, limit })
                        if size == MAX_VALUE_SIZE + 1 && limit == MAX_VALUE_SIZE
        ));
        assert_eq!(
            engine.memtable().next_seq(),
            seq_before_reject,
            "rejected writes must not burn sequence numbers"
        );
    }

    sim.crash(0xB00D_1024);

    let recovered = LsmEngine::open(scratch, true).expect("reopen after crash");
    let all_keys = vec![empty_key, max_key, b"valid_key".to_vec()];
    verify_invariants(&recovered, &oracle, None, &all_keys).expect("boundary invariants");
    assert_eq!(
        recovered
            .get(&vec![b'K'; MAX_KEY_SIZE])
            .expect("get max_key"),
        Some(max_val)
    );
    assert_eq!(recovered.get(b"valid_key").expect("get rejected key"), None);
}

#[test]
fn tier2_zero_pending_bytes_crash() {
    let sim = SimFs::new();
    let scratch =
        ScratchDir::create_with_fs("tier2_zero_pending", Arc::new(sim.clone())).expect("create");
    let mut oracle = ReferenceOracle::new();
    let keys: Vec<Vec<u8>> = (0..6)
        .map(|i| format!("zp_{:02}", i).into_bytes())
        .collect();

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("open");
        for k in &keys {
            let v = b"synced_payload_0123456789".to_vec();
            engine.put(k.clone(), v.clone()).expect("put");
            oracle.apply_put(k.clone(), v);
        }
        engine.flush().expect("flush");
        engine.delete(keys[1].clone()).expect("delete");
        oracle.apply_delete(&keys[1]);
    }

    // With engine cleanly closed in Sync mode, 0 pending bytes and 0 unsynced dir ops remain
    let report = sim.crash(0x0000_2E20);
    assert_eq!(report.files_affected, 0);
    assert_eq!(report.pending_bytes_discarded, 0);
    assert_eq!(report.dir_ops_kept, 0);
    assert_eq!(report.dir_ops_dropped, 0);

    let recovered = LsmEngine::open_with_flush_threshold(scratch, true, 512).expect("reopen");
    assert_eq!(
        recovered.last_open_summary().wal_recovery.truncated_bytes,
        0
    );
    verify_invariants(&recovered, &oracle, None, &keys).expect("zero pending invariants");
}

#[test]
fn tier2_crash_during_recovery_idempotency() {
    let worker = worker_bin();
    let dir = unique_e2e_dir("rec_idemp_real");
    let scratch = ScratchDir::create(&dir).expect("create scratch");

    let mut oracle = ReferenceOracle::new();
    let mut all_keys = Vec::new();
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 1024).expect("open");
        for i in 0..8u32 {
            let k = format!("sst_k_{:02}", i).into_bytes();
            let v = format!("sst_v_{:02}_{:040}", i, i).into_bytes();
            engine.put(k.clone(), v.clone()).expect("put");
            oracle.apply_put(k.clone(), v);
            all_keys.push(k);
        }
        engine.flush().expect("flush");

        for i in 0..5u32 {
            let k = format!("wal_k_{:02}", i).into_bytes();
            let v = format!("wal_v_{:02}", i).into_bytes();
            engine.put(k.clone(), v.clone()).expect("wal put");
            oracle.apply_put(k.clone(), v);
            all_keys.push(k);
        }
        engine.delete(b"sst_k_02".to_vec()).expect("del");
        oracle.apply_delete(b"sst_k_02");
    }

    // Abort recovery repeatedly at hit=1 and hit=2
    for hit in ["1", "2"] {
        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--recover-only")
            .arg("--flush-threshold")
            .arg("1024")
            .env(ENV_FAILPOINT_NAME, "recovery_mid_replay")
            .env(ENV_FAILPOINT_HIT, hit)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = spawn_with_retry(&mut cmd).expect("spawn recovery failpoint");
        let mut guard = ChildProcessGuard::new(child, "recovery_abort");
        let status = guard.wait().expect("wait");
        assert!(
            !status.success(),
            "recovery_mid_replay hit={} must abort",
            hit
        );
    }

    verify_recovery_idempotency(&scratch, true, 1024, &all_keys)
        .expect("RealFs recovery idempotency");
    let recovered =
        LsmEngine::open_with_flush_threshold(scratch.clone(), true, 1024).expect("reopen");
    verify_invariants(&recovered, &oracle, None, &all_keys).expect("invariants");
    drop(recovered);
    scratch.destroy_and_cleanup().expect("cleanup");

    // Also test repeated consecutive recovery crashes on SimFs
    let sim = SimFs::new();
    let sim_scratch =
        ScratchDir::create_with_fs("tier2_sim_rec_idemp", Arc::new(sim.clone())).expect("create");
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(sim_scratch.clone(), true, 512).expect("open");
        for k in &all_keys {
            engine
                .put(k.clone(), b"sim_idemp_val".to_vec())
                .expect("put");
        }
    }
    for seed in [101u64, 202, 303] {
        verify_simfs_recovery_idempotency(&sim_scratch, &sim, seed, true, 512, &all_keys)
            .expect("SimFs consecutive recovery idempotency");
    }
}

#[test]
fn tier2_invalid_and_missing_scratch_sentinel_rejection() {
    // 1. Non-existent directory
    let missing_dir = unique_e2e_dir("does_not_exist");
    assert!(matches!(
        ScratchDir::open(&missing_dir),
        Err(SafetyError::MissingSentinel(_))
    ));

    // 2. Directory without sentinel file
    let plain_dir = unique_e2e_dir("plain_no_sentinel");
    std::fs::create_dir_all(&plain_dir).expect("mkdir");
    assert!(matches!(
        ScratchDir::open(&plain_dir),
        Err(SafetyError::MissingSentinel(_))
    ));
    let _ = std::fs::remove_dir_all(&plain_dir);

    // 3. Sentinel is a directory instead of a regular file
    let bad_sentinel_dir = unique_e2e_dir("dir_sentinel");
    std::fs::create_dir_all(bad_sentinel_dir.join(SENTINEL_FILE_NAME)).expect("mkdir sentinel");
    assert!(matches!(
        ScratchDir::open(&bad_sentinel_dir),
        Err(SafetyError::MissingSentinel(_))
    ));
    let _ = std::fs::remove_dir_all(&bad_sentinel_dir);

    // 4. Traversal, absolute paths, sentinel removal, and deleted sentinel rejection
    let valid_dir = unique_e2e_dir("sentinel_guards");
    let scratch = ScratchDir::create(&valid_dir).expect("create");
    assert!(matches!(
        scratch.resolve_and_validate("../escape.wal"),
        Err(SafetyError::PathTraversalDetected(_))
    ));
    assert!(matches!(
        scratch.resolve_and_validate("sub/../../escape.wal"),
        Err(SafetyError::PathTraversalDetected(_))
    ));
    let abs_sub = scratch.root().join("000001.wal");
    assert!(matches!(
        scratch.resolve_and_validate(&abs_sub),
        Err(SafetyError::AbsolutePathRejected(_))
    ));
    assert!(matches!(
        scratch.remove_child_file(SENTINEL_FILE_NAME),
        Err(SafetyError::PathOutsideScratch(_))
    ));

    std::fs::remove_file(scratch.sentinel_path()).expect("delete sentinel externally");
    assert!(matches!(
        scratch.verify_sentinel(),
        Err(SafetyError::MissingSentinel(_))
    ));
    assert!(matches!(
        LsmEngine::open(scratch, true),
        Err(StorageError::Safety(SafetyError::MissingSentinel(_)))
    ));
    let _ = std::fs::remove_dir_all(&valid_dir);
}

#[test]
fn tier2_negative_cli_arguments_exit_cleanly_without_corruption() {
    let worker = worker_bin();
    let kill_fuzzer = kill_fuzzer_bin();
    let sim_fuzzer = sim_fuzzer_bin();

    // Seed a valid DB first and ensure negative CLI calls do not corrupt it
    let dir = unique_e2e_dir("neg_cli_db");
    let scratch = ScratchDir::create(&dir).expect("create scratch");
    let mut oracle = ReferenceOracle::new();
    let keys = vec![b"anchor_k1".to_vec(), b"anchor_k2".to_vec()];
    {
        let mut engine = LsmEngine::open(scratch.clone(), true).expect("open");
        engine
            .put(keys[0].clone(), b"anchor_v1".to_vec())
            .expect("put 1");
        oracle.apply_put(keys[0].clone(), b"anchor_v1".to_vec());
        engine
            .put(keys[1].clone(), b"anchor_v2".to_vec())
            .expect("put 2");
        oracle.apply_put(keys[1].clone(), b"anchor_v2".to_vec());
    }

    let no_sentinel = unique_e2e_dir("neg_cli_no_sentinel");
    std::fs::create_dir_all(&no_sentinel).expect("mkdir");
    let no_sentinel_str = no_sentinel.to_string_lossy().into_owned();

    assert_clean_cli_failure(&worker, &[], "worker missing --scratch");
    assert_clean_cli_failure(&worker, &["--bogus-flag"], "worker unknown flag");
    assert_clean_cli_failure(
        &worker,
        &["--scratch", &dir.to_string_lossy(), "--seed", "not_u64"],
        "worker invalid seed",
    );
    assert_clean_cli_failure(
        &worker,
        &["--scratch", &no_sentinel_str, "--mode", "recovery"],
        "worker non-sentinel dir",
    );

    assert_clean_cli_failure(&kill_fuzzer, &["--unknown"], "kill_fuzzer unknown flag");
    assert_clean_cli_failure(
        &kill_fuzzer,
        &["--cycles", "abc"],
        "kill_fuzzer invalid cycles",
    );

    assert_clean_cli_failure(&sim_fuzzer, &["--unknown"], "sim_fuzzer unknown flag");
    assert_clean_cli_failure(
        &sim_fuzzer,
        &["--cycles", "not_a_num"],
        "sim_fuzzer invalid cycles",
    );

    let _ = std::fs::remove_dir_all(&no_sentinel);

    let reopened = LsmEngine::open(scratch.clone(), true).expect("reopen seeded DB");
    verify_invariants(&reopened, &oracle, None, &keys).expect("seeded DB intact");
    drop(reopened);
    scratch.destroy_and_cleanup().expect("cleanup");
}

// ============================================================================
// TIER 3: Cross-Feature Combinations
// ============================================================================

#[test]
fn tier3_simfs_crash_flush_compaction_scan_overwrite_delete() {
    let sim = SimFs::new();
    let scratch =
        ScratchDir::create_with_fs("tier3_sim_combo", Arc::new(sim.clone())).expect("create");
    let compaction_opts = CompactionOptions::default()
        .l0_trigger_files(2)
        .target_file_size(512);

    let mut oracle = ReferenceOracle::new();
    let all_keys: Vec<Vec<u8>> = (0..24)
        .map(|i| format!("combo_k_{:02}", i).into_bytes())
        .collect();

    // Cycle 1: Initial puts + overwrites + flush -> crash -> recover
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 384).expect("open 1");
        engine.set_compaction_options(compaction_opts.clone());
        for (i, k) in all_keys.iter().enumerate().take(16) {
            let v = format!("c1_val_{:02}_{:032}", i, i).into_bytes();
            engine.put(k.clone(), v.clone()).expect("put");
            oracle.apply_put(k.clone(), v);
        }
        engine.flush().expect("flush 1");
        engine
            .put(all_keys[2].clone(), b"c1_overwrite_k2".to_vec())
            .expect("overwrite");
        oracle.apply_put(all_keys[2].clone(), b"c1_overwrite_k2".to_vec());
    }
    sim.crash(0x3001);

    // Cycle 2: Tombstone deletes + second L0 flush + full compaction + scan -> crash -> recover
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 384).expect("open 2");
        engine.set_compaction_options(compaction_opts.clone());
        verify_invariants(&engine, &oracle, None, &all_keys).expect("post-crash 1 invariants");

        for k in all_keys.iter().take(6) {
            engine.delete(k.clone()).expect("delete");
            oracle.apply_delete(k);
        }
        for (i, k) in all_keys.iter().enumerate().skip(16) {
            let v = format!("c2_val_{:02}_{:032}", i, i).into_bytes();
            engine.put(k.clone(), v.clone()).expect("put");
            oracle.apply_put(k.clone(), v);
        }
        engine.flush().expect("flush 2");
        let _ = engine.compact_all().expect("compact_all");

        let bounded: Vec<(Vec<u8>, Vec<u8>)> = engine
            .scan((
                Bound::Included(b"combo_k_04".as_slice()),
                Bound::Excluded(b"combo_k_20".as_slice()),
            ))
            .expect("bounded scan")
            .collect();
        assert_eq!(
            bounded,
            oracle.scan_range((
                Bound::Included(b"combo_k_04".as_slice()),
                Bound::Excluded(b"combo_k_20".as_slice()),
            ))
        );
    }
    sim.crash(0x3002);

    // Cycle 3: Inject compaction failpoints across L0 tables -> crash -> recover + idempotency
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 256).expect("open 3");
        engine.set_compaction_options(compaction_opts);
        for round in 0..2 {
            for (i, k) in all_keys.iter().enumerate().take(6) {
                let v = format!("c3_r{}_{:032}", round, i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("put");
                oracle.apply_put(k.clone(), v);
            }
            engine.flush().expect("flush L0");
        }
        let _ =
            engine.compact_level_with_failpoint(0, Some("crash_after_output_sst_before_manifest"));
    }
    sim.crash(0x3003);

    let recovered = LsmEngine::open_with_flush_threshold(scratch.clone(), true, 256)
        .expect("reopen after compaction failpoint");
    verify_invariants(&recovered, &oracle, None, &all_keys).expect("post-crash 3 invariants");
    drop(recovered);

    verify_simfs_recovery_idempotency(&scratch, &sim, 0x3004, true, 256, &all_keys)
        .expect("tier3 simfs idempotency");
}

#[test]
fn tier3_process_kill_failpoints_and_recovery() {
    let worker = worker_bin();
    let failpoints = [
        "wal_after_header_before_body",
        "manifest_after_rename_before_dir_sync",
        "recovery_mid_replay",
    ];

    for (idx, fp_name) in failpoints.iter().enumerate() {
        let dir = unique_e2e_dir(&format!("fp_{}", fp_name));
        let scratch = ScratchDir::create(&dir).expect("create scratch");
        let mut oracle = ReferenceOracle::new();
        let mut all_keys_set = BTreeSet::new();

        // Seed realistic SSTable + WAL state before triggering the failpoint
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("seed");
            for i in 0..6u32 {
                let k = format!("fp_seed_{:02}", i).into_bytes();
                let v = format!("fp_val_{}_{:024}", idx, i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("seed put");
                oracle.apply_put(k.clone(), v);
                all_keys_set.insert(k);
            }
            engine.flush().expect("seed flush");
            if *fp_name == "recovery_mid_replay" {
                for i in 6..9u32 {
                    let k = format!("fp_wal_{:02}", i).into_bytes();
                    let v = format!("fp_wval_{}_{:024}", idx, i).into_bytes();
                    engine.put(k.clone(), v.clone()).expect("wal put");
                    oracle.apply_put(k.clone(), v);
                    all_keys_set.insert(k);
                }
            }
        }

        let mode = if *fp_name == "recovery_mid_replay" {
            "recovery"
        } else {
            "workload"
        };

        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg(mode)
            .arg("--seed")
            .arg((700 + idx as u64).to_string())
            .arg("--ops")
            .arg("500")
            .arg("--flush-threshold")
            .arg("512")
            .arg("--l0-trigger")
            .arg("2")
            .arg("--key-space")
            .arg("20")
            .env(ENV_FAILPOINT_NAME, fp_name)
            .env(ENV_FAILPOINT_HIT, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn failpoint child");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, fp_name);

        let mut reader = BufReader::new(stdout);
        let mut tracker = IpcProtocolTracker::default();
        let mut in_flight = None;
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).expect("read stdout") == 0 {
                break;
            }
            tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
        }

        let status = guard.wait().expect("wait failpoint child");
        assert!(
            !status.success(),
            "failpoint '{}' must abort worker process",
            fp_name
        );

        let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .unwrap_or_else(|e| panic!("failpoint '{}' invariant violation: {}", fp_name, e));
        drop(recovered);

        verify_recovery_idempotency(&scratch, true, 512, &all_keys)
            .unwrap_or_else(|e| panic!("failpoint '{}' idempotency violation: {}", fp_name, e));
        scratch.destroy_and_cleanup().expect("cleanup");
    }
}

fn run_sync_omission_scenario(
    omit: SimFsOmitSync,
    flush_threshold: usize,
    do_flush: bool,
    seed: u64,
) -> Result<(), String> {
    let sim = SimFs::new();
    let scratch = ScratchDir::create_with_fs("tier3_mut_db", Arc::new(sim.clone()))
        .map_err(|e| format!("create scratch failed: {}", e))?;
    let keys: Vec<Vec<u8>> = (0..12)
        .map(|i| format!("mut_k_{:02}", i).into_bytes())
        .collect();
    let mut oracle = ReferenceOracle::new();

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .map_err(|e| format!("open failed: {}", e))?;
        sim.set_omit_sync(omit);

        for i in 0..20u32 {
            let k = keys[(i as usize) % keys.len()].clone();
            let v = format!("mut_payload_{}_{:032}", seed, i).into_bytes();
            engine
                .put(k.clone(), v.clone())
                .map_err(|e| format!("put failed: {}", e))?;
            oracle.apply_put(k, v);
        }
        if do_flush {
            engine.flush().map_err(|e| format!("flush failed: {}", e))?;
        }
    }

    sim.crash(seed);
    let recovered = LsmEngine::open_with_flush_threshold(scratch, true, flush_threshold)
        .map_err(|e| format!("recovery failed: {}", e))?;
    verify_invariants(&recovered, &oracle, None, &keys)
}

#[test]
fn tier3_four_site_fsync_omission_mutation_vs_clean_control() {
    let cases = [
        (
            "omit_wal_sync",
            SimFsOmitSync {
                omit_wal_sync: true,
                ..SimFsOmitSync::default()
            },
            1024 * 1024,
            false,
        ),
        (
            "omit_sstable_sync",
            SimFsOmitSync {
                omit_sstable_sync: true,
                ..SimFsOmitSync::default()
            },
            256,
            true,
        ),
        (
            "omit_manifest_sync",
            SimFsOmitSync {
                omit_manifest_sync: true,
                ..SimFsOmitSync::default()
            },
            256,
            true,
        ),
        (
            "omit_dir_sync",
            SimFsOmitSync {
                omit_dir_sync: true,
                ..SimFsOmitSync::default()
            },
            256,
            true,
        ),
    ];

    for (name, omit_cfg, flush_threshold, do_flush) in cases {
        // Control: clean syncs pass 100% across all seeds
        for trial in 1..=6u64 {
            let seed = trial.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xCAFE;
            run_sync_omission_scenario(SimFsOmitSync::default(), flush_threshold, do_flush, seed)
                .unwrap_or_else(|e| {
                    panic!("clean control failed for '{}' trial {}: {}", name, trial, e)
                });
        }

        // Mutation: omitting this sync barrier must be caught by SimFs
        let mut caught = false;
        for trial in 1..=32u64 {
            let seed = trial.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xCAFE;
            if run_sync_omission_scenario(omit_cfg, flush_threshold, do_flush, seed).is_err() {
                caught = true;
                break;
            }
        }
        assert!(caught, "mutation '{}' was NOT caught by SimFs", name);
    }
}

// ============================================================================
// TIER 4: Real-World Application Scenarios
// ============================================================================

#[test]
fn tier4_ledger_session_workload_across_simfs_power_loss() {
    let start = Instant::now();
    let sim = SimFs::new();
    let scratch =
        ScratchDir::create_with_fs("tier4_ledger_sim", Arc::new(sim.clone())).expect("create");
    let compaction_opts = CompactionOptions::default()
        .l0_trigger_files(2)
        .target_file_size(512);

    let mut oracle = ReferenceOracle::new();
    let mut all_keys_set = BTreeSet::new();

    for acct_idx in 0..10u32 {
        all_keys_set.insert(format!("acct:{:04}:bal", acct_idx).into_bytes());
        all_keys_set.insert(format!("sess:{:04}:tok", acct_idx).into_bytes());
    }

    for restart in 0..12u64 {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("open");
        engine.set_compaction_options(compaction_opts.clone());

        if restart > 0 {
            let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
            verify_invariants(&engine, &oracle, None, &all_keys)
                .unwrap_or_else(|e| panic!("restart {} invariant failure: {}", restart, e));
        }

        // Simulate realistic session + ledger mutations
        for step in 0..8u32 {
            let id = (restart as u32 * 3 + step) % 10;
            let bal_key = format!("acct:{:04}:bal", id).into_bytes();
            let bal_val =
                format!("balance={};rev={}_{}", 1000 + step * 50, restart, step).into_bytes();
            engine
                .put(bal_key.clone(), bal_val.clone())
                .expect("put bal");
            oracle.apply_put(bal_key, bal_val);

            let sess_key = format!("sess:{:04}:tok", id).into_bytes();
            if (restart + u64::from(step)) % (3) == 0 {
                engine.delete(sess_key.clone()).expect("revoke session");
                oracle.apply_delete(&sess_key);
            } else {
                let tok_val = format!("tok_r{}_s{}_{:024}", restart, step, id).into_bytes();
                engine
                    .put(sess_key.clone(), tok_val.clone())
                    .expect("put tok");
                oracle.apply_put(sess_key, tok_val);
            }
        }

        // Prefix scans must agree with oracle
        let acct_range = (
            Bound::Included(b"acct:".as_slice()),
            Bound::Excluded(b"acct;".as_slice()),
        );
        let actual_accts: Vec<(Vec<u8>, Vec<u8>)> =
            engine.scan(acct_range).expect("acct scan").collect();
        assert_eq!(actual_accts, oracle.scan_range(acct_range));

        let sess_range = (
            Bound::Included(b"sess:".as_slice()),
            Bound::Excluded(b"sess;".as_slice()),
        );
        let actual_sess: Vec<(Vec<u8>, Vec<u8>)> =
            engine.scan(sess_range).expect("sess scan").collect();
        assert_eq!(actual_sess, oracle.scan_range(sess_range));

        if restart % (3) == 0 {
            engine.flush().expect("periodic flush");
        }
        if restart % (4) == 0 {
            let _ = engine.compact_all().expect("periodic compact_all");
        }

        // On selected cycles, inject an un-synced pending WAL write before power loss
        let mut in_flight = None;
        if restart % 5 == 2 {
            let next_seq = engine.memtable().next_seq();
            let active_wal = engine.manifest().active_wal_segment;
            drop(engine);

            let inflight_key = b"acct:0009:bal".to_vec();
            let partial_rec = format!("PARTIAL_WAL_SEQ_{}", next_seq).into_bytes();
            let wal_path = scratch
                .resolve_and_validate(stratum_lsm::wal_file_name(active_wal))
                .expect("resolve wal");
            let mut wf = scratch
                .fs()
                .open_file(
                    &wal_path,
                    OpenOptionsSpec::new().write(true).create(true).append(true),
                )
                .expect("open wal");
            wf.write_all(&partial_rec).expect("unsynced partial write");
            in_flight = Some(InFlightOp::Put {
                key: inflight_key,
                value: partial_rec,
            });
        } else {
            drop(engine);
        }

        sim.crash(0xA440_0000 + restart);

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .unwrap_or_else(|e| panic!("post-crash {} invariant failure: {}", restart, e));
        reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
        drop(recovered);

        if restart % 4 == 3 {
            verify_simfs_recovery_idempotency(
                &scratch,
                &sim,
                0xB440_0000 + restart,
                true,
                512,
                &all_keys,
            )
            .expect("tier4 simfs recovery idempotency");
        }
    }

    assert!(
        start.elapsed().as_secs_f64() < 15.0,
        "tier4 SimFs workload took too long: {:.2}s",
        start.elapsed().as_secs_f64()
    );
}

#[test]
fn tier4_multi_restart_session_across_real_process_kills() {
    let worker = worker_bin();
    let dir = unique_e2e_dir("real_session");
    let scratch = ScratchDir::create(&dir).expect("create scratch");

    let mut oracle = ReferenceOracle::new();
    let mut all_keys_set = BTreeSet::new();
    let flush_threshold = 512;

    // Restarts 1 & 2: Live worker sessions interrupted by ChildProcessGuard::kill_and_wait()
    for cycle in 1..=2u64 {
        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg((5000 + cycle).to_string())
            .arg("--ops")
            .arg("0")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .arg("--l0-trigger")
            .arg("2")
            .arg("--key-space")
            .arg("24")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn worker");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "tier4_kill");
        let mut reader = BufReader::new(stdout);
        let mut tracker = IpcProtocolTracker::default();
        let mut in_flight = None;
        let mut line = String::new();

        while tracker.ack_count < 6 {
            line.clear();
            let n = reader.read_line(&mut line).expect("read");
            assert!(n > 0, "worker exited early");
            tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
        }

        let status = guard.kill_and_wait().expect("kill_and_wait");
        assert!(!status.success());
        loop {
            line.clear();
            if reader.read_line(&mut line).expect("drain") == 0 {
                break;
            }
            tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
        }

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("recover after kill");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .expect("verify_invariants after kill");
        reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
    }

    // Restart 3: Worker crashes at deterministic WAL failpoint before fsync
    {
        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("5003")
            .arg("--ops")
            .arg("500")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .arg("--l0-trigger")
            .arg("2")
            .arg("--key-space")
            .arg("24")
            .env(ENV_FAILPOINT_NAME, "wal_after_body_before_fsync")
            .env(ENV_FAILPOINT_HIT, "2")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = spawn_with_retry(&mut cmd).expect("spawn wal failpoint");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "tier4_wal_fp");
        let mut reader = BufReader::new(stdout);
        let mut tracker = IpcProtocolTracker::default();
        let mut in_flight = None;
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).expect("read") == 0 {
                break;
            }
            tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
        }
        assert!(!guard.wait().expect("wait").success());

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("recover after wal failpoint");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .expect("verify_invariants after wal failpoint");
        reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
    }

    // Restart 4: Direct in-process application session (puts, overwrites, deletes, flush, compact)
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open session 4");
        engine.set_compaction_options(
            CompactionOptions::default()
                .l0_trigger_files(2)
                .target_file_size(512),
        );
        for i in 0..8u32 {
            let k = format!("session:user:{:02}", i).into_bytes();
            let v = format!("profile_v1_{:024}", i).into_bytes();
            all_keys_set.insert(k.clone());
            engine.put(k.clone(), v.clone()).expect("put");
            oracle.apply_put(k, v);
        }
        engine.flush().expect("flush");
        engine
            .put(b"session:user:01".to_vec(), b"profile_v2_updated".to_vec())
            .expect("overwrite");
        oracle.apply_put(b"session:user:01".to_vec(), b"profile_v2_updated".to_vec());
        engine.delete(b"session:user:04".to_vec()).expect("delete");
        oracle.apply_delete(b"session:user:04");
        let _ = engine.compact_all().expect("compact_all");
    }

    // Restart 5: Worker crashes at manifest_after_rename_before_dir_sync
    {
        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("5005")
            .arg("--ops")
            .arg("500")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .arg("--l0-trigger")
            .arg("2")
            .arg("--key-space")
            .arg("24")
            .env(ENV_FAILPOINT_NAME, "manifest_after_rename_before_dir_sync")
            .env(ENV_FAILPOINT_HIT, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = spawn_with_retry(&mut cmd).expect("spawn manifest failpoint");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "tier4_manifest_fp");
        let mut reader = BufReader::new(stdout);
        let mut tracker = IpcProtocolTracker::default();
        let mut in_flight = None;
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).expect("read") == 0 {
                break;
            }
            tracker.feed_line(&line, &mut oracle, &mut in_flight, &mut all_keys_set);
        }
        assert!(!guard.wait().expect("wait").success());

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("recover after manifest failpoint");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .expect("verify_invariants after manifest failpoint");
        reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
    }

    // Restart 6: Leave unflushed WAL record, crash during recovery_mid_replay, then verify idempotency
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open session 6");
        let k = b"session:user:99".to_vec();
        let v = b"final_acked_record".to_vec();
        all_keys_set.insert(k.clone());
        engine.put(k.clone(), v.clone()).expect("put final");
        oracle.apply_put(k, v);
    }

    let mut rec_fp_cmd = Command::new(&worker);
    rec_fp_cmd
        .arg("--scratch")
        .arg(scratch.root())
        .arg("--mode")
        .arg("recovery")
        .arg("--flush-threshold")
        .arg(flush_threshold.to_string())
        .env(ENV_FAILPOINT_NAME, "recovery_mid_replay")
        .env(ENV_FAILPOINT_HIT, "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let rec_child = spawn_with_retry(&mut rec_fp_cmd).expect("spawn recovery failpoint");
    let mut rec_guard = ChildProcessGuard::new(rec_child, "tier4_rec_fp");
    assert!(!rec_guard.wait().expect("wait").success());

    let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
    let final_engine = LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
        .expect("final reopen");
    verify_invariants(&final_engine, &oracle, None, &all_keys).expect("final 6-invariant check");
    drop(final_engine);

    verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
        .expect("final recovery idempotency");
    scratch.destroy_and_cleanup().expect("cleanup");
}
