//! Integration test suite for the Phase 7 Process-Kill Fuzzer.
//!
//! Exercises `lsm_fuzz_worker` inside verified `ScratchDir` sandboxes managed strictly
//! via `ChildProcessGuard` (`kill_and_wait` and `wait`), covering:
//! - All 9 deterministic failpoints (`AGENT_GUIDE.md` §8.1)
//! - Multi-cycle random `ChildProcessGuard::kill_and_wait()` crash-recovery chains
//! - Recovery idempotency across `recovery_mid_replay` child aborts and double reopens

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use stratum_lsm::{
    hex_decode as lib_hex_decode, spawn_child_with_retry as spawn_with_retry, verify_invariants,
    verify_recovery_idempotency, ChildProcessGuard, InFlightOp, LsmEngine, ReferenceOracle,
    ScratchDir, XorShift64, ALL_FAILPOINTS, ENV_FAILPOINT_HIT, ENV_FAILPOINT_NAME,
};

static TEST_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_scratch_dir(tag: &str) -> PathBuf {
    let id = TEST_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "stratum_kill_fuzz_test_{}_{}_{}",
        tag,
        std::process::id(),
        id
    ))
}

fn worker_binary_path() -> PathBuf {
    if let Some(p) = option_env!("CARGO_BIN_EXE_lsm_fuzz_worker") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return pb;
        }
    }
    let exe_name = if cfg!(windows) {
        "lsm_fuzz_worker.exe"
    } else {
        "lsm_fuzz_worker"
    };
    let current = std::env::current_exe().expect("current_exe");
    let dir = current.parent().expect("exe parent");
    let direct = dir.join(exe_name);
    if direct.is_file() {
        return direct;
    }
    let parent_dir = dir.parent().expect("deps parent");
    let candidate = parent_dir.join(exe_name);
    assert!(
        candidate.is_file(),
        "Could not locate '{}' binary; ensure `lsm_fuzz_worker` is built",
        exe_name
    );
    candidate
}

fn hex_decode(hex: &str) -> Vec<u8> {
    lib_hex_decode(hex).expect("valid hex")
}

fn process_ipc_line(
    raw_line: &str,
    oracle: &mut ReferenceOracle,
    in_flight: &mut Option<InFlightOp>,
    all_keys: &mut BTreeSet<Vec<u8>>,
    ack_count: &mut u64,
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
    let _op_id: u64 = parts[1].parse().expect("op_id u64");
    match (parts[0], parts[2]) {
        ("BEGIN", "PUT") => {
            let k = hex_decode(parts[3]);
            let v = hex_decode(parts[4]);
            all_keys.insert(k.clone());
            *in_flight = Some(InFlightOp::Put { key: k, value: v });
        }
        ("BEGIN", "DEL") => {
            let k = hex_decode(parts[3]);
            all_keys.insert(k.clone());
            *in_flight = Some(InFlightOp::Delete { key: k });
        }
        ("ACK", "PUT") => {
            let k = hex_decode(parts[3]);
            let v = hex_decode(parts[4]);
            all_keys.insert(k.clone());
            oracle.apply_put(k, v);
            *in_flight = None;
            *ack_count += 1;
        }
        ("ACK", "DEL") => {
            let k = hex_decode(parts[3]);
            all_keys.insert(k.clone());
            oracle.apply_delete(&k);
            *in_flight = None;
            *ack_count += 1;
        }
        _ => panic!("unknown IPC message: '{}'", line),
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

#[test]
fn test_process_kill_all_9_deterministic_failpoints() {
    let worker = worker_binary_path();
    let flush_threshold = 1024;
    let l0_trigger = 2;

    for (idx, &fp_name) in ALL_FAILPOINTS.iter().enumerate() {
        let dir = unique_scratch_dir(&format!("fp_{}", fp_name));
        let scratch = ScratchDir::create(&dir).expect("create scratch");
        let mut oracle = ReferenceOracle::new();
        let mut all_keys_set = BTreeSet::new();
        let mut in_flight: Option<InFlightOp> = None;

        // Seed initial state on disk first so recovery_mid_replay and compaction/manifest
        // failpoints operate on realistic WAL + SSTable state as well.
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                    .expect("seed engine");
            for i in 0..6u32 {
                let k = format!("seed_k_{:02}", i).into_bytes();
                let v = format!("seed_val_{}_{:024}", idx, i).into_bytes();
                engine.put(k.clone(), v.clone()).expect("seed put");
                oracle.apply_put(k.clone(), v);
                all_keys_set.insert(k);
            }
            let _ = engine.flush().expect("seed flush");
            if fp_name == "recovery_mid_replay" {
                // Leave 3 unflushed WAL records (< 1024B threshold) for recovery_mid_replay
                for i in 6..9u32 {
                    let k = format!("wal_k_{:02}", i).into_bytes();
                    let v = format!("wal_val_{}_{:024}", idx, i).into_bytes();
                    engine.put(k.clone(), v.clone()).expect("unflushed wal put");
                    oracle.apply_put(k.clone(), v);
                    all_keys_set.insert(k);
                }
            }
        }

        let mode_arg = if fp_name == "recovery_mid_replay" {
            "recovery"
        } else {
            "workload"
        };
        let hit = if fp_name == "recovery_mid_replay" {
            "2"
        } else {
            "1"
        };

        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg(mode_arg)
            .arg("--seed")
            .arg((1000 + idx as u64).to_string())
            .arg("--ops")
            .arg("2000")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .arg("--l0-trigger")
            .arg(l0_trigger.to_string())
            .arg("--key-space")
            .arg("32")
            .env(ENV_FAILPOINT_NAME, fp_name)
            .env(ENV_FAILPOINT_HIT, hit)
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn failpoint worker");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, fp_name);

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut acks = 0u64;
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("read stdout");
            if n == 0 {
                break;
            }
            process_ipc_line(
                &line,
                &mut oracle,
                &mut in_flight,
                &mut all_keys_set,
                &mut acks,
            );
        }

        let status = guard.wait().expect("wait failpoint child");
        assert!(
            !status.success(),
            "Failpoint '{}' did not abort child process",
            fp_name
        );

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("recover after failpoint");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .unwrap_or_else(|e| panic!("Invariant failed for failpoint '{}': {}", fp_name, e));
        drop(recovered);

        verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys).unwrap_or_else(
            |e| panic!("Idempotency failed for failpoint '{}': {}", fp_name, e),
        );

        scratch.destroy_and_cleanup().expect("cleanup scratch");
    }
}

#[test]
fn test_process_kill_random_kill_and_wait_chain() {
    let worker = worker_binary_path();
    let dir = unique_scratch_dir("random_chain");
    let scratch = ScratchDir::create(&dir).expect("create scratch");

    let flush_threshold = 768;
    let l0_trigger = 2;
    let key_space = 40;
    let cycles = 24;

    let mut rng = XorShift64::new(0xCAFE_BABE_1234_5678);
    let mut oracle = ReferenceOracle::new();
    let mut all_keys_set = BTreeSet::new();
    let mut in_flight: Option<InFlightOp> = None;
    let mut total_acks = 0u64;

    for cycle in 0..cycles {
        let target_acks = rng.next_range(2, 20) as u64;
        let child_seed = rng.next_u64();

        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg(child_seed.to_string())
            .arg("--ops")
            .arg("0")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .arg("--l0-trigger")
            .arg(l0_trigger.to_string())
            .arg("--key-space")
            .arg(key_space.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn worker");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "random_kill_chain");

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut cycle_acks = 0u64;
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("read stdout");
            assert!(n > 0, "worker exited prematurely on cycle {}", cycle);
            process_ipc_line(
                &line,
                &mut oracle,
                &mut in_flight,
                &mut all_keys_set,
                &mut cycle_acks,
            );
            if cycle_acks >= target_acks {
                break;
            }
        }

        if cycle % 2 == 1 {
            std::thread::sleep(Duration::from_micros(250));
        }

        let status = guard.kill_and_wait().expect("kill_and_wait");
        assert!(!status.success(), "killed child unexpectedly succeeded");

        // Drain complete lines written prior to kill
        loop {
            line.clear();
            let n = reader.read_line(&mut line).expect("drain stdout");
            if n == 0 {
                break;
            }
            process_ipc_line(
                &line,
                &mut oracle,
                &mut in_flight,
                &mut all_keys_set,
                &mut cycle_acks,
            );
        }
        total_acks += cycle_acks;

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("recover engine after kill");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .unwrap_or_else(|e| panic!("Invariant failed at random cycle {}: {}", cycle, e));
        reconcile_in_flight(&recovered, &mut oracle, &mut in_flight);
        drop(recovered);

        if cycle % 6 == 0 || cycle + 1 == cycles {
            verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
                .unwrap_or_else(|e| panic!("Idempotency failed at random cycle {}: {}", cycle, e));
        }
    }

    assert!(total_acks >= cycles as u64 * 2);
    scratch.destroy_and_cleanup().expect("cleanup scratch");
}

#[test]
fn test_process_kill_recovery_mid_replay_idempotency() {
    let worker = worker_binary_path();
    let dir = unique_scratch_dir("recovery_idem");
    let scratch = ScratchDir::create(&dir).expect("create scratch");

    let flush_threshold = 1024;
    let mut oracle = ReferenceOracle::new();
    let mut all_keys = Vec::new();

    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open engine");
        // First batch flushed to SSTable
        for i in 0..10u32 {
            let k = format!("sst_{:02}", i).into_bytes();
            let v = format!("sst_val_{:02}_{:040}", i, i).into_bytes();
            engine.put(k.clone(), v.clone()).expect("put sst");
            oracle.apply_put(k.clone(), v);
            all_keys.push(k);
        }
        engine.flush().expect("flush");

        // Second batch remains in active WAL (overwrites + puts + deletes)
        for i in 0..6u32 {
            let k = format!("wal_{:02}", i).into_bytes();
            let v = format!("wal_val_{:02}", i).into_bytes();
            engine.put(k.clone(), v.clone()).expect("put wal");
            oracle.apply_put(k.clone(), v);
            all_keys.push(k);
        }
        let del_k = b"sst_03".to_vec();
        engine.delete(del_k.clone()).expect("delete sst_03");
        oracle.apply_delete(&del_k);
    }

    // Crash during recovery at hit=1, then hit=3, then hit=5
    for hit in [1u32, 3, 5] {
        let mut recovery_cmd = Command::new(&worker);
        recovery_cmd
            .arg("--scratch")
            .arg(scratch.root())
            .arg("--recover-only")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .env(ENV_FAILPOINT_NAME, "recovery_mid_replay")
            .env(ENV_FAILPOINT_HIT, hit.to_string())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = spawn_with_retry(&mut recovery_cmd).expect("spawn recovery failpoint worker");
        let mut guard = ChildProcessGuard::new(child, "recovery_mid_replay");
        let status = guard.wait().expect("wait recovery child");
        assert!(
            !status.success(),
            "recovery_mid_replay hit={} did not abort",
            hit
        );
    }

    // Clean recovery-only child run succeeds and prints RECOVERED
    let mut clean_cmd = Command::new(&worker);
    clean_cmd
        .arg("--scratch")
        .arg(scratch.root())
        .arg("--recover-only")
        .arg("--flush-threshold")
        .arg(flush_threshold.to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut clean_child = spawn_with_retry(&mut clean_cmd).expect("spawn clean recovery worker");
    let stdout = clean_child.stdout.take().expect("piped stdout");
    let mut guard = ChildProcessGuard::new(clean_child, "clean_recovery");
    let mut out_str = String::new();
    BufReader::new(stdout)
        .read_line(&mut out_str)
        .expect("read RECOVERED");
    assert_eq!(out_str.trim(), "RECOVERED");
    let status = guard.wait().expect("wait clean recovery");
    assert!(status.success());

    // Double reopen verifies idempotency and exact oracle state
    let recovered =
        LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
            .expect("open recovered");
    verify_invariants(&recovered, &oracle, None, &all_keys).expect("invariants pass");
    drop(recovered);

    verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
        .expect("double-reopen idempotency pass");

    scratch.destroy_and_cleanup().expect("cleanup scratch");
}
