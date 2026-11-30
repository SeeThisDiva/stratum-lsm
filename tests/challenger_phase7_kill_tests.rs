//! Tier 5 White-Box Adversarial Tests for Process-Kill, `ChildProcessGuard`,
//! IPC Pipe Framing, WAL Tail Truncation, and Multi-Hit Deterministic Failpoints.
//!
//! Enforces `#![forbid(unsafe_code)]` and uses Rust standard library + `stratum_lsm` public APIs only.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Cursor, Read};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use stratum_lsm::{
    hex_decode as lib_hex_decode, spawn_child_with_retry as spawn_with_retry, verify_invariants,
    verify_recovery_idempotency, ChildProcessGuard, InFlightOp, LsmEngine, ReferenceOracle,
    ScratchDir, ALL_FAILPOINTS, ENV_FAILPOINT_HIT, ENV_FAILPOINT_NAME, WAL_RECORD_HEADER_SIZE,
};

static CHALLENGER_COUNTER: AtomicUsize = AtomicUsize::new(1);

fn unique_scratch_dir(tag: &str) -> PathBuf {
    let id = CHALLENGER_COUNTER.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "stratum_challenger_kill_{}_{}_{}",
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

fn hex_decode(hex: &str) -> Vec<u8> {
    lib_hex_decode(hex).expect("valid hex")
}

#[derive(Debug, Default)]
struct IpcCounters {
    begins: u64,
    acks_put: u64,
    acks_del: u64,
    ignored_partial_lines: u64,
    last_ack_record_bytes: u64,
}

impl IpcCounters {
    fn total_acks(&self) -> u64 {
        self.acks_put + self.acks_del
    }
}

fn process_ipc_line(
    raw_line: &str,
    oracle: &mut ReferenceOracle,
    in_flight: &mut Option<InFlightOp>,
    all_keys: &mut BTreeSet<Vec<u8>>,
    counters: &mut IpcCounters,
) -> Result<(), String> {
    if !raw_line.ends_with('\n') {
        counters.ignored_partial_lines += 1;
        return Ok(());
    }
    let line = raw_line.trim_end_matches(['\r', '\n']);
    if line.is_empty() || line == "RECOVERED" {
        return Ok(());
    }
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 4 {
        return Err(format!("Malformed IPC line: '{}'", line));
    }
    let _op_id: u64 = parts[1]
        .parse()
        .map_err(|e| format!("Invalid op_id in '{}': {}", line, e))?;

    match (parts[0], parts[2]) {
        ("BEGIN", "PUT") => {
            if parts.len() != 5 {
                return Err(format!("Malformed BEGIN PUT: '{}'", line));
            }
            let k = hex_decode(parts[3]);
            let v = hex_decode(parts[4]);
            all_keys.insert(k.clone());
            *in_flight = Some(InFlightOp::Put { key: k, value: v });
            counters.begins += 1;
        }
        ("BEGIN", "DEL") => {
            if parts.len() != 4 {
                return Err(format!("Malformed BEGIN DEL: '{}'", line));
            }
            let k = hex_decode(parts[3]);
            all_keys.insert(k.clone());
            *in_flight = Some(InFlightOp::Delete { key: k });
            counters.begins += 1;
        }
        ("ACK", "PUT") => {
            if parts.len() != 5 {
                return Err(format!("Malformed ACK PUT: '{}'", line));
            }
            let k = hex_decode(parts[3]);
            let v = hex_decode(parts[4]);
            counters.last_ack_record_bytes = (WAL_RECORD_HEADER_SIZE + k.len() + v.len()) as u64;
            all_keys.insert(k.clone());
            oracle.apply_put(k, v);
            *in_flight = None;
            counters.acks_put += 1;
        }
        ("ACK", "DEL") => {
            if parts.len() != 4 {
                return Err(format!("Malformed ACK DEL: '{}'", line));
            }
            let k = hex_decode(parts[3]);
            counters.last_ack_record_bytes = (WAL_RECORD_HEADER_SIZE + k.len()) as u64;
            all_keys.insert(k.clone());
            oracle.apply_delete(&k);
            *in_flight = None;
            counters.acks_del += 1;
        }
        _ => return Err(format!("Unknown IPC phase/kind: '{}'", line)),
    }
    Ok(())
}

// ============================================================================
// 1. Multi-Hit Deterministic Failpoints (HIT=2 and HIT=3) Across All 9 Hooks
// ============================================================================

fn run_multi_hit_failpoints(hit: u64) {
    let worker = worker_bin();
    let flush_threshold = 256;
    let l0_trigger = 2;
    let key_space = 12;

    for (idx, &fp_name) in ALL_FAILPOINTS.iter().enumerate() {
        let dir = unique_scratch_dir(&format!("fp_{}_hit{}", fp_name, hit));
        let scratch = ScratchDir::create(&dir).expect("create scratch");
        let mut oracle = ReferenceOracle::new();
        let mut all_keys_set = BTreeSet::new();
        let mut in_flight: Option<InFlightOp> = None;

        // Seed initial state:
        // - For recovery_mid_replay: 1 flushed SSTable + 5 unflushed WAL mutations (puts + overwrite + delete)
        //   so HIT=2 and HIT=3 abort at record 2 and record 3 during replay.
        // - For all other failpoints: 1 flushed SSTable + existing MANIFEST so HIT=2/3 fire strictly
        //   inside the worker's workload flushes/compactions/WAL writes.
        let seed_threshold = if fp_name == "recovery_mid_replay" {
            4096
        } else {
            flush_threshold
        };
        {
            let mut engine =
                LsmEngine::open_with_flush_threshold(scratch.clone(), true, seed_threshold)
                    .expect("open seed engine");
            for i in 0..4u32 {
                let k = format!("seed_{:02}", i).into_bytes();
                let v = format!("seed_v_{}_{:024}", i, idx).into_bytes();
                engine.put(k.clone(), v.clone()).expect("seed put");
                oracle.apply_put(k.clone(), v);
                all_keys_set.insert(k);
            }
            let _ = engine.flush().expect("seed flush");

            if fp_name == "recovery_mid_replay" {
                for i in 0..4u32 {
                    let k = format!("wal_r_{:02}", i).into_bytes();
                    let v = format!("wal_v_{}_{}", i, hit).into_bytes();
                    engine.put(k.clone(), v.clone()).expect("wal put");
                    oracle.apply_put(k.clone(), v);
                    all_keys_set.insert(k);
                }
                let ov_k = b"wal_r_01".to_vec();
                let ov_v = b"wal_overwritten_v2".to_vec();
                engine
                    .put(ov_k.clone(), ov_v.clone())
                    .expect("wal overwrite");
                oracle.apply_put(ov_k, ov_v);

                let del_k = b"seed_02".to_vec();
                engine.delete(del_k.clone()).expect("wal delete");
                oracle.apply_delete(&del_k);
            }
        }

        let mode_arg = if fp_name == "recovery_mid_replay" {
            "recovery"
        } else {
            "workload"
        };

        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg(mode_arg)
            .arg("--seed")
            .arg((5000 + hit * 100 + idx as u64).to_string())
            .arg("--ops")
            .arg("1500")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .arg("--l0-trigger")
            .arg(l0_trigger.to_string())
            .arg("--key-space")
            .arg(key_space.to_string())
            .env(ENV_FAILPOINT_NAME, fp_name)
            .env(ENV_FAILPOINT_HIT, hit.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn worker");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, fp_name);

        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut counters = IpcCounters::default();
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
                &mut counters,
            )
            .expect("valid ipc line");
        }

        let status = guard.wait().expect("wait child");
        assert!(
            !status.success(),
            "Failpoint '{}' (hit={}) did NOT abort child process",
            fp_name,
            hit
        );
        assert_eq!(
            counters.ignored_partial_lines, 0,
            "unexpected partial line on failpoint '{}'",
            fp_name
        );

        if fp_name != "recovery_mid_replay" {
            assert!(
                counters.total_acks() >= hit - 1,
                "Expected at least {} ACKs before '{}' hit={} abort, got {}",
                hit - 1,
                fp_name,
                hit,
                counters.total_acks()
            );
        }

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .unwrap_or_else(|e| {
                    panic!("Recovery failed after '{}' (hit={}): {}", fp_name, hit, e)
                });
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys).unwrap_or_else(|e| {
            panic!("Invariant failed after '{}' (hit={}): {}", fp_name, hit, e)
        });
        drop(recovered);

        verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys).unwrap_or_else(
            |e| {
                panic!(
                    "Idempotency failed after '{}' (hit={}): {}",
                    fp_name, hit, e
                )
            },
        );

        scratch.destroy_and_cleanup().expect("cleanup scratch");
    }
}

#[test]
fn challenger_multi_hit_failpoints_hit_2() {
    run_multi_hit_failpoints(2);
}

#[test]
fn challenger_multi_hit_failpoints_hit_3() {
    run_multi_hit_failpoints(3);
}

// ============================================================================
// 2. `wal_after_header_before_body` Physical Tail-Truncation Verification
// ============================================================================

#[test]
fn challenger_wal_after_header_before_body_physical_tail_truncation() {
    let worker = worker_bin();
    let dir = unique_scratch_dir("wal_tail_trunc");
    let scratch = ScratchDir::create(&dir).expect("create scratch");
    let flush_threshold = 64 * 1024; // Keep all records in active WAL

    let mut oracle = ReferenceOracle::new();
    let mut all_keys_set = BTreeSet::new();

    // Seed 4 valid mutations into 000001.wal (puts, overwrite, delete)
    let active_wal_path: PathBuf;
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("open seed engine");
        let seed_ops = [
            (b"k_a".to_vec(), Some(b"val_alpha_001".to_vec())),
            (b"k_b".to_vec(), Some(b"val_beta_002".to_vec())),
            (b"k_a".to_vec(), Some(b"val_alpha_overwritten".to_vec())),
            (b"k_b".to_vec(), None),
        ];
        for (k, v_opt) in seed_ops {
            all_keys_set.insert(k.clone());
            match v_opt {
                Some(v) => {
                    engine.put(k.clone(), v.clone()).expect("seed put");
                    oracle.apply_put(k, v);
                }
                None => {
                    engine.delete(k.clone()).expect("seed delete");
                    oracle.apply_delete(&k);
                }
            }
        }
        let seg = engine.manifest().active_wal_segment;
        active_wal_path = scratch.root().join(format!("{:06}.wal", seg));
    }

    let prior_valid_len = std::fs::metadata(&active_wal_path)
        .expect("wal metadata before hit=1")
        .len();
    assert!(prior_valid_len > 0);

    // Hit=1 abort on op 1 (seed=1 starts with PUT): writes exactly 25-byte header, aborts before body
    {
        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("1")
            .arg("--ops")
            .arg("10")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .arg("--l0-trigger")
            .arg("4")
            .arg("--key-space")
            .arg("8")
            .env(ENV_FAILPOINT_NAME, "wal_after_header_before_body")
            .env(ENV_FAILPOINT_HIT, "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn worker hit=1");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "wal_header_hit1");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let mut in_flight = None;
        let mut counters = IpcCounters::default();
        while reader.read_line(&mut line).expect("read stdout") > 0 {
            process_ipc_line(
                &line,
                &mut oracle,
                &mut in_flight,
                &mut all_keys_set,
                &mut counters,
            )
            .expect("ipc line");
            line.clear();
        }
        let status = guard.wait().expect("wait hit=1");
        assert!(!status.success(), "hit=1 must abort");
        assert_eq!(counters.total_acks(), 0, "hit=1 must not ACK op 1");
        assert!(in_flight.is_some(), "op 1 must be recorded in-flight");
    }

    // Physical file length on disk MUST be exactly prior_valid_len + 25 bytes
    let damaged_len = std::fs::metadata(&active_wal_path)
        .expect("wal metadata after hit=1")
        .len();
    assert_eq!(
        damaged_len,
        prior_valid_len + WAL_RECORD_HEADER_SIZE as u64,
        "Expected exact 25-byte torn header tail on disk"
    );

    // Abort mid-recovery BEFORE reaching the torn tail (`recovery_mid_replay` HIT=2),
    // verifying the torn tail still safely truncates on subsequent clean recovery.
    {
        let mut rec_cmd = Command::new(&worker);
        rec_cmd
            .arg("--scratch")
            .arg(scratch.root())
            .arg("--recover-only")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .env(ENV_FAILPOINT_NAME, "recovery_mid_replay")
            .env(ENV_FAILPOINT_HIT, "2")
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let child = spawn_with_retry(&mut rec_cmd).expect("spawn recovery abort");
        let mut guard = ChildProcessGuard::new(child, "rec_before_tail");
        let status = guard.wait().expect("wait rec_before_tail");
        assert!(!status.success());
    }
    assert_eq!(
        std::fs::metadata(&active_wal_path)
            .expect("still damaged")
            .len(),
        damaged_len
    );

    // Now reopen cleanly: MUST truncate exactly 25 bytes back to prior_valid_len
    let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
    {
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("reopen after torn header");
        let summary = recovered.last_open_summary();
        assert_eq!(summary.wal_recovery.records_replayed, 4);
        assert_eq!(
            summary.wal_recovery.truncated_bytes,
            WAL_RECORD_HEADER_SIZE as u64
        );
        assert_eq!(summary.wal_recovery.valid_file_size, prior_valid_len);
        assert_eq!(
            std::fs::metadata(&active_wal_path)
                .expect("wal metadata after truncate")
                .len(),
            prior_valid_len
        );
        verify_invariants(&recovered, &oracle, None, &all_keys)
            .expect("invariants after torn header recovery");
    }

    // Second reopen must truncate 0 bytes and remain strictly idempotent
    verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys)
        .expect("idempotency after truncation");

    // Subsequent writes on the truncated WAL must append cleanly and reopen intact
    {
        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("reopen for subsequent writes");
        engine
            .put(b"k_c".to_vec(), b"post_truncation_value_1".to_vec())
            .expect("post-trunc put c");
        oracle.apply_put(b"k_c".to_vec(), b"post_truncation_value_1".to_vec());
        all_keys_set.insert(b"k_c".to_vec());

        engine
            .put(b"k_b".to_vec(), b"resurrected_legitimately".to_vec())
            .expect("post-trunc put b");
        oracle.apply_put(b"k_b".to_vec(), b"resurrected_legitimately".to_vec());

        engine.delete(b"k_a".to_vec()).expect("post-trunc delete a");
        oracle.apply_delete(b"k_a");
    }

    let post_write_len = std::fs::metadata(&active_wal_path)
        .expect("wal metadata post write")
        .len();
    assert!(post_write_len > prior_valid_len);

    let mut rng_probe_seed = 1u64;
    let two_puts_seed = loop {
        let mut r = stratum_lsm::XorShift64::new(rng_probe_seed);
        let roll1 = r.next_usize(100);
        if roll1 < 65 {
            let _k1 = r.next_usize(8);
            let vlen1 = r.next_range(24, 192);
            let _v1 = r.gen_bytes(vlen1);
            let roll2 = r.next_usize(100);
            if roll2 < 65 {
                break rng_probe_seed;
            }
        }
        rng_probe_seed += 1;
    };

    // Hit=2 abort: op 1 completes + ACKs, op 2 writes 25-byte header and aborts
    let mut in_flight_hit2 = None;
    let mut counters_hit2 = IpcCounters::default();
    {
        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg(two_puts_seed.to_string())
            .arg("--ops")
            .arg("10")
            .arg("--flush-threshold")
            .arg(flush_threshold.to_string())
            .arg("--l0-trigger")
            .arg("4")
            .arg("--key-space")
            .arg("8")
            .env(ENV_FAILPOINT_NAME, "wal_after_header_before_body")
            .env(ENV_FAILPOINT_HIT, "2")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn worker hit=2");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "wal_header_hit2");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        while reader.read_line(&mut line).expect("read stdout") > 0 {
            process_ipc_line(
                &line,
                &mut oracle,
                &mut in_flight_hit2,
                &mut all_keys_set,
                &mut counters_hit2,
            )
            .expect("ipc line");
            line.clear();
        }
        let status = guard.wait().expect("wait hit=2");
        assert!(!status.success(), "hit=2 must abort");
        assert_eq!(counters_hit2.total_acks(), 1, "hit=2 must ACK op 1");
        assert!(in_flight_hit2.is_some(), "op 2 must be in-flight");
    }

    let expected_valid_after_hit2 = post_write_len + counters_hit2.last_ack_record_bytes;
    assert_eq!(
        std::fs::metadata(&active_wal_path)
            .expect("wal metadata after hit=2")
            .len(),
        expected_valid_after_hit2 + WAL_RECORD_HEADER_SIZE as u64,
        "Expected post_write_len + rec1 + 25B torn header on disk"
    );

    let all_keys_final: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
    {
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                .expect("reopen after hit=2");
        let summary = recovered.last_open_summary();
        assert_eq!(summary.wal_recovery.records_replayed, 8);
        assert_eq!(
            summary.wal_recovery.truncated_bytes,
            WAL_RECORD_HEADER_SIZE as u64
        );
        assert_eq!(
            summary.wal_recovery.valid_file_size,
            expected_valid_after_hit2
        );
        assert_eq!(
            std::fs::metadata(&active_wal_path)
                .expect("wal metadata final")
                .len(),
            expected_valid_after_hit2
        );
        verify_invariants(
            &recovered,
            &oracle,
            in_flight_hit2.as_ref(),
            &all_keys_final,
        )
        .expect("final invariants");
    }

    verify_recovery_idempotency(&scratch, true, flush_threshold, &all_keys_final)
        .expect("final idempotency");
    scratch.destroy_and_cleanup().expect("cleanup scratch");
}

// ============================================================================
// 3. `ChildProcessGuard::kill_and_wait()` Edge Cases
// ============================================================================

#[test]
fn challenger_child_process_guard_edge_cases() {
    let worker = worker_bin();

    // 3a: Killing an active streaming worker, double kill_and_wait, wait, kill
    {
        let dir = unique_scratch_dir("guard_active");
        let scratch = ScratchDir::create(&dir).expect("create scratch");
        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("777")
            .arg("--ops")
            .arg("0")
            .arg("--flush-threshold")
            .arg("512")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn streaming worker");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "active_stream");
        assert!(guard.id().is_some());

        let mut reader = BufReader::new(stdout);
        let mut oracle = ReferenceOracle::new();
        let mut in_flight = None;
        let mut all_keys_set = BTreeSet::new();
        let mut counters = IpcCounters::default();
        let mut line = String::new();
        while counters.total_acks() < 5 {
            line.clear();
            let n = reader.read_line(&mut line).expect("read stdout");
            assert!(n > 0, "streaming worker exited unexpectedly");
            process_ipc_line(
                &line,
                &mut oracle,
                &mut in_flight,
                &mut all_keys_set,
                &mut counters,
            )
            .expect("ipc line");
        }

        let status = guard.kill_and_wait().expect("kill_and_wait active");
        assert!(!status.success(), "killed worker must exit non-success");
        assert!(
            guard.id().is_none(),
            "PID must be cleared after kill_and_wait"
        );

        // Double kill_and_wait, post-kill wait(), and kill() must never panic
        assert!(guard.kill_and_wait().is_err());
        assert!(guard.wait().is_err());
        assert!(guard.kill().is_ok());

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
                &mut counters,
            )
            .expect("drain ipc line");
        }

        let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .expect("active kill invariants");
        drop(recovered);
        scratch.destroy_and_cleanup().expect("cleanup");
    }

    // 3b: Post-exit kill_and_wait() (child exits normally before kill_and_wait is called)
    {
        let dir = unique_scratch_dir("guard_post_exit");
        let scratch = ScratchDir::create(&dir).expect("create scratch");
        let mut cmd = Command::new(&worker);
        cmd.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("888")
            .arg("--ops")
            .arg("4")
            .arg("--flush-threshold")
            .arg("512")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());

        let mut child = spawn_with_retry(&mut cmd).expect("spawn finite worker");
        let stdout = child.stdout.take().expect("piped stdout");
        let mut guard = ChildProcessGuard::new(child, "post_exit_guard");

        // Drain stdout completely to EOF so child has finished and exited
        let mut reader = BufReader::new(stdout);
        let mut oracle = ReferenceOracle::new();
        let mut in_flight = None;
        let mut all_keys_set = BTreeSet::new();
        let mut counters = IpcCounters::default();
        let mut line = String::new();
        while reader.read_line(&mut line).expect("read stdout") > 0 {
            process_ipc_line(
                &line,
                &mut oracle,
                &mut in_flight,
                &mut all_keys_set,
                &mut counters,
            )
            .expect("ipc line");
            line.clear();
        }
        std::thread::sleep(Duration::from_millis(25));

        // Even though the OS process has already exited, kill_and_wait() must reap cleanly
        // and return Ok(status) without panicking or leaking a zombie.
        let status = guard
            .kill_and_wait()
            .expect("post-exit kill_and_wait must reap cleanly");
        assert!(status.success(), "finite worker exited normally");
        assert!(guard.id().is_none());
        assert!(guard.kill_and_wait().is_err());

        let all_keys: Vec<Vec<u8>> = all_keys_set.into_iter().collect();
        let recovered =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, 512).expect("recover");
        verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys)
            .expect("post-exit invariants");
        drop(recovered);
        scratch.destroy_and_cleanup().expect("cleanup");
    }

    // 3c: kill() followed by kill_and_wait(), and Drop termination of active worker
    {
        let dir = unique_scratch_dir("guard_drop");
        let scratch = ScratchDir::create(&dir).expect("create scratch");

        let mut cmd1 = Command::new(&worker);
        cmd1.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("901")
            .arg("--ops")
            .arg("0")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child1 = spawn_with_retry(&mut cmd1).expect("spawn worker1");
        let stdout1 = child1.stdout.take().expect("stdout1");
        let mut guard1 = ChildProcessGuard::new(child1, "kill_then_kill_and_wait");
        let mut reader1 = BufReader::new(stdout1);
        let mut line = String::new();
        assert!(reader1.read_line(&mut line).expect("read line") > 0);
        guard1.kill().expect("guard.kill()");
        assert!(guard1.id().is_none());
        assert!(guard1.kill_and_wait().is_err());

        // Drop guard without explicit kill_and_wait -> Drop must kill & reap so stdout reaches EOF
        let mut cmd2 = Command::new(&worker);
        cmd2.arg("--scratch")
            .arg(scratch.root())
            .arg("--mode")
            .arg("workload")
            .arg("--seed")
            .arg("902")
            .arg("--ops")
            .arg("0")
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child2 = spawn_with_retry(&mut cmd2).expect("spawn worker2");
        let stdout2 = child2.stdout.take().expect("stdout2");
        let guard2 = ChildProcessGuard::new(child2, "drop_kills");
        let mut reader2 = BufReader::new(stdout2);
        line.clear();
        assert!(reader2.read_line(&mut line).expect("read line2") > 0);
        drop(guard2);
        while reader2.read_line(&mut line).expect("drain after drop") > 0 {
            line.clear();
        }

        scratch.destroy_and_cleanup().expect("cleanup");
    }
}

// ============================================================================
// 4. Partial / Unterminated Stdout Bytes Never Miscounted as `ACK`s
// ============================================================================

struct TinyChunkReader<R> {
    inner: R,
    max_chunk: usize,
}

impl<R: Read> Read for TinyChunkReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cap = buf.len().min(self.max_chunk);
        self.inner.read(&mut buf[..cap])
    }
}

#[test]
fn challenger_partial_unterminated_stdout_never_miscounted_as_ack() {
    let full_put_ack = "ACK 1 PUT 6b31 7631\n";
    let full_del_ack = "ACK 2 DEL 6b31\n";

    // Every strict prefix of an ACK line (missing '\n') must be ignored cleanly
    for full in [full_put_ack, full_del_ack] {
        for cut in 1..full.len() {
            let partial = &full[..cut];
            assert!(!partial.ends_with('\n'));
            let mut oracle = ReferenceOracle::new();
            oracle.apply_put(b"k1".to_vec(), b"old".to_vec());
            let mut in_flight = Some(InFlightOp::Put {
                key: b"k1".to_vec(),
                value: b"v1".to_vec(),
            });
            let mut all_keys = BTreeSet::new();
            let mut counters = IpcCounters::default();

            let mut reader = BufReader::new(TinyChunkReader {
                inner: Cursor::new(partial.as_bytes()),
                max_chunk: 3,
            });
            let mut line = String::new();
            while reader.read_line(&mut line).expect("read partial") > 0 {
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys,
                    &mut counters,
                )
                .expect("partial must not error");
                line.clear();
            }

            assert_eq!(
                counters.total_acks(),
                0,
                "Partial prefix {:?} was miscounted as ACK",
                partial
            );
            assert_eq!(counters.ignored_partial_lines, 1);
            assert!(in_flight.is_some(), "in_flight must remain active");
            assert_eq!(oracle.get(b"k1"), Some(b"old".as_slice()));
        }
    }

    // CR without LF ('\r' only) + terminated BEGIN followed by unterminated ACK at EOF
    let stream = concat!("BEGIN 1 PUT 6b31 7631\n", "ACK 1 PUT 6b31 7631\r",);
    let mut oracle = ReferenceOracle::new();
    let mut in_flight = None;
    let mut all_keys = BTreeSet::new();
    let mut counters = IpcCounters::default();

    let mut reader = BufReader::new(TinyChunkReader {
        inner: Cursor::new(stream.as_bytes()),
        max_chunk: 5,
    });
    let mut line = String::new();
    while reader.read_line(&mut line).expect("read stream") > 0 {
        process_ipc_line(
            &line,
            &mut oracle,
            &mut in_flight,
            &mut all_keys,
            &mut counters,
        )
        .expect("stream parse");
        line.clear();
    }

    assert_eq!(counters.begins, 1);
    assert_eq!(counters.total_acks(), 0);
    assert_eq!(counters.ignored_partial_lines, 1);
    assert!(oracle.is_empty(), "unterminated ACK must not mutate oracle");
    assert_eq!(
        in_flight,
        Some(InFlightOp::Put {
            key: b"k1".to_vec(),
            value: b"v1".to_vec(),
        })
    );
}

// ============================================================================
// 5. High-Churn `phase7_kill_fuzzer` Smoke Check
// ============================================================================

#[test]
fn challenger_high_churn_phase7_kill_fuzzer_smoke() {
    let bin = kill_fuzzer_bin();
    let worker = worker_bin();
    let scratch_base = unique_scratch_dir("high_churn_smoke");

    let mut cmd = Command::new(&bin);
    cmd.arg("--flush-threshold")
        .arg("256")
        .arg("--l0-trigger")
        .arg("2")
        .arg("--key-space")
        .arg("12")
        .arg("--cycles")
        .arg("25")
        .arg("--jobs")
        .arg("2")
        .arg("--failpoint-every")
        .arg("3")
        .arg("--scratch-base")
        .arg(&scratch_base)
        .arg("--worker")
        .arg(&worker)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let out = cmd
        .output()
        .expect("run phase7_kill_fuzzer high-churn smoke");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);

    assert!(
        out.status.success(),
        "phase7_kill_fuzzer high-churn smoke failed (code={:?})\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        stdout,
        stderr
    );
    assert!(
        stdout.contains("Total crash cycles:            25"),
        "unexpected cycle count:\n{}",
        stdout
    );
    assert!(
        stdout.contains("Lost ACKed writes:             0"),
        "lost ACKed writes detected:\n{}",
        stdout
    );
    assert!(
        stdout.contains("Torn-record recovery failures: 0"),
        "torn-record recovery failure detected:\n{}",
        stdout
    );

    if scratch_base.exists() {
        let _ = std::fs::remove_dir_all(&scratch_base);
    }
}
