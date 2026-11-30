//! Phase 7 Process-Kill Fuzzer Harness .
//!
//! Spawns `lsm_fuzz_worker` inside dedicated `ScratchDir` sandboxes (`.lsm-scratch` verified),
//! tracks `BEGIN`/`ACK` IPC messages over `stdout` pipes, kills children both randomly via
//! `ChildProcessGuard::kill_and_wait()` and deterministically via all 9 `STRATUM_FAILPOINT` hooks,
//! recovers `LsmEngine`, and verifies all 6 durability invariants .

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::time::{Duration, Instant};

use stratum_lsm::{
    hex_decode, spawn_child_with_retry, verify_invariants, verify_recovery_idempotency,
    ChildProcessGuard, InFlightOp, LsmEngine, ReferenceOracle, ScratchDir, XorShift64,
    ALL_FAILPOINTS, ENV_FAILPOINT_HIT, ENV_FAILPOINT_NAME,
};

#[derive(Debug, Clone)]
struct FuzzerConfig {
    cycles: usize,
    seed: u64,
    jobs: usize,
    chain_len: usize,
    flush_threshold: usize,
    l0_trigger: usize,
    key_space: usize,
    failpoint_every: Option<usize>,
    worker_bin: Option<PathBuf>,
    scratch_base: PathBuf,
    verbose: bool,
}

fn default_scratch_base() -> PathBuf {
    std::env::temp_dir().join(format!("stratum_phase7_kill_fuzzer_{}", process::id()))
}

fn parse_args() -> Result<FuzzerConfig, String> {
    let mut args = std::env::args().skip(1);
    let mut cycles: usize = 10_000;
    let mut seed: u64 = 0x5EED_CAFE_2026_0001;
    let mut jobs: usize = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .clamp(1, 16);
    let mut chain_len: usize = 25;
    let mut flush_threshold: usize = 512;
    let mut l0_trigger: usize = 2;
    let mut key_space: usize = 48;
    let mut failpoint_every: Option<usize> = None;
    let mut worker_bin: Option<PathBuf> = None;
    let mut scratch_base: PathBuf = default_scratch_base();
    let mut verbose = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--cycles" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--cycles requires a usize".to_string())?;
                cycles = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --cycles '{}': {}", val, e))?
                    .max(1);
            }
            "--seed" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--seed requires a u64".to_string())?;
                seed = val
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid --seed '{}': {}", val, e))?;
            }
            "--jobs" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--jobs requires a usize".to_string())?;
                jobs = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --jobs '{}': {}", val, e))?
                    .max(1);
            }
            "--chain-len" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--chain-len requires a usize".to_string())?;
                chain_len = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --chain-len '{}': {}", val, e))?
                    .max(1);
            }
            "--flush-threshold" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--flush-threshold requires a usize".to_string())?;
                flush_threshold = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --flush-threshold '{}': {}", val, e))?
                    .max(64);
            }
            "--l0-trigger" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--l0-trigger requires a usize".to_string())?;
                l0_trigger = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --l0-trigger '{}': {}", val, e))?
                    .max(1);
            }
            "--key-space" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--key-space requires a usize".to_string())?;
                key_space = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --key-space '{}': {}", val, e))?
                    .max(1);
            }
            "--failpoint-every" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--failpoint-every requires a usize".to_string())?;
                failpoint_every = Some(
                    val.parse::<usize>()
                        .map_err(|e| format!("Invalid --failpoint-every '{}': {}", val, e))?
                        .max(1),
                );
            }
            "--worker" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--worker requires a path".to_string())?;
                worker_bin = Some(PathBuf::from(val));
            }
            "--scratch-base" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--scratch-base requires a path".to_string())?;
                scratch_base = PathBuf::from(val);
            }
            "--verbose" => {
                verbose = true;
            }
            other => {
                return Err(format!("Unknown argument '{}'", other));
            }
        }
    }

    Ok(FuzzerConfig {
        cycles,
        seed,
        jobs,
        chain_len,
        flush_threshold,
        l0_trigger,
        key_space,
        failpoint_every,
        worker_bin,
        scratch_base,
        verbose,
    })
}

fn discover_worker_binary(explicit: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        return Err(format!(
            "Specified --worker binary not found: {}",
            p.display()
        ));
    }

    let exe_name = if cfg!(windows) {
        "lsm_fuzz_worker.exe"
    } else {
        "lsm_fuzz_worker"
    };

    let current_exe =
        std::env::current_exe().map_err(|e| format!("std::env::current_exe failed: {}", e))?;
    if let Some(dir) = current_exe.parent() {
        let sibling = dir.join(exe_name);
        if sibling.is_file() {
            return Ok(sibling);
        }
        if let Some(parent) = dir.parent() {
            let parent_candidate = parent.join(exe_name);
            if parent_candidate.is_file() {
                return Ok(parent_candidate);
            }
        }
    }

    Err(format!(
        "Could not locate '{}' next to '{}'; build it or pass --worker <path>",
        exe_name,
        current_exe.display()
    ))
}

#[derive(Default)]
struct CycleIpcStats {
    acks_put: u64,
    acks_del: u64,
}

fn process_ipc_line(
    raw_line: &str,
    oracle: &mut ReferenceOracle,
    in_flight: &mut Option<InFlightOp>,
    all_keys: &mut BTreeSet<Vec<u8>>,
    stats: &mut CycleIpcStats,
) -> Result<(), String> {
    if !raw_line.ends_with('\n') {
        // Incomplete line truncated at EOF when child was killed mid-write; ignore safely.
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

    let phase = parts[0];
    let _op_id = parts[1]
        .parse::<u64>()
        .map_err(|e| format!("Invalid op_id in '{}': {}", line, e))?;
    let kind = parts[2];

    match (phase, kind) {
        ("BEGIN", "PUT") => {
            if parts.len() != 5 {
                return Err(format!("Malformed BEGIN PUT line: '{}'", line));
            }
            let key = hex_decode(parts[3])?;
            let value = hex_decode(parts[4])?;
            all_keys.insert(key.clone());
            *in_flight = Some(InFlightOp::Put { key, value });
        }
        ("BEGIN", "DEL") => {
            if parts.len() != 4 {
                return Err(format!("Malformed BEGIN DEL line: '{}'", line));
            }
            let key = hex_decode(parts[3])?;
            all_keys.insert(key.clone());
            *in_flight = Some(InFlightOp::Delete { key });
        }
        ("ACK", "PUT") => {
            if parts.len() != 5 {
                return Err(format!("Malformed ACK PUT line: '{}'", line));
            }
            let key = hex_decode(parts[3])?;
            let value = hex_decode(parts[4])?;
            all_keys.insert(key.clone());
            oracle.apply_put(key, value);
            *in_flight = None;
            stats.acks_put += 1;
        }
        ("ACK", "DEL") => {
            if parts.len() != 4 {
                return Err(format!("Malformed ACK DEL line: '{}'", line));
            }
            let key = hex_decode(parts[3])?;
            all_keys.insert(key.clone());
            oracle.apply_delete(&key);
            *in_flight = None;
            stats.acks_del += 1;
        }
        _ => {
            return Err(format!("Unknown IPC phase/kind in '{}'", line));
        }
    }

    Ok(())
}

#[derive(Debug, Default)]
struct FuzzerSummary {
    total_cycles: usize,
    random_kill_cycles: usize,
    failpoint_cycles: usize,
    failpoint_hits: BTreeMap<String, usize>,
    total_acked_puts: u64,
    total_acked_dels: u64,
    lost_acked_writes: u64,
    torn_record_recovery_failures: u64,
    idempotency_checks_passed: usize,
}

fn run_fuzzer(cfg: &FuzzerConfig) -> Result<FuzzerSummary, String> {
    let worker_path = discover_worker_binary(cfg.worker_bin.as_deref())?;
    std::fs::create_dir_all(&cfg.scratch_base).map_err(|e| {
        format!(
            "Failed to create scratch base '{}': {}",
            cfg.scratch_base.display(),
            e
        )
    })?;

    let num_jobs = cfg.jobs.min(cfg.cycles).max(1);
    let base_cycles = cfg.cycles / num_jobs;
    let extra = cfg.cycles % num_jobs;

    let mut total = FuzzerSummary::default();
    for &fp in &ALL_FAILPOINTS {
        total.failpoint_hits.insert(fp.to_string(), 0);
    }

    let results: Vec<Result<FuzzerSummary, String>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(num_jobs);
        for job_id in 0..num_jobs {
            let job_cycles = base_cycles + usize::from(job_id < extra);
            let job_seed = cfg
                .seed
                .wrapping_add((job_id as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let job_scratch_base = cfg.scratch_base.join(format!("job_{:02}", job_id));
            let worker_ref = &worker_path;
            handles.push(scope.spawn(move || {
                run_fuzzer_job(
                    cfg,
                    job_id,
                    num_jobs,
                    job_cycles,
                    job_seed,
                    &job_scratch_base,
                    worker_ref,
                )
            }));
        }
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err("Worker fuzzer thread panicked".to_string()))
            })
            .collect()
    });

    for res in results {
        let sub = res?;
        total.total_cycles += sub.total_cycles;
        total.random_kill_cycles += sub.random_kill_cycles;
        total.failpoint_cycles += sub.failpoint_cycles;
        total.total_acked_puts += sub.total_acked_puts;
        total.total_acked_dels += sub.total_acked_dels;
        total.lost_acked_writes += sub.lost_acked_writes;
        total.torn_record_recovery_failures += sub.torn_record_recovery_failures;
        total.idempotency_checks_passed += sub.idempotency_checks_passed;
        for (fp, cnt) in sub.failpoint_hits {
            *total.failpoint_hits.entry(fp).or_insert(0) += cnt;
        }
    }

    let _ = std::fs::remove_dir(&cfg.scratch_base);
    Ok(total)
}

fn run_fuzzer_job(
    cfg: &FuzzerConfig,
    job_id: usize,
    num_jobs: usize,
    job_cycles: usize,
    job_seed: u64,
    job_scratch_base: &Path,
    worker_path: &Path,
) -> Result<FuzzerSummary, String> {
    let mut rng = XorShift64::new(job_seed);
    let mut summary = FuzzerSummary::default();
    for &fp in &ALL_FAILPOINTS {
        summary.failpoint_hits.insert(fp.to_string(), 0);
    }

    std::fs::create_dir_all(job_scratch_base).map_err(|e| {
        format!(
            "Failed to create job scratch base '{}': {}",
            job_scratch_base.display(),
            e
        )
    })?;

    let mut current_scratch: Option<ScratchDir> = None;
    let mut oracle = ReferenceOracle::new();
    let mut all_keys_set: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut in_flight: Option<InFlightOp> = None;
    let mut fp_rr: usize = job_id % ALL_FAILPOINTS.len();
    let mut pending_recovery_fp = false;

    for cycle_idx in 0..job_cycles {
        let pos_in_chain = cycle_idx % cfg.chain_len;
        if pos_in_chain == 0 {
            if let Some(old_scratch) = current_scratch.take() {
                old_scratch
                    .destroy_and_cleanup()
                    .map_err(|e| format!("ScratchDir::destroy_and_cleanup failed: {}", e))?;
            }
            let chain_id = cycle_idx / cfg.chain_len;
            let chain_dir = job_scratch_base.join(format!("chain_{:05}", chain_id));
            let scratch = ScratchDir::create(&chain_dir).map_err(|e| {
                format!(
                    "ScratchDir::create('{}') failed: {}",
                    chain_dir.display(),
                    e
                )
            })?;
            oracle.clear();
            all_keys_set.clear();
            in_flight = None;
            current_scratch = Some(scratch);
        }

        let scratch = current_scratch.as_ref().expect("scratch initialized");

        let fp_period = cfg
            .failpoint_every
            .unwrap_or(if cfg.cycles >= 1000 { 100 } else { 10 });
        let global_idx = job_id + cycle_idx * num_jobs;
        let is_failpoint = (global_idx % fp_period) == (fp_period - 1);
        let selected_fp: Option<&'static str> = if is_failpoint {
            if pending_recovery_fp && pos_in_chain > 0 {
                pending_recovery_fp = false;
                Some("recovery_mid_replay")
            } else {
                let mut candidate = ALL_FAILPOINTS[fp_rr % ALL_FAILPOINTS.len()];
                fp_rr += 1;
                if candidate == "recovery_mid_replay" && pos_in_chain == 0 {
                    if cfg.chain_len == 1 {
                        // Seed minimal durable WAL mutations so recovery_mid_replay can fire even with chain_len=1
                        let mut seed_eng = LsmEngine::open_with_flush_threshold(
                            scratch.clone(),
                            true,
                            cfg.flush_threshold,
                        )
                        .map_err(|e| format!("Seed open for recovery_mid_replay failed: {}", e))?;
                        for idx in 0..2u32 {
                            let k = format!("k_{:04}", idx).into_bytes();
                            let v = rng.gen_bytes(32);
                            seed_eng.put(k.clone(), v.clone()).map_err(|e| {
                                format!("Seed put for recovery_mid_replay failed: {}", e)
                            })?;
                            oracle.apply_put(k.clone(), v);
                            all_keys_set.insert(k);
                        }
                    } else {
                        // Defer recovery_mid_replay to a populated DB cycle and pick next hook now
                        pending_recovery_fp = true;
                        candidate = ALL_FAILPOINTS[fp_rr % ALL_FAILPOINTS.len()];
                        fp_rr += 1;
                    }
                }
                Some(candidate)
            }
        } else {
            None
        };

        let child_seed = rng.next_u64();
        let mut cycle_stats = CycleIpcStats::default();

        if let Some(fp_name) = selected_fp {
            let fp_started = Instant::now();
            summary.failpoint_cycles += 1;
            let hit: u64 = match fp_name {
                "wal_after_header_before_body"
                | "wal_after_body_before_fsync"
                | "wal_after_fsync_before_return" => rng.next_range(1, 3) as u64,
                "sstable_mid_write"
                | "after_sstable_before_manifest"
                | "manifest_after_rename_before_dir_sync" => rng.next_range(1, 2) as u64,
                "compaction_after_output_before_manifest"
                | "compaction_after_manifest_before_input_delete" => 1,
                "recovery_mid_replay" => 1,
                _ => 1,
            };

            let mode_arg = if fp_name == "recovery_mid_replay" {
                "recovery"
            } else {
                "workload"
            };

            let mut cmd = Command::new(worker_path);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg(mode_arg)
                .arg("--seed")
                .arg(child_seed.to_string())
                .arg("--ops")
                .arg("2000")
                .arg("--flush-threshold")
                .arg(cfg.flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg(cfg.l0_trigger.to_string())
                .arg("--key-space")
                .arg(cfg.key_space.to_string())
                .env(ENV_FAILPOINT_NAME, fp_name)
                .env(ENV_FAILPOINT_HIT, hit.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());

            let mut child = spawn_child_with_retry(&mut cmd).map_err(|e| {
                format!(
                    "Failed to spawn worker for failpoint '{}' (seed={}, job={}, cycle={}): {}",
                    fp_name, cfg.seed, job_id, cycle_idx, e
                )
            })?;
            let stdout = child.stdout.take().expect("stdout piped");
            let mut guard = ChildProcessGuard::new(child, fp_name);

            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| {
                    format!(
                        "Failed reading worker stdout (seed={}, job={}, cycle={}, fp={}): {}",
                        cfg.seed, job_id, cycle_idx, fp_name, e
                    )
                })?;
                if n == 0 {
                    break;
                }
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut cycle_stats,
                )?;
            }

            let status = guard.wait().map_err(|e| {
                format!(
                    "Failed waiting on failpoint child (seed={}, job={}, cycle={}, fp={}): {}",
                    cfg.seed, job_id, cycle_idx, fp_name, e
                )
            })?;
            if status.success() {
                return Err(format!(
                    "Failpoint '{}' (hit={}) did NOT abort worker! (seed={}, job={}, cycle={})",
                    fp_name, hit, cfg.seed, job_id, cycle_idx
                ));
            }
            *summary
                .failpoint_hits
                .entry(fp_name.to_string())
                .or_insert(0) += 1;
            if cfg.verbose {
                eprintln!(
                    "[fp] job={} cycle={} fp={} hit={} acks={} wall={:.3}s",
                    job_id,
                    cycle_idx,
                    fp_name,
                    hit,
                    cycle_stats.acks_put + cycle_stats.acks_del,
                    fp_started.elapsed().as_secs_f64()
                );
            }
        } else {
            summary.random_kill_cycles += 1;
            let target_acks = rng.next_range(1, 3) as u64;
            let jitter_us = if rng.next_usize(2) == 0 {
                0
            } else {
                rng.next_range(50, 250) as u64
            };

            let mut cmd = Command::new(worker_path);
            cmd.arg("--scratch")
                .arg(scratch.root())
                .arg("--mode")
                .arg("workload")
                .arg("--seed")
                .arg(child_seed.to_string())
                .arg("--ops")
                .arg("0")
                .arg("--flush-threshold")
                .arg(cfg.flush_threshold.to_string())
                .arg("--l0-trigger")
                .arg(cfg.l0_trigger.to_string())
                .arg("--key-space")
                .arg(cfg.key_space.to_string())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            let mut child = spawn_child_with_retry(&mut cmd).map_err(|e| {
                format!(
                    "Failed to spawn worker for random kill (seed={}, job={}, cycle={}): {}",
                    cfg.seed, job_id, cycle_idx, e
                )
            })?;
            let stdout = child.stdout.take().expect("stdout piped");
            let mut stderr = child.stderr.take().expect("stderr piped");
            let mut guard = ChildProcessGuard::new(child, "random_kill");

            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| {
                    format!(
                        "Failed reading worker stdout (seed={}, job={}, cycle={}): {}",
                        cfg.seed, job_id, cycle_idx, e
                    )
                })?;
                if n == 0 {
                    if cycle_stats.acks_put + cycle_stats.acks_del < target_acks {
                        let status = guard.wait().ok();
                        return Err(format!(
                            "Worker exited prematurely before reaching target_acks={} (got {}, status={:?}, seed={}, job={}, cycle={})",
                            target_acks,
                            cycle_stats.acks_put + cycle_stats.acks_del,
                            status,
                            cfg.seed,
                            job_id,
                            cycle_idx
));
                    }
                    break;
                }
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut cycle_stats,
                )?;
                if cycle_stats.acks_put + cycle_stats.acks_del >= target_acks {
                    break;
                }
            }

            if jitter_us > 0 {
                std::thread::sleep(Duration::from_micros(jitter_us));
            }

            if let Some(early_status) = guard.try_wait().map_err(|e| {
                format!(
                    "ChildProcessGuard::try_wait failed (seed={}, job={}, cycle={}): {}",
                    cfg.seed, job_id, cycle_idx, e
                )
            })? {
                let mut err_text = String::new();
                let _ = stderr.read_to_string(&mut err_text);
                return Err(format!(
                    "Worker exited prematurely before kill (status={:?}, stderr='{}', seed={}, job={}, cycle={})",
                    early_status,
                    err_text.trim(),
                    cfg.seed,
                    job_id,
                    cycle_idx
));
            }

            let status = guard.kill_and_wait().map_err(|e| {
                format!(
                    "ChildProcessGuard::kill_and_wait failed (seed={}, job={}, cycle={}): {}",
                    cfg.seed, job_id, cycle_idx, e
                )
            })?;
            if status.success() {
                return Err(format!(
                    "Killed worker exited with success unexpectedly (seed={}, job={}, cycle={})",
                    cfg.seed, job_id, cycle_idx
                ));
            }

            // Drain any complete IPC lines already written to pipe before kill
            loop {
                line.clear();
                let n = reader.read_line(&mut line).map_err(|e| {
                    format!(
                        "Failed draining worker stdout after kill (seed={}, job={}, cycle={}): {}",
                        cfg.seed, job_id, cycle_idx, e
                    )
                })?;
                if n == 0 {
                    break;
                }
                process_ipc_line(
                    &line,
                    &mut oracle,
                    &mut in_flight,
                    &mut all_keys_set,
                    &mut cycle_stats,
                )?;
            }
        }

        summary.total_acked_puts += cycle_stats.acks_put;
        summary.total_acked_dels += cycle_stats.acks_del;

        // Post-crash recovery & 6-invariant verification
        let engine = match LsmEngine::open_with_flush_threshold(
            scratch.clone(),
            true,
            cfg.flush_threshold,
        ) {
            Ok(e) => e,
            Err(err) => {
                summary.torn_record_recovery_failures += 1;
                return Err(format!(
                    "Torn/recovery failure on reopen (seed={}, job={}, cycle={}, fp={:?}): {}",
                    cfg.seed, job_id, cycle_idx, selected_fp, err
                ));
            }
        };

        let all_keys: Vec<Vec<u8>> = all_keys_set.iter().cloned().collect();
        if let Err(err) = verify_invariants(&engine, &oracle, in_flight.as_ref(), &all_keys) {
            summary.lost_acked_writes += 1;
            return Err(format!(
                "Durability invariant failure (seed={}, job={}, cycle={}, fp={:?}): {}",
                cfg.seed, job_id, cycle_idx, selected_fp, err
            ));
        }

        // Reconcile single valid in-flight op outcome into oracle before next cycle on same DB
        if let Some(op) = in_flight.take() {
            match op {
                InFlightOp::Put { key, value } => {
                    if engine
                        .get(&key)
                        .map_err(|e| format!("Reconcile get failed: {}", e))?
                        == Some(value.clone())
                    {
                        oracle.apply_put(key, value);
                    }
                }
                InFlightOp::Delete { key } => {
                    if engine
                        .get(&key)
                        .map_err(|e| format!("Reconcile get failed: {}", e))?
                        .is_none()
                    {
                        oracle.apply_delete(&key);
                    }
                }
            }
        }
        drop(engine);

        let check_idempotency = selected_fp == Some("recovery_mid_replay")
            || cycle_idx % (25) == 0
            || pos_in_chain + 1 == cfg.chain_len
            || cycle_idx + 1 == job_cycles;
        if check_idempotency {
            verify_recovery_idempotency(scratch, true, cfg.flush_threshold, &all_keys).map_err(
                |err| {
                    format!(
                        "Recovery idempotency failure (seed={}, job={}, cycle={}, fp={:?}): {}",
                        cfg.seed, job_id, cycle_idx, selected_fp, err
                    )
                },
            )?;
            summary.idempotency_checks_passed += 1;
        }

        summary.total_cycles += 1;

        if cfg.verbose && (cycle_idx + 1) % (500) == 0 {
            eprintln!(
                "[phase7_kill_fuzzer job={}] progress {}/{} cycles (acks={}, idempotency_checks={})",
                job_id,
                cycle_idx + 1,
                job_cycles,
                summary.total_acked_puts + summary.total_acked_dels,
                summary.idempotency_checks_passed
);
        }
    }

    if let Some(scratch) = current_scratch.take() {
        scratch
            .destroy_and_cleanup()
            .map_err(|e| format!("Final ScratchDir::destroy_and_cleanup failed: {}", e))?;
    }

    let _ = std::fs::remove_dir(job_scratch_base);

    Ok(summary)
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("phase7_kill_fuzzer argument error: {}", e);
            process::exit(2);
        }
    };

    let started = Instant::now();
    match run_fuzzer(&cfg) {
        Ok(summary) => {
            let elapsed = started.elapsed();
            let total_acks = summary.total_acked_puts + summary.total_acked_dels;
            println!("=== Phase 7 Process-Kill Fuzzer Summary ===");
            println!(
                "Seed:                          0x{:016x} ({})",
                cfg.seed, cfg.seed
            );
            println!("Total crash cycles:            {}", summary.total_cycles);
            println!(
                "Random kill cycles:            {}",
                summary.random_kill_cycles
            );
            println!(
                "Deterministic failpoint cycles:{}",
                summary.failpoint_cycles
            );
            println!(
                "Idempotency checks passed:     {}",
                summary.idempotency_checks_passed
            );
            println!(
                "Total ACKed ops:               {} (puts={}, deletes={})",
                total_acks, summary.total_acked_puts, summary.total_acked_dels
            );
            println!(
                "Lost ACKed writes:             {}",
                summary.lost_acked_writes
            );
            println!(
                "Torn-record recovery failures: {}",
                summary.torn_record_recovery_failures
            );
            println!(
                "Wall time:                     {:.3}s",
                elapsed.as_secs_f64()
            );
            println!("Failpoint hit breakdown:");
            for fp in ALL_FAILPOINTS {
                let count = summary.failpoint_hits.get(fp).copied().unwrap_or(0);
                println!("  - {:<48} {}", fp, count);
            }
        }
        Err(err) => {
            eprintln!("PHASE 7 PROCESS-KILL FUZZER FAILED!");
            eprintln!(
                "Reproduce with: --seed {} --cycles {}",
                cfg.seed, cfg.cycles
            );
            eprintln!("Error: {}", err);
            process::exit(1);
        }
    }
}
