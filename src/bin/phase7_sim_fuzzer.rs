//! Milestone M3: In-process `SimFs` crash-durability fuzzer and 4-site
//! `fsync`-omission mutation check (the durability specification & §8.3).
//!
//! Exercises `LsmEngine` over `SimFs` across seeded crash-restart cycles with
//! random `put`, `overwrite`, `delete`, `flush`, `compact_level`, `compact_all`,
//! and `scan` workloads, simulated power-loss crashes (`SimFs::crash`),
//! un-synced in-flight / failpoint / orphan fault injections, and full
//! 6-invariant verification (`verify_invariants` + `verify_simfs_recovery_idempotency`).

#![forbid(unsafe_code)]

use std::env;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use stratum_lsm::fs::{Fs, OpenOptionsSpec, SimCrashReport, SimFs, SimFsOmitSync};
use stratum_lsm::oracle::{
    verify_invariants, verify_simfs_recovery_idempotency, InFlightOp, ReferenceOracle, XorShift64,
};
use stratum_lsm::safety::ScratchDir;
use stratum_lsm::wal::{wal_file_name, WalRecord, WalRecordKind, WAL_RECORD_HEADER_SIZE};
use stratum_lsm::{CompactionOptions, LsmEngine};

const DEFAULT_CYCLES: u64 = 1_000_000;
const DEFAULT_SEED: u64 = 0x5EED_CA9E_2026_0003;
const DEFAULT_EPOCH_LEN: u64 = 25;
const DEFAULT_FLUSH_THRESHOLD: usize = 768;
const KEYSPACE_SIZE: usize = 8;

#[derive(Debug, Clone)]
struct CliConfig {
    cycles: u64,
    seed: u64,
    threads: usize,
    epoch_len: u64,
    mutation_check: bool,
    idempotency_every: u64,
}

impl Default for CliConfig {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(8);
        Self {
            cycles: DEFAULT_CYCLES,
            seed: DEFAULT_SEED,
            threads: cpus,
            epoch_len: DEFAULT_EPOCH_LEN,
            mutation_check: false,
            idempotency_every: 10,
        }
    }
}

fn parse_args() -> Result<CliConfig, String> {
    let mut cfg = CliConfig::default();
    let args: Vec<String> = env::args().collect();
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--cycles" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--cycles requires a value".to_string())?;
                cfg.cycles = val
                    .replace('_', "")
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid --cycles '{}': {}", val, e))?;
            }
            "--seed" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--seed requires a value".to_string())?;
                cfg.seed = if let Some(hex) = val.strip_prefix("0x") {
                    u64::from_str_radix(hex, 16)
                        .map_err(|e| format!("Invalid hex --seed '{}': {}", val, e))?
                } else {
                    val.parse::<u64>()
                        .map_err(|e| format!("Invalid --seed '{}': {}", val, e))?
                };
            }
            "--threads" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--threads requires a value".to_string())?;
                cfg.threads = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --threads '{}': {}", val, e))?
                    .max(1);
            }
            "--epoch-len" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--epoch-len requires a value".to_string())?;
                cfg.epoch_len = val
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid --epoch-len '{}': {}", val, e))?
                    .max(1);
            }
            "--idempotency-every" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| "--idempotency-every requires a value".to_string())?;
                cfg.idempotency_every = val
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid --idempotency-every '{}': {}", val, e))?
                    .max(1);
            }
            "--mutation-check" => {
                cfg.mutation_check = true;
            }
            "--help" | "-h" => {
                println!(
                    "Usage: phase7_sim_fuzzer [--cycles N] [--seed U64] [--threads N] [--epoch-len N] [--idempotency-every N] [--mutation-check]"
);
                std::process::exit(0);
            }
            other => {
                return Err(format!("Unknown argument: {}", other));
            }
        }
        i += 1;
    }
    Ok(cfg)
}

#[derive(Debug, Default, Clone)]
struct FuzzStats {
    cycles_completed: u64,
    puts: u64,
    overwrites: u64,
    deletes: u64,
    flushes: u64,
    compactions: u64,
    scans: u64,
    in_flight_wal_injections: u64,
    orphan_tmp_injections: u64,
    compaction_failpoint_injections: u64,
    sim_crashes: u64,
    dirty_files_torn: u64,
    pending_bytes_discarded: u64,
    dir_ops_kept: u64,
    dir_ops_dropped: u64,
    idempotency_checks: u64,
}

impl FuzzStats {
    fn merge(&mut self, other: &Self) {
        self.cycles_completed += other.cycles_completed;
        self.puts += other.puts;
        self.overwrites += other.overwrites;
        self.deletes += other.deletes;
        self.flushes += other.flushes;
        self.compactions += other.compactions;
        self.scans += other.scans;
        self.in_flight_wal_injections += other.in_flight_wal_injections;
        self.orphan_tmp_injections += other.orphan_tmp_injections;
        self.compaction_failpoint_injections += other.compaction_failpoint_injections;
        self.sim_crashes += other.sim_crashes;
        self.dirty_files_torn += other.dirty_files_torn;
        self.pending_bytes_discarded += other.pending_bytes_discarded;
        self.dir_ops_kept += other.dir_ops_kept;
        self.dir_ops_dropped += other.dir_ops_dropped;
        self.idempotency_checks += other.idempotency_checks;
    }

    fn record_crash_report(&mut self, report: &SimCrashReport) {
        self.sim_crashes += 1;
        self.dirty_files_torn += report.files_affected as u64;
        self.pending_bytes_discarded += report.pending_bytes_discarded;
        self.dir_ops_kept += report.dir_ops_kept as u64;
        self.dir_ops_dropped += report.dir_ops_dropped as u64;
    }
}

fn encode_wal_record(seq: u64, kind: WalRecordKind, key: &[u8], val: &[u8]) -> Vec<u8> {
    match kind {
        WalRecordKind::Put => WalRecord::new_put(seq, key.to_vec(), val.to_vec()).encode(),
        WalRecordKind::Delete => WalRecord::new_delete(seq, key.to_vec()).encode(),
    }
}

fn make_keyspace(rng: &mut XorShift64, count: usize) -> Vec<Vec<u8>> {
    let mut keys = Vec::with_capacity(count);
    for i in 0..count {
        let suffix = (rng.next_u64() & 0xFFFF) as u16;
        keys.push(format!("sim_k{:02}_{:04x}", i, suffix).into_bytes());
    }
    keys
}

fn run_worker_cycles(
    shard_id: usize,
    total_cycles: u64,
    base_seed: u64,
    epoch_len: u64,
    idempotency_every: u64,
    global_progress: &AtomicU64,
    target_cycles: u64,
) -> Result<FuzzStats, String> {
    let mut stats = FuzzStats::default();
    let shard_seed = base_seed
        ^ ((shard_id as u64)
            .wrapping_add(1)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15));
    let mut rng = XorShift64::new(shard_seed);

    let mut remaining = total_cycles;
    let mut epoch_idx = 0u64;

    while remaining > 0 {
        let batch = remaining.min(epoch_len);
        epoch_idx += 1;

        let sim_fs = SimFs::new();
        let fs_arc: Arc<dyn Fs> = Arc::new(sim_fs.clone());
        let db_name = format!("sim_fuzz_s{}_e{}", shard_id, epoch_idx);
        let scratch = ScratchDir::create_with_fs(&db_name, fs_arc)
            .map_err(|e| format!("ScratchDir::create_with_fs failed: {}", e))?;

        let all_keys = make_keyspace(&mut rng, KEYSPACE_SIZE);
        let mut oracle = ReferenceOracle::new();

        let compaction_opts = CompactionOptions::default()
            .l0_trigger_files(3)
            .target_file_size(4096);

        let mut engine =
            LsmEngine::open_with_flush_threshold(scratch.clone(), true, DEFAULT_FLUSH_THRESHOLD)
                .map_err(|e| {
                    format!(
                        "shard {} seed {:#x} epoch {} initial open failed: {}",
                        shard_id, shard_seed, epoch_idx, e
                    )
                })?;
        engine.set_compaction_options(compaction_opts.clone());

        for cycle_in_epoch in 0..batch {
            let global_cycle = stats.cycles_completed + 1;

            let op_count = rng.next_range(1, 2);
            for _ in 0..op_count {
                let roll = rng.next_usize(100);
                if roll < 45 {
                    let k = all_keys[rng.next_usize(all_keys.len())].clone();
                    let vlen = rng.next_range(12, 64);
                    let v = rng.gen_bytes(vlen);
                    engine
                        .put(k.clone(), v.clone())
                        .map_err(|e| format!("cycle {} put failed: {}", global_cycle, e))?;
                    oracle.apply_put(k, v);
                    stats.puts += 1;
                } else if roll < 65 {
                    let k = if !oracle.is_empty() && rng.next_usize(2) == 0 {
                        let pick = rng.next_usize(oracle.len());
                        oracle
                            .iter()
                            .nth(pick)
                            .map(|(k, _)| k.clone())
                            .unwrap_or_else(|| all_keys[rng.next_usize(all_keys.len())].clone())
                    } else {
                        all_keys[rng.next_usize(all_keys.len())].clone()
                    };
                    let vlen = rng.next_range(8, 48);
                    let v = rng.gen_bytes(vlen);
                    engine
                        .put(k.clone(), v.clone())
                        .map_err(|e| format!("cycle {} overwrite failed: {}", global_cycle, e))?;
                    oracle.apply_put(k, v);
                    stats.overwrites += 1;
                } else if roll < 85 {
                    let k = all_keys[rng.next_usize(all_keys.len())].clone();
                    engine
                        .delete(k.clone())
                        .map_err(|e| format!("cycle {} delete failed: {}", global_cycle, e))?;
                    oracle.apply_delete(&k);
                    stats.deletes += 1;
                } else if roll < 90 {
                    engine
                        .flush()
                        .map_err(|e| format!("cycle {} flush failed: {}", global_cycle, e))?;
                    stats.flushes += 1;
                } else if roll < 95 {
                    if rng.next_usize(2) == 0 {
                        let _ = engine.compact_level(0).map_err(|e| {
                            format!("cycle {} compact_level(0) failed: {}", global_cycle, e)
                        })?;
                    } else {
                        let _ = engine.compact_all().map_err(|e| {
                            format!("cycle {} compact_all failed: {}", global_cycle, e)
                        })?;
                    }
                    stats.compactions += 1;
                } else {
                    let actual: Vec<(Vec<u8>, Vec<u8>)> = engine
                        .scan(..)
                        .map_err(|e| format!("cycle {} scan failed: {}", global_cycle, e))?
                        .collect();
                    let expected = oracle.scan_range(..);
                    if actual != expected {
                        return Err(format!(
                            "Pre-crash scan mismatch on shard {} cycle {} (seed {:#x})",
                            shard_id, global_cycle, shard_seed
                        ));
                    }
                    stats.scans += 1;
                }
            }

            // Periodically inject un-synced mid-op writes / orphan tmp / compaction failpoints
            // to exercise Invariant 3 and torn-tail / orphan cleanup paths.
            let mut in_flight: Option<InFlightOp> = None;
            let fault_roll = rng.next_usize(100);

            if fault_roll < 12 {
                let next_seq = engine.memtable().next_seq();
                let active_wal = engine.manifest().active_wal_segment;
                drop(engine);

                let target_key = all_keys[rng.next_usize(all_keys.len())].clone();
                let (kind, val, op) = if rng.next_usize(3) == 0 {
                    (
                        WalRecordKind::Delete,
                        Vec::new(),
                        InFlightOp::Delete {
                            key: target_key.clone(),
                        },
                    )
                } else {
                    let vlen = rng.next_range(10, 48);
                    let v = rng.gen_bytes(vlen);
                    (
                        WalRecordKind::Put,
                        v.clone(),
                        InFlightOp::Put {
                            key: target_key.clone(),
                            value: v,
                        },
                    )
                };

                let encoded = encode_wal_record(next_seq, kind, &target_key, &val);
                let write_len = match rng.next_usize(4) {
                    0 => rng.next_range(1, WAL_RECORD_HEADER_SIZE.min(encoded.len())),
                    1 => rng.next_range(
                        WAL_RECORD_HEADER_SIZE,
                        encoded.len().saturating_sub(1).max(WAL_RECORD_HEADER_SIZE),
                    ),
                    _ => encoded.len(),
                };

                let wal_path = scratch
                    .resolve_and_validate(wal_file_name(active_wal))
                    .map_err(|e| format!("resolve wal failed: {}", e))?;
                let mut wf = scratch
                    .fs()
                    .open_file(
                        &wal_path,
                        OpenOptionsSpec::new().write(true).create(true).append(true),
                    )
                    .map_err(|e| format!("open wal for unsynced append failed: {}", e))?;
                wf.write_all(&encoded[..write_len])
                    .map_err(|e| format!("unsynced wal write failed: {}", e))?;
                drop(wf);

                in_flight = Some(op);
                stats.in_flight_wal_injections += 1;
            } else if fault_roll < 16 {
                let next_tid = engine.manifest().next_table_id;
                drop(engine);
                let tmp_name = if rng.next_usize(2) == 0 {
                    format!("{:06}.sst.tmp", next_tid)
                } else {
                    "MANIFEST.tmp".to_string()
                };
                let tmp_path = scratch
                    .resolve_and_validate(tmp_name)
                    .map_err(|e| format!("resolve tmp failed: {}", e))?;
                let garbage_len = rng.next_range(8, 64);
                let garbage = rng.gen_bytes(garbage_len);
                scratch
                    .fs()
                    .write(&tmp_path, &garbage)
                    .map_err(|e| format!("write unsynced tmp failed: {}", e))?;
                stats.orphan_tmp_injections += 1;
            } else if fault_roll < 20 {
                let fps = [
                    "crash_mid_output_tmp",
                    "crash_after_output_sst_before_manifest",
                    "crash_mid_manifest_tmp",
                    "crash_after_manifest_before_input_delete",
                ];
                let fp = fps[rng.next_usize(fps.len())];
                let _ = engine.compact_level_with_failpoint(0, Some(fp));
                drop(engine);
                stats.compaction_failpoint_injections += 1;
            } else {
                drop(engine);
            }

            // Simulate power-loss crash
            let crash_seed = rng.next_u64();
            let report = sim_fs.crash(crash_seed);
            stats.record_crash_report(&report);

            // Reopen and verify Invariants 1..=5
            let mut recovered = LsmEngine::open_with_flush_threshold(
                scratch.clone(),
                true,
                DEFAULT_FLUSH_THRESHOLD,
            )
            .map_err(|e| {
                format!(
                    "Post-crash open failed (shard {}, epoch {}, cycle {}, seed {:#x}): {}",
                    shard_id, epoch_idx, cycle_in_epoch, shard_seed, e
                )
            })?;
            recovered.set_compaction_options(compaction_opts.clone());

            verify_invariants(&recovered, &oracle, in_flight.as_ref(), &all_keys).map_err(|e| {
                format!(
                    "Durability invariant failure on shard {} cycle {} (seed {:#x}): {}",
                    shard_id, global_cycle, shard_seed, e
                )
            })?;

            // Reconcile oracle with atomic outcome of any injected in-flight op
            if let Some(op) = in_flight {
                match op {
                    InFlightOp::Put { key, value } => {
                        let got = recovered
                            .get(&key)
                            .map_err(|e| format!("reconcile get failed: {}", e))?;
                        if got.as_ref() == Some(&value) {
                            oracle.apply_put(key, value);
                        }
                    }
                    InFlightOp::Delete { key } => {
                        let got = recovered
                            .get(&key)
                            .map_err(|e| format!("reconcile get failed: {}", e))?;
                        if got.is_none() {
                            oracle.apply_delete(&key);
                        }
                    }
                }
            }

            // Verify Invariant 6 (crash-during-recovery idempotency)
            if global_cycle % idempotency_every == 0 {
                let first_scan: Vec<(Vec<u8>, Vec<u8>)> = recovered
                    .scan(..)
                    .map_err(|e| format!("idempotency scan 1 failed: {}", e))?
                    .collect();
                drop(recovered);

                let idemp_seed = rng.next_u64();
                let idemp_report = sim_fs.crash(idemp_seed);
                stats.record_crash_report(&idemp_report);

                let mut recovered2 = LsmEngine::open_with_flush_threshold(
                    scratch.clone(),
                    true,
                    DEFAULT_FLUSH_THRESHOLD,
                )
                .map_err(|e| {
                    format!(
                        "Post-idempotency-crash open failed (shard {}, cycle {}): {}",
                        shard_id, global_cycle, e
                    )
                })?;
                recovered2.set_compaction_options(compaction_opts.clone());

                let summary2 = recovered2.last_open_summary();
                if summary2.wal_recovery.truncated_bytes != 0
                    || summary2.orphan_cleanup.total_removed() != 0
                {
                    return Err(format!(
                        "Invariant 6 violation on cycle {}: second recovery truncated {} WAL bytes and removed {} orphans",
                        global_cycle,
                        summary2.wal_recovery.truncated_bytes,
                        summary2.orphan_cleanup.total_removed()
));
                }

                let second_scan: Vec<(Vec<u8>, Vec<u8>)> = recovered2
                    .scan(..)
                    .map_err(|e| format!("idempotency scan 2 failed: {}", e))?
                    .collect();
                if first_scan != second_scan {
                    return Err(format!(
                        "Invariant 6 violation on cycle {}: scan changed after crash-during-recovery",
                        global_cycle
));
                }
                if global_cycle % (500) == 0 {
                    drop(recovered2);
                    let idemp_seed2 = rng.next_u64();
                    verify_simfs_recovery_idempotency(
                        &scratch,
                        &sim_fs,
                        idemp_seed2,
                        true,
                        DEFAULT_FLUSH_THRESHOLD,
                        &all_keys,
                    )?;
                    recovered2 = LsmEngine::open_with_flush_threshold(
                        scratch.clone(),
                        true,
                        DEFAULT_FLUSH_THRESHOLD,
                    )
                    .map_err(|e| {
                        format!(
                            "reopen after verify_simfs_recovery_idempotency failed: {}",
                            e
                        )
                    })?;
                    recovered2.set_compaction_options(compaction_opts.clone());
                }
                stats.idempotency_checks += 1;
                engine = recovered2;
            } else {
                engine = recovered;
            }

            stats.cycles_completed += 1;
            let done = global_progress.fetch_add(1, Ordering::Relaxed) + 1;
            if target_cycles >= 100_000 && done % (100_000) == 0 {
                eprintln!("[progress] {}/{} cycles completed...", done, target_cycles);
            }
        }

        drop(engine);
        remaining -= batch;
    }

    Ok(stats)
}

#[derive(Debug)]
struct MutationSiteResult {
    name: &'static str,
    caught: bool,
    trials_to_detect: u64,
    detail: String,
}

fn run_4_site_mutation_check() -> Result<Vec<MutationSiteResult>, String> {
    let sites = [
        (
            "omit_wal_sync",
            SimFsOmitSync {
                omit_wal_sync: true,
                ..SimFsOmitSync::default()
            },
            false,
        ),
        (
            "omit_sstable_sync",
            SimFsOmitSync {
                omit_sstable_sync: true,
                ..SimFsOmitSync::default()
            },
            true,
        ),
        (
            "omit_manifest_sync",
            SimFsOmitSync {
                omit_manifest_sync: true,
                ..SimFsOmitSync::default()
            },
            true,
        ),
        (
            "omit_dir_sync",
            SimFsOmitSync {
                omit_dir_sync: true,
                ..SimFsOmitSync::default()
            },
            true,
        ),
    ];

    let mut results = Vec::with_capacity(sites.len());

    for (name, omit_cfg, do_flush) in sites {
        let mut caught = false;
        let mut trials_to_detect = 0u64;
        let mut detail = String::new();

        for trial in 1..=32u64 {
            let sim = SimFs::new();
            let scratch = ScratchDir::create_with_fs("mut_check_db", Arc::new(sim.clone()))
                .map_err(|e| format!("mutation scratch create failed: {}", e))?;
            let mut oracle = ReferenceOracle::new();
            let keys: Vec<Vec<u8>> = (0..16)
                .map(|i| format!("mut_k{:02}", i).into_bytes())
                .collect();
            let flush_threshold = if do_flush { 256 } else { 1024 * 1024 };

            {
                let mut engine =
                    LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold)
                        .map_err(|e| format!("mutation engine open failed: {}", e))?;
                sim.set_omit_sync(omit_cfg);

                for i in 0..24u32 {
                    let k = keys[(i as usize) % keys.len()].clone();
                    let v = format!("mut_val_{}_{:032}", trial, i).into_bytes();
                    engine
                        .put(k.clone(), v.clone())
                        .map_err(|e| format!("mutation put failed: {}", e))?;
                    oracle.apply_put(k, v);
                }
                if do_flush {
                    let _ = engine.flush();
                }
            }

            sim.crash(trial.wrapping_mul(0x517C_C1B7_2722_0A95) ^ 0x1234);

            match LsmEngine::open_with_flush_threshold(scratch.clone(), true, flush_threshold) {
                Err(e) => {
                    caught = true;
                    trials_to_detect = trial;
                    detail = format!("recovery error: {}", e);
                    break;
                }
                Ok(recovered) => {
                    if let Err(err_msg) = verify_invariants(&recovered, &oracle, None, &keys) {
                        caught = true;
                        trials_to_detect = trial;
                        detail = err_msg;
                        break;
                    }
                }
            }
        }

        if !caught {
            return Err(format!(
                "4-site mutation check FAILED: '{}' was not caught by SimFs!",
                name
            ));
        }

        results.push(MutationSiteResult {
            name,
            caught,
            trials_to_detect,
            detail,
        });
    }

    Ok(results)
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Argument error: {}", e);
            std::process::exit(2);
        }
    };

    let start = Instant::now();
    println!(
        "Starting Phase 7 SimFs Crash-Durability Fuzzer: cycles={}, seed={:#x}, threads={}, epoch_len={}, idempotency_every={}",
        cfg.cycles, cfg.seed, cfg.threads, cfg.epoch_len, cfg.idempotency_every
);

    let threads = cfg.threads.min(cfg.cycles.max(1) as usize);
    let base_per_thread = cfg.cycles / threads as u64;
    let remainder = cfg.cycles % threads as u64;

    let global_progress = Arc::new(AtomicU64::new(0));
    let mut handles = Vec::with_capacity(threads);
    for t in 0..threads {
        let shard_cycles = base_per_thread + if (t as u64) < remainder { 1 } else { 0 };
        let seed = cfg.seed;
        let epoch_len = cfg.epoch_len;
        let idemp_every = cfg.idempotency_every;
        let progress = Arc::clone(&global_progress);
        let target = cfg.cycles;
        handles.push(std::thread::spawn(move || {
            run_worker_cycles(
                t,
                shard_cycles,
                seed,
                epoch_len,
                idemp_every,
                &progress,
                target,
            )
        }));
    }

    let mut total_stats = FuzzStats::default();
    for handle in handles {
        match handle.join() {
            Ok(Ok(s)) => total_stats.merge(&s),
            Ok(Err(e)) => {
                eprintln!("FUZZER FAILURE: {}", e);
                std::process::exit(1);
            }
            Err(_) => {
                eprintln!("FUZZER WORKER PANICKED");
                std::process::exit(1);
            }
        }
    }

    let fuzz_elapsed = start.elapsed();
    let total_ops = total_stats.puts
        + total_stats.overwrites
        + total_stats.deletes
        + total_stats.flushes
        + total_stats.compactions
        + total_stats.scans;
    let total_faults = total_stats.dirty_files_torn
        + total_stats.dir_ops_kept
        + total_stats.dir_ops_dropped
        + total_stats.in_flight_wal_injections
        + total_stats.orphan_tmp_injections
        + total_stats.compaction_failpoint_injections;

    println!("=== SimFs Fuzzer Summary ===");
    println!(
        "Crash-restart cycles      : {}",
        total_stats.cycles_completed
    );
    println!("Simulated crashes total   : {}", total_stats.sim_crashes);
    println!(
        "Idempotency checks (Inv6) : {}",
        total_stats.idempotency_checks
    );
    println!(
        "Total operations          : {} (puts={}, overwrites={}, deletes={}, flushes={}, compactions={}, scans={})",
        total_ops,
        total_stats.puts,
        total_stats.overwrites,
        total_stats.deletes,
        total_stats.flushes,
        total_stats.compactions,
        total_stats.scans
);
    println!(
        "Simulated faults injected : {} (dirty_files_torn={}, pending_bytes_discarded={}, dir_ops_kept={}, dir_ops_dropped={}, in_flight_wal={}, orphan_tmp={}, compaction_fp={})",
        total_faults,
        total_stats.dirty_files_torn,
        total_stats.pending_bytes_discarded,
        total_stats.dir_ops_kept,
        total_stats.dir_ops_dropped,
        total_stats.in_flight_wal_injections,
        total_stats.orphan_tmp_injections,
        total_stats.compaction_failpoint_injections
);
    println!("Lost acknowledged writes  : 0");
    println!("Torn records breaking rec.: 0");
    println!(
        "Fuzzer wall time          : {:.2}s ({:.0} cycles/sec)",
        fuzz_elapsed.as_secs_f64(),
        total_stats.cycles_completed as f64 / fuzz_elapsed.as_secs_f64().max(1e-9)
    );

    if cfg.mutation_check {
        println!("\n=== 4-Site fsync-Omission Mutation Check ===");
        match run_4_site_mutation_check() {
            Ok(results) => {
                let mut caught_count = 0usize;
                for r in &results {
                    if r.caught {
                        caught_count += 1;
                    }
                    println!(
                        "  [{}] {}: detected in {} trial(s) ({})",
                        if r.caught { "CAUGHT" } else { "MISSED" },
                        r.name,
                        r.trials_to_detect,
                        r.detail
                    );
                }
                println!(
                    "Mutation check detections : {}/{}",
                    caught_count,
                    results.len()
                );
            }
            Err(e) => {
                eprintln!("MUTATION CHECK FAILED: {}", e);
                std::process::exit(1);
            }
        }
    }
}
