//! Child-process LSM-tree workload generator and recovery runner for the Phase 7 Process-Kill Fuzzer.
//!
//! Operates strictly inside a verified `ScratchDir` (`.lsm-scratch` sentinel required).
//! Communicates mutations to the parent harness over `stdout` using a strict post-`Ok(())` IPC pipe protocol:
//! - Before calling `put` / `delete`: emits `BEGIN <op_id> PUT <hex_key> <hex_val>\n` or `BEGIN <op_id> DEL <hex_key>\n` and flushes.
//! - Only AFTER `put` / `delete` returns `Ok(())`: emits `ACK <op_id> PUT <hex_key> <hex_val>\n` or `ACK <op_id> DEL <hex_key>\n` and flushes.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::io::{self, Write};
use std::path::PathBuf;
use std::process;

use stratum_lsm::{hex_encode, CompactionOptions, LsmEngine, ScratchDir, XorShift64};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WorkerMode {
    Workload,
    Recovery,
}

#[derive(Debug, Clone)]
struct WorkerConfig {
    scratch_path: PathBuf,
    mode: WorkerMode,
    seed: u64,
    ops: usize,
    flush_threshold: usize,
    l0_trigger: usize,
    key_space: usize,
    sync_mode: bool,
}

fn parse_args() -> Result<WorkerConfig, String> {
    let mut args = std::env::args().skip(1);
    let mut scratch_path: Option<PathBuf> = None;
    let mut mode = WorkerMode::Workload;
    let mut seed: u64 = 1;
    let mut ops: usize = 0;
    let mut flush_threshold: usize = 1024;
    let mut l0_trigger: usize = 2;
    let mut key_space: usize = 48;
    let mut sync_mode = true;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--scratch" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--scratch requires a path".to_string())?;
                scratch_path = Some(PathBuf::from(val));
            }
            "--mode" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--mode requires workload|recovery".to_string())?;
                mode = match val.as_str() {
                    "workload" => WorkerMode::Workload,
                    "recovery" => WorkerMode::Recovery,
                    other => return Err(format!("Unsupported --mode '{}'", other)),
                };
            }
            "--recover-only" => {
                mode = WorkerMode::Recovery;
            }
            "--seed" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--seed requires a u64".to_string())?;
                seed = val
                    .parse::<u64>()
                    .map_err(|e| format!("Invalid --seed '{}': {}", val, e))?;
            }
            "--ops" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--ops requires a usize".to_string())?;
                ops = val
                    .parse::<usize>()
                    .map_err(|e| format!("Invalid --ops '{}': {}", val, e))?;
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
            "--sync-mode" => {
                let val = args
                    .next()
                    .ok_or_else(|| "--sync-mode requires true|false".to_string())?;
                sync_mode = val
                    .parse::<bool>()
                    .map_err(|e| format!("Invalid --sync-mode '{}': {}", val, e))?;
            }
            other => {
                return Err(format!("Unknown argument '{}'", other));
            }
        }
    }

    let scratch_path =
        scratch_path.ok_or_else(|| "Missing required --scratch <path> argument".to_string())?;

    Ok(WorkerConfig {
        scratch_path,
        mode,
        seed,
        ops,
        flush_threshold,
        l0_trigger,
        key_space,
        sync_mode,
    })
}

fn verify_worker_scan_sorted(engine: &LsmEngine) -> Result<(), String> {
    let iter = engine
        .scan(..)
        .map_err(|e| format!("worker scan failed: {}", e))?;
    let mut prev: Option<Vec<u8>> = None;
    for (k, v) in iter {
        if let Some(ref p) = prev {
            if *p >= k {
                return Err(format!(
                    "worker scan not strictly sorted: {:?} >= {:?}",
                    p, k
                ));
            }
        }
        let point = engine
            .get(&k)
            .map_err(|e| format!("worker point get failed: {}", e))?;
        if point.as_ref() != Some(&v) {
            return Err(format!(
                "worker scan/get mismatch for key {:?}: scan={:?}, get={:?}",
                k, v, point
            ));
        }
        prev = Some(k);
    }
    Ok(())
}

fn run_worker(cfg: &WorkerConfig) -> Result<(), String> {
    let scratch = ScratchDir::open(&cfg.scratch_path)
        .map_err(|e| format!("ScratchDir::open failed: {}", e))?;
    let mut engine = LsmEngine::open_with_flush_threshold(
        scratch,
        cfg.sync_mode,
        cfg.flush_threshold,
    )
    .map_err(|e| format!("LsmEngine::open failed: {}", e))?;

    engine.set_compaction_options(
        CompactionOptions::default()
            .l0_trigger_files(cfg.l0_trigger)
            .target_file_size((cfg.flush_threshold as u64 * 2).max(512)),
    );

    let stdout = io::stdout();
    let mut out = stdout.lock();

    if cfg.mode == WorkerMode::Recovery {
        verify_worker_scan_sorted(&engine)?;
        writeln!(out, "RECOVERED").map_err(|e| format!("stdout write failed: {}", e))?;
        out.flush()
            .map_err(|e| format!("stdout flush failed: {}", e))?;
        return Ok(());
    }

    let mut rng = XorShift64::new(cfg.seed);
    let mut op_id: u64 = 0;

    loop {
        if cfg.ops > 0 && (op_id as usize) >= cfg.ops {
            break;
        }
        op_id += 1;

        let roll = rng.next_usize(100);
        if roll < 65 {
            // Put / overwrite
            let key_idx = rng.next_usize(cfg.key_space);
            let key = format!("k_{:04}", key_idx).into_bytes();
            let val_len = rng.next_range(24, 192);
            let value = rng.gen_bytes(val_len);
            let hex_k = hex_encode(&key);
            let hex_v = hex_encode(&value);

            writeln!(out, "BEGIN {} PUT {} {}", op_id, hex_k, hex_v)
                .map_err(|e| format!("stdout write BEGIN PUT failed: {}", e))?;
            out.flush()
                .map_err(|e| format!("stdout flush BEGIN PUT failed: {}", e))?;

            engine
                .put(key, value)
                .map_err(|e| format!("engine.put failed: {}", e))?;

            // Strictly AFTER engine.put returns Ok(())
            writeln!(out, "ACK {} PUT {} {}", op_id, hex_k, hex_v)
                .map_err(|e| format!("stdout write ACK PUT failed: {}", e))?;
            out.flush()
                .map_err(|e| format!("stdout flush ACK PUT failed: {}", e))?;
        } else if roll < 90 {
            // Delete
            let key_idx = rng.next_usize(cfg.key_space);
            let key = format!("k_{:04}", key_idx).into_bytes();
            let hex_k = hex_encode(&key);

            writeln!(out, "BEGIN {} DEL {}", op_id, hex_k)
                .map_err(|e| format!("stdout write BEGIN DEL failed: {}", e))?;
            out.flush()
                .map_err(|e| format!("stdout flush BEGIN DEL failed: {}", e))?;

            engine
                .delete(key)
                .map_err(|e| format!("engine.delete failed: {}", e))?;

            // Strictly AFTER engine.delete returns Ok(())
            writeln!(out, "ACK {} DEL {}", op_id, hex_k)
                .map_err(|e| format!("stdout write ACK DEL failed: {}", e))?;
            out.flush()
                .map_err(|e| format!("stdout flush ACK DEL failed: {}", e))?;
        } else if roll < 95 {
            // Explicit flush
            let _ = engine
                .flush()
                .map_err(|e| format!("engine.flush failed: {}", e))?;
        } else {
            // Explicit compaction + scan sanity check
            if !engine.memtable().is_empty() {
                let _ = engine
                    .flush()
                    .map_err(|e| format!("engine.flush before compact failed: {}", e))?;
            }
            let l0_len = engine.manifest().levels.first().map_or(0, |l| l.len());
            if l0_len >= cfg.l0_trigger {
                let _ = engine
                    .compact_all()
                    .map_err(|e| format!("engine.compact_all failed: {}", e))?;
            } else if l0_len >= 1 && rng.next_usize(2) == 0 {
                let _ = engine
                    .compact_level(0)
                    .map_err(|e| format!("engine.compact_level(0) failed: {}", e))?;
            } else {
                engine
                    .trigger_compaction()
                    .map_err(|e| format!("engine.trigger_compaction failed: {}", e))?;
                engine
                    .wait_for_compaction()
                    .map_err(|e| format!("engine.wait_for_compaction failed: {}", e))?;
            }
            verify_worker_scan_sorted(&engine)?;
        }

        if op_id.is_multiple_of(8) {
            let l0_len = engine.manifest().levels.first().map_or(0, |l| l.len());
            if l0_len >= cfg.l0_trigger {
                let _ = engine
                    .compact_all()
                    .map_err(|e| format!("periodic engine.compact_all failed: {}", e))?;
            }
        }

        if op_id.is_multiple_of(12) {
            verify_worker_scan_sorted(&engine)?;
        }
    }

    Ok(())
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lsm_fuzz_worker argument error: {}", e);
            process::exit(2);
        }
    };

    if let Err(e) = run_worker(&cfg) {
        eprintln!("lsm_fuzz_worker runtime error: {}", e);
        process::exit(1);
    }
}
