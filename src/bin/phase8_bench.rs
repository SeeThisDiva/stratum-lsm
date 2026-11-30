//! Phase 8 Benchmark Suite  for `stratum-lsm`.
//!
//! Measures Sync (`SyncAll` & `SyncData` with fsync barrier verified `fsync` counts),
//! Buffered (`None`), point reads (hits & Bloom-filtered misses), 100-key range scans,
//! quiescent vs. active-compaction tail latencies (`p50`/`p90`/`p99`/`p99.9`),
//! and Space/Write Amplification (`SAF`/`WAF`), using strictly the Rust standard library.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::env;
use std::fs;
use std::ops::Bound;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use stratum_lsm::{
    CompactionOptions, CountingFs, IoTelemetrySnapshot, LsmEngine, ScratchDir, WalSyncPolicy,
    XorShift64,
};

const BENCH_SEED: u64 = 0x5EED_BEEF_2026_0008;
const VALUE_LEN: usize = 256;

#[derive(Debug, Clone)]
struct CliConfig {
    quick: bool,
    json_path: Option<PathBuf>,
}

fn parse_args() -> Result<CliConfig, String> {
    let mut args = env::args().skip(1);
    let mut quick = false;
    let mut json_path: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--quick" => quick = true,
            "--json" => {
                let p = args
                    .next()
                    .ok_or_else(|| "--json requires an output path".to_string())?;
                json_path = Some(PathBuf::from(p));
            }
            "--help" | "-h" => {
                println!(
                    "Usage: phase8_bench [--quick] [--json <output.json>]\n\
                     Runs the Phase 8 stratum-lsm benchmark suite inside .lsm-scratch sandboxes."
                );
                std::process::exit(0);
            }
            other => return Err(format!("Unknown argument: {}", other)),
        }
    }

    Ok(CliConfig { quick, json_path })
}

#[derive(Debug, Clone)]
struct LatencyStats {
    sample_count: usize,
    avg_us: f64,
    p50_us: f64,
    p90_us: f64,
    p99_us: f64,
    p999_us: f64,
    max_us: f64,
}

fn compute_latency_stats(mut nanos: Vec<u128>) -> LatencyStats {
    if nanos.is_empty() {
        return LatencyStats {
            sample_count: 0,
            avg_us: 0.0,
            p50_us: 0.0,
            p90_us: 0.0,
            p99_us: 0.0,
            p999_us: 0.0,
            max_us: 0.0,
        };
    }
    nanos.sort_unstable();
    let n = nanos.len();
    let sum: u128 = nanos.iter().sum();
    let avg_us = (sum as f64) / (n as f64) / 1_000.0;
    let pct = |num: usize, den: usize| -> f64 {
        let idx = ((n - 1).saturating_mul(num)) / den;
        (nanos[idx] as f64) / 1_000.0
    };
    LatencyStats {
        sample_count: n,
        avg_us,
        p50_us: pct(50, 100),
        p90_us: pct(90, 100),
        p99_us: pct(99, 100),
        p999_us: pct(999, 1000),
        max_us: (*nanos.last().unwrap() as f64) / 1_000.0,
    }
}

#[derive(Debug, Clone)]
struct WorkloadResult {
    name: String,
    ops: usize,
    elapsed_secs: f64,
    ops_per_sec: f64,
    mib_per_sec: f64,
    latencies: LatencyStats,
    io: IoTelemetrySnapshot,
    footprint_bytes: u64,
    logical_bytes_written: u64,
    live_logical_bytes: u64,
    waf: f64,
    saf: f64,
    extra_note: String,
}

impl WorkloadResult {
    fn print_summary(&self) {
        println!(
            "{:<30} | {:>8} ops | {:>7.3} s | {:>10.1} ops/s | {:>6.2} MiB/s | \
             p50={:>8.1}us p90={:>8.1}us p99={:>8.1}us p99.9={:>9.1}us max={:>9.1}us | \
             WAF={:.2}x SAF={:.2}x | sync_all={} sync_data={} {}",
            self.name,
            self.ops,
            self.elapsed_secs,
            self.ops_per_sec,
            self.mib_per_sec,
            self.latencies.p50_us,
            self.latencies.p90_us,
            self.latencies.p99_us,
            self.latencies.p999_us,
            self.latencies.max_us,
            self.waf,
            self.saf,
            self.io.sync_all_calls,
            self.io.sync_data_calls,
            self.extra_note,
        );
    }

    fn to_json(&self) -> String {
        format!(
            concat!(
                "    {{\n",
                "      \"name\": \"{}\",\n",
                "      \"ops\": {},\n",
                "      \"sample_count\": {},\n",
                "      \"elapsed_secs\": {:.6},\n",
                "      \"ops_per_sec\": {:.2},\n",
                "      \"mib_per_sec\": {:.3},\n",
                "      \"avg_us\": {:.2},\n",
                "      \"p50_us\": {:.2},\n",
                "      \"p90_us\": {:.2},\n",
                "      \"p99_us\": {:.2},\n",
                "      \"p999_us\": {:.2},\n",
                "      \"max_us\": {:.2},\n",
                "      \"bytes_written\": {},\n",
                "      \"bytes_read\": {},\n",
                "      \"sync_all_calls\": {},\n",
                "      \"sync_data_calls\": {},\n",
                "      \"sync_dir_calls\": {},\n",
                "      \"files_opened\": {},\n",
                "      \"footprint_bytes\": {},\n",
                "      \"logical_bytes_written\": {},\n",
                "      \"live_logical_bytes\": {},\n",
                "      \"waf\": {:.4},\n",
                "      \"saf\": {:.4},\n",
                "      \"extra_note\": \"{}\"\n",
                "    }}"
            ),
            json_escape(&self.name),
            self.ops,
            self.latencies.sample_count,
            self.elapsed_secs,
            self.ops_per_sec,
            self.mib_per_sec,
            self.latencies.avg_us,
            self.latencies.p50_us,
            self.latencies.p90_us,
            self.latencies.p99_us,
            self.latencies.p999_us,
            self.latencies.max_us,
            self.io.bytes_written,
            self.io.bytes_read,
            self.io.sync_all_calls,
            self.io.sync_data_calls,
            self.io.sync_dir_calls,
            self.io.files_opened,
            self.footprint_bytes,
            self.logical_bytes_written,
            self.live_logical_bytes,
            self.waf,
            self.saf,
            json_escape(&self.extra_note),
        )
    }
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

fn format_key(idx: usize) -> Vec<u8> {
    format!("user_key_{:07}", idx).into_bytes()
}

fn make_value(rng: &mut XorShift64, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut word_idx = 0usize;
    while out.len() < len {
        let take = (len - out.len()).min(8);
        if word_idx < 16 {
            let b = b"stratum_lsm_payload_";
            let chunk = &b[(word_idx * 8) % b.len()..];
            let slice = &chunk[..take.min(chunk.len())];
            out.extend_from_slice(slice);
        } else {
            let chunk = rng.next_u64().to_le_bytes();
            out.extend_from_slice(&chunk[..take]);
        }
        word_idx += 1;
    }
    out
}

fn new_scratch_with_counting(tag: &str) -> Result<(PathBuf, ScratchDir, Arc<CountingFs>), String> {
    let mut dir = env::temp_dir();
    dir.push(format!("stratum_phase8_{}_{}", tag, std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let counting = CountingFs::new_real();
    let scratch = ScratchDir::create_with_fs(&dir, counting.clone())
        .map_err(|e| format!("ScratchDir::create_with_fs({:?}) failed: {}", dir, e))?;
    Ok((dir, scratch, counting))
}

fn cleanup_scratch(dir: &Path, scratch: &ScratchDir) {
    if scratch.verify_sentinel().is_ok() {
        let _ = fs::remove_dir_all(dir);
    }
}

fn run_sync_write_bench(
    name: &str,
    tag: &str,
    policy: WalSyncPolicy,
    ops: usize,
) -> Result<WorkloadResult, String> {
    let (dir, scratch, counting) = new_scratch_with_counting(tag)?;
    let mut rng = XorShift64::new(BENCH_SEED);
    let key_space = (ops * 5).max(10_000);
    let mut pairs = Vec::with_capacity(ops);
    let mut unique_keys = std::collections::HashSet::new();

    for _ in 0..ops {
        let k_idx = rng.next_usize(key_space);
        let k = format_key(k_idx);
        let v = make_value(&mut rng, VALUE_LEN);
        unique_keys.insert(k_idx);
        pairs.push((k, v));
    }

    let mut engine = LsmEngine::open_with_sync_policy(scratch.clone(), policy, 4 * 1024 * 1024)
        .map_err(|e| format!("open failed: {}", e))?;
    counting.reset();

    let mut lats = Vec::with_capacity(ops);
    let start = Instant::now();
    for (k, v) in &pairs {
        let t0 = Instant::now();
        engine
            .put(k.clone(), v.clone())
            .map_err(|e| format!("put failed: {}", e))?;
        lats.push(t0.elapsed().as_nanos());
    }
    let elapsed = start.elapsed().as_secs_f64();

    let io = counting.snapshot();
    match policy {
        WalSyncPolicy::SyncAll => {
            if io.sync_all_calls < ops as u64 {
                return Err(format!(
                    "fsync barrier violation in {}: sync_all_calls ({}) < ops ({})",
                    name, io.sync_all_calls, ops
                ));
            }
        }
        WalSyncPolicy::SyncData => {
            if io.sync_data_calls < ops as u64 {
                return Err(format!(
                    "fsync barrier violation in {}: sync_data_calls ({}) < ops ({})",
                    name, io.sync_data_calls, ops
                ));
            }
        }
        WalSyncPolicy::None => {}
    }

    let footprint = engine
        .disk_footprint_bytes()
        .map_err(|e| format!("footprint failed: {}", e))?;
    drop(engine);
    cleanup_scratch(&dir, &scratch);

    let logical_bytes = (ops * (16 + VALUE_LEN)) as u64;
    let live_logical = (unique_keys.len() * (16 + VALUE_LEN)) as u64;
    let stats = compute_latency_stats(lats);
    Ok(WorkloadResult {
        name: name.to_string(),
        ops,
        elapsed_secs: elapsed,
        ops_per_sec: ops as f64 / elapsed.max(1e-9),
        mib_per_sec: (logical_bytes as f64 / (1024.0 * 1024.0)) / elapsed.max(1e-9),
        latencies: stats,
        io,
        footprint_bytes: footprint,
        logical_bytes_written: logical_bytes,
        live_logical_bytes: live_logical,
        waf: io.bytes_written as f64 / logical_bytes as f64,
        saf: footprint as f64 / live_logical as f64,
        extra_note: format!("policy={:?}", policy),
    })
}

fn run_buffered_write_bench(
    name: &str,
    tag: &str,
    sequential: bool,
    ops: usize,
) -> Result<WorkloadResult, String> {
    let (dir, scratch, counting) = new_scratch_with_counting(tag)?;
    let mut rng = XorShift64::new(BENCH_SEED ^ 0x1111);
    let mut pairs = Vec::with_capacity(ops);
    let mut unique_keys = std::collections::HashSet::new();

    for i in 0..ops {
        let k_idx = if sequential { i } else { rng.next_usize(ops) };
        unique_keys.insert(k_idx);
        pairs.push((format_key(k_idx), make_value(&mut rng, VALUE_LEN)));
    }

    let mut engine =
        LsmEngine::open_with_sync_policy(scratch.clone(), WalSyncPolicy::None, 4 * 1024 * 1024)
            .map_err(|e| format!("open failed: {}", e))?;
    counting.reset();

    let mut lats = Vec::with_capacity(ops);
    let start = Instant::now();
    for (k, v) in &pairs {
        let t0 = Instant::now();
        engine
            .put(k.clone(), v.clone())
            .map_err(|e| format!("put failed: {}", e))?;
        lats.push(t0.elapsed().as_nanos());
    }
    engine
        .sync_wal()
        .map_err(|e| format!("sync_wal failed: {}", e))?;
    let elapsed = start.elapsed().as_secs_f64();

    let io = counting.snapshot();
    let footprint = engine
        .disk_footprint_bytes()
        .map_err(|e| format!("footprint failed: {}", e))?;
    drop(engine);
    cleanup_scratch(&dir, &scratch);

    let logical_bytes = (ops * (16 + VALUE_LEN)) as u64;
    let live_logical = (unique_keys.len() * (16 + VALUE_LEN)) as u64;
    let stats = compute_latency_stats(lats);
    Ok(WorkloadResult {
        name: name.to_string(),
        ops,
        elapsed_secs: elapsed,
        ops_per_sec: ops as f64 / elapsed.max(1e-9),
        mib_per_sec: (logical_bytes as f64 / (1024.0 * 1024.0)) / elapsed.max(1e-9),
        latencies: stats,
        io,
        footprint_bytes: footprint,
        logical_bytes_written: logical_bytes,
        live_logical_bytes: live_logical,
        waf: io.bytes_written as f64 / logical_bytes as f64,
        saf: footprint as f64 / live_logical as f64,
        extra_note: "buffered+final_sync".to_string(),
    })
}

fn run_read_and_scan_suite(
    num_keys: usize,
    num_reads: usize,
    num_scans: usize,
) -> Result<Vec<WorkloadResult>, String> {
    let (dir, scratch, counting) = new_scratch_with_counting("read_scan_suite")?;
    let mut rng = XorShift64::new(BENCH_SEED ^ 0x2222);

    let mut engine =
        LsmEngine::open_with_sync_policy(scratch.clone(), WalSyncPolicy::None, 512 * 1024)
            .map_err(|e| format!("open failed: {}", e))?;
    engine.set_compaction_options(
        CompactionOptions::default()
            .l0_trigger_files(4)
            .l1_base_bytes(2 * 1024 * 1024)
            .target_file_size(512 * 1024),
    );
    engine.set_auto_compaction(true);

    // Populate with even indices `idx * 2` so odd indices `(idx * 2) + 1` fall strictly inside
    // `[min_key, max_key]` of SSTables (testing true Bloom filter rejection vs. range bounds).
    for i in 0..num_keys {
        let k = format_key(i * 2);
        let v = make_value(&mut rng, VALUE_LEN);
        engine
            .put(k, v)
            .map_err(|e| format!("populate put failed: {}", e))?;
    }
    engine.flush().map_err(|e| format!("flush failed: {}", e))?;
    engine
        .wait_for_compaction()
        .map_err(|e| format!("wait_for_compaction failed: {}", e))?;

    let mut hit_keys = Vec::with_capacity(num_reads);
    let mut miss_keys = Vec::with_capacity(num_reads);
    for _ in 0..num_reads {
        let idx = rng.next_usize(num_keys);
        hit_keys.push(format_key(idx * 2));
        let miss_idx = rng.next_usize(num_keys.saturating_sub(1).max(1));
        miss_keys.push(format_key(miss_idx * 2 + 1));
    }

    let mut scan_ranges = Vec::with_capacity(num_scans);
    let span = 100usize.min(num_keys.max(1));
    let max_start = num_keys.saturating_sub(span);
    for _ in 0..num_scans {
        let s = if max_start == 0 {
            0
        } else {
            rng.next_usize(max_start)
        };
        let e = s + span;
        scan_ranges.push((format_key(s * 2), format_key(e * 2)));
    }

    let footprint = engine
        .disk_footprint_bytes()
        .map_err(|e| format!("footprint failed: {}", e))?;
    let live_logical = (num_keys * (16 + VALUE_LEN)) as u64;

    // 3a. Warm Bloom cache once and measure positive point reads
    engine.set_bloom_enabled(true);
    engine.reset_read_stats();
    counting.reset();
    let mut hit_lats = Vec::with_capacity(num_reads);
    let t_hit = Instant::now();
    for k in &hit_keys {
        let t0 = Instant::now();
        let val = engine
            .get(k)
            .map_err(|e| format!("get hit failed: {}", e))?;
        if val.is_none() {
            return Err("Missing expected key during hit benchmark".to_string());
        }
        hit_lats.push(t0.elapsed().as_nanos());
    }
    let hit_elapsed = t_hit.elapsed().as_secs_f64();
    let hit_io = counting.snapshot();

    // 3b. Negative point reads (missing keys inside SSTable ranges)
    engine.reset_read_stats();
    counting.reset();
    let mut miss_lats = Vec::with_capacity(num_reads);
    let t_miss = Instant::now();
    for k in &miss_keys {
        let t0 = Instant::now();
        let val = engine
            .get(k)
            .map_err(|e| format!("get miss failed: {}", e))?;
        if val.is_some() {
            return Err("Unexpected value returned for missing key".to_string());
        }
        miss_lats.push(t0.elapsed().as_nanos());
    }
    let miss_elapsed = t_miss.elapsed().as_secs_f64();
    let miss_io = counting.snapshot();
    let miss_stats = engine.read_stats();

    // 3c. Short 100-key range scans
    counting.reset();
    let mut scan_lats = Vec::with_capacity(num_scans);
    let mut total_scanned_keys = 0usize;
    let t_scan = Instant::now();
    for (s, e) in &scan_ranges {
        let t0 = Instant::now();
        let iter = engine
            .scan((Bound::Included(s.as_slice()), Bound::Excluded(e.as_slice())))
            .map_err(|err| format!("scan failed: {}", err))?;
        let count = iter.count();
        scan_lats.push(t0.elapsed().as_nanos());
        total_scanned_keys += count;
    }
    let scan_elapsed = t_scan.elapsed().as_secs_f64();
    let scan_io = counting.snapshot();

    drop(engine);
    cleanup_scratch(&dir, &scratch);

    Ok(vec![
        WorkloadResult {
            name: "stratum_get_hit".to_string(),
            ops: num_reads,
            elapsed_secs: hit_elapsed,
            ops_per_sec: num_reads as f64 / hit_elapsed.max(1e-9),
            mib_per_sec: ((num_reads * (16 + VALUE_LEN)) as f64 / (1024.0 * 1024.0))
                / hit_elapsed.max(1e-9),
            latencies: compute_latency_stats(hit_lats),
            io: hit_io,
            footprint_bytes: footprint,
            logical_bytes_written: 0,
            live_logical_bytes: live_logical,
            waf: 0.0,
            saf: footprint as f64 / live_logical.max(1) as f64,
            extra_note: format!("dataset_keys={}", num_keys),
        },
        WorkloadResult {
            name: "stratum_get_miss_bloom".to_string(),
            ops: num_reads,
            elapsed_secs: miss_elapsed,
            ops_per_sec: num_reads as f64 / miss_elapsed.max(1e-9),
            mib_per_sec: ((num_reads * 16) as f64 / (1024.0 * 1024.0)) / miss_elapsed.max(1e-9),
            latencies: compute_latency_stats(miss_lats),
            io: miss_io,
            footprint_bytes: footprint,
            logical_bytes_written: 0,
            live_logical_bytes: live_logical,
            waf: 0.0,
            saf: footprint as f64 / live_logical.max(1) as f64,
            extra_note: format!(
                "fpr={:.3}% sst_opens={}",
                miss_stats.empirical_fpr() * 100.0,
                miss_stats.sstables_opened
            ),
        },
        WorkloadResult {
            name: "stratum_scan_100".to_string(),
            ops: num_scans,
            elapsed_secs: scan_elapsed,
            ops_per_sec: num_scans as f64 / scan_elapsed.max(1e-9),
            mib_per_sec: ((total_scanned_keys * (16 + VALUE_LEN)) as f64 / (1024.0 * 1024.0))
                / scan_elapsed.max(1e-9),
            latencies: compute_latency_stats(scan_lats),
            io: scan_io,
            footprint_bytes: footprint,
            logical_bytes_written: 0,
            live_logical_bytes: live_logical,
            waf: 0.0,
            saf: footprint as f64 / live_logical.max(1) as f64,
            extra_note: format!(
                "keys_scanned={} keys/s={:.1}",
                total_scanned_keys,
                total_scanned_keys as f64 / scan_elapsed.max(1e-9)
            ),
        },
    ])
}

fn run_compaction_latency_suite(
    quiescent_ops: usize,
    storm_ops: usize,
    read_probes: usize,
    l0_tables_for_read: usize,
) -> Result<Vec<WorkloadResult>, String> {
    let mut results = Vec::new();
    let mut rng = XorShift64::new(BENCH_SEED ^ 0x3333);

    // 4a-baseline: Quiescent writes (16 MiB memtable, zero flushes/compactions)
    {
        let (dir, scratch, counting) = new_scratch_with_counting("write_quiescent")?;
        let mut pairs = Vec::with_capacity(quiescent_ops);
        for _ in 0..quiescent_ops {
            pairs.push((
                format_key(rng.next_usize(quiescent_ops)),
                make_value(&mut rng, VALUE_LEN),
            ));
        }
        let mut engine = LsmEngine::open_with_sync_policy(
            scratch.clone(),
            WalSyncPolicy::None,
            16 * 1024 * 1024,
        )
        .map_err(|e| format!("open failed: {}", e))?;
        counting.reset();

        let mut lats = Vec::with_capacity(quiescent_ops);
        let t0 = Instant::now();
        for (k, v) in &pairs {
            let op_start = Instant::now();
            engine
                .put(k.clone(), v.clone())
                .map_err(|e| format!("put failed: {}", e))?;
            lats.push(op_start.elapsed().as_nanos());
        }
        let elapsed = t0.elapsed().as_secs_f64();
        let io = counting.snapshot();
        let footprint = engine.disk_footprint_bytes().unwrap_or(0);
        drop(engine);
        cleanup_scratch(&dir, &scratch);

        let logical = (quiescent_ops * (16 + VALUE_LEN)) as u64;
        results.push(WorkloadResult {
            name: "stratum_write_quiescent".to_string(),
            ops: quiescent_ops,
            elapsed_secs: elapsed,
            ops_per_sec: quiescent_ops as f64 / elapsed.max(1e-9),
            mib_per_sec: (logical as f64 / (1024.0 * 1024.0)) / elapsed.max(1e-9),
            latencies: compute_latency_stats(lats),
            io,
            footprint_bytes: footprint,
            logical_bytes_written: logical,
            live_logical_bytes: logical,
            waf: io.bytes_written as f64 / logical.max(1) as f64,
            saf: footprint as f64 / logical.max(1) as f64,
            extra_note: "no_flush_no_compaction".to_string(),
        });
    }

    // 4a-active: Write storm under active background compaction
    {
        let (dir, scratch, counting) = new_scratch_with_counting("write_under_compaction")?;
        let key_space = (storm_ops / 5).max(200);
        let mut pairs = Vec::with_capacity(storm_ops);
        for _ in 0..storm_ops {
            pairs.push((
                format_key(rng.next_usize(key_space)),
                make_value(&mut rng, VALUE_LEN),
            ));
        }

        let (flush_buf, l1_base, tgt_file) = if storm_ops <= 1000 {
            (16 * 1024, 64 * 1024, 32 * 1024)
        } else {
            (128 * 1024, 512 * 1024, 256 * 1024)
        };
        let mut engine =
            LsmEngine::open_with_sync_policy(scratch.clone(), WalSyncPolicy::None, flush_buf)
                .map_err(|e| format!("open failed: {}", e))?;
        engine.set_compaction_options(
            CompactionOptions::default()
                .l0_trigger_files(4)
                .l1_base_bytes(l1_base)
                .target_file_size(tgt_file),
        );
        engine.set_auto_compaction(true);
        counting.reset();

        let mut lats = Vec::with_capacity(storm_ops);
        let t0 = Instant::now();
        for (k, v) in &pairs {
            let op_start = Instant::now();
            engine
                .put(k.clone(), v.clone())
                .map_err(|e| format!("storm put failed: {}", e))?;
            lats.push(op_start.elapsed().as_nanos());
        }
        engine
            .wait_for_compaction()
            .map_err(|e| format!("wait failed: {}", e))?;
        let elapsed = t0.elapsed().as_secs_f64();
        let io = counting.snapshot();
        let footprint = engine.disk_footprint_bytes().unwrap_or(0);
        let levels_note = {
            let m = engine.manifest();
            format!(
                "L0={} L1={} L2={}",
                m.levels[0].len(),
                m.levels[1].len(),
                m.levels[2].len()
            )
        };
        drop(engine);
        cleanup_scratch(&dir, &scratch);

        let logical = (storm_ops * (16 + VALUE_LEN)) as u64;
        let live_logical = (key_space * (16 + VALUE_LEN)) as u64;
        results.push(WorkloadResult {
            name: "stratum_write_during_compaction".to_string(),
            ops: storm_ops,
            elapsed_secs: elapsed,
            ops_per_sec: storm_ops as f64 / elapsed.max(1e-9),
            mib_per_sec: (logical as f64 / (1024.0 * 1024.0)) / elapsed.max(1e-9),
            latencies: compute_latency_stats(lats),
            io,
            footprint_bytes: footprint,
            logical_bytes_written: logical,
            live_logical_bytes: live_logical,
            waf: io.bytes_written as f64 / logical.max(1) as f64,
            saf: footprint as f64 / live_logical.max(1) as f64,
            extra_note: levels_note,
        });
    }

    // 4b: Concurrent point reads DURING active background compaction vs. QUIESCENT
    {
        let (dir, scratch, counting) = new_scratch_with_counting("read_under_compaction")?;
        let mut engine = LsmEngine::open_with_sync_policy(
            scratch.clone(),
            WalSyncPolicy::None,
            16 * 1024 * 1024,
        )
        .map_err(|e| format!("open failed: {}", e))?;
        engine.set_compaction_options(
            CompactionOptions::default()
                .l0_trigger_files(4)
                .l1_base_bytes(512 * 1024)
                .target_file_size(256 * 1024),
        );

        let keys_per_batch = if read_probes <= 300 { 40 } else { 400 };
        let total_keys = l0_tables_for_read * keys_per_batch;
        for b in 0..l0_tables_for_read {
            for j in 0..keys_per_batch {
                let idx = j * l0_tables_for_read + b;
                engine
                    .put(format_key(idx), make_value(&mut rng, VALUE_LEN))
                    .map_err(|e| format!("put failed: {}", e))?;
            }
            engine.flush().map_err(|e| format!("flush failed: {}", e))?;
        }

        let mut query_keys = Vec::with_capacity(read_probes);
        for _ in 0..read_probes {
            query_keys.push(format_key(rng.next_usize(total_keys)));
        }

        let engine = Arc::new(engine);
        engine.set_auto_compaction(true);
        counting.reset();
        engine
            .trigger_compaction()
            .map_err(|e| format!("trigger failed: {}", e))?;

        let mut active_lats = Vec::with_capacity(read_probes);
        let mut overlapped_reads = 0usize;
        let t_active = Instant::now();
        for k in &query_keys {
            let active_now = engine.compaction_in_progress();
            let t0 = Instant::now();
            let _ = engine.get(k).map_err(|e| format!("get failed: {}", e))?;
            active_lats.push(t0.elapsed().as_nanos());
            if active_now {
                overlapped_reads += 1;
            }
        }
        let active_elapsed = t_active.elapsed().as_secs_f64();
        let active_io = counting.snapshot();

        engine
            .wait_for_compaction()
            .map_err(|e| format!("wait failed: {}", e))?;

        counting.reset();
        let mut quiet_lats = Vec::with_capacity(read_probes);
        let t_quiet = Instant::now();
        for k in &query_keys {
            let t0 = Instant::now();
            let _ = engine.get(k).map_err(|e| format!("get failed: {}", e))?;
            quiet_lats.push(t0.elapsed().as_nanos());
        }
        let quiet_elapsed = t_quiet.elapsed().as_secs_f64();
        let quiet_io = counting.snapshot();
        let footprint = engine.disk_footprint_bytes().unwrap_or(0);
        let live_logical = (total_keys * (16 + VALUE_LEN)) as u64;

        drop(engine);
        cleanup_scratch(&dir, &scratch);

        results.push(WorkloadResult {
            name: "stratum_read_during_compaction".to_string(),
            ops: read_probes,
            elapsed_secs: active_elapsed,
            ops_per_sec: read_probes as f64 / active_elapsed.max(1e-9),
            mib_per_sec: ((read_probes * (16 + VALUE_LEN)) as f64 / (1024.0 * 1024.0))
                / active_elapsed.max(1e-9),
            latencies: compute_latency_stats(active_lats),
            io: active_io,
            footprint_bytes: footprint,
            logical_bytes_written: 0,
            live_logical_bytes: live_logical,
            waf: 0.0,
            saf: footprint as f64 / live_logical.max(1) as f64,
            extra_note: format!(
                "concurrent_with_compaction overlap={}/{}",
                overlapped_reads, read_probes
            ),
        });

        results.push(WorkloadResult {
            name: "stratum_read_quiescent".to_string(),
            ops: read_probes,
            elapsed_secs: quiet_elapsed,
            ops_per_sec: read_probes as f64 / quiet_elapsed.max(1e-9),
            mib_per_sec: ((read_probes * (16 + VALUE_LEN)) as f64 / (1024.0 * 1024.0))
                / quiet_elapsed.max(1e-9),
            latencies: compute_latency_stats(quiet_lats),
            io: quiet_io,
            footprint_bytes: footprint,
            logical_bytes_written: 0,
            live_logical_bytes: live_logical,
            waf: 0.0,
            saf: footprint as f64 / live_logical.max(1) as f64,
            extra_note: "post_compaction_quiescent".to_string(),
        });
    }

    Ok(results)
}

fn run_amplification_lifecycle(num_keys: usize) -> Result<Vec<WorkloadResult>, String> {
    let (dir, scratch, counting) = new_scratch_with_counting("amplification")?;
    let mut rng = XorShift64::new(BENCH_SEED ^ 0x4444);

    let mut engine =
        LsmEngine::open_with_sync_policy(scratch.clone(), WalSyncPolicy::None, 256 * 1024)
            .map_err(|e| format!("open failed: {}", e))?;
    engine.set_compaction_options(
        CompactionOptions::default()
            .l0_trigger_files(4)
            .l1_base_bytes(512 * 1024)
            .target_file_size(256 * 1024),
    );
    engine.set_auto_compaction(false);
    counting.reset();

    let t0 = Instant::now();
    // 1 initial insert + 4 overwrite passes = 5 versions per key
    for _round in 0..5 {
        for i in 0..num_keys {
            engine
                .put(format_key(i), make_value(&mut rng, VALUE_LEN))
                .map_err(|e| format!("put failed: {}", e))?;
        }
    }
    let delete_count = num_keys / 5;
    for i in 0..delete_count {
        engine
            .delete(format_key(i))
            .map_err(|e| format!("delete failed: {}", e))?;
    }
    engine.flush().map_err(|e| format!("flush failed: {}", e))?;
    engine
        .sync_wal()
        .map_err(|e| format!("sync_wal failed: {}", e))?;
    let write_elapsed = t0.elapsed().as_secs_f64();

    let total_ops = num_keys * 5 + delete_count;
    let total_user_logical = ((num_keys * 5 * (16 + VALUE_LEN)) + (delete_count * 16)) as u64;
    let live_keys = num_keys - delete_count;
    let live_logical = (live_keys * (16 + VALUE_LEN)) as u64;

    let io_pre = counting.snapshot();
    let footprint_pre = engine
        .disk_footprint_bytes()
        .map_err(|e| format!("footprint_pre failed: {}", e))?;

    let t_cmp = Instant::now();
    let summaries = engine
        .compact_all()
        .map_err(|e| format!("compact_all failed: {}", e))?;
    let cmp_elapsed = t_cmp.elapsed().as_secs_f64();

    let io_post = counting.snapshot();
    let footprint_post = engine
        .disk_footprint_bytes()
        .map_err(|e| format!("footprint_post failed: {}", e))?;

    drop(engine);
    cleanup_scratch(&dir, &scratch);

    Ok(vec![
        WorkloadResult {
            name: "stratum_amp_pre_compaction".to_string(),
            ops: total_ops,
            elapsed_secs: write_elapsed,
            ops_per_sec: total_ops as f64 / write_elapsed.max(1e-9),
            mib_per_sec: (total_user_logical as f64 / (1024.0 * 1024.0)) / write_elapsed.max(1e-9),
            latencies: LatencyStats {
                sample_count: 1,
                avg_us: Duration::from_secs_f64(write_elapsed).as_micros() as f64,
                p50_us: 0.0,
                p90_us: 0.0,
                p99_us: 0.0,
                p999_us: 0.0,
                max_us: 0.0,
            },
            io: io_pre,
            footprint_bytes: footprint_pre,
            logical_bytes_written: total_user_logical,
            live_logical_bytes: live_logical,
            waf: io_pre.bytes_written as f64 / total_user_logical.max(1) as f64,
            saf: footprint_pre as f64 / live_logical.max(1) as f64,
            extra_note: format!("live_keys={} before_compact", live_keys),
        },
        WorkloadResult {
            name: "stratum_amp_post_compaction".to_string(),
            ops: total_ops,
            elapsed_secs: write_elapsed + cmp_elapsed,
            ops_per_sec: total_ops as f64 / (write_elapsed + cmp_elapsed).max(1e-9),
            mib_per_sec: (total_user_logical as f64 / (1024.0 * 1024.0))
                / (write_elapsed + cmp_elapsed).max(1e-9),
            latencies: LatencyStats {
                sample_count: 1,
                avg_us: Duration::from_secs_f64(cmp_elapsed).as_micros() as f64,
                p50_us: 0.0,
                p90_us: 0.0,
                p99_us: 0.0,
                p999_us: 0.0,
                max_us: 0.0,
            },
            io: io_post,
            footprint_bytes: footprint_post,
            logical_bytes_written: total_user_logical,
            live_logical_bytes: live_logical,
            waf: io_post.bytes_written as f64 / total_user_logical.max(1) as f64,
            saf: footprint_post as f64 / live_logical.max(1) as f64,
            extra_note: format!("compactions={} after_compact", summaries.len()),
        },
    ])
}

fn main() {
    let cfg = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(2);
        }
    };

    let sync_ops = if cfg.quick { 50 } else { 2_000 };
    let buf_ops = if cfg.quick { 400 } else { 20_000 };
    let read_dataset_keys = if cfg.quick { 400 } else { 20_000 };
    let read_queries = if cfg.quick { 200 } else { 10_000 };
    let scan_queries = if cfg.quick { 40 } else { 1_000 };
    let quiescent_ops = if cfg.quick { 150 } else { 2_000 };
    let storm_ops = if cfg.quick { 400 } else { 25_000 };
    let read_probes = if cfg.quick { 200 } else { 5_000 };
    let l0_tables = if cfg.quick { 6 } else { 20 };
    let amp_keys = if cfg.quick { 200 } else { 5_000 };

    println!(
        "=== Phase 8 Native Benchmark Suite (stratum-lsm, mode={}) ===",
        if cfg.quick { "quick" } else { "full" }
    );

    let mut all_results: Vec<WorkloadResult> = Vec::new();
    let steps = vec![
        run_sync_write_bench(
            "stratum_sync_all",
            "sync_all",
            WalSyncPolicy::SyncAll,
            sync_ops,
        ),
        run_sync_write_bench(
            "stratum_sync_data",
            "sync_data",
            WalSyncPolicy::SyncData,
            sync_ops,
        ),
        run_buffered_write_bench("stratum_buf_seq", "buf_seq", true, buf_ops),
        run_buffered_write_bench("stratum_buf_rand", "buf_rand", false, buf_ops),
    ];

    for item in steps {
        match item {
            Ok(r) => {
                r.print_summary();
                all_results.push(r);
            }
            Err(e) => {
                eprintln!("Benchmark failed: {}", e);
                std::process::exit(1);
            }
        }
    }

    match run_read_and_scan_suite(read_dataset_keys, read_queries, scan_queries) {
        Ok(vec) => {
            for r in vec {
                r.print_summary();
                all_results.push(r);
            }
        }
        Err(e) => {
            eprintln!("Read/scan benchmark failed: {}", e);
            std::process::exit(1);
        }
    }

    match run_compaction_latency_suite(quiescent_ops, storm_ops, read_probes, l0_tables) {
        Ok(vec) => {
            for r in vec {
                r.print_summary();
                all_results.push(r);
            }
        }
        Err(e) => {
            eprintln!("Compaction latency benchmark failed: {}", e);
            std::process::exit(1);
        }
    }

    match run_amplification_lifecycle(amp_keys) {
        Ok(vec) => {
            for r in vec {
                r.print_summary();
                all_results.push(r);
            }
        }
        Err(e) => {
            eprintln!("Amplification benchmark failed: {}", e);
            std::process::exit(1);
        }
    }

    if let Some(ref json_path) = cfg.json_path {
        let mut json = String::from("{\n  \"engine\": \"stratum-lsm\",\n  \"os\": \"");
        json.push_str(env::consts::OS);
        json.push_str("\",\n  \"arch\": \"");
        json.push_str(env::consts::ARCH);
        json.push_str("\",\n  \"results\": [\n");
        for (i, r) in all_results.iter().enumerate() {
            json.push_str(&r.to_json());
            if i + 1 < all_results.len() {
                json.push(',');
            }
            json.push('\n');
        }
        json.push_str("  ]\n}\n");
        if let Err(e) = fs::write(json_path, json) {
            eprintln!("Failed to write JSON output {:?}: {}", json_path, e);
            std::process::exit(1);
        }
    }
}
