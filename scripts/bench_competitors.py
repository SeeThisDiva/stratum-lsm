#!/usr/bin/env python3
"""Phase 8 Head-to-Head Competitor Benchmark Runner (RocksDB & LMDB).

Uses the exact same XorShift64 seed (0x5EED_BEEF_2026_0008), 16-byte keys,
256-byte values, and workload shapes as `src/bin/phase8_bench.rs`, enforcing
`.lsm-scratch` sentinel safety for all temporary benchmark directories.
"""

from __future__ import annotations

import argparse
import gc
import json
import os
import platform
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import lmdb
import rocksdict

BENCH_SEED = 0x5EED_BEEF_2026_0008
VALUE_LEN = 256
SENTINEL_NAME = ".lsm-scratch"


class XorShift64:
    """Deterministic 64-bit Xorshift PRNG matching `src/oracle.rs`."""

    def __init__(self, seed: int) -> None:
        self.state = 0x9E3779B97F4A7C15 if seed == 0 else (seed & 0xFFFFFFFFFFFFFFFF)

    def next_u64(self) -> int:
        x = self.state
        x = (x ^ (x << 13)) & 0xFFFFFFFFFFFFFFFF
        x = (x ^ (x >> 7)) & 0xFFFFFFFFFFFFFFFF
        x = (x ^ (x << 17)) & 0xFFFFFFFFFFFFFFFF
        self.state = x
        return x

    def next_usize(self, bound: int) -> int:
        return 0 if bound == 0 else (self.next_u64() % bound)


def format_key(idx: int) -> bytes:
    return f"user_key_{idx:07d}".encode("ascii")


def make_value(rng: XorShift64, length: int = VALUE_LEN) -> bytes:
    out = bytearray()
    word_idx = 0
    prefix = b"stratum_lsm_payload_"
    while len(out) < length:
        take = min(length - len(out), 8)
        if word_idx < 16:
            offset = (word_idx * 8) % len(prefix)
            chunk = prefix[offset:]
            out.extend(chunk[: min(take, len(chunk))])
        else:
            out.extend(rng.next_u64().to_bytes(8, "little")[:take])
        word_idx += 1
    return bytes(out)


def compute_latency_stats(nanos: list[int]) -> dict[str, float | int]:
    if not nanos:
        return {
            "sample_count": 0,
            "avg_us": 0.0,
            "p50_us": 0.0,
            "p90_us": 0.0,
            "p99_us": 0.0,
            "p999_us": 0.0,
            "max_us": 0.0,
        }
    nanos.sort()
    n = len(nanos)
    avg_us = (sum(nanos) / n) / 1_000.0

    def pct(num: int, den: int) -> float:
        idx = ((n - 1) * num) // den
        return nanos[idx] / 1_000.0

    return {
        "sample_count": n,
        "avg_us": avg_us,
        "p50_us": pct(50, 100),
        "p90_us": pct(90, 100),
        "p99_us": pct(99, 100),
        "p999_us": pct(999, 1000),
        "max_us": nanos[-1] / 1_000.0,
    }


def create_scratch(tag: str) -> Path:
    root = Path(tempfile.gettempdir()) / f"stratum_phase8_comp_{tag}_{os.getpid()}"
    if root.exists():
        if not (root / SENTINEL_NAME).is_file():
            raise RuntimeError(f"Refusing to remove non-scratch dir: {root}")
        shutil.rmtree(root, ignore_errors=False)
    root.mkdir(parents=True, exist_ok=True)
    (root / SENTINEL_NAME).write_text("stratum-lsm-phase8-competitor-scratch\n", encoding="utf-8")
    return root


def cleanup_scratch(root: Path) -> None:
    if not (root / SENTINEL_NAME).is_file():
        raise RuntimeError(f"Refusing to delete dir without {SENTINEL_NAME}: {root}")
    gc.collect()
    shutil.rmtree(root)


def dir_footprint_bytes(root: Path) -> int:
    total = 0
    for path in root.rglob("*"):
        if path.is_file() and path.name != SENTINEL_NAME:
            total += path.stat().st_size
    return total


def lmdb_logical_footprint(env: lmdb.Environment, root: Path) -> tuple[int, int, int, int]:
    """Return (allocated_bytes_via_pgno, active_page_bytes, physical_dir_bytes, last_pgno).

    On Windows, LMDB materializes the full `map_size` up front rather than as a
    sparse file (unlike Linux ext4). `(last_pgno + 1) * page_size` is the true
    B+Tree page footprint LMDB uses on sparse POSIX filesystems and for `saf`.
    """
    stat = env.stat()
    info = env.info()
    psize = stat["psize"]
    last_pgno = info["last_pgno"]
    active_pages = stat["branch_pages"] + stat["leaf_pages"] + stat["overflow_pages"]
    lock_file = root / "db" / "lock.mdb"
    lock_size = lock_file.stat().st_size if lock_file.is_file() else 0
    allocated_bytes = (last_pgno + 1) * psize + lock_size
    active_bytes = active_pages * psize + lock_size
    physical_bytes = dir_footprint_bytes(root)
    return allocated_bytes, active_bytes, physical_bytes, last_pgno


def make_result(
    name: str,
    ops: int,
    elapsed: float,
    nanos: list[int],
    footprint: int,
    logical_written: int,
    live_logical: int,
    waf: float | None = None,
    extra_note: str = "",
) -> dict[str, Any]:
    lat = compute_latency_stats(nanos)
    saf = footprint / max(1, live_logical)
    ops_per_sec = ops / max(elapsed, 1e-9)
    mib_per_sec = (logical_written / (1024.0 * 1024.0)) / max(elapsed, 1e-9)
    row = {
        "name": name,
        "ops": ops,
        "elapsed_secs": elapsed,
        "ops_per_sec": ops_per_sec,
        "mib_per_sec": mib_per_sec,
        **lat,
        "footprint_bytes": footprint,
        "logical_bytes_written": logical_written,
        "live_logical_bytes": live_logical,
        "waf": waf if waf is not None else 0.0,
        "saf": saf,
        "extra_note": extra_note,
    }
    print(
        f"{name:<32} | {ops:>8} ops | {elapsed:>7.3f} s | {ops_per_sec:>10.1f} ops/s | "
        f"{mib_per_sec:>6.2f} MiB/s | p50={lat['p50_us']:>8.1f}us p99={lat['p99_us']:>8.1f}us "
        f"p99.9={lat['p999_us']:>9.1f}us max={lat['max_us']:>9.1f}us | SAF={saf:.2f}x | {extra_note}"
    )
    return row


def rocksdb_options(write_buf_bytes: int, compress: bool = False) -> rocksdict.Options:
    opts = rocksdict.Options(raw_mode=True)
    opts.create_if_missing(True)
    opts.set_write_buffer_size(write_buf_bytes)
    opts.set_compression_type(
        rocksdict.DBCompressionType.lz4() if compress else rocksdict.DBCompressionType.none()
    )
    bbto = rocksdict.BlockBasedOptions()
    bbto.set_bloom_filter(10.0, False)
    opts.set_block_based_table_factory(bbto)
    return opts


def bench_rocksdb(quick: bool) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    sync_ops = 50 if quick else 2_000
    buf_ops = 400 if quick else 20_000
    read_keys = 400 if quick else 20_000
    read_queries = 200 if quick else 10_000
    scan_queries = 40 if quick else 1_000
    quiescent_ops = 150 if quick else 2_000
    storm_ops = 400 if quick else 25_000
    read_probes = 200 if quick else 5_000
    l0_batches = 6 if quick else 20
    amp_keys = 200 if quick else 5_000

    # 1. Sync random puts (WriteOptions.sync = True)
    rng = XorShift64(BENCH_SEED)
    key_space = max(10_000, sync_ops * 5)
    pairs = []
    uniq = set()
    for _ in range(sync_ops):
        idx = rng.next_usize(key_space)
        uniq.add(idx)
        pairs.append((format_key(idx), make_value(rng)))

    root = create_scratch("rocks_sync")
    opts = rocksdb_options(4 * 1024 * 1024)
    db = rocksdict.Rdict(str(root / "db"), options=opts)
    wo = rocksdict.WriteOptions()
    wo.sync = True
    db.set_write_options(wo)

    lats: list[int] = []
    t0 = time.perf_counter_ns()
    for k, v in pairs:
        s = time.perf_counter_ns()
        db.put(k, v)
        lats.append(time.perf_counter_ns() - s)
    elapsed = (time.perf_counter_ns() - t0) / 1e9
    db.close()
    del db
    footprint = dir_footprint_bytes(root)
    cleanup_scratch(root)
    results.append(
        make_result(
            "rocksdb_sync",
            sync_ops,
            elapsed,
            lats,
            footprint,
            sync_ops * (16 + VALUE_LEN),
            len(uniq) * (16 + VALUE_LEN),
            extra_note="WriteOptions.sync=True no_comp",
        )
    )

    # 2a & 2b. Buffered sequential and random writes (WriteOptions.sync = False + final flush_wal(True))
    for seq in (True, False):
        rng = XorShift64(BENCH_SEED ^ 0x1111)
        pairs = []
        uniq = set()
        for i in range(buf_ops):
            idx = i if seq else rng.next_usize(buf_ops)
            uniq.add(idx)
            pairs.append((format_key(idx), make_value(rng)))
        tag = "seq" if seq else "rand"
        root = create_scratch(f"rocks_buf_{tag}")
        db = rocksdict.Rdict(str(root / "db"), options=rocksdb_options(4 * 1024 * 1024))
        wo = rocksdict.WriteOptions()
        wo.sync = False
        db.set_write_options(wo)
        lats = []
        t0 = time.perf_counter_ns()
        for k, v in pairs:
            s = time.perf_counter_ns()
            db.put(k, v)
            lats.append(time.perf_counter_ns() - s)
        db.flush_wal(True)
        elapsed = (time.perf_counter_ns() - t0) / 1e9
        db.close()
        del db
        footprint = dir_footprint_bytes(root)
        cleanup_scratch(root)
        results.append(
            make_result(
                f"rocksdb_buf_{tag}",
                buf_ops,
                elapsed,
                lats,
                footprint,
                buf_ops * (16 + VALUE_LEN),
                len(uniq) * (16 + VALUE_LEN),
                extra_note="buffered+flush_wal(True)",
            )
        )

    # 3. Reads & 100-key range scans
    rng = XorShift64(BENCH_SEED ^ 0x2222)
    root = create_scratch("rocks_read_scan")
    opts = rocksdb_options(512 * 1024)
    opts.set_level_zero_file_num_compaction_trigger(4)
    opts.set_max_bytes_for_level_base(2 * 1024 * 1024)
    db = rocksdict.Rdict(str(root / "db"), options=opts)
    for i in range(read_keys):
        db.put(format_key(i * 2), make_value(rng))
    db.flush(True)
    db.compact_range(None, None)

    hit_keys = [format_key(rng.next_usize(read_keys) * 2) for _ in range(read_queries)]
    miss_keys = [format_key(rng.next_usize(max(1, read_keys - 1)) * 2 + 1) for _ in range(read_queries)]
    span = min(100, max(1, read_keys))
    max_start = max(0, read_keys - span)
    scan_ranges = []
    for _ in range(scan_queries):
        s_idx = 0 if max_start == 0 else rng.next_usize(max_start)
        scan_ranges.append((format_key(s_idx * 2), format_key((s_idx + span) * 2)))

    hit_lats = []
    t0 = time.perf_counter_ns()
    for k in hit_keys:
        s = time.perf_counter_ns()
        v = db.get(k)
        hit_lats.append(time.perf_counter_ns() - s)
        if v is None:
            raise RuntimeError("RocksDB missing key")
    hit_elapsed = (time.perf_counter_ns() - t0) / 1e9

    miss_lats = []
    t0 = time.perf_counter_ns()
    for k in miss_keys:
        s = time.perf_counter_ns()
        v = db.get(k)
        miss_lats.append(time.perf_counter_ns() - s)
        if v is not None:
            raise RuntimeError("RocksDB unexpected hit")
    miss_elapsed = (time.perf_counter_ns() - t0) / 1e9

    scan_lats = []
    scanned_keys = 0
    t0 = time.perf_counter_ns()
    it = db.iter()
    for sk, ek in scan_ranges:
        s = time.perf_counter_ns()
        it.seek(sk)
        cnt = 0
        while it.valid() and it.key() < ek:
            _ = it.value()
            cnt += 1
            it.next()
        scan_lats.append(time.perf_counter_ns() - s)
        scanned_keys += cnt
    scan_elapsed = (time.perf_counter_ns() - t0) / 1e9
    del it
    db.close()
    del db
    footprint = dir_footprint_bytes(root)
    cleanup_scratch(root)

    live_bytes = read_keys * (16 + VALUE_LEN)
    results.append(
        make_result(
            "rocksdb_get_hit",
            read_queries,
            hit_elapsed,
            hit_lats,
            footprint,
            read_queries * (16 + VALUE_LEN),
            live_bytes,
            extra_note="compacted_bloom_10bpk",
        )
    )
    results.append(
        make_result(
            "rocksdb_get_miss_bloom",
            read_queries,
            miss_elapsed,
            miss_lats,
            footprint,
            read_queries * 16,
            live_bytes,
            extra_note="missing_keys_in_range",
        )
    )
    results.append(
        make_result(
            "rocksdb_scan_100",
            scan_queries,
            scan_elapsed,
            scan_lats,
            footprint,
            scanned_keys * (16 + VALUE_LEN),
            live_bytes,
            extra_note=f"keys_scanned={scanned_keys}",
        )
    )

    # 4. Compaction tail latency (quiescent vs active compaction)
    rng = XorShift64(BENCH_SEED ^ 0x3333)
    # 4a-quiescent
    q_pairs = [(format_key(rng.next_usize(quiescent_ops)), make_value(rng)) for _ in range(quiescent_ops)]
    root = create_scratch("rocks_w_quiet")
    db = rocksdict.Rdict(str(root / "db"), options=rocksdb_options(16 * 1024 * 1024))
    lats = []
    t0 = time.perf_counter_ns()
    for k, v in q_pairs:
        s = time.perf_counter_ns()
        db.put(k, v)
        lats.append(time.perf_counter_ns() - s)
    elapsed = (time.perf_counter_ns() - t0) / 1e9
    db.close()
    del db
    footprint = dir_footprint_bytes(root)
    cleanup_scratch(root)
    results.append(
        make_result(
            "rocksdb_write_quiescent",
            quiescent_ops,
            elapsed,
            lats,
            footprint,
            quiescent_ops * (16 + VALUE_LEN),
            quiescent_ops * (16 + VALUE_LEN),
            extra_note="16MiB_memtable",
        )
    )

    # 4a-active
    key_space = max(200, storm_ops // 5)
    s_pairs = [(format_key(rng.next_usize(key_space)), make_value(rng)) for _ in range(storm_ops)]
    root = create_scratch("rocks_w_storm")
    opts = rocksdb_options(128 * 1024)
    opts.set_level_zero_file_num_compaction_trigger(4)
    opts.set_max_bytes_for_level_base(512 * 1024)
    db = rocksdict.Rdict(str(root / "db"), options=opts)
    lats = []
    t0 = time.perf_counter_ns()
    for k, v in s_pairs:
        s = time.perf_counter_ns()
        db.put(k, v)
        lats.append(time.perf_counter_ns() - s)
    db.flush(True)
    elapsed = (time.perf_counter_ns() - t0) / 1e9
    db.close()
    del db
    footprint = dir_footprint_bytes(root)
    cleanup_scratch(root)
    results.append(
        make_result(
            "rocksdb_write_during_compaction",
            storm_ops,
            elapsed,
            lats,
            footprint,
            storm_ops * (16 + VALUE_LEN),
            key_space * (16 + VALUE_LEN),
            extra_note="128KiB_memtable_auto_compact",
        )
    )

    # 4b: Read latency during concurrent manual compaction vs quiescent
    keys_per_batch = 40 if read_probes <= 300 else 400
    total_keys = l0_batches * keys_per_batch
    root = create_scratch("rocks_r_storm")
    opts = rocksdb_options(16 * 1024 * 1024)
    opts.set_disable_auto_compactions(True)
    db = rocksdict.Rdict(str(root / "db"), options=opts)
    for b in range(l0_batches):
        for j in range(keys_per_batch):
            db.put(format_key(j * l0_batches + b), make_value(rng))
        db.flush(True)
    query_keys = [format_key(rng.next_usize(total_keys)) for _ in range(read_probes)]

    t_cmp = threading.Thread(target=lambda: db.compact_range(None, None))
    t_cmp.start()
    active_lats = []
    t0 = time.perf_counter_ns()
    for k in query_keys:
        s = time.perf_counter_ns()
        _ = db.get(k)
        active_lats.append(time.perf_counter_ns() - s)
    active_elapsed = (time.perf_counter_ns() - t0) / 1e9
    t_cmp.join()

    quiet_lats = []
    t0 = time.perf_counter_ns()
    for k in query_keys:
        s = time.perf_counter_ns()
        _ = db.get(k)
        quiet_lats.append(time.perf_counter_ns() - s)
    quiet_elapsed = (time.perf_counter_ns() - t0) / 1e9
    db.close()
    del db
    footprint = dir_footprint_bytes(root)
    cleanup_scratch(root)
    results.append(
        make_result(
            "rocksdb_read_during_compaction",
            read_probes,
            active_elapsed,
            active_lats,
            footprint,
            read_probes * (16 + VALUE_LEN),
            total_keys * (16 + VALUE_LEN),
            extra_note="concurrent_compact_range",
        )
    )
    results.append(
        make_result(
            "rocksdb_read_quiescent",
            read_probes,
            quiet_elapsed,
            quiet_lats,
            footprint,
            read_probes * (16 + VALUE_LEN),
            total_keys * (16 + VALUE_LEN),
            extra_note="post_compaction",
        )
    )

    # 5. Space Amplification (uncompressed & LZ4) before & after compact_range
    for compress in (False, True):
        rng = XorShift64(BENCH_SEED ^ 0x4444)
        cname = "lz4" if compress else "none"
        root = create_scratch(f"rocks_amp_{cname}")
        opts = rocksdb_options(256 * 1024, compress=compress)
        opts.set_disable_auto_compactions(True)
        db = rocksdict.Rdict(str(root / "db"), options=opts)
        t0 = time.perf_counter_ns()
        for _round in range(5):
            for i in range(amp_keys):
                db.put(format_key(i), make_value(rng))
        del_cnt = amp_keys // 5
        for i in range(del_cnt):
            db.delete(format_key(i))
        db.flush(True)
        db.flush_wal(True)
        pre_elapsed = (time.perf_counter_ns() - t0) / 1e9
        footprint_pre = dir_footprint_bytes(root)

        t_c = time.perf_counter_ns()
        db.compact_range(None, None)
        db.flush(True)
        cmp_elapsed = (time.perf_counter_ns() - t_c) / 1e9
        db.close()
        del db
        footprint_post = dir_footprint_bytes(root)
        cleanup_scratch(root)

        total_ops = amp_keys * 5 + del_cnt
        total_logical = amp_keys * 5 * (16 + VALUE_LEN) + del_cnt * 16
        live_logical = (amp_keys - del_cnt) * (16 + VALUE_LEN)
        results.append(
            make_result(
                f"rocksdb_amp_pre_{cname}",
                total_ops,
                pre_elapsed,
                [],
                footprint_pre,
                total_logical,
                live_logical,
                extra_note=f"comp={cname} pre_compact",
            )
        )
        results.append(
            make_result(
                f"rocksdb_amp_post_{cname}",
                total_ops,
                pre_elapsed + cmp_elapsed,
                [],
                footprint_post,
                total_logical,
                live_logical,
                extra_note=f"comp={cname} post_compact",
            )
        )

    return results


def bench_lmdb(quick: bool) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    sync_ops = 50 if quick else 2_000
    buf_ops = 400 if quick else 20_000
    read_keys = 400 if quick else 20_000
    read_queries = 200 if quick else 10_000
    scan_queries = 40 if quick else 1_000
    amp_keys = 200 if quick else 5_000
    map_size = 512 * 1024 * 1024

    # 1. LMDB Sync random writes (sync=True, metasync=True, 1 op/txn)
    rng = XorShift64(BENCH_SEED)
    key_space = max(10_000, sync_ops * 5)
    pairs = []
    uniq = set()
    for _ in range(sync_ops):
        idx = rng.next_usize(key_space)
        uniq.add(idx)
        pairs.append((format_key(idx), make_value(rng)))

    root = create_scratch("lmdb_sync")
    env = lmdb.open(str(root / "db"), map_size=map_size, sync=True, metasync=True)
    lats: list[int] = []
    t0 = time.perf_counter_ns()
    for k, v in pairs:
        s = time.perf_counter_ns()
        with env.begin(write=True) as txn:
            txn.put(k, v)
        lats.append(time.perf_counter_ns() - s)
    elapsed = (time.perf_counter_ns() - t0) / 1e9
    alloc_b, active_b, phys_b, _pg = lmdb_logical_footprint(env, root)
    env.close()
    cleanup_scratch(root)
    results.append(
        make_result(
            "lmdb_sync",
            sync_ops,
            elapsed,
            lats,
            alloc_b,
            sync_ops * (16 + VALUE_LEN),
            len(uniq) * (16 + VALUE_LEN),
            extra_note=f"sync=True 1op/txn active={active_b} phys={phys_b}",
        )
    )

    # 2a & 2b: LMDB No-Sync writes (1 op/txn for API parity + batched single-txn reference)
    for seq in (True, False):
        rng = XorShift64(BENCH_SEED ^ 0x1111)
        pairs = []
        uniq = set()
        for i in range(buf_ops):
            idx = i if seq else rng.next_usize(buf_ops)
            uniq.add(idx)
            pairs.append((format_key(idx), make_value(rng)))
        tag = "seq" if seq else "rand"

        root = create_scratch(f"lmdb_nosync_{tag}")
        env = lmdb.open(str(root / "db"), map_size=map_size, sync=False, metasync=False)
        lats = []
        t0 = time.perf_counter_ns()
        for k, v in pairs:
            s = time.perf_counter_ns()
            with env.begin(write=True) as txn:
                txn.put(k, v)
            lats.append(time.perf_counter_ns() - s)
        env.sync(True)
        elapsed = (time.perf_counter_ns() - t0) / 1e9
        alloc_b, active_b, _phys_b, _pg = lmdb_logical_footprint(env, root)
        env.close()
        cleanup_scratch(root)
        results.append(
            make_result(
                f"lmdb_buf_{tag}_per_op_txn",
                buf_ops,
                elapsed,
                lats,
                alloc_b,
                buf_ops * (16 + VALUE_LEN),
                len(uniq) * (16 + VALUE_LEN),
                extra_note=f"sync=False 1op/txn + final env.sync active={active_b}",
            )
        )

    # Single batched write transaction reference (LMDB ideal batch write path)
    rng = XorShift64(BENCH_SEED ^ 0x1111)
    pairs = [(format_key(rng.next_usize(buf_ops)), make_value(rng)) for _ in range(buf_ops)]
    root = create_scratch("lmdb_buf_batched")
    env = lmdb.open(str(root / "db"), map_size=map_size, sync=False, metasync=False)
    t0 = time.perf_counter_ns()
    with env.begin(write=True) as txn:
        for k, v in pairs:
            txn.put(k, v)
    env.sync(True)
    elapsed = (time.perf_counter_ns() - t0) / 1e9
    alloc_b, active_b, _phys_b, _pg = lmdb_logical_footprint(env, root)
    env.close()
    cleanup_scratch(root)
    results.append(
        make_result(
            "lmdb_buf_rand_single_txn",
            buf_ops,
            elapsed,
            [],
            alloc_b,
            buf_ops * (16 + VALUE_LEN),
            buf_ops * (16 + VALUE_LEN),
            extra_note=f"1_batch_write_txn + env.sync active={active_b}",
        )
    )

    # 3. LMDB Point Hits, Point Misses, and 100-key Range Scans (B+Tree mmap)
    rng = XorShift64(BENCH_SEED ^ 0x2222)
    root = create_scratch("lmdb_read_scan")
    env = lmdb.open(str(root / "db"), map_size=map_size, sync=False, metasync=False)
    with env.begin(write=True) as txn:
        for i in range(read_keys):
            txn.put(format_key(i * 2), make_value(rng))
    env.sync(True)

    hit_keys = [format_key(rng.next_usize(read_keys) * 2) for _ in range(read_queries)]
    miss_keys = [format_key(rng.next_usize(max(1, read_keys - 1)) * 2 + 1) for _ in range(read_queries)]
    span = min(100, max(1, read_keys))
    max_start = max(0, read_keys - span)
    scan_ranges = []
    for _ in range(scan_queries):
        s_idx = 0 if max_start == 0 else rng.next_usize(max_start)
        scan_ranges.append((format_key(s_idx * 2), format_key((s_idx + span) * 2)))

    hit_lats = []
    t0 = time.perf_counter_ns()
    for k in hit_keys:
        s = time.perf_counter_ns()
        with env.begin() as txn:
            v = txn.get(k)
        hit_lats.append(time.perf_counter_ns() - s)
        if v is None:
            raise RuntimeError("LMDB missing key")
    hit_elapsed = (time.perf_counter_ns() - t0) / 1e9

    miss_lats = []
    t0 = time.perf_counter_ns()
    for k in miss_keys:
        s = time.perf_counter_ns()
        with env.begin() as txn:
            v = txn.get(k)
        miss_lats.append(time.perf_counter_ns() - s)
        if v is not None:
            raise RuntimeError("LMDB unexpected hit")
    miss_elapsed = (time.perf_counter_ns() - t0) / 1e9

    scan_lats = []
    scanned_keys = 0
    t0 = time.perf_counter_ns()
    for sk, ek in scan_ranges:
        s = time.perf_counter_ns()
        cnt = 0
        with env.begin() as txn:
            cur = txn.cursor()
            if cur.set_range(sk):
                for ck, _cv in cur:
                    if ck >= ek:
                        break
                    cnt += 1
        scan_lats.append(time.perf_counter_ns() - s)
        scanned_keys += cnt
    scan_elapsed = (time.perf_counter_ns() - t0) / 1e9
    alloc_b, _active_b, _phys_b, _pg = lmdb_logical_footprint(env, root)
    env.close()
    cleanup_scratch(root)

    live_bytes = read_keys * (16 + VALUE_LEN)
    results.append(
        make_result(
            "lmdb_get_hit",
            read_queries,
            hit_elapsed,
            hit_lats,
            alloc_b,
            read_queries * (16 + VALUE_LEN),
            live_bytes,
            extra_note="mmap_btree_isolated_read_txn",
        )
    )
    results.append(
        make_result(
            "lmdb_get_miss",
            read_queries,
            miss_elapsed,
            miss_lats,
            alloc_b,
            read_queries * 16,
            live_bytes,
            extra_note="mmap_btree_isolated_read_txn",
        )
    )
    results.append(
        make_result(
            "lmdb_scan_100",
            scan_queries,
            scan_elapsed,
            scan_lats,
            alloc_b,
            scanned_keys * (16 + VALUE_LEN),
            live_bytes,
            extra_note=f"keys_scanned={scanned_keys}",
        )
    )

    # 5. LMDB Space Amplification (CoW B+Tree over 5 overwrite rounds + 20% deletes)
    rng = XorShift64(BENCH_SEED ^ 0x4444)
    root = create_scratch("lmdb_amp")
    env = lmdb.open(str(root / "db"), map_size=map_size, sync=False, metasync=False)
    t0 = time.perf_counter_ns()
    for _round in range(5):
        with env.begin(write=True) as txn:
            for i in range(amp_keys):
                txn.put(format_key(i), make_value(rng))
    del_cnt = amp_keys // 5
    with env.begin(write=True) as txn:
        for i in range(del_cnt):
            txn.delete(format_key(i))
    env.sync(True)
    elapsed = (time.perf_counter_ns() - t0) / 1e9
    alloc_b, active_b, phys_b, last_pgno = lmdb_logical_footprint(env, root)
    env.close()
    cleanup_scratch(root)

    total_ops = amp_keys * 5 + del_cnt
    total_logical = amp_keys * 5 * (16 + VALUE_LEN) + del_cnt * 16
    live_logical = (amp_keys - del_cnt) * (16 + VALUE_LEN)
    results.append(
        make_result(
            "lmdb_amp_cow_btree",
            total_ops,
            elapsed,
            [],
            alloc_b,
            total_logical,
            live_logical,
            extra_note=f"pgno_alloc={alloc_b} active_pages={active_b} win_prealloc={phys_b} last_pgno={last_pgno}",
        )
    )

    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Phase 8 Competitor Benchmark Suite (RocksDB & LMDB)")
    parser.add_argument("--quick", action="store_true", help="Run fast smoke benchmark counts")
    parser.add_argument("--json", type=str, default=None, help="Optional JSON output path")
    args = parser.parse_args()

    print(
        f"=== Phase 8 Competitor Benchmark Suite (RocksDB {rocksdict.__version__ if hasattr(rocksdict, '__version__') else 'rocksdict'} & "
        f"LMDB {lmdb.version()}, OS={platform.system()} {platform.release()}, mode={'quick' if args.quick else 'full'}) ==="
    )
    all_results: list[dict[str, Any]] = []
    all_results.extend(bench_rocksdb(args.quick))
    all_results.extend(bench_lmdb(args.quick))

    if args.json:
        payload = {
            "os": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": sys.version,
            "lmdb_version": ".".join(map(str, lmdb.version())),
            "results": all_results,
        }
        Path(args.json).write_text(json.dumps(payload, indent=2), encoding="utf-8")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
