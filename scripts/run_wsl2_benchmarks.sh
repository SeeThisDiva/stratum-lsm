#!/usr/bin/env bash
# ==============================================================================
# scripts/run_wsl2_benchmarks.sh
# Phase 8 Benchmark Runner for stratum-lsm vs RocksDB & LMDB on Linux WSL2 ext4.
#
# Enforces the durability specification & §9:
# - Must execute on native Linux ext4 (never /mnt/c or drvfs/9p).
# - Installs Python competitor packages only into a temporary /tmp venv.
# ==============================================================================

set -euo pipefail

echo "========================================================================"
echo "stratum-lsm Phase 8: Linux ext4 Benchmark Suite (stratum-lsm vs RocksDB & LMDB)"
echo "========================================================================"

CURRENT_DIR="$(pwd)"
if [[ "${CURRENT_DIR}" =~ ^/mnt/ ]]; then
    echo "ERROR: the durability specification forbids running under /mnt/. Copy to ext4 (e.g. ~/stratum-lsm)." >&2
    exit 1
fi

if command -v stat >/dev/null 2>&1; then
    FS_TYPE="$(stat -f -c %T . 2>/dev/null || true)"
    if [[ "${FS_TYPE}" == "9p" || "${FS_TYPE}" == "drvfs" ]]; then
        echo "ERROR: Filesystem is ${FS_TYPE}, not ext4! Execution aborted." >&2
        exit 1
    fi
    echo "Filesystem type: ${FS_TYPE:-unknown}"
fi

OUT_DIR="${TMPDIR:-/tmp}/stratum_phase8_results_$$"
VENV_DIR="${TMPDIR:-/tmp}/stratum_phase8_venv_$$"
mkdir -p "${OUT_DIR}"

cleanup() {
    rm -rf "${VENV_DIR}"
}
trap cleanup EXIT

echo "[1/3] Building and running stratum-lsm native release benchmark (phase8_bench)..."
cargo run --release --bin phase8_bench -- --json "${OUT_DIR}/phase8_sss.json"

if command -v python3 >/dev/null 2>&1; then
    echo "[2/3] Setting up isolated temp venv for RocksDB (rocksdict) & LMDB..."
    python3 -m venv "${VENV_DIR}"
    "${VENV_DIR}/bin/pip" install --quiet lmdb rocksdict
    echo "[3/3] Running head-to-head competitor benchmarks..."
    "${VENV_DIR}/bin/python" scripts/bench_competitors.py --json "${OUT_DIR}/phase8_competitors.json"
    echo "JSON reports saved under: ${OUT_DIR}"
else
    echo "python3 not found; skipped competitor benchmark."
fi
