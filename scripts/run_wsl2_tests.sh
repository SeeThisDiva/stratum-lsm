#!/usr/bin/env bash
# ==============================================================================
# scripts/run_wsl2_tests.sh
# Verification runner for stratum-lsm under Linux WSL2 ext4 environment.
#
# Contract Mandate (the durability specification & ORIGINAL_REQUEST.md R3):
# - Target OS: Linux (develop in WSL2 on ext4 filesystem, NEVER under /mnt/c).
# - Fsync semantics, atomic file rename, and directory fsync require native ext4.
# ==============================================================================

set -euo pipefail

echo "========================================================================"
echo "stratum-lsm: Running WSL2 ext4 Environment Verification"
echo "========================================================================"

CURRENT_DIR="$(pwd)"

# 1. Prohibit DrvFS / Windows mount points (/mnt/c, /mnt/d, etc.)
if [[ "${CURRENT_DIR}" =~ ^/mnt/ ]]; then
    echo "ERROR: the durability specification strictly forbids running under /mnt/." >&2
    echo "       DrvFS does not support ext4 fsync barriers or POSIX directory fsync." >&2
    echo "       Please copy the repository into native Linux ext4 (e.g. ~/stratum-lsm) and rerun." >&2
    exit 1
fi

# 2. Check filesystem type if stat / df is available
if command -v stat >/dev/null 2>&1; then
    FS_TYPE="$(stat -f -c %T . 2>/dev/null || true)"
    if [ -n "${FS_TYPE}" ]; then
        echo "Detected filesystem type: ${FS_TYPE}"
        if [[ "${FS_TYPE}" == "9p" || "${FS_TYPE}" == "drvfs" ]]; then
            echo "ERROR: Filesystem is ${FS_TYPE}, not ext4! Execution aborted." >&2
            exit 1
        fi
    fi
fi

# 3. Verify cargo and rustc presence
if ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: cargo command not found in PATH." >&2
    exit 1
fi

echo "Rust toolchain:"
rustc --version
cargo --version

echo "========================================================================"
echo "Executing test suite: cargo test --verbose"
echo "========================================================================"

cargo test --verbose

echo "========================================================================"
echo "All tests completed cleanly on Linux ext4."
echo "========================================================================"
