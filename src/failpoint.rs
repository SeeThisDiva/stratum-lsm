//! Deterministic environment-configured failpoints for process-kill crash fuzzing.
//!
//! When `STRATUM_FAILPOINT` is unset or empty, `check_failpoint` is a single fast-path
//! `OnceLock` check with negligible overhead. When `STRATUM_FAILPOINT` matches `name`,
//! an atomic 1-based hit counter is incremented and `std::process::abort()` is invoked
//! once `hit >= STRATUM_FAILPOINT_HIT` (defaulting to `1`).
//!
//! Supports all 9 critical crash points specified in the durability specification:
//! 1. `wal_after_header_before_body`
//! 2. `wal_after_body_before_fsync`
//! 3. `wal_after_fsync_before_return`
//! 4. `sstable_mid_write`
//! 5. `after_sstable_before_manifest`
//! 6. `manifest_after_rename_before_dir_sync`
//! 7. `compaction_after_output_before_manifest`
//! 8. `compaction_after_manifest_before_input_delete`
//! 9. `recovery_mid_replay`

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

/// Environment variable selecting the active failpoint name.
pub const ENV_FAILPOINT_NAME: &str = "STRATUM_FAILPOINT";

/// Environment variable selecting the 1-based hit count at which the failpoint aborts.
pub const ENV_FAILPOINT_HIT: &str = "STRATUM_FAILPOINT_HIT";

/// Canonical list of all 9 the durability specification failpoint names.
pub const ALL_FAILPOINTS: [&str; 9] = [
    "wal_after_header_before_body",
    "wal_after_body_before_fsync",
    "wal_after_fsync_before_return",
    "sstable_mid_write",
    "after_sstable_before_manifest",
    "manifest_after_rename_before_dir_sync",
    "compaction_after_output_before_manifest",
    "compaction_after_manifest_before_input_delete",
    "recovery_mid_replay",
];

struct FailpointConfig {
    name: String,
    target_hit: u64,
    hits: AtomicU64,
}

static FAILPOINT_CONFIG: OnceLock<Option<FailpointConfig>> = OnceLock::new();

fn config() -> Option<&'static FailpointConfig> {
    FAILPOINT_CONFIG
        .get_or_init(|| {
            let name = std::env::var(ENV_FAILPOINT_NAME).ok()?;
            let trimmed = name.trim();
            if trimmed.is_empty() {
                return None;
            }
            let target_hit = std::env::var(ENV_FAILPOINT_HIT)
                .ok()
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(1)
                .max(1);
            Some(FailpointConfig {
                name: trimmed.to_string(),
                target_hit,
                hits: AtomicU64::new(0),
            })
        })
        .as_ref()
}

/// Returns `true` if `STRATUM_FAILPOINT` is currently armed for `name`.
///
/// Used to split multi-part writes (such as `wal_after_header_before_body`) only
/// when that specific failpoint is active, preserving single-syscall fast paths otherwise.
#[inline]
pub fn is_failpoint_armed(name: &str) -> bool {
    match config() {
        Some(cfg) => cfg.name == name,
        None => false,
    }
}

/// Checks whether the failpoint `name` is armed and has reached its target hit count.
///
/// If triggered, immediately aborts the process via `std::process::abort()` to simulate
/// an ungraceful crash (`SIGKILL` / power loss) without running destructors.
#[inline]
pub fn check_failpoint(name: &str) {
    let Some(cfg) = config() else {
        return;
    };
    if cfg.name != name {
        return;
    }
    let hit = cfg.hits.fetch_add(1, Ordering::SeqCst) + 1;
    if hit >= cfg.target_hit {
        std::process::abort();
    }
}
