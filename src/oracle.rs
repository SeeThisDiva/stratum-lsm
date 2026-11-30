//! Deterministic PRNG, independent `BTreeMap` reference oracle, and
//! 6-invariant crash-durability verification (`AGENT_GUIDE.md` §8.3).

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ops::{Bound, RangeBounds};

use crate::engine::LsmEngine;
use crate::fs::SimFs;
use crate::memtable::is_empty_byte_range;
use crate::safety::ScratchDir;

/// Deterministic 64-bit Xorshift pseudo-random number generator.
///
/// Requires zero external crates and guarantees identical sequences for a given seed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    /// Creates a new PRNG seeded with `seed` (mapping `0` to a fixed non-zero constant).
    pub fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    /// Generates the next pseudo-random `u64`.
    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// Returns a uniform-ish `usize` in `0..bound` (returns `0` if `bound == 0`).
    #[inline]
    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }

    /// Returns a value in `min..=max` (inclusive).
    #[inline]
    pub fn next_range(&mut self, min: usize, max: usize) -> usize {
        if max <= min {
            min
        } else {
            min + self.next_usize(max - min + 1)
        }
    }

    /// Generates `len` deterministic pseudo-random bytes.
    pub fn gen_bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        while out.len() < len {
            let chunk = self.next_u64().to_le_bytes();
            let take = (len - out.len()).min(8);
            out.extend_from_slice(&chunk[..take]);
        }
        out
    }
}

/// Represents a single unacknowledged mutation that was in flight when a crash occurred.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InFlightOp {
    /// An in-flight `put(key, value)` that had not yet returned `Ok(())`.
    Put {
        /// Target key bytes.
        key: Vec<u8>,
        /// Target value bytes.
        value: Vec<u8>,
    },
    /// An in-flight `delete(key)` that had not yet returned `Ok(())`.
    Delete {
        /// Target key bytes.
        key: Vec<u8>,
    },
}

impl InFlightOp {
    /// Returns the target key slice of the in-flight operation.
    pub fn key(&self) -> &[u8] {
        match self {
            Self::Put { key, .. } | Self::Delete { key } => key,
        }
    }
}

/// Independent reference model backed solely by `std::collections::BTreeMap`.
///
/// Shares zero code with the LSM engine and is updated strictly *after* the engine
/// acknowledges an operation (`Ok(())`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceOracle {
    map: BTreeMap<Vec<u8>, Vec<u8>>,
}

impl ReferenceOracle {
    /// Creates an empty `ReferenceOracle`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records an acknowledged `put` mutation.
    pub fn apply_put(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.map.insert(key, value);
    }

    /// Records an acknowledged `delete` mutation.
    pub fn apply_delete(&mut self, key: &[u8]) {
        self.map.remove(key);
    }

    /// Looks up the expected live value for `key`.
    pub fn get(&self, key: &[u8]) -> Option<&[u8]> {
        self.map.get(key).map(|v| v.as_slice())
    }

    /// Returns all live `(key, value)` pairs matching `range` in ascending key order.
    pub fn scan_range<R>(&self, range: R) -> Vec<(Vec<u8>, Vec<u8>)>
    where
        R: RangeBounds<[u8]>,
    {
        if is_empty_byte_range(&range) {
            return Vec::new();
        }
        self.map
            .range::<[u8], _>(range)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Returns the number of live keys in the oracle.
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if the oracle contains no live keys.
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Iterates over all live `(key, value)` pairs in ascending order.
    pub fn iter(&self) -> impl Iterator<Item = (&Vec<u8>, &Vec<u8>)> {
        self.map.iter()
    }

    /// Clears all entries from the oracle.
    pub fn clear(&mut self) {
        self.map.clear();
    }
}

/// Verifies all 6 crash-durability invariants from `AGENT_GUIDE.md` §8.3 against
/// a recovered `LsmEngine` and independent `ReferenceOracle`:
///
/// 1. Every acknowledged write is present with its exact acknowledged value.
/// 2. Every acknowledged delete stays deleted (`get` returns `None`).
/// 3. Any single in-flight operation at crash time is all-or-nothing (old state or new state, never partial).
/// 4. No ghost keys appear and no older values resurrect after overwrite or delete.
/// 5. Range scans return keys in strictly sorted order with no duplicates and match point lookups.
/// 6. (Verified across recovery restarts via [`verify_recovery_idempotency`].)
pub fn verify_invariants(
    engine: &LsmEngine,
    oracle: &ReferenceOracle,
    in_flight: Option<&InFlightOp>,
    all_keys: &[Vec<u8>],
) -> Result<(), String> {
    let in_flight_key = in_flight.map(|op| op.key());

    // Invariant 1: Every acknowledged write is present with its exact value
    // (excluding the single key currently targeted by an in-flight op, checked in Invariant 3).
    for (k, expected_val) in oracle.iter() {
        if Some(k.as_slice()) == in_flight_key {
            continue;
        }
        let actual = engine
            .get(k)
            .map_err(|e| format!("engine.get({:?}) failed: {}", k, e))?;
        if actual.as_deref() != Some(expected_val.as_slice()) {
            return Err(format!(
                "Invariant 1 violation (lost/corrupted acknowledged write) for key {:?}: expected {:?}, got {:?}",
                k,
                Some(expected_val),
                actual
            ));
        }
    }

    // Invariant 2 & 4: Every acknowledged delete (and never-written key in `all_keys`) stays absent,
    // and no older values resurrect.
    for k in all_keys {
        if Some(k.as_slice()) == in_flight_key {
            continue;
        }
        let expected = oracle.get(k);
        let actual = engine
            .get(k)
            .map_err(|e| format!("engine.get({:?}) failed: {}", k, e))?;
        if actual.as_deref() != expected {
            return Err(format!(
                "Invariant 2/4 violation (resurrected/missing key) for key {:?}: expected {:?}, got {:?}",
                k, expected, actual
            ));
        }
    }

    // Invariant 3: The single in-flight operation at crash time is all-or-nothing.
    if let Some(op) = in_flight {
        let k = op.key();
        let old_state = oracle.get(k).map(|v| v.to_vec());
        let actual = engine
            .get(k)
            .map_err(|e| format!("engine.get({:?}) failed for in-flight key: {}", k, e))?;
        let valid = match op {
            InFlightOp::Put { value, .. } => actual == old_state || actual.as_ref() == Some(value),
            InFlightOp::Delete { .. } => actual == old_state || actual.is_none(),
        };
        if !valid {
            return Err(format!(
                "Invariant 3 violation (partial/corrupted in-flight op) for key {:?}: old={:?}, op={:?}, actual={:?}",
                k, old_state, op, actual
            ));
        }
    }

    // Invariant 4 & 5: Full range scan returns strictly sorted, duplicate-free keys,
    // contains no ghost/resurrected keys, and matches point `get()` lookups.
    let scan_iter = engine
        .scan(..)
        .map_err(|e| format!("engine.scan(..) failed: {}", e))?;
    let mut scan_items = Vec::new();
    for item in scan_iter {
        scan_items.push(item);
    }

    for i in 1..scan_items.len() {
        if scan_items[i - 1].0 >= scan_items[i].0 {
            return Err(format!(
                "Invariant 5 violation (unsorted or duplicate keys in scan): {:?} followed by {:?}",
                scan_items[i - 1].0,
                scan_items[i].0
            ));
        }
    }

    let mut scan_map: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
    for (k, v) in &scan_items {
        // Point lookup must agree with scan
        let point = engine
            .get(k)
            .map_err(|e| format!("engine.get({:?}) failed during scan cross-check: {}", k, e))?;
        if point.as_ref() != Some(v) {
            return Err(format!(
                "Invariant 5 violation (scan/get mismatch) for key {:?}: scan={:?}, get={:?}",
                k, v, point
            ));
        }

        // No ghost or resurrected keys
        if Some(k.as_slice()) == in_flight_key {
            let old_state = oracle.get(k);
            let allowed = match in_flight.expect("in_flight present") {
                InFlightOp::Put { value, .. } => {
                    old_state == Some(v.as_slice()) || value.as_slice() == v.as_slice()
                }
                InFlightOp::Delete { .. } => old_state == Some(v.as_slice()),
            };
            if !allowed {
                return Err(format!(
                    "Invariant 4 violation (corrupted in-flight key in scan) for key {:?}: scan={:?}",
                    k, v
                ));
            }
        } else if oracle.get(k) != Some(v.as_slice()) {
            return Err(format!(
                "Invariant 4 violation (ghost or resurrected key in scan) for key {:?}: expected={:?}, scan={:?}",
                k,
                oracle.get(k),
                v
            ));
        }

        scan_map.insert(k.clone(), v.clone());
    }

    // Ensure every live key in oracle (except possibly deleted in-flight key) is present in scan_map
    for (k, expected_v) in oracle.iter() {
        if Some(k.as_slice()) == in_flight_key {
            continue;
        }
        if scan_map.get(k) != Some(expected_v) {
            return Err(format!(
                "Invariant 5 violation (live oracle key missing from scan) for key {:?}",
                k
            ));
        }
    }

    // Bounded sub-range scan cross-check
    if scan_items.len() >= 2 {
        let start_k = scan_items[0].0.as_slice();
        let end_k = scan_items[scan_items.len() - 1].0.as_slice();
        let bounded: Vec<(Vec<u8>, Vec<u8>)> = engine
            .scan((Bound::Included(start_k), Bound::Excluded(end_k)))
            .map_err(|e| format!("bounded engine.scan failed: {}", e))?
            .collect();
        let expected_bounded: Vec<(Vec<u8>, Vec<u8>)> =
            scan_items[..scan_items.len() - 1].to_vec();
        if bounded != expected_bounded {
            return Err(format!(
                "Invariant 5 violation (bounded scan mismatch): expected {} items, got {}",
                expected_bounded.len(),
                bounded.len()
            ));
        }
    }

    Ok(())
}

/// Encodes arbitrary bytes into lowercase hexadecimal ASCII.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a hexadecimal ASCII string into raw bytes.
pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let bytes = hex.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(format!("Odd-length hex string: {}", hex.len()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let (chunks, _) = bytes.as_chunks::<2>();
    for pair in chunks {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        other => Err(format!("Invalid hex byte 0x{:02x}", other)),
    }
}

/// Verifies Invariant 6 (recovery idempotency): reopening and recovering the database
/// repeatedly yields the exact same key-value state and zero additional WAL truncations
/// or orphan deletions on the second pass.
pub fn verify_recovery_idempotency(
    scratch: &ScratchDir,
    sync_mode: bool,
    flush_threshold: usize,
    all_keys: &[Vec<u8>],
) -> Result<(), String> {
    let first = LsmEngine::open_with_flush_threshold(scratch.clone(), sync_mode, flush_threshold)
        .map_err(|e| format!("First recovery open failed: {}", e))?;
    let first_scan: Vec<(Vec<u8>, Vec<u8>)> = first
        .scan(..)
        .map_err(|e| format!("First recovery scan failed: {}", e))?
        .collect();
    let mut first_gets = Vec::with_capacity(all_keys.len());
    for k in all_keys {
        first_gets.push(
            first
                .get(k)
                .map_err(|e| format!("First recovery get failed: {}", e))?,
        );
    }
    drop(first);

    let second = LsmEngine::open_with_flush_threshold(scratch.clone(), sync_mode, flush_threshold)
        .map_err(|e| format!("Second recovery open failed: {}", e))?;
    let summary = second.last_open_summary();
    if summary.wal_recovery.truncated_bytes != 0 || summary.orphan_cleanup.total_removed() != 0 {
        return Err(format!(
            "Invariant 6 violation (recovery not idempotent): second open truncated {} WAL bytes and removed {} orphans",
            summary.wal_recovery.truncated_bytes,
            summary.orphan_cleanup.total_removed()
        ));
    }
    let second_scan: Vec<(Vec<u8>, Vec<u8>)> = second
        .scan(..)
        .map_err(|e| format!("Second recovery scan failed: {}", e))?
        .collect();
    if first_scan != second_scan {
        return Err("Invariant 6 violation: scan state changed on second recovery".to_string());
    }
    for (idx, k) in all_keys.iter().enumerate() {
        let g = second
            .get(k)
            .map_err(|e| format!("Second recovery get failed: {}", e))?;
        if g != first_gets[idx] {
            return Err(format!(
                "Invariant 6 violation: point get changed on second recovery for key {:?}",
                k
            ));
        }
    }

    Ok(())
}

/// Verifies Invariant 6 under `SimFs` by recovering once, simulating another power-loss
/// crash (`sim_fs.crash(crash_seed)`), and recovering again to verify identical state.
pub fn verify_simfs_recovery_idempotency(
    scratch: &ScratchDir,
    sim_fs: &SimFs,
    crash_seed: u64,
    sync_mode: bool,
    flush_threshold: usize,
    all_keys: &[Vec<u8>],
) -> Result<(), String> {
    let first = LsmEngine::open_with_flush_threshold(scratch.clone(), sync_mode, flush_threshold)
        .map_err(|e| format!("First SimFs recovery open failed: {}", e))?;
    let first_scan: Vec<(Vec<u8>, Vec<u8>)> = first
        .scan(..)
        .map_err(|e| format!("First SimFs recovery scan failed: {}", e))?
        .collect();
    let mut first_gets = Vec::with_capacity(all_keys.len());
    for k in all_keys {
        first_gets.push(
            first
                .get(k)
                .map_err(|e| format!("First SimFs recovery get failed: {}", e))?,
        );
    }
    drop(first);

    let _report = sim_fs.crash(crash_seed);

    let second = LsmEngine::open_with_flush_threshold(scratch.clone(), sync_mode, flush_threshold)
        .map_err(|e| format!("Post-crash SimFs recovery open failed: {}", e))?;
    let second_scan: Vec<(Vec<u8>, Vec<u8>)> = second
        .scan(..)
        .map_err(|e| format!("Post-crash SimFs recovery scan failed: {}", e))?
        .collect();
    if first_scan != second_scan {
        return Err(
            "Invariant 6 violation: SimFs scan state changed after crash-during-recovery"
                .to_string(),
        );
    }
    for (idx, k) in all_keys.iter().enumerate() {
        let g = second
            .get(k)
            .map_err(|e| format!("Post-crash SimFs recovery get failed: {}", e))?;
        if g != first_gets[idx] {
            return Err(format!(
                "Invariant 6 violation: SimFs point get changed after crash-during-recovery for key {:?}",
                k
            ));
        }
    }

    Ok(())
}
