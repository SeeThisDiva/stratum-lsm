//! Handcrafted pure-Rust double-hashing Bloom filter for SSTable lookups.
//!
//! Provides probabilistic set membership testing with zero false negatives and
//! configurable false positive rates. Serializes into an on-disk binary format
//! starting with a 16-byte fixed header followed by a 64-bit aligned bit array.
//!
//! Strictly `#![forbid(unsafe_code)]` with zero external crate dependencies.

use crate::error::StorageError;

/// Magic 32-bit integer identifier for Bloom filter serialization (`0x424C_4D31`, ASCII `"BLM1"`).
pub const BLOOM_MAGIC: u32 = 0x424C_4D31;

/// Version 1 Bloom filter binary serialization format.
pub const BLOOM_VERSION: u8 = 1;

/// Default bits allocated per key (10 bits/key yields ~0.82% theoretical false positive rate at k=7).
pub const DEFAULT_BITS_PER_KEY: usize = 10;

/// Size in bytes of the Bloom filter serialization header (16 bytes).
pub const BLOOM_HEADER_SIZE: usize = 16;

/// Deterministic 64-bit chunk mixer with MurmurHash3 finalizer (`fmix64`).
fn hash64_with_seed(key: &[u8], seed: u64) -> u64 {
    const M: u64 = 0xc6a4_a793_5bd1_e995;
    const R: u32 = 47;

    let len = key.len() as u64;
    let mut h: u64 = seed ^ len.wrapping_mul(M);

    let chunks = key.chunks_exact(8);
    let remainder = chunks.remainder();

    for chunk in chunks {
        let mut k = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        k = k.wrapping_mul(M);
        k ^= k >> R;
        k = k.wrapping_mul(M);

        h ^= k;
        h = h.wrapping_mul(M);
    }

    if !remainder.is_empty() {
        let mut k = 0u64;
        for (i, &b) in remainder.iter().enumerate() {
            k |= (b as u64) << (i * 8);
        }
        k = k.wrapping_mul(M);
        k ^= k >> R;
        k = k.wrapping_mul(M);
        h ^= k;
        h = h.wrapping_mul(M);
    }

    // MurmurHash3 / SplitMix64 64-bit finalizer (fmix64)
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^= h >> 33;
    h
}

/// Computes two independent deterministic 64-bit hashes `(h1, h2)` for double hashing.
///
/// `h2` is guaranteed to be odd (`h2 | 1`), ensuring a non-zero odd stride (coprime to
/// powers of 2) so quadratic double-hashing probe sequences avoid short cycles.
pub fn bloom_hash_pair(key: &[u8]) -> (u64, u64) {
    let h1 = hash64_with_seed(key, 0x517c_c1b7_2722_0a95);
    let mut h2 = hash64_with_seed(key, 0x9e37_79b9_7f4a_7c15);
    h2 |= 1;
    (h1, h2)
}

/// Pure-Rust Bloom filter backed by a byte array with double-hashing bit probing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BloomFilter {
    bits: Vec<u8>,
    num_bits: u64,
    num_hashes: u8,
}

impl BloomFilter {
    /// Creates a new `BloomFilter` sized for `expected_keys` using `bits_per_key` bits per key.
    ///
    /// Bit count is always rounded up to a multiple of 64 (minimum 64 bits).
    /// The number of hash functions `k` is automatically derived as `round(bits_per_key * ln(2))`,
    /// clamped to the range `1..=30`.
    pub fn new(expected_keys: usize, bits_per_key: usize) -> Self {
        let bpk = bits_per_key.max(1);
        let raw_bits = expected_keys.max(1).saturating_mul(bpk).max(64);
        let num_bits = (raw_bits.div_ceil(64) * 64) as u64;
        let k = ((bpk as f64) * std::f64::consts::LN_2).round() as usize;
        let num_hashes = k.clamp(1, 30) as u8;
        let num_bytes = (num_bits / 8) as usize;
        Self {
            bits: vec![0u8; num_bytes],
            num_bits,
            num_hashes,
        }
    }

    /// Creates a new `BloomFilter` targeting a specific false positive rate `target_fpr` for `expected_keys`.
    ///
    /// Clamps `target_fpr` to `[1e-9, 0.5]` and computes optimal bit count:
    /// `m = ceil(- (n * ln(p)) / (ln(2)^2))` rounded up to a multiple of 64 bits (min 64).
    /// The number of hash functions is `round((m / n) * ln(2))` clamped to `1..=30`.
    pub fn with_fpr(expected_keys: usize, target_fpr: f64) -> Self {
        let p = if target_fpr.is_nan() {
            0.5
        } else {
            target_fpr.clamp(1e-9, 0.5)
        };
        let n = expected_keys.max(1) as f64;
        let ln2 = std::f64::consts::LN_2;
        let ln2_sq = ln2 * ln2;
        let raw_m = (-(n * p.ln()) / ln2_sq).ceil();
        let raw_bits = (raw_m as u64).max(64);
        let num_bits = raw_bits.div_ceil(64) * 64;
        let m = num_bits as f64;
        let num_hashes = ((m / n) * ln2).round().clamp(1.0, 30.0) as u8;
        let num_bytes = (num_bits / 8) as usize;
        Self {
            bits: vec![0u8; num_bytes],
            num_bits,
            num_hashes,
        }
    }

    /// Constructs a `BloomFilter` populated with all keys from the provided iterator.
    ///
    /// Sizing is determined by the total number of keys collected and `bits_per_key`.
    pub fn from_keys<'a, I>(keys: I, bits_per_key: usize) -> Self
    where
        I: IntoIterator<Item = &'a [u8]>,
    {
        let keys_vec: Vec<&'a [u8]> = keys.into_iter().collect();
        let mut filter = Self::new(keys_vec.len(), bits_per_key);
        for key in keys_vec {
            filter.insert(key);
        }
        filter
    }

    /// Inserts a key into the Bloom filter, setting the corresponding bit positions.
    pub fn insert(&mut self, key: &[u8]) {
        let (h1, h2) = bloom_hash_pair(key);
        for i in 0..(self.num_hashes as u64) {
            let bit_idx = h1
                .wrapping_add(i.wrapping_mul(h2))
                .wrapping_add(i.wrapping_mul(i))
                % self.num_bits;
            let byte_idx = (bit_idx / 8) as usize;
            let bit_offset = (bit_idx % 8) as u8;
            self.bits[byte_idx] |= 1 << bit_offset;
        }
    }

    /// Queries whether the key may be present in the Bloom filter.
    ///
    /// Guarantees zero false negatives: if the key was previously inserted, this method
    /// will always return `true`. May return `true` with low probability (FPR) for keys
    /// that were not inserted.
    pub fn may_contain(&self, key: &[u8]) -> bool {
        let (h1, h2) = bloom_hash_pair(key);
        for i in 0..(self.num_hashes as u64) {
            let bit_idx = h1
                .wrapping_add(i.wrapping_mul(h2))
                .wrapping_add(i.wrapping_mul(i))
                % self.num_bits;
            let byte_idx = (bit_idx / 8) as usize;
            let bit_offset = (bit_idx % 8) as u8;
            if (self.bits[byte_idx] & (1 << bit_offset)) == 0 {
                return false;
            }
        }
        true
    }

    /// Serializes the Bloom filter into a byte vector.
    ///
    /// Encodes a 16-byte header:
    /// - `[0..4]`: `BLOOM_MAGIC` (u32, little-endian)
    /// - `[4]`: `BLOOM_VERSION` (u8)
    /// - `[5]`: `num_hashes` (u8)
    /// - `[6..8]`: `0u16` reserved (little-endian)
    /// - `[8..16]`: `num_bits` (u64, little-endian)
    ///
    /// Followed by `self.bits` (`num_bits / 8` bytes).
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(BLOOM_HEADER_SIZE + self.bits.len());
        buf.extend_from_slice(&BLOOM_MAGIC.to_le_bytes());
        buf.push(BLOOM_VERSION);
        buf.push(self.num_hashes);
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&self.num_bits.to_le_bytes());
        buf.extend_from_slice(&self.bits);
        buf
    }

    /// Deserializes a `BloomFilter` from its binary representation.
    ///
    /// Validates header length, magic identifier, version, hash count range `1..=30`,
    /// 64-bit alignment of `num_bits >= 64`, and exact payload byte length match.
    /// Returns `Err(StorageError::SstableCorrupted)` if any check fails.
    pub fn decode(bytes: &[u8]) -> Result<Self, StorageError> {
        if bytes.len() < BLOOM_HEADER_SIZE {
            return Err(StorageError::SstableCorrupted {
                offset: 0,
                reason: format!(
                    "Bloom filter header too short: expected at least {} bytes, found {}",
                    BLOOM_HEADER_SIZE,
                    bytes.len()
                ),
            });
        }

        let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if magic != BLOOM_MAGIC {
            return Err(StorageError::SstableCorrupted {
                offset: 0,
                reason: format!(
                    "Invalid Bloom filter magic: expected 0x{:08X}, found 0x{:08X}",
                    BLOOM_MAGIC, magic
                ),
            });
        }

        let version = bytes[4];
        if version != BLOOM_VERSION {
            return Err(StorageError::SstableCorrupted {
                offset: 0,
                reason: format!(
                    "Unsupported Bloom filter version: expected {}, found {}",
                    BLOOM_VERSION, version
                ),
            });
        }

        let num_hashes = bytes[5];
        if !(1..=30).contains(&num_hashes) {
            return Err(StorageError::SstableCorrupted {
                offset: 0,
                reason: format!(
                    "Bloom filter num_hashes out of valid range 1..=30: found {}",
                    num_hashes
                ),
            });
        }

        // bytes[6..8] is reserved
        let num_bits = u64::from_le_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]);

        if num_bits < 64 || num_bits % 64 != 0 {
            return Err(StorageError::SstableCorrupted {
                offset: 0,
                reason: format!(
                    "Invalid Bloom filter num_bits: must be >= 64 and divisible by 64, found {}",
                    num_bits
                ),
            });
        }

        let expected_payload_len = match usize::try_from(num_bits / 8) {
            Ok(len) => len,
            Err(_) => {
                return Err(StorageError::SstableCorrupted {
                    offset: 0,
                    reason: format!("Bloom filter num_bits {} exceeds address space", num_bits),
                });
            }
        };

        let expected_total_len = match BLOOM_HEADER_SIZE.checked_add(expected_payload_len) {
            Some(len) => len,
            None => {
                return Err(StorageError::SstableCorrupted {
                    offset: 0,
                    reason: "Bloom filter payload length overflows usize".to_string(),
                });
            }
        };

        if bytes.len() != expected_total_len {
            return Err(StorageError::SstableCorrupted {
                offset: 0,
                reason: format!(
                    "Bloom filter payload size mismatch: expected {} bytes (total {}), found {}",
                    expected_payload_len,
                    expected_total_len,
                    bytes.len()
                ),
            });
        }

        let bits = bytes[BLOOM_HEADER_SIZE..].to_vec();
        Ok(Self {
            bits,
            num_bits,
            num_hashes,
        })
    }

    /// Returns the total number of bits allocated in the filter.
    pub fn bit_len(&self) -> usize {
        self.num_bits as usize
    }

    /// Returns the size in bytes of the bit array.
    pub fn byte_len(&self) -> usize {
        self.bits.len()
    }

    /// Returns the number of hash functions (probe steps) executed per key.
    pub fn num_hashes(&self) -> u8 {
        self.num_hashes
    }

    /// Returns the count of bits currently set to 1 in the filter.
    pub fn set_bits_count(&self) -> usize {
        self.bits.iter().map(|&b| b.count_ones() as usize).sum()
    }

    /// Returns a reference to the raw bit array slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.bits
    }

    /// Computes the theoretical false positive rate for a given number of inserted keys.
    ///
    /// Evaluates `(1 - e^(-k * n / m))^k`.
    pub fn theoretical_fpr(&self, num_keys: usize) -> f64 {
        if self.num_bits == 0 {
            return 1.0;
        }
        let k = self.num_hashes as f64;
        let n = num_keys as f64;
        let m = self.num_bits as f64;
        (1.0 - (-k * n / m).exp()).powi(self.num_hashes as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bloom_basic_insert_query() {
        let mut filter = BloomFilter::new(100, DEFAULT_BITS_PER_KEY);
        assert!(!filter.may_contain(b"apple"));
        assert!(!filter.may_contain(b"banana"));

        filter.insert(b"apple");
        assert!(filter.may_contain(b"apple"));
        assert!(!filter.may_contain(b"banana"));

        filter.insert(b"banana");
        assert!(filter.may_contain(b"apple"));
        assert!(filter.may_contain(b"banana"));
    }

    #[test]
    fn test_bloom_hash_odd_h2() {
        for i in 0..100 {
            let k = format!("test_key_{}", i);
            let (h1, h2) = bloom_hash_pair(k.as_bytes());
            assert_eq!(h2 % 2, 1, "h2 must be odd");
            assert_ne!(h1, h2);
        }
    }

    #[test]
    fn test_bloom_round_trip() {
        let mut filter = BloomFilter::new(50, 10);
        filter.insert(b"k1");
        filter.insert(b"k2");
        let enc = filter.encode();
        let dec = BloomFilter::decode(&enc).expect("decode failed");
        assert_eq!(filter, dec);
        assert!(dec.may_contain(b"k1"));
        assert!(dec.may_contain(b"k2"));
        assert!(!dec.may_contain(b"unseen_key"));
    }
}
