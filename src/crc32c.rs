//! Castagnoli CRC32C implementation.
//!
//! Handcrafted pure Rust implementation of 32-bit Cyclic Redundancy Check
//! using the Castagnoli polynomial (RFC 3720, iSCSI, Btrfs, ext4, SCTP).
//!
//! - Standard polynomial: `0x1EDC6F41`
//! - Reflected / bit-reversed representation: `0x82F63B78`
//! - Initial CRC register value: `0xFFFF_FFFF`
//! - Output XOR value: `0xFFFF_FFFF`
//!
//! Strictly `#![forbid(unsafe_code)]` with zero external crate dependencies.

#![forbid(unsafe_code)]

/// The 32-bit Castagnoli polynomial in bit-reversed (reflected) representation.
pub const CASTAGNOLI_POLYNOMIAL_REFLECTED: u32 = 0x82F6_3B78;

/// Generates the 256-element Castagnoli CRC32C lookup table at compile time.
const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let poly = CASTAGNOLI_POLYNOMIAL_REFLECTED;
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut j = 0usize;
        while j < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

/// Precomputed 256-entry lookup table for Castagnoli CRC32C.
pub const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

/// Computes or continues computing Castagnoli CRC32C over `data`.
///
/// If `crc` is 0, this calculates the CRC of `data` from the initial state (`0xFFFF_FFFF`).
/// If `crc` is the output of a previous `crc32c` or `crc32c_update` call,
/// this continues computing the CRC as if the previous and current data
/// were concatenated.
///
/// # Invariants
/// - `crc32c_update(0, data) == crc32c(data)`
/// - `crc32c_update(crc32c(part1), part2) == crc32c([part1, part2])`
/// - `crc32c_update(crc, b"") == crc`
#[inline]
pub fn crc32c_update(crc: u32, data: &[u8]) -> u32 {
    let mut state = crc ^ 0xFFFF_FFFF;
    for &byte in data {
        let index = ((state ^ (byte as u32)) & 0xFF) as usize;
        state = (state >> 8) ^ CRC32C_TABLE[index];
    }
    state ^ 0xFFFF_FFFF
}

/// Computes Castagnoli CRC32C for the given data slice.
///
/// Equivalent to `crc32c_update(0, data)`.
#[inline]
pub fn crc32c(data: &[u8]) -> u32 {
    crc32c_update(0, data)
}

/// A streaming Castagnoli CRC32C calculator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32cHasher {
    state: u32,
}

impl Crc32cHasher {
    /// Creates a new hasher initialized with empty state (0).
    #[inline]
    pub const fn new() -> Self {
        Self { state: 0 }
    }

    /// Feeds additional bytes into the CRC32C digest.
    #[inline]
    pub fn update(&mut self, data: &[u8]) {
        self.state = crc32c_update(self.state, data);
    }

    /// Finalizes and returns the 32-bit checksum.
    #[inline]
    pub fn finalize(&self) -> u32 {
        self.state
    }

    /// Resets the hasher back to initial state.
    #[inline]
    pub fn reset(&mut self) {
        self.state = 0;
    }
}

impl Default for Crc32cHasher {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_check_value_ascii_123456789() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn test_empty_input() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c_update(0, b""), 0);
        assert_eq!(crc32c_update(12345, b""), 12345);
    }

    #[test]
    fn test_rfc3720_test_vectors() {
        // RFC 3720 Appendix B.4 test vectors
        let zeros = [0u8; 32];
        assert_eq!(crc32c(&zeros), 0x8A91_36AA);

        let ones = [0xFFu8; 32];
        assert_eq!(crc32c(&ones), 0x62A8_AB43);

        let mut inc = [0u8; 32];
        for (i, byte) in inc.iter_mut().enumerate() {
            *byte = i as u8;
        }
        assert_eq!(crc32c(&inc), 0x46DD_794E);
    }

    #[test]
    fn test_hasher_streaming() {
        let mut hasher = Crc32cHasher::new();
        hasher.update(b"1234");
        hasher.update(b"56789");
        assert_eq!(hasher.finalize(), 0xE306_9283);

        hasher.reset();
        assert_eq!(hasher.finalize(), 0);
    }
}
