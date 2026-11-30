#![forbid(unsafe_code)]

mod crc32c {
    // Comprehensive test suite for pure Rust Castagnoli CRC32C implementation.
    //
    // Validates standard check vectors, streaming equivalence, chunking invariance,
    // bit-flip sensitivity, Hamming distance properties, and collision resistance.

    use std::collections::HashSet;
    use stratum_lsm::testing::{
        crc32c, crc32c_update, Crc32cHasher, CASTAGNOLI_POLYNOMIAL_REFLECTED, CRC32C_TABLE,
    };

    /// Standard check vector from RFC 3720 (iSCSI):
    /// CRC32C of ASCII string "123456789" MUST equal 0xE3069283.
    #[test]
    fn test_standard_check_vector_ascii_123456789() {
        let input = b"123456789";
        let expected = 0xE306_9283;
        assert_eq!(
            crc32c(input),
            expected,
            "CRC32C of '123456789' did not match RFC 3720 check value"
        );
    }

    /// Empty input tests:
    /// `crc32c(b"")` must equal 0, and updating an existing CRC with an empty slice
    /// must leave the CRC unmodified.
    #[test]
    fn test_empty_input_semantics() {
        assert_eq!(crc32c(b""), 0);
        assert_eq!(crc32c_update(0, b""), 0);
        assert_eq!(crc32c_update(0xE306_9283, b""), 0xE306_9283);
        assert_eq!(crc32c_update(0x1234_5678, b""), 0x1234_5678);
        assert_eq!(crc32c_update(0xFFFF_FFFF, b""), 0xFFFF_FFFF);
    }

    /// Verification of official test vectors from RFC 3720 Section B.4.
    #[test]
    fn test_rfc3720_standard_vectors() {
        // 32 bytes of zeroes
        let zeros = [0x00u8; 32];
        assert_eq!(
            crc32c(&zeros),
            0x8A91_36AA,
            "Failed RFC 3720 32-zeroes test vector"
        );

        // 32 bytes of 0xFF
        let ones = [0xFFu8; 32];
        assert_eq!(
            crc32c(&ones),
            0x62A8_AB43,
            "Failed RFC 3720 32-ones test vector"
        );

        // 32 bytes of 0x00 through 0x1F incrementing
        let mut inc = [0u8; 32];
        for (i, b) in inc.iter_mut().enumerate() {
            *b = i as u8;
        }
        assert_eq!(
            crc32c(&inc),
            0x46DD_794E,
            "Failed RFC 3720 32-byte incrementing test vector"
        );
    }

    /// Verification of reflected polynomial constant and table properties.
    #[test]
    fn test_polynomial_and_lookup_table() {
        assert_eq!(
            CASTAGNOLI_POLYNOMIAL_REFLECTED, 0x82F6_3B78,
            "Reflected Castagnoli polynomial constant must match 0x82F63B78"
        );
        assert_eq!(CRC32C_TABLE.len(), 256);
        assert_eq!(CRC32C_TABLE[0], 0x0000_0000);

        // Verify mathematical definition of table:
        // For each byte value, running 8 shift-and-xor steps against the reflected poly
        // must equal the entry in CRC32C_TABLE.
        for (i, &table_val) in CRC32C_TABLE.iter().enumerate() {
            let mut expected = i as u32;
            for _ in 0..8 {
                if (expected & 1) != 0 {
                    expected = (expected >> 1) ^ CASTAGNOLI_POLYNOMIAL_REFLECTED;
                } else {
                    expected >>= 1;
                }
            }
            assert_eq!(
                table_val, expected,
                "Table entry for index {i} is incorrect"
            );
        }
    }

    /// Multi-kilobyte buffer tests (1 KB, 64 KB, 128 KB).
    #[test]
    fn test_multi_kilobyte_buffers() {
        // 1 KB of repeating pattern
        let mut kb1 = vec![0u8; 1024];
        for (i, b) in kb1.iter_mut().enumerate() {
            *b = ((i * 31 + 17) & 0xFF) as u8;
        }
        let crc_1kb = crc32c(&kb1);
        assert_ne!(crc_1kb, 0);

        // Running again must be 100% deterministic
        assert_eq!(crc32c(&kb1), crc_1kb);

        // 64 KB buffer with pseudorandom pattern
        let mut kb64 = vec![0u8; 64 * 1024];
        let mut seed = 0x1234_5678u64;
        for b in kb64.iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            *b = (seed >> 33) as u8;
        }
        let crc_64kb = crc32c(&kb64);
        assert_ne!(crc_64kb, 0);
        assert_eq!(crc32c(&kb64), crc_64kb);

        // 128 KB buffer
        let mut kb128 = vec![0u8; 128 * 1024];
        for (i, b) in kb128.iter_mut().enumerate() {
            *b = (i ^ (i >> 8)) as u8;
        }
        let crc_128kb = crc32c(&kb128);
        assert_ne!(crc_128kb, 0);
        assert_eq!(crc32c(&kb128), crc_128kb);
    }

    /// Incremental streaming equivalence:
    /// `crc32c(&full_data) == crc32c_update(crc32c(&part1), &part2)`
    #[test]
    fn test_incremental_streaming_equivalence() {
        let full_data =
            b"The quick brown fox jumps over the lazy dog. Castagnoli CRC32C streaming check.";
        let full_crc = crc32c(full_data);

        // Test splitting at every single byte boundary
        for split_idx in 0..=full_data.len() {
            let (part1, part2) = full_data.split_at(split_idx);
            let partial_crc = crc32c(part1);
            let combined_crc = crc32c_update(partial_crc, part2);
            assert_eq!(
                combined_crc, full_crc,
                "Failed incremental streaming equivalence at split index {split_idx}"
            );
        }
    }

    /// Test streaming byte-by-byte (1 byte per update) and small irregular chunks.
    #[test]
    fn test_streaming_various_chunk_sizes() {
        let mut data = vec![0u8; 2048];
        for (i, b) in data.iter_mut().enumerate() {
            *b = ((i * 7 + 3) & 0xFF) as u8;
        }
        let expected_crc = crc32c(&data);

        // 1 byte at a time
        let mut byte_by_byte_crc = 0u32;
        for &b in &data {
            byte_by_byte_crc = crc32c_update(byte_by_byte_crc, std::slice::from_ref(&b));
        }
        assert_eq!(byte_by_byte_crc, expected_crc);

        // Various chunk sizes: 1, 3, 7, 16, 64, 127, 256, 513
        let chunk_sizes = [1, 2, 3, 5, 7, 13, 16, 31, 64, 127, 256, 513];
        for &chunk_size in &chunk_sizes {
            let mut running_crc = 0u32;
            for chunk in data.chunks(chunk_size) {
                running_crc = crc32c_update(running_crc, chunk);
            }
            assert_eq!(
                running_crc, expected_crc,
                "Failed chunked streaming for chunk size {chunk_size}"
            );
        }
    }

    /// Test `Crc32cHasher` struct API for streaming and reset.
    #[test]
    fn test_crc32c_hasher_api() {
        let mut hasher = Crc32cHasher::new();
        assert_eq!(hasher.finalize(), 0);

        let part1 = b"LSM-tree Write-Ahead Log record: ";
        let part2 = b"key=test_key, value=test_val, seq=42";
        let mut combined = Vec::new();
        combined.extend_from_slice(part1);
        combined.extend_from_slice(part2);

        hasher.update(part1);
        hasher.update(part2);
        let result = hasher.finalize();
        assert_eq!(result, crc32c(&combined));

        // Reset and compute on different data
        hasher.reset();
        assert_eq!(hasher.finalize(), 0);
        hasher.update(b"123456789");
        assert_eq!(hasher.finalize(), 0xE306_9283);

        // Default trait
        let default_hasher = Crc32cHasher::default();
        assert_eq!(default_hasher.finalize(), 0);
    }

    /// Single-bit flip sensitivity:
    /// Flipping ANY single bit in a message must change the CRC32C.
    #[test]
    fn test_single_bit_flip_sensitivity() {
        // 1. ASCII "123456789" (9 bytes = 72 bits)
        let original = b"123456789".to_vec();
        let original_crc = crc32c(&original);

        for byte_idx in 0..original.len() {
            for bit_idx in 0..8 {
                let mut corrupted = original.clone();
                corrupted[byte_idx] ^= 1 << bit_idx;
                let corrupted_crc = crc32c(&corrupted);
                assert_ne!(
                corrupted_crc, original_crc,
                "Single bit flip at byte {byte_idx}, bit {bit_idx} went undetected in ASCII string!"
);
            }
        }

        // 2. 64-byte payload (512 bits)
        let payload_64: Vec<u8> = (0..64).map(|i| (i * 17 + 5) as u8).collect();
        let original_crc_64 = crc32c(&payload_64);

        for byte_idx in 0..payload_64.len() {
            for bit_idx in 0..8 {
                let mut corrupted = payload_64.clone();
                corrupted[byte_idx] ^= 1 << bit_idx;
                let corrupted_crc = crc32c(&corrupted);
                assert_ne!(
                corrupted_crc, original_crc_64,
                "Single bit flip at byte {byte_idx}, bit {bit_idx} went undetected in 64-byte payload!"
);
            }
        }

        // 3. 1024-byte payload (8192 bits)
        let payload_1k: Vec<u8> = (0..1024).map(|i| (i ^ (i >> 4)) as u8).collect();
        let original_crc_1k = crc32c(&payload_1k);

        for byte_idx in 0..payload_1k.len() {
            for bit_idx in 0..8 {
                let mut corrupted = payload_1k.clone();
                corrupted[byte_idx] ^= 1 << bit_idx;
                let corrupted_crc = crc32c(&corrupted);
                assert_ne!(
                corrupted_crc, original_crc_1k,
                "Single bit flip at byte {byte_idx}, bit {bit_idx} went undetected in 1KB payload!"
            );
            }
        }
    }

    /// Hamming distance and double-bit error detection:
    /// Castagnoli polynomial is proven to have Hamming distance >= 4 for blocks up to 32 KB.
    /// We test all C(256, 2) = 32,640 double-bit error positions in a 32-byte block
    /// and verify that 100% of double-bit flips are detected (0 undetected errors).
    #[test]
    fn test_exhaustive_double_bit_error_detection() {
        let original = [0x5Au8; 32]; // 32 bytes = 256 bits
        let original_crc = crc32c(&original);
        let total_bits = 32 * 8;

        let mut detected_count = 0usize;
        for bit1 in 0..total_bits {
            for bit2 in (bit1 + 1)..total_bits {
                let mut corrupted = original;
                corrupted[bit1 / 8] ^= 1 << (bit1 % 8);
                corrupted[bit2 / 8] ^= 1 << (bit2 % 8);

                let corrupted_crc = crc32c(&corrupted);
                assert_ne!(
                    corrupted_crc, original_crc,
                    "Double-bit error at bit {bit1} and bit {bit2} collided with original CRC!"
                );
                detected_count += 1;
            }
        }

        let expected_pairs = (total_bits * (total_bits - 1)) / 2;
        assert_eq!(detected_count, expected_pairs);
        assert_eq!(detected_count, 32_640);
    }

    /// Collision resistance on structured WAL records and keys.
    /// Simulates WAL record headers with small mutations (seq++, kind flip, key variation)
    /// and verifies that every single distinct mutation produces a distinct CRC32C checksum.
    #[test]
    fn test_wal_header_mutation_sensitivity() {
        // Record header structure: [len: u32][seq: u64][kind: u8][klen: u32][vlen: u32] = 21 bytes
        let mut base_record = Vec::new();
        let len = 29u32;
        let seq = 1000u64;
        let kind = 1u8; // Put
        let klen = 4u32;
        let vlen = 4u32;
        let key = b"user";
        let val = b"data";

        base_record.extend_from_slice(&len.to_le_bytes());
        base_record.extend_from_slice(&seq.to_le_bytes());
        base_record.push(kind);
        base_record.extend_from_slice(&klen.to_le_bytes());
        base_record.extend_from_slice(&vlen.to_le_bytes());
        base_record.extend_from_slice(key);
        base_record.extend_from_slice(val);

        let base_crc = crc32c(&base_record);

        // Test that every single byte substitution in the entire WAL record produces a different CRC
        for byte_idx in 0..base_record.len() {
            for delta in 1u8..=5 {
                let mut modified = base_record.clone();
                modified[byte_idx] = modified[byte_idx].wrapping_add(delta);
                let mod_crc = crc32c(&modified);
                assert_ne!(
                    mod_crc, base_crc,
                    "WAL mutation at byte {byte_idx} with delta {delta} produced identical CRC!"
                );
            }
        }

        // Test 1000 sequential sequence numbers producing 1000 unique CRC values
        let mut seen_crcs = HashSet::new();
        for i in 0..1000u64 {
            let mut rec = base_record.clone();
            rec[4..12].copy_from_slice(&(seq + i).to_le_bytes());
            let crc = crc32c(&rec);
            assert!(
                seen_crcs.insert(crc),
                "CRC collision detected for sequence number {}",
                seq + i
            );
        }
    }

    /// Test collision resistance across structured key-value entries.
    #[test]
    fn test_structured_key_collision_resistance() {
        let mut seen_crcs = HashSet::new();
        for i in 0..1000usize {
            let key = format!("user_account_id_{:08}", i);
            let crc = crc32c(key.as_bytes());
            assert!(
                seen_crcs.insert(crc),
                "CRC collision detected for key '{key}'"
            );
        }
    }
}
