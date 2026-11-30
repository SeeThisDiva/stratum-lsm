#![forbid(unsafe_code)]

mod bloom {
    // Comprehensive test suite for Phase 6 Task A Bloom filter (`stratum-lsm::bloom`).
    //
    // Validates zero false negatives across 50,000 keys, empirical false positive rates
    // at 10 bits/key (~0.82%), scaling across bits-per-key configurations, binary
    // serialization round-trip, corruption/malformation rejection, and edge cases.

    use stratum_lsm::testing::{
        bloom_hash_pair, BloomFilter, BLOOM_HEADER_SIZE, BLOOM_MAGIC, BLOOM_VERSION,
        DEFAULT_BITS_PER_KEY,
    };
    use stratum_lsm::StorageError;

    /// Test 1: Zero false negatives across 50,000 diverse keys.
    ///
    /// Tests empty keys (`b""`), single-byte keys (`0..=255`), 1024-byte max-size keys,
    /// sequential keys, and deterministic pseudo-random keys.
    #[test]
    fn test_zero_false_negatives_comprehensive_50k() {
        let mut filter = BloomFilter::new(50_000, DEFAULT_BITS_PER_KEY);
        let mut inserted_keys: Vec<Vec<u8>> = Vec::with_capacity(50_000);

        // 1. Empty key
        inserted_keys.push(b"".to_vec());

        // 2. All 256 single-byte keys (0..=255)
        for b in 0..=255u8 {
            inserted_keys.push(vec![b]);
        }

        // 3. 1024-byte max-size keys with varying byte patterns
        for i in 0..100u32 {
            let mut key = vec![0x5au8; 1024];
            key[0..4].copy_from_slice(&i.to_le_bytes());
            key[1020..1024].copy_from_slice(&(i ^ 0xffff_ffff).to_le_bytes());
            inserted_keys.push(key);
        }

        // 4. Sequential string keys
        for i in 0..20_000usize {
            inserted_keys.push(format!("sequential_key_{:07}", i).into_bytes());
        }

        // 5. Deterministic pseudo-random keys to reach exactly 50,000 total keys
        let mut prng_state: u64 = 0xcafe_babe_dead_beef;
        while inserted_keys.len() < 50_000 {
            // 64-bit LCG
            prng_state = prng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            inserted_keys.push(prng_state.to_le_bytes().to_vec());
        }

        assert_eq!(inserted_keys.len(), 50_000);

        // Insert all 50,000 keys
        for key in &inserted_keys {
            filter.insert(key);
        }

        // Verify ZERO false negatives: every single key MUST be reported as may_contain
        for (idx, key) in inserted_keys.iter().enumerate() {
            assert!(
                filter.may_contain(key),
                "False negative detected at key index {} (len {})",
                idx,
                key.len()
            );
        }
    }

    /// Test 2: Empirical FPR at DEFAULT_BITS_PER_KEY (10 bits/key).
    ///
    /// Inserts 10,000 sequential keys, queries 100,000 distinct unseen probe keys,
    /// asserts 0 false negatives, and verifies empirical FPR is between 0.004 (0.4%)
    /// and 0.013 (1.3%), matching theoretical ~0.82%.
    #[test]
    fn test_empirical_fpr_default_bits_per_key() {
        let num_inserted = 10_000;
        let num_unseen = 100_000;

        let mut filter = BloomFilter::new(num_inserted, DEFAULT_BITS_PER_KEY);

        // Insert 10,000 keys: "inserted_key_000000".."inserted_key_009999"
        for i in 0..num_inserted {
            let key = format!("inserted_key_{:06}", i);
            filter.insert(key.as_bytes());
        }

        // Verify 0 false negatives on all inserted keys
        for i in 0..num_inserted {
            let key = format!("inserted_key_{:06}", i);
            assert!(
                filter.may_contain(key.as_bytes()),
                "False negative for inserted key {}",
                key
            );
        }

        // Query 100,000 distinct unseen probe keys: "unseen_probe_000000".."unseen_probe_099999"
        let mut fp_count = 0usize;
        for i in 0..num_unseen {
            let key = format!("unseen_probe_{:06}", i);
            if filter.may_contain(key.as_bytes()) {
                fp_count += 1;
            }
        }

        let empirical_fpr = fp_count as f64 / num_unseen as f64;
        let theoretical = filter.theoretical_fpr(num_inserted);

        // Theoretical FPR at 10 bits/key with k=7 is ~0.008189 (~0.82%)
        assert!(
            (0.007..0.009).contains(&theoretical),
            "Theoretical FPR unexpected: {}",
            theoretical
        );

        println!(
        "\n=== Standalone BloomFilter FPR (10,000 inserted keys, 100,000 unseen probes, 10 bits/key, k=7) ===\n\
         Theoretical FPR : {:.4}% ({:.6})\n\
         Empirical FPR   : {:.4}% ({} / {})\n",
        theoretical * 100.0,
        theoretical,
        empirical_fpr * 100.0,
        fp_count,
        num_unseen,
);

        // Assert empirical FPR is between 0.4% and 1.3%
        assert!(
            (0.004..=0.013).contains(&empirical_fpr),
            "Empirical FPR {:.5} ({:.3}%, {}/100,000) outside expected window [0.004, 0.013]",
            empirical_fpr,
            empirical_fpr * 100.0,
            fp_count
        );
    }

    /// Test 3: Empirical FPR scaling with bits-per-key (6 vs 10 vs 16 bpk) and `with_fpr`.
    ///
    /// Proves that higher bits/key strictly reduces empirical false positive rates.
    #[test]
    fn test_empirical_fpr_scaling_with_bits_per_key() {
        let num_inserted = 5_000;
        let num_unseen = 50_000;

        let mut f_6 = BloomFilter::new(num_inserted, 6);
        let mut f_10 = BloomFilter::new(num_inserted, 10);
        let mut f_16 = BloomFilter::new(num_inserted, 16);

        for i in 0..num_inserted {
            let key = format!("scaling_key_{:05}", i);
            f_6.insert(key.as_bytes());
            f_10.insert(key.as_bytes());
            f_16.insert(key.as_bytes());
        }

        let mut fp_6 = 0usize;
        let mut fp_10 = 0usize;
        let mut fp_16 = 0usize;

        for i in 0..num_unseen {
            let key = format!("scaling_unseen_{:06}", i);
            let bytes = key.as_bytes();
            if f_6.may_contain(bytes) {
                fp_6 += 1;
            }
            if f_10.may_contain(bytes) {
                fp_10 += 1;
            }
            if f_16.may_contain(bytes) {
                fp_16 += 1;
            }
        }

        // Strict monotonic ordering: 6 bits/key > 10 bits/key > 16 bits/key
        assert!(fp_6 > fp_10, "Expected fp_6 ({}) > fp_10 ({})", fp_6, fp_10);
        assert!(
            fp_10 > fp_16,
            "Expected fp_10 ({}) > fp_16 ({})",
            fp_10,
            fp_16
        );

        // Also test `with_fpr` constructor targeting 1% (0.01) and 0.1% (0.001)
        let mut f_opt_1 = BloomFilter::with_fpr(10_000, 0.01);
        let mut f_opt_01 = BloomFilter::with_fpr(10_000, 0.001);

        for i in 0..10_000 {
            let key = format!("target_key_{:05}", i);
            f_opt_1.insert(key.as_bytes());
            f_opt_01.insert(key.as_bytes());
        }

        let mut fp_opt_1 = 0usize;
        let mut fp_opt_01 = 0usize;

        for i in 0..50_000 {
            let key = format!("target_unseen_{:06}", i);
            let bytes = key.as_bytes();
            if f_opt_1.may_contain(bytes) {
                fp_opt_1 += 1;
            }
            if f_opt_01.may_contain(bytes) {
                fp_opt_01 += 1;
            }
        }

        assert!(
            fp_opt_1 > fp_opt_01,
            "1% target FPs ({}) must exceed 0.1% target FPs ({})",
            fp_opt_1,
            fp_opt_01
        );

        let fpr_opt_1 = fp_opt_1 as f64 / 50_000.0;
        let fpr_opt_01 = fp_opt_01 as f64 / 50_000.0;

        // 1% target should be around 0.01 (allowing +/- 0.005 tolerance)
        assert!(
            (0.005..=0.02).contains(&fpr_opt_1),
            "FPR for 1% target was {}",
            fpr_opt_1
        );
        // 0.1% target should be around 0.001 (allowing +/- 0.001 tolerance)
        assert!(
            fpr_opt_01 <= 0.003,
            "FPR for 0.1% target was {}",
            fpr_opt_01
        );
    }

    /// Test 4: Binary serialization round-trip (`encode` -> `decode`).
    ///
    /// Verifies bit array preservation, header formatting, and query invariance.
    #[test]
    fn test_binary_serialization_round_trip() {
        let mut original = BloomFilter::new(1_000, 12);
        for i in 0..1_000 {
            original.insert(format!("rt_key_{:05}", i).as_bytes());
        }

        let encoded = original.encode();
        assert_eq!(encoded.len(), BLOOM_HEADER_SIZE + original.byte_len());

        // Validate header fields directly in byte slice
        let magic = u32::from_le_bytes([encoded[0], encoded[1], encoded[2], encoded[3]]);
        assert_eq!(magic, BLOOM_MAGIC);
        assert_eq!(encoded[4], BLOOM_VERSION);
        assert_eq!(encoded[5], original.num_hashes());
        let reserved = u16::from_le_bytes([encoded[6], encoded[7]]);
        assert_eq!(reserved, 0);
        let num_bits = u64::from_le_bytes([
            encoded[8],
            encoded[9],
            encoded[10],
            encoded[11],
            encoded[12],
            encoded[13],
            encoded[14],
            encoded[15],
        ]);
        assert_eq!(num_bits, original.bit_len() as u64);

        // Decode and verify exact equality
        let decoded = BloomFilter::decode(&encoded).expect("Decode should succeed");
        assert_eq!(original, decoded);
        assert_eq!(original.bit_len(), decoded.bit_len());
        assert_eq!(original.byte_len(), decoded.byte_len());
        assert_eq!(original.num_hashes(), decoded.num_hashes());
        assert_eq!(original.set_bits_count(), decoded.set_bits_count());
        assert_eq!(original.as_slice(), decoded.as_slice());

        // Verify all inserted keys return true on decoded filter
        for i in 0..1_000 {
            assert!(decoded.may_contain(format!("rt_key_{:05}", i).as_bytes()));
        }

        // Verify unseen keys return identical results between original and decoded
        for i in 0..1_000 {
            let unseen = format!("rt_unseen_{:05}", i);
            assert_eq!(
                original.may_contain(unseen.as_bytes()),
                decoded.may_contain(unseen.as_bytes())
            );
        }
    }

    /// Test 5: Corruption & malformation rejection in `BloomFilter::decode`.
    ///
    /// Asserts `StorageError::SstableCorrupted` is returned on bad magic, unsupported version,
    /// out-of-range num_hashes, invalid num_bits, truncated payload, and trailing bytes.
    #[test]
    fn test_decode_rejection_of_corrupted_headers_and_payloads() {
        let mut valid_filter = BloomFilter::new(500, 10);
        valid_filter.insert(b"test_payload_sample");
        let valid_bytes = valid_filter.encode();

        // 1. Truncated header (< 16 bytes)
        for len in 0..BLOOM_HEADER_SIZE {
            let err = BloomFilter::decode(&valid_bytes[..len]).unwrap_err();
            match err {
                StorageError::SstableCorrupted { offset, reason } => {
                    assert_eq!(offset, 0);
                    assert!(reason.contains("header too short"));
                }
                other => panic!("Expected SstableCorrupted, got {:?}", other),
            }
        }

        // 2. Bad magic identifier
        let mut bad_magic = valid_bytes.clone();
        bad_magic[0] ^= 0xFF;
        let err = BloomFilter::decode(&bad_magic).unwrap_err();
        match err {
            StorageError::SstableCorrupted { offset, reason } => {
                assert_eq!(offset, 0);
                assert!(reason.contains("magic"));
            }
            other => panic!("Expected SstableCorrupted, got {:?}", other),
        }

        // 3. Unsupported version (0 and 2)
        for &bad_v in &[0u8, 2u8, 255u8] {
            let mut bad_ver = valid_bytes.clone();
            bad_ver[4] = bad_v;
            let err = BloomFilter::decode(&bad_ver).unwrap_err();
            match err {
                StorageError::SstableCorrupted { offset, reason } => {
                    assert_eq!(offset, 0);
                    assert!(reason.contains("version"));
                }
                other => panic!("Expected SstableCorrupted, got {:?}", other),
            }
        }

        // 4. num_hashes == 0 or > 30
        for &bad_k in &[0u8, 31u8, 50u8, 255u8] {
            let mut bad_hashes = valid_bytes.clone();
            bad_hashes[5] = bad_k;
            let err = BloomFilter::decode(&bad_hashes).unwrap_err();
            match err {
                StorageError::SstableCorrupted { offset, reason } => {
                    assert_eq!(offset, 0);
                    assert!(reason.contains("num_hashes"));
                }
                other => panic!("Expected SstableCorrupted, got {:?}", other),
            }
        }

        // 5. num_bits < 64
        let mut bad_bits_small = valid_bytes.clone();
        bad_bits_small[8..16].copy_from_slice(&32u64.to_le_bytes());
        let err = BloomFilter::decode(&bad_bits_small).unwrap_err();
        match err {
            StorageError::SstableCorrupted { offset, reason } => {
                assert_eq!(offset, 0);
                assert!(reason.contains("num_bits"));
            }
            other => panic!("Expected SstableCorrupted, got {:?}", other),
        }

        // 6. num_bits not divisible by 8
        let mut bad_bits_unaligned = valid_bytes.clone();
        bad_bits_unaligned[8..16].copy_from_slice(&65u64.to_le_bytes());
        let err = BloomFilter::decode(&bad_bits_unaligned).unwrap_err();
        match err {
            StorageError::SstableCorrupted { offset, reason } => {
                assert_eq!(offset, 0);
                assert!(reason.contains("num_bits"));
            }
            other => panic!("Expected SstableCorrupted, got {:?}", other),
        }

        // 7. Truncated payload bytes (missing 1 byte at end)
        let truncated_payload = valid_bytes[..valid_bytes.len() - 1].to_vec();
        let err = BloomFilter::decode(&truncated_payload).unwrap_err();
        match err {
            StorageError::SstableCorrupted { offset, reason } => {
                assert_eq!(offset, 0);
                assert!(reason.contains("size mismatch"));
            }
            other => panic!("Expected SstableCorrupted, got {:?}", other),
        }

        // 8. Trailing extra bytes (1 extra byte at end)
        let mut extra_payload = valid_bytes.clone();
        extra_payload.push(0x42);
        let err = BloomFilter::decode(&extra_payload).unwrap_err();
        match err {
            StorageError::SstableCorrupted { offset, reason } => {
                assert_eq!(offset, 0);
                assert!(reason.contains("size mismatch"));
            }
            other => panic!("Expected SstableCorrupted, got {:?}", other),
        }
    }

    /// Test 6: Edge cases: `expected_keys == 0`, `bits_per_key == 0`, and idempotent duplicate inserts.
    #[test]
    fn test_edge_cases_zero_sizing_and_idempotent_inserts() {
        // 1. expected_keys = 0, bits_per_key = 0
        let zero_filter = BloomFilter::new(0, 0);
        assert_eq!(zero_filter.bit_len(), 64);
        assert_eq!(zero_filter.byte_len(), 8);
        assert_eq!(zero_filter.num_hashes(), 1);
        assert_eq!(zero_filter.set_bits_count(), 0);

        // 2. with_fpr edge cases (FPR out of bounds or zero keys)
        let fpr_clamp_high = BloomFilter::with_fpr(0, 0.9);
        assert_eq!(fpr_clamp_high.bit_len(), 64);

        let fpr_clamp_low = BloomFilter::with_fpr(100, 1e-15);
        assert!(fpr_clamp_low.bit_len() >= 64);
        assert!(fpr_clamp_low.num_hashes() <= 30);

        let fpr_nan = BloomFilter::with_fpr(50, f64::NAN);
        assert!(fpr_nan.bit_len() >= 64);

        // 3. Duplicate key insertions idempotently setting the exact same set_bits_count
        let mut idemp_filter = BloomFilter::new(100, 10);
        idemp_filter.insert(b"idempotency_key");
        let count_after_first = idemp_filter.set_bits_count();
        assert!(count_after_first > 0);

        for _ in 0..50 {
            idemp_filter.insert(b"idempotency_key");
        }
        assert_eq!(
            idemp_filter.set_bits_count(),
            count_after_first,
            "Duplicate insertions must not alter set_bits_count"
        );

        // Inserting a second distinct key should increase or keep set_bits_count
        idemp_filter.insert(b"another_key");
        assert!(idemp_filter.set_bits_count() >= count_after_first);
    }

    /// Test 7: `from_keys` constructor with iterator.
    #[test]
    fn test_from_keys_iterator_constructor() {
        let key1 = b"key_alpha".as_slice();
        let key2 = b"key_bravo".as_slice();
        let key3 = b"key_charlie".as_slice();
        let key4 = b"".as_slice(); // empty key

        let keys = vec![key1, key2, key3, key4];
        let filter = BloomFilter::from_keys(keys.clone(), DEFAULT_BITS_PER_KEY);

        assert_eq!(filter.bit_len(), 64); // 4 * 10 = 40 -> max(64) = 64
        assert_eq!(filter.num_hashes(), 7);

        // All inserted keys must be present
        for k in &keys {
            assert!(filter.may_contain(k));
        }

        // Empty iterator produces a valid 64-bit filter
        let empty_filter = BloomFilter::from_keys(std::iter::empty::<&[u8]>(), 10);
        assert_eq!(empty_filter.bit_len(), 64);
        assert_eq!(empty_filter.set_bits_count(), 0);
    }

    /// Test 8: Hash pair avalanche, independence, and odd h2 coprimality.
    #[test]
    fn test_hash_pair_avalanche_and_coprimality() {
        for i in 0..2_000usize {
            let key = format!("hash_check_key_{:06}", i);
            let (h1, h2) = bloom_hash_pair(key.as_bytes());

            // h2 MUST be odd (least significant bit is 1)
            assert_eq!(h2 % 2, 1, "h2 must be odd for coprimality: key {}", key);
            assert_ne!(h1, h2, "h1 and h2 must be independent: key {}", key);
        }

        // Avalanche test: flipping a single bit in the key should flip many bits in both h1 and h2
        let base_key = b"database_record_index_block_0001";
        let (base_h1, base_h2) = bloom_hash_pair(base_key);

        let mut flipped_key = *base_key;
        flipped_key[5] ^= 0x01; // flip 1 bit
        let (flip_h1, flip_h2) = bloom_hash_pair(&flipped_key);

        let h1_diff_bits = (base_h1 ^ flip_h1).count_ones();
        let h2_diff_bits = (base_h2 ^ flip_h2).count_ones();

        // High avalanche expectation: on average ~32 bits flip out of 64; assert at least 15 bits flip
        assert!(
            h1_diff_bits >= 15,
            "h1 avalanche too low: only {} bits flipped",
            h1_diff_bits
        );
        assert!(
            h2_diff_bits >= 15,
            "h2 avalanche too low: only {} bits flipped",
            h2_diff_bits
        );
    }

    /// Test 9: Theoretical FPR formula consistency.
    #[test]
    fn test_theoretical_fpr_computation() {
        let filter = BloomFilter::new(10_000, 10);

        // 0 keys inserted -> FPR is 0.0
        assert_eq!(filter.theoretical_fpr(0), 0.0);

        // At 10,000 keys with 10 bpk and k=7, FPR is ~0.008189
        let fpr_10k = filter.theoretical_fpr(10_000);
        assert!(
            (0.0080..0.0084).contains(&fpr_10k),
            "FPR at capacity was {}",
            fpr_10k
        );

        // Monotonically increasing with key count
        let fpr_5k = filter.theoretical_fpr(5_000);
        let fpr_20k = filter.theoretical_fpr(20_000);
        assert!(fpr_5k < fpr_10k);
        assert!(fpr_10k < fpr_20k);
    }
}
