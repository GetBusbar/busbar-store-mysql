// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The statement caches' map: std's `HashMap` with the FxHash query-text hasher instead of the
//! default SipHash, named once here as the crate's shared alias (as `foldhash::HashMap` is).

/// A map keyed by this crate's own query texts, hashed with [`QueryHash`].
pub(crate) type QueryMap<K, V> = std::collections::HashMap<K, V, QueryHash>;

/// The query-text hasher of the statement caches (FxHash). Keys are this crate's own SQL
/// texts, never user input, and each cache is bounded by `stmt_cache_size`, so flooding is
/// not a concern; SipHash over a few hundred bytes per statement was.
#[derive(Default, Clone, Copy)]
pub(crate) struct QueryHash;
impl std::hash::BuildHasher for QueryHash {
    type Hasher = FxHasher;
    fn build_hasher(&self) -> FxHasher {
        FxHasher(0)
    }
}
pub(crate) struct FxHasher(u64);
impl std::hash::Hasher for FxHasher {
    fn write(&mut self, bytes: &[u8]) {
        const K: u64 = 0x51_7c_c1_b7_27_22_0a_95;
        let (words, rest) = bytes.as_chunks::<8>();
        for word in words {
            self.0 = (self.0.rotate_left(5) ^ u64::from_le_bytes(*word)).wrapping_mul(K);
        }
        for &byte in rest {
            self.0 = (self.0.rotate_left(5) ^ u64::from(byte)).wrapping_mul(K);
        }
    }
    fn finish(&self) -> u64 {
        self.0
    }
}
