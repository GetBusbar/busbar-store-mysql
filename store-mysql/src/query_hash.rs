// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The statement caches' map: std's `HashMap` with the query-text hasher instead of the default
//! SipHash, named once here as the crate's shared alias (as `foldhash::HashMap` is).

/// A map keyed by this crate's own query texts, hashed with [`QueryHash`].
pub(crate) type QueryMap<K, V> = std::collections::HashMap<K, V, QueryHash>;

/// The query-text hasher of the statement caches: the sanctioned fast hasher (foldhash, seeded
/// per process; ruling 311). Keys are this crate's own SQL texts and each cache is bounded by
/// `stmt_cache_size`; SipHash over a few hundred bytes per statement was the cost.
pub(crate) type QueryHash = foldhash::fast::RandomState;
