// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The store's one shared monotonic clock, named once here (as [`crate::query_hash`] names the
//! statement caches' map). Request-path code takes its reading from here, once per guarded
//! step, and passes it down; it never reads the OS clock itself.

use std::time::Instant;

/// The monotonic time now.
pub(crate) fn now() -> Instant {
    Instant::now()
}
