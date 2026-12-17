// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE COLD CODE of the request-path module [`crate::door`] (busbar-release LINT-RULES LR-167): the refusal text and
//! the once-per-open report it builds, kept out of line and outside the request-path marker's bans.

use busbar_plugin_sdk::host::{level, HostExt};
use busbar_plugin_sdk::typed::Ctx;

use crate::migrate::Done;

/// The gate's text when core cannot seal the store's recoverable credentials.
#[cold]
#[inline(never)]
pub(crate) fn not_admitted(n: u64) -> String {
    format!(
        "CONFIG: this store holds {n} recoverable credentials and core could not admit sealing them; nothing \
         was written"
    )
}

/// The data step's migration report, logged once by the open that converted or created the store.
#[cold]
#[inline(never)]
pub(crate) fn report(cx: Ctx<'static>, done: &Done) {
    cx.services().log(level::INFO, &done.report());
}
