// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MySQL store as a droppable `kind: store` plugin: the logic crate re-exported whole, and its header
//! (`busbar_store_mysql::PLUGIN`) exported as this image's ONE symbol, `busbar_plugin` (`export!`). The logic
//! crate forbids `unsafe` and exports nothing, so a build that links it carries no symbol.
//!
//! This crate is `deny`, not `forbid`, and only the `dropped-in` build lifts it, for one module: `export!`'s
//! `#[unsafe(no_mangle)]` is the one reviewed `unsafe` token a plugin's cdylib cannot avoid (UNSAFE-MIN r3.1
//! §4.2), written inside the SDK's macro. This crate holds no other `unsafe`.

#![deny(unsafe_code)]

pub use busbar_store_mysql::{MysqlStore, PLUGIN};

// The exported header, behind `dropped-in` (the cdylib build only).
#[cfg(feature = "dropped-in")]
#[allow(
    unsafe_code,
    reason = "export!'s #[unsafe(no_mangle)], the one reviewed exemption"
)]
mod export {
    busbar_plugin_abi::export!(busbar_store_mysql::PLUGIN);
}
