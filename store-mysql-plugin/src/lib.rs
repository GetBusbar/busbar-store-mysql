// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MySQL store as a droppable `kind: store` plugin: the logic crate re-exported whole, and its header
//! (`busbar_store_mysql::PLUGIN`) exported as this image's ONE symbol, `busbar_plugin` (`export!`). The logic
//! crate forbids `unsafe` and exports nothing, so a build that links it carries no symbol.

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

pub use busbar_store_mysql::{MysqlStore, PLUGIN};

// The exported header, behind `dropped-in` (the cdylib image only): a build that links this crate as a row
// registers `&PLUGIN` and carries no symbol (compiled in = dropped in, one table). `export!` is busbar-ffi's
// one macro; its single `#[unsafe(no_mangle)]` is the reviewed exemption (UNSAFE-MIN section 4.2), expanded
// from the SDK's macro, so this crate writes no `unsafe` and forbids it.
#[cfg(feature = "dropped-in")]
busbar_plugin_abi::export!(busbar_store_mysql::PLUGIN);
