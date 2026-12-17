// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MYSQL/MARIADB STORE for busbar's `kind: store` plugin family, on the MIN-3 SDK (`busbar-plugin-abi`). The
//! store is a driver: it speaks the MySQL client protocol over the host's connection Needs and runs the neutral
//! primitives (`read`, `scan`, `commit`, `clock`, `info`); domain records, arithmetic, claims, credentials and
//! retention belong to core. This crate is the LOGIC and its header ([`PLUGIN`], from `typed_plugin!`); the dropped-in
//! `cdylib` is the sibling `busbar-store-mysql-plugin` crate, which exports the same header as `busbar_plugin`
//! (`export!`).

#![forbid(unsafe_code)]
#![doc(test(attr(forbid(unsafe_code))))]

/// The R0 cell codec of this store's own data step.
mod cells;
/// The cold code of [`door`] (refusal text, the once-per-open report): the one sanctioned cold module, outside the
/// request-path marker.
mod cold;
/// The kind impl: every entry core calls. A request-path tree (clippy.toml's fleet bans are raised here).
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod door;
/// `read`, `scan`, `commit` and `clock` over InnoDB.
mod engine;
/// This store's own upgrade from 1.5.5 (MIGRATE-ON-BOOT §5): the data step.
mod migrate;
/// The `mysql://` URL.
mod opts;
/// First-party sans-IO MySQL/MariaDB wire codec (zero crypto dependencies).
mod proto;
/// The native tables, their marker and its admission.
mod schema;
/// The settings bag and its bag rule.
mod settings;
/// Statement rendering: parameters as SQL literals.
mod sql;
/// The MySQL client over the host's connection Needs.
mod wire;

/// The package name the data-step report names.
const NAME: &str = "busbar-store-mysql";

pub use door::{MysqlStore, PLUGIN};

#[cfg(test)]
#[path = "tests/local_crypto.rs"]
pub(crate) mod local_crypto;

#[cfg(test)]
#[path = "tests/mock_mysql.rs"]
pub(crate) mod mock_mysql;

#[cfg(test)]
#[path = "tests/oss_refusals.rs"]
mod oss_refusals;
