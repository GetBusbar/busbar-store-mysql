// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MySQL/MariaDB native primitive persistence over the host connector.

#![cfg_attr(not(test), forbid(unsafe_code))]
#![cfg_attr(test, deny(unsafe_code))]

/// The package name stated by both linked and loadable doors.
pub const NAME: &str = "busbar-store-mysql";
/// Maximum retained host connections.
pub(crate) const KEPT_CONNECTIONS: usize = 8;
/// MySQL duplicate-key error, interpreted by the physical transport.
pub(crate) const ER_DUP_ENTRY: u16 = 1062;

/// Out-of-line refusal text and rare owned copies for the request-path modules (LR-167).
mod cold;
mod credentials;
pub(crate) mod legacy;
/// This store's own upgrade from 1.5.5 (MIGRATE-ON-BOOT §5): the settings bag rule and the data step.
pub(crate) mod migrate;
mod query_hash;
// busbar:request-path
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
pub(crate) mod mysqlwire;
/// Native primitive persistence door and implementation.
pub(crate) mod v4;
pub use v4::{door, MACRO_DOOR};

#[cfg(test)]
mod settings_schema_tests;
#[cfg(test)]
#[path = "../tests-support/mysql_io.rs"]
mod test_mysql_io;

// busbar:request-path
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
mod source_interpretation;

#[cfg(test)]
#[path = "../tests-support/rsa_key.rs"]
mod test_rsa_key;
