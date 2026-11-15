// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THIS STORE'S OWN UPGRADE (MIGRATE-ON-BOOT §5, §A5 mysql). Red-proof stage: the interface the
//! reds name, with no behaviour yet (the bag echoes; the data step answers "current").

use crate::mysqlwire::Conn;
use busbar_contract::abi::sdk::migrate::{Migrate, Migrated};

/// The recoverable gate (§5): `Ok` when core can seal `n` recoverable credentials, else its text.
pub(crate) type Gate<'a> = &'a (dyn Fn(u64) -> Result<(), String> + Sync);

/// The 1.5.5 settings bag rule (§A5 settings).
pub(crate) struct Settings;

/// The input budget a 1.5.5 bag gains (64 MiB).
pub(crate) const INPUT_BUDGET: u64 = 67_108_864;

impl Migrate for Settings {
    type Kind = busbar_contract::plugin::markers::StoreKind;
    fn migrate(settings: serde_json::Value, _from: &str) -> Migrated {
        Migrated::unchanged(settings)
    }
}

/// The eight 1.5.5 tables (v1.0.6), `store_meta` first.
pub(crate) const OLD: [&str; 8] = [
    "store_meta",
    "store_sequence",
    "api_keys",
    "credentials",
    "usage_windows",
    "usage_metering",
    "audit_log",
    "denylist",
];
/// The renamed 1.5.5 tables' prefix (the rollback source).
pub(crate) const SAVED: &str = "busbar155_";
/// The stub's one value.
pub(crate) const POISON: &str = "busbar-1.6: migrated; see docs/migration-1.6";

/// Which arm the data step took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Arm {
    Current,
    Fresh,
    FreshResume,
    Migrate,
    Resume,
}

/// What the data step did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Done {
    pub(crate) arm: Arm,
    pub(crate) emitted: [u64; 8],
    pub(crate) source: [u64; 8],
}

impl Done {
    /// The report line (34).
    pub(crate) fn report(&self) -> String {
        String::new()
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static STOP: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
    pub(crate) static TAMPER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    pub(crate) static SKIP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// THE DATA STEP (§5).
pub(crate) async fn data(_c: &mut Conn, _gate: Gate<'_>) -> Result<Done, String> {
    Ok(Done {
        arm: Arm::Current,
        emitted: [0; 8],
        source: [0; 8],
    })
}

/// The marker's answers; no row = absent.
pub(crate) fn verdict(_rows: &[(Vec<u8>, Vec<u8>)]) -> Result<bool, String> {
    Ok(false)
}

#[cfg(test)]
#[path = "migrate_tests.rs"]
mod tests;
