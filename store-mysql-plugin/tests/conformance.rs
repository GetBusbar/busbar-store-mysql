// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MySQL store over the IF §14 conformance suites (`busbar-plugin-test`), through the safe test host: this
//! plugin's own static (linked) and, when CI sets `BUSBAR_PLUGIN_CDYLIB` to the release cdylib it built in its
//! own step, that image through admit. `suites::migrate` holds the round-31 shape: `open` settles the bag before
//! it dials, so a bad bag is refused as config with no connection scripted at all. The cases that need a server
//! (`suites::store`, and the data step's live witnesses) run against the CI MySQL service: the data step in
//! `src/migrate_tests.rs` (BUSBAR_TEST_MYSQL_V4_URL), and M17's two proofs on that same database, the kit's `atomic`
//! case and the native crash case (`src/tests/crash.rs`); the whole store suite once the facade offers a
//! real-connection `Needs` (see the handoff).

use busbar_plugin_abi::fail::refused;
use busbar_plugin_test::store::{OpenError, StoreCase, StoreHarness};
use busbar_plugin_test::suites::{self, MigrateExpect};
use busbar_plugin_test::FakeNeeds;
use busbar_store_mysql_plugin::PLUGIN;

fn refused_as_config(bag: &[u8]) {
    suites::migrate(
        &PLUGIN,
        bag,
        FakeNeeds::new(),
        MigrateExpect::Refused(refused::R_CONFIG),
    );
}

#[test]
fn a_bag_without_a_url_is_refused_as_config() {
    refused_as_config(b"{}");
    refused_as_config(br#"{"input_budget":67108864}"#);
}

#[test]
fn a_bad_input_budget_is_refused_as_config() {
    refused_as_config(br#"{"url":"mysql://u:p@127.0.0.1/db","input_budget":0}"#);
    refused_as_config(br#"{"url":"mysql://u:p@127.0.0.1/db","input_budget":"big"}"#);
}

#[test]
fn a_url_the_store_refuses_is_refused_as_config() {
    // TRANSPORT-SECURITY-POLICY §5: PREFERRED is opportunistic; a socket carries no TLS.
    refused_as_config(
        br#"{"url":"mysql://u:p@db.internal/db?ssl-mode=PREFERRED","input_budget":67108864}"#,
    );
    refused_as_config(
        br#"{"url":"mysql://u:p@db/db?socket=/run/mysqld.sock&ssl-mode=REQUIRED","input_budget":67108864}"#,
    );
    refused_as_config(br#"{"url":"postgres://u:p@db/db","input_budget":67108864}"#);
}

/// B1 (STORE-ATOMIC, lane 1A): `open` refuses an instance input budget below the store's declared `max_out`
/// (16 MiB, the one commit bound core sizes a commit by), REFUSED R_CONFIG naming both numbers, before it dials.
#[test]
fn open_refuses_an_input_budget_below_max_out() {
    let host = StoreHarness::admit(&PLUGIN, FakeNeeds::new()).expect("the Store image admits");
    let case = StoreCase::new(
        "floor",
        br#"{"url":"mysql://u:p@127.0.0.1/db","input_budget":16777215}"#.to_vec(),
    );
    let text = match host.open(&case) {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => Some(text),
        _ => None,
    };
    assert!(
        text.is_some(),
        "open refuses a budget one byte under max_out as config"
    );
    let text = text.unwrap_or_default();
    assert!(
        text.contains("16777215") && text.contains("max_out 16777216"),
        "{text}"
    );
}

/// k1 (designer 1, STORE-ATOMIC-POINTS 21:44): `check` calls the same `budget_floor` `open` does, so `--validate`
/// refuses the budget `open` refuses, REFUSED R_CONFIG naming both numbers.
#[test]
fn check_refuses_an_input_budget_below_max_out() {
    let host = StoreHarness::admit(&PLUGIN, FakeNeeds::new()).expect("the Store image admits");
    let case = StoreCase::new(
        "floor",
        br#"{"url":"mysql://u:p@127.0.0.1/db","input_budget":16777215}"#.to_vec(),
    );
    let text = match host.check(&case) {
        Err(OpenError::Config { code, text, .. }) if code == refused::R_CONFIG => Some(text),
        _ => None,
    };
    assert!(
        text.is_some(),
        "check refuses a budget one byte under max_out as config"
    );
    let text = text.unwrap_or_default();
    assert!(
        text.contains("16777215") && text.contains("max_out 16777216"),
        "{text}"
    );
}
