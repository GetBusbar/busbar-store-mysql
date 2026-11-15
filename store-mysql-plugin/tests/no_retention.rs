// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked MySQL store, on a
//! private database.
//!
//! The growth case makes `EXACT_COMMITS` (10 000) slotted commits over `PEAK` slots and asserts
//! the writer holds at most `PEAK` slot rows: one row per commit would show as thousands more.
pub mod common;
use busbar_contract::abi::sdk::store::v4::conformance::{self, Subject};
use busbar_contract::persistence::PersistenceBackend;
use mysql::prelude::Queryable;
use std::sync::Mutex;

struct Mysql {
    store: busbar_plugin_loader::store_v4::LoadedPersistence,
    raw: Mutex<mysql::Conn>,
    // Held for its drop, last: the store and observer close before the database is removed.
    _database: common::ScratchDb,
}

impl Mysql {
    fn fresh() -> Option<Self> {
        let server = match std::env::var("BUSBAR_TEST_MYSQL_URL") {
            Ok(url) => url,
            Err(_) if std::env::var_os("CI").is_some() => {
                panic!("CI requires BUSBAR_TEST_MYSQL_URL")
            }
            Err(_) => return None,
        };
        let database = common::ScratchDb::new(&server);
        let store = common::connect_linked(&database.url).unwrap();
        let raw = mysql::Conn::new(database.diagnostic_options()).unwrap();
        Some(Self {
            store,
            raw: Mutex::new(raw),
            _database: database,
        })
    }
}

impl Subject for Mysql {
    fn backend(&self) -> &dyn PersistenceBackend {
        &self.store
    }
    /// The writer's slot rows, read by an independent client.
    fn slot_rows(&self, writer: [u8; 16]) -> usize {
        let count: Option<u64> = self
            .raw
            .lock()
            .unwrap()
            .exec_first(
                "SELECT COUNT(*) FROM busbar_v4_slots WHERE writer=?",
                (writer.as_slice(),),
            )
            .unwrap();
        usize::try_from(count.unwrap()).unwrap()
    }
    /// This store's code reads no host clock; the server's `UTC_TIMESTAMP()` is out of reach.
    fn jump_clock(&self, _: u64) -> bool {
        false
    }
}

const EXACT_COMMITS: usize = 10_000;
const PEAK: u32 = 8;

#[test]
fn mysql_store_slot_rows_do_not_grow_over_commits() {
    let Some(subject) = Mysql::fresh() else {
        return;
    };
    assert!(!common::block(conformance::no_growth(
        &subject,
        EXACT_COMMITS,
        PEAK
    )));
}

#[test]
fn mysql_store_clean_exit_leaves_no_rows_and_a_crash_keeps_its_peak() {
    let Some(subject) = Mysql::fresh() else {
        return;
    };
    common::block(conformance::clean_exit_and_crash(&subject));
}
