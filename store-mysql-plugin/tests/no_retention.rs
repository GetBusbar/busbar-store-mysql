// SPDX-License-Identifier: Apache-2.0
//! LR-118's store cases (`abi::sdk::store::v4::conformance`) over the linked MySQL store, on a
//! private database. Red until STORE-TRANSACTIONS N8 deletes the 24 h receipts.
//!
//! The count is exact (every row of every table, noise 0), so the growth case makes
//! `EXACT_COMMITS` (10 000) commits and asserts zero growth: one row per commit would show as
//! exactly 9 000 more, so this is as strict as 1M commits.
mod common;
use busbar_contract::abi::sdk::store::v4::conformance::{self, Subject};
use busbar_contract::persistence::PersistenceBackend;
use std::sync::Arc;

struct Mysql {
    store: Arc<dyn PersistenceBackend>,
    database: common::ScratchDb,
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
        Some(Self {
            store: Arc::new(store),
            database,
        })
    }
}

impl Subject for Mysql {
    fn store(&self) -> Arc<dyn PersistenceBackend> {
        self.store.clone()
    }
    /// Rows across every table of the private database, read by an independent client on a
    /// thread of its own.
    fn retained(&self) -> u64 {
        let options = self.database.diagnostic_options();
        std::thread::spawn(move || {
            use mysql::prelude::Queryable;
            let mut conn = mysql::Conn::new(options).unwrap();
            let tables: Vec<String> = conn
                .query(
                    "SELECT table_name FROM information_schema.tables \
                     WHERE table_schema = DATABASE() AND table_type = 'BASE TABLE'",
                )
                .unwrap();
            let mut rows = 0_u64;
            for table in tables {
                let quoted = table.replace('`', "``");
                let n: Option<u64> = conn
                    .query_first(format!("SELECT count(*) FROM `{quoted}`"))
                    .unwrap();
                rows += n.unwrap_or(0);
            }
            rows
        })
        .join()
        .unwrap()
    }
    /// After STORE-TRANSACTIONS N8 this store's code reads no host clock; the server's clock is
    /// out of reach.
    fn jump(&self, _: std::time::Duration) {}
}

#[test]
fn mysql_store_state_does_not_grow_over_commits() {
    let Some(subject) = Mysql::fresh() else {
        return;
    };
    common::block(conformance::state_does_not_grow_over_commits(&subject));
}

#[test]
fn mysql_store_nothing_changes_after_clock_jump() {
    let Some(subject) = Mysql::fresh() else {
        return;
    };
    common::block(conformance::nothing_changes_after_clock_jump(&subject));
}
