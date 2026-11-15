// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's store kit (STORE-STARTUP-KIT, decision 190 item 2) over the actual MySQL store:
//! Startup conformance from the pinned core, run against this store through its linked door on
//! a live server.
pub mod common;
use busbar_contract::persistence::PersistenceBackend;
use busbar_kernel::persistence::store_kit::{self, Fixture};
use busbar_plugin_loader::store_v4::LoadedPersistence;
use std::sync::{Arc, Mutex};

/// One case's own database. The helper's administrative client is synchronous, so creating and
/// dropping the database both happen off the kit's runtime.
struct Dataset {
    database: Option<Mutex<common::ScratchDb>>,
    settings: Vec<u8>,
}

impl Drop for Dataset {
    fn drop(&mut self) {
        let database = self.database.take();
        std::thread::scope(|scope| {
            scope.spawn(move || drop(database));
        });
    }
}

/// Every case gets a new database on the live server; every handle is a new store instance with
/// its own connection host on that database.
struct Mysql {
    server: String,
}

#[async_trait::async_trait]
impl Fixture for Mysql {
    type Dataset = Dataset;
    async fn fresh(&self) -> Dataset {
        let server = self.server.clone();
        let database = tokio::task::spawn_blocking(move || common::ScratchDb::new(&server))
            .await
            .expect("create the case's database");
        let settings = common::native_settings(&database.url);
        Dataset {
            database: Some(Mutex::new(database)),
            settings,
        }
    }
    async fn open(&self, dataset: &Dataset) -> Arc<dyn PersistenceBackend> {
        let (plugin, dispatcher) =
            common::native_plugin(None).expect("the linked MySQL door loads");
        Arc::new(
            LoadedPersistence::open(
                plugin,
                dispatcher,
                &dataset.settings,
                common::native_limits(),
            )
            .await
            .expect("the MySQL store opens the case's database"),
        )
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn kernel_startup_kit() {
    let server = match std::env::var("BUSBAR_TEST_MYSQL_URL") {
        Ok(url) => url,
        Err(_) if std::env::var_os("CI").is_some() => panic!("CI requires BUSBAR_TEST_MYSQL_URL"),
        Err(_) => {
            eprintln!("skip: set BUSBAR_TEST_MYSQL_URL to run the kernel store kit");
            return;
        }
    };
    store_kit::run(&Mysql { server }).await
}
