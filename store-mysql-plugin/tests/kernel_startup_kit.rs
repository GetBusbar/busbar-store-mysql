// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The kernel's store kit (STORE-STARTUP-KIT, decision 190 item 2) over the actual MySQL store:
//! Startup conformance from the pinned core, run against this store through its linked door on
//! a live server.
pub mod common;
use busbar_contract::persistence::PersistenceBackend;
use busbar_contract::records::VirtualKey;
use busbar_kernel::persistence::facade::{CoreStore, Limits as CoreLimits};
use busbar_kernel::persistence::first_start::Binding;
use busbar_kernel::persistence::startup::{Progress, Startup};
use busbar_kernel::persistence::store_kit::{self, Fixture};
use busbar_plugin_loader::store_v4::LoadedPersistence;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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

fn admission_limits() -> CoreLimits {
    CoreLimits {
        pending_operations: 1024,
        conflict_retries: 8,
        scan_items: 128,
        scan_bytes: 1024 * 1024,
    }
}

/// Drive one kernel Startup on `backend` to admission, as the kit's own cases do.
async fn admitted(backend: Arc<dyn PersistenceBackend>, initialize_empty: bool) -> Arc<CoreStore> {
    let mut startup = Startup::new(backend, admission_limits(), initialize_empty)
        .expect("the kernel accepts the store's facts");
    for _ in 0..32 {
        match startup.advance().await {
            Ok(Progress::Admitted) => return startup.store().expect("an admitted store"),
            Ok(Progress::Advanced) => {}
            Ok(Progress::Pending) => tokio::time::sleep(Duration::from_millis(50)).await,
            other => panic!("admission answered {other:?}"),
        }
    }
    panic!("not admitted within 32 steps")
}

/// ADM-04 (ADMIN-API-1.6 §4) stores a key's rotation count and time and its migration origin on
/// the key row. A key the kernel writes through this store reads back whole, from the writing
/// instance and from a second store instance on the same dataset (a restart). A key never
/// rotated is written without the three fields, the exact pre-ADM-04 row shape, and reads back
/// as 0/None/None.
async fn rotated_key_round_trip<F: Fixture>(fixture: &F) {
    let dataset = fixture.fresh().await;
    let first = admitted(fixture.open(&dataset).await, true).await;
    let proof = first
        .first_start()
        .expect("the first writer holds the first start");
    let plan = vec![Binding {
        instance: "kit".into(),
        digest: [7; 32],
    }];
    assert_eq!(proof.freeze(plan).await, Ok(Progress::Advanced));
    assert_eq!(proof.complete("kit").await, Ok(Progress::Advanced));
    assert_eq!(proof.publish().await, Ok(Progress::Advanced));
    let rotated = VirtualKey {
        id: "rotated-twice".into(),
        generation_hash: "binding:rotated-twice:g3".into(),
        name: "rotated twice".into(),
        enabled: true,
        created_at: 1_700_000_000,
        rotated_at: Some(1_700_000_600),
        rotation_count: 2,
        migrated_from: Some("x".into()),
        ..Default::default()
    };
    let never = VirtualKey {
        id: "never-rotated".into(),
        generation_hash: "binding:never-rotated:g1".into(),
        name: "never rotated".into(),
        enabled: true,
        created_at: 1_700_000_000,
        ..Default::default()
    };
    for key in [&rotated, &never] {
        first
            .identity()
            .put_key(key)
            .await
            .expect("the kernel writes the key through the store");
    }
    let second = admitted(fixture.open(&dataset).await, false).await;
    for core in [&first, &second] {
        for key in [&rotated, &never] {
            let read = core
                .identity()
                .get_key(&key.id)
                .await
                .expect("the store answers the read")
                .expect("the key is stored");
            assert_eq!(
                read,
                VirtualKey {
                    revision: read.revision,
                    ..key.clone()
                }
            );
        }
        let read = core
            .identity()
            .get_key(&never.id)
            .await
            .expect("the store answers the read")
            .expect("the key is stored");
        assert_eq!(
            (read.rotation_count, read.rotated_at, read.migrated_from),
            (0, None, None)
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rotated_key_round_trips_through_the_store() {
    let server = match std::env::var("BUSBAR_TEST_MYSQL_URL") {
        Ok(url) => url,
        Err(_) if std::env::var_os("CI").is_some() => panic!("CI requires BUSBAR_TEST_MYSQL_URL"),
        Err(_) => {
            eprintln!("skip: set BUSBAR_TEST_MYSQL_URL to run the kernel store kit");
            return;
        }
    };
    rotated_key_round_trip(&Mysql { server }).await
}
