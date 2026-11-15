// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The slot-row commit rule (STORE-TRANSACTIONS §2.5, §8) through the real linked door and
//! loader, over a disposable MySQL database per case: the shared SDK conformance cases,
//! the receipt-era refusal (8.12) and the hit-path statement shape (8.13).
pub mod common;
use busbar_contract::abi::sdk::store::v4::backend::CommitSlot;
use busbar_contract::abi::sdk::store::v4::conformance as cases;
use busbar_contract::persistence::{self as p, PersistenceBackend};
use busbar_contract::Secret;
use mysql::prelude::Queryable;
use std::sync::Mutex;

/// One store over one fresh scratch database, with an independent observer connection.
struct Subject {
    store: busbar_plugin_loader::store_v4::LoadedPersistence,
    raw: Mutex<mysql::Conn>,
    // Dropped last: the store and observer close before the database is removed.
    database: common::ScratchDb,
}

impl Subject {
    fn new(server: &str) -> Self {
        let database = common::ScratchDb::new(server);
        let store = common::connect_linked(&database.url).expect("the native door opens");
        let raw =
            mysql::Conn::new(mysql::Opts::from_url(&common::raw_mysql_url(&database.url)).unwrap())
                .unwrap();
        Self {
            store,
            raw: Mutex::new(raw),
            database,
        }
    }
}

impl cases::Subject for Subject {
    fn backend(&self) -> &dyn PersistenceBackend {
        &self.store
    }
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
    /// The store's clock is the server's `UTC_TIMESTAMP()`; a test cannot move it.
    fn jump_clock(&self, _: u64) -> bool {
        false
    }
}

/// The live server, or `None` outside CI when none is configured.
fn server() -> Option<String> {
    match std::env::var("BUSBAR_TEST_MYSQL_URL") {
        Ok(url) => Some(url),
        Err(_) if std::env::var_os("CI").is_some() => panic!("CI requires BUSBAR_TEST_MYSQL_URL"),
        Err(_) => None,
    }
}

/// A fresh store over its own scratch database, or `None` when no server is configured.
fn subject() -> Option<Subject> {
    server().map(|server| Subject::new(&server))
}

#[test]
fn detached_original_after_reuse() {
    if let Some(s) = subject() {
        common::block(cases::detached_original_after_reuse(&s));
    }
}

#[test]
fn initialize_lost_reply() {
    if let Some(s) = subject() {
        common::block(cases::initialize_lost_reply(&s));
    }
}

#[test]
fn initialize_race_lost_reply() {
    if let Some(s) = subject() {
        common::block(cases::initialize_race_lost_reply(&s));
    }
}

#[test]
fn register_race() {
    if let Some(s) = subject() {
        common::block(cases::register_race(&s));
    }
}

#[test]
fn duplicate_and_conflict_replay() {
    if let Some(s) = subject() {
        common::block(cases::duplicate_and_conflict_replay(&s));
    }
}

#[test]
fn zombie_fenced_in_doubt() {
    if let Some(s) = subject() {
        common::block(cases::zombie_fenced_in_doubt(&s));
    }
}

#[test]
fn clean_exit_and_crash() {
    if let Some(s) = subject() {
        common::block(cases::clean_exit_and_crash(&s));
    }
}

/// The commit count for the row bound. The SDK constant (1,000,000) is days of durable commits against
/// a real MySQL (about 25 ms each in CI); `no_retention.rs` bounds the same property at 10,000.
const SLOT_NO_GROWTH_COMMITS: usize = 5_000;

/// 8.10: the shared commit count; the server clock cannot be jumped.
#[test]
fn no_growth() {
    if let Some(s) = subject() {
        assert!(!common::block(cases::no_growth(
            &s,
            SLOT_NO_GROWTH_COMMITS,
            64
        )));
    }
}

/// 8.9: slot fields outside the contract never reach the store: the door refuses them
/// before any read, and the store's commit only ever receives a validated `CommitSlot`.
#[test]
fn slot_fields_outside_the_contract_are_refused() {
    assert_eq!(CommitSlot::decode(p::MAX_SLOTS, 1), None);
    assert_eq!(CommitSlot::decode(p::SLOT_SELF_FENCED, 1), None);
    assert_eq!(CommitSlot::decode(0, 0), None);
    let last = CommitSlot::decode(p::MAX_SLOTS - 1, 1).unwrap();
    assert_eq!((last.slot(), last.seq()), (Some(p::MAX_SLOTS - 1), 1));
    let fenced = CommitSlot::decode(p::SLOT_SELF_FENCED, 0).unwrap();
    assert_eq!((fenced.slot(), fenced.seq()), (None, 0));
}

/// 8.12: a `physical_version` 1 (receipt-era) dataset is refused at open and left untouched.
#[test]
fn receipt_era_dataset_is_refused_at_open() {
    let Some(server) = server() else {
        return;
    };
    let database = common::ScratchDb::new(&server);
    let info = common::connect_linked(&database.url)
        .expect("a fresh dataset opens")
        .info();
    assert_eq!(info.physical_version, 2);
    let mut raw =
        mysql::Conn::new(mysql::Opts::from_url(&common::raw_mysql_url(&database.url)).unwrap())
            .unwrap();
    // Rewrite the dataset into the receipt-era shape: version-1 facts and a receipts table.
    let facts = busbar_contract::abi::sdk::store::v4::metadata::encode(p::BackendInfo {
        physical_version: 1,
        ..info
    })
    .unwrap();
    raw.exec_drop(
        "UPDATE busbar_v4_meta SET facts=? WHERE k=X'01'",
        (facts.to_vec(),),
    )
    .unwrap();
    raw.query_drop("DROP TABLE busbar_v4_slots").unwrap();
    raw.query_drop("CREATE TABLE busbar_v4_receipts (writer BINARY(16) NOT NULL, operation BINARY(16) NOT NULL, payload LONGBLOB NOT NULL, PRIMARY KEY(writer,operation)) ENGINE=InnoDB").unwrap();
    let tables = |raw: &mut mysql::Conn| -> Vec<String> {
        raw.query("SELECT TABLE_NAME FROM information_schema.tables WHERE TABLE_SCHEMA=DATABASE() ORDER BY TABLE_NAME")
            .unwrap()
    };
    let before = tables(&mut raw);
    assert!(
        common::connect_linked(&database.url).is_err(),
        "a receipt-era dataset must be refused at open"
    );
    assert_eq!(tables(&mut raw), before, "a refused open changes nothing");
    let stored: Option<Vec<u8>> = raw.query_first("SELECT facts FROM busbar_v4_meta").unwrap();
    assert_eq!(stored.as_deref(), Some(facts.as_slice()));
}

/// 8.13: a hit-path commit is one native transaction: the locking slot read and the slot
/// update, with no post-commit maintenance transaction (today: one more per writer).
#[test]
fn hit_path_commit_is_one_transaction_with_no_maintenance() {
    let Some(subject) = subject() else {
        return;
    };
    let backend = cases::Subject::backend(&subject);
    let writer = [0xE1; 16];
    common::block(async {
        let init = cases::initialization(backend, writer, 1);
        let key = p::CommitKey::self_fenced(&p::SelfFenced::check(&init).unwrap());
        assert!(matches!(
            backend.commit(init, key).await,
            Ok(p::Decision::Applied(_))
        ));
    });
    let commit = |n: u64| {
        let candidate = p::PreparedCandidate::new(p::Candidate {
            id: p::AttemptId {
                dataset: backend.info().dataset,
                writer_epoch: 1,
                writer,
                execution_epoch: 1,
                operation: [n as u8; 16],
            },
            codec: p::CANDIDATE_VERSION,
            predicates: vec![],
            mutations: vec![p::Mutation::Put {
                address: p::Address {
                    namespace: [0x13; 16],
                    key: b"hot".to_vec(),
                },
                value: Secret::new(vec![n as u8]),
            }],
            time: None,
            result: Secret::new(Vec::new()),
        })
        .unwrap();
        assert!(matches!(
            common::block(backend.commit(candidate, cases::slot(0, n))),
            Ok(p::Decision::Applied(_))
        ));
    };
    // Warm the slot so every measured commit takes the hit path.
    commit(2);
    let mut observer = mysql::Conn::new(subject.database.diagnostic_options()).unwrap();
    let name = subject.database.url.rsplit('/').next().unwrap();
    let name = name.split('?').next().unwrap().to_owned();
    let counts = |observer: &mut mysql::Conn| -> (u64, u64, u64) {
        let count = |observer: &mut mysql::Conn, pattern: &str| -> u64 {
            observer
                .exec_first::<Option<u64>, _, _>(
                    "SELECT CAST(COALESCE(SUM(COUNT_STAR),0) AS UNSIGNED) FROM performance_schema.events_statements_summary_by_digest WHERE SCHEMA_NAME=? AND DIGEST_TEXT LIKE ?",
                    (name.as_str(), pattern),
                )
                .unwrap()
                .flatten()
                .unwrap_or(0)
        };
        (
            count(observer, "START TRANSACTION%"),
            count(observer, "COMMIT%"),
            count(observer, "%busbar_v4_receipts%"),
        )
    };
    let before = counts(&mut observer);
    const COMMITS: u64 = 8;
    for n in 0..COMMITS {
        commit(3 + n);
    }
    let after = counts(&mut observer);
    assert_eq!(
        (after.0 - before.0, after.1 - before.1),
        (COMMITS, COMMITS),
        "each hit-path commit is exactly one native transaction"
    );
    assert_eq!(after.2, 0, "no statement touches a receipt table");
    assert_eq!(cases::Subject::slot_rows(&subject, writer), 1);
}
