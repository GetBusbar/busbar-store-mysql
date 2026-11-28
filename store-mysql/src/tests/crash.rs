// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! M17's crash case (`conformance::interrupted_commit_is_all_or_nothing`, designer M17-ATOMIC-FACT binding 1)
//! through this store's native subject: the admitted store over a new empty database beside the dedicated one
//! (BUSBAR_TEST_MYSQL_V4_URL), opened through core's real store adapter, with the commit path's own cut armed for
//! the next commit, and the kit's `atomic` case (`conformance::atomic_commit`) over another such database.
//! `FB_ATOMIC_COMMIT` is stated only because both are green, live.
//!
//! A cut stops `engine::commit` inside its one InnoDB transaction after that many of its native writes (each
//! mutation, each generation, the slot row, then COMMIT itself), and the transaction is never committed: the
//! connection rolls it back, as the server does for a lost connection. A cut after COMMIT loses only the answer.

use super::*;
use busbar_plugin_test::sockets::{Limits, Security, SocketTargets, TlsProfile, TrustSource};
use busbar_plugin_test::store::conformance::{self as sdk, Subject};
use busbar_plugin_test::store::{Accept, PersistenceBackend, StoreCase, StoreHandle, StoreHarness};
use busbar_plugin_test::FakeNeeds;

/// The opened store as the crash case's subject.
struct Native(StoreHandle);

impl Subject for Native {
    fn backend(&self) -> &dyn PersistenceBackend {
        &*self.0.backend
    }
    fn slot_rows(&self, _writer: [u8; 16]) -> usize {
        unreachable!("the crash case counts no slot rows")
    }
    fn counts_slot_rows(&self) -> bool {
        false
    }
    fn jump_clock(&self, _seconds: u64) -> bool {
        false
    }
    /// Arms the commit path's own cut for this dataset's next commit; the same instance then serves the database
    /// the cut left, through a fresh connection, as a restarted process would.
    fn interrupt_next_commit(&self, writes: usize) -> bool {
        crate::engine::cut::arm(self.0.backend.info().dataset.0, writes);
        true
    }
}

/// The admitted store over a new empty database `busbar_mig_<tag>_<pid>` beside the dedicated one, opened as instance
/// `instance` through core's real store adapter. The harness is returned with the store: it drives the store's calls.
fn opened(url: &str, tag: &str, instance: &str) -> (StoreHarness, Native) {
    let db = database(url, tag);
    let opts = Opts::parse(&db).unwrap_or_else(|_| panic!("the test URL parses"));
    let mut targets = SocketTargets::new(Limits {
        connect: Duration::from_secs(10),
        io: Duration::from_secs(30),
        live: 8,
        idle: 8,
        idle_lifetime: Duration::from_secs(5),
        read: 64 * 1024,
    })
    .unwrap();
    let security = if opts.tls {
        let path = std::env::var_os("BUSBAR_TEST_MYSQL_CA_FILE")
            .expect("TLS fixtures require BUSBAR_TEST_MYSQL_CA_FILE");
        Security::Tls(TlsProfile {
            server_name: opts.sni.clone(),
            alpn: Vec::new(),
            trust: TrustSource::Explicit {
                roots_pem: std::fs::read_to_string(path)
                    .expect("the test MySQL CA file is readable PEM"),
            },
            client: None,
        })
    } else {
        // Only an explicitly plaintext URL reaches this arm; never retry TLS in plaintext.
        Security::Plaintext
    };
    targets
        .allow(
            instance,
            opts.dial.parse().expect("a loopback socket address"),
            security,
        )
        .unwrap();
    let needs = FakeNeeds::new()
        .with_sockets(targets)
        .expect("the sockets overlap no scripted connection");
    let host = StoreHarness::admit(&crate::PLUGIN, needs).expect("the store image admits");
    let mut case = StoreCase::new(instance, format!(r#"{{"url":"{db}"}}"#).into_bytes());
    if !opts.tls {
        case.limits.accept = Accept(Accept::PLAINTEXT);
    }
    let opened = host.open(&case);
    assert!(
        opened.is_ok(),
        "the store opens (a store that does not state FB_ATOMIC_COMMIT is refused, BUSBAR-3180): {:?}",
        opened.as_ref().err()
    );
    let subject = Native(opened.expect("asserted above"));
    (host, subject)
}

/// The case's commit puts every `c/` key and the marker in one namespace: its native writes are those puts, the
/// namespace's generation, the slot row and COMMIT. Every cut from 0 to all of them is tried (the last loses only
/// the answer), then the commit that runs whole: one more than the cut points.
#[test]
fn a_commit_cut_after_any_native_write_leaves_all_of_it_or_none() {
    let Some(url) = server() else {
        return;
    };
    let (host, subject) = opened(&url, "crash", "native-crash");
    let cuts = host.block_on(sdk::interrupted_commit_is_all_or_nothing(&subject));
    let writes = (sdk::ATOMIC_KEYS + 1) + 1 + 1 + 1;
    assert_eq!(
        cuts,
        writes + 2,
        "the crash case cut the commit after each of its {writes} native writes, then let it finish"
    );
}

/// M1 (standing reviewer, lane 1A durability, RULING 2: the bit ships only on a LIVE run of both proofs): the kit's
/// M17 `atomic` case (`conformance::atomic_commit`, the one `suites::store` runs) on the same CI database as the
/// crash case above, at the bound the store declares (its `max_out`, read back through core's adapter exactly as
/// the store suite reads it): every refusal before the first write leaves every watched key as it was, two
/// overlapping writers apply one of them whole, and a candidate filling the bound applies whole or not at all.
#[test]
fn the_kit_atomic_case_holds_live_at_the_declared_bound() {
    let Some(url) = server() else {
        return;
    };
    let (host, subject) = opened(&url, "atomic", "native-atomic");
    let bound = subject.0.max_commit_bytes();
    assert!(
        bound.is_some(),
        "core sizes this store's commits by its declared max_out, so the bound case runs"
    );
    host.block_on(sdk::atomic_commit(&subject, bound));
}
